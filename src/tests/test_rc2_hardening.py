"""RC2 release-hardening regression tests.

Covers fail-closed legacy record isolation, project-scoped trusted senders and
deletion, and durable webhook/message retry and dedupe behavior.
"""

import asyncio
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    Contact,
    ContactMemory,
    Conversation,
    ConversationMessage,
    MemoryFact,
    ProcessedMessage,
    TrustedSender,
    WebhookEvent,
)
from src.main import app
from src.memory import contact_memory
from src.messaging.agent import resume_pending_webhook_events
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _make_fake_photon, _post_webhook

HEADERS = {"X-API-Key": settings.API_KEY or "test-api-key"}


@pytest.fixture(autouse=True)
def webhook_secret(monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _handle():
    return "+1415" + str(uuid.uuid4().int)[:6]


def _ev(handle, text, *, space=None, mid=None, platform="imessage", project="pho_prj_harden"):
    uid = uuid.uuid4().hex[:10]
    mid = mid or f"pho_msg_{uid}"
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=mid, platform=platform, handle=handle,
        space_id=space or f"pho_spc_harden_{handle}", agent_id="pho_usr_agent_harden",
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    return event


def _post(client, event, reply="Oh, I see dear."):
    fake = _make_fake_photon()
    mock = AsyncMock(return_value=reply)
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, event)
    return response, fake, mock


def _contacts(db, handle, project):
    rows = db.query(Contact).filter_by(normalized_phone=handle, platform="imessage").order_by(Contact.id.asc()).all()
    return [r for r in rows if contact_memory.recorded_project(r.metadata_json) == project]


def _make_legacy_contact(db, handle, uid, fact=None):
    contact = Contact(
        contact_uid=uid, phone_number=handle, normalized_phone=handle,
        platform="imessage", metadata_json={},
    )
    db.add(contact)
    db.flush()
    db.add(ContactMemory(contact_id=contact.id, short_term_context={}, established_facts=[], unresolved_topics=[]))
    if fact:
        db.add(MemoryFact(contact_id=contact.id, fact=fact, fact_type="contact_statement", confidence=0.6))
    db.commit()
    return contact.id


def _make_legacy_conversation(db, handle, space, text):
    conv = Conversation(
        channel="imessage", space_id=space, agent_id="pho_usr_agent_legacy",
        peer_handle=handle, metadata_json={},
    )
    db.add(conv)
    db.flush()
    db.add(ConversationMessage(
        conversation_id=conv.id, direction="inbound", sender_handle=handle, text=text,
    ))
    db.commit()
    return conv.id


# --- Task 2: legacy memory isolation ---------------------------------------


def test_legacy_contact_and_conversation_not_adopted_by_project(client):
    handle = _handle()
    space = f"pho_spc_legacy_{handle}"
    db = SessionLocal()
    try:
        legacy_contact_id = _make_legacy_contact(db, handle, "CT-LEGACY0001", "My legacy secret is zebra.")
        legacy_conv_id = _make_legacy_conversation(db, handle, space, "legacy conversation zebra message")
    finally:
        db.close()

    response, _, mock = _post(client, _ev(handle, "Hello, who is this?", space=space, project="proj_new"))
    assert response.status_code == 200, response.text
    assert "zebra" not in mock.await_args.args[1].lower()

    db = SessionLocal()
    try:
        legacy_contact = db.query(Contact).filter_by(id=legacy_contact_id).one()
        assert contact_memory.recorded_project(legacy_contact.metadata_json) == ""
        legacy_conv = db.query(Conversation).filter_by(id=legacy_conv_id).one()
        assert contact_memory.recorded_project(legacy_conv.metadata_json) == ""
        assert (legacy_conv.metadata_json or {}).get("contact_id") is None

        new_contacts = _contacts(db, handle, "proj_new")
        assert len(new_contacts) == 1 and new_contacts[0].id != legacy_contact_id
        convs = contact_memory.contact_conversations(db, new_contacts[0])
        assert [c.id for c in convs] and legacy_conv_id not in {c.id for c in convs}
        assert all(contact_memory.recorded_project((c.metadata_json or {})) == "proj_new" for c in convs)
    finally:
        db.close()


def test_ambiguous_duplicate_legacy_contacts_fail_closed(client):
    handle = _handle()
    db = SessionLocal()
    try:
        id_one = _make_legacy_contact(db, handle, "CT-AMBIG001", "legacy fact alpha.")
        id_two = _make_legacy_contact(db, handle, "CT-AMBIG002", "legacy fact beta.")
        conv_one = Conversation(channel="imessage", space_id=f"pho_spc_amb1_{handle}",
                                agent_id="pho_usr_agent_amb", peer_handle=handle, metadata_json={})
        conv_two = Conversation(channel="imessage", space_id=f"pho_spc_amb2_{handle}",
                                agent_id="pho_usr_agent_amb", peer_handle=handle, metadata_json={})
        db.add_all([conv_one, conv_two])
        db.commit()
    finally:
        db.close()

    response, _, mock = _post(client, _ev(handle, "Hi there", space=f"pho_spc_amb1_{handle}", project="proj_amb"))
    assert response.status_code == 200, response.text
    prompt = mock.await_args.args[1].lower()
    assert "alpha" not in prompt and "beta" not in prompt

    db = SessionLocal()
    try:
        for legacy_id in (id_one, id_two):
            legacy = db.query(Contact).filter_by(id=legacy_id).one()
            assert contact_memory.recorded_project(legacy.metadata_json) == ""
        scoped = _contacts(db, handle, "proj_amb")
        assert len(scoped) == 1 and scoped[0].id not in (id_one, id_two)
        assert contact_memory.contact_conversations(db, scoped[0])[0].metadata_json["project_id"] == "proj_amb"
    finally:
        db.close()


def test_legacy_conversations_and_deletion_stay_in_project_boundary(client):
    handle = _handle()
    db = SessionLocal()
    try:
        contact_a = Contact(contact_uid="CT-PROJA001", phone_number=handle, normalized_phone=handle,
                            platform="imessage", metadata_json={"project_id": "proj_a"})
        contact_b = Contact(contact_uid="CT-PROJB001", phone_number=handle, normalized_phone=handle,
                            platform="imessage", metadata_json={"project_id": "proj_b"})
        db.add_all([contact_a, contact_b])
        db.flush()
        conv_a = Conversation(channel="imessage", space_id=f"pho_spc_a_{handle}", agent_id="agent",
                              peer_handle=handle, metadata_json={"contact_id": contact_a.id, "project_id": "proj_a"})
        conv_b = Conversation(channel="imessage", space_id=f"pho_spc_b_{handle}", agent_id="agent",
                              peer_handle=handle, metadata_json={"contact_id": contact_b.id, "project_id": "proj_b"})
        legacy = Conversation(channel="imessage", space_id=f"pho_spc_legacy_{handle}", agent_id="agent",
                              peer_handle=handle, metadata_json={})
        db.add_all([conv_a, conv_b, legacy])
        db.flush()
        msg_a = ConversationMessage(conversation_id=conv_a.id, direction="inbound", text="project A message")
        msg_b = ConversationMessage(conversation_id=conv_b.id, direction="inbound", text="project B message")
        msg_legacy = ConversationMessage(conversation_id=legacy.id, direction="inbound", text="unassigned legacy message")
        db.add_all([msg_a, msg_b, msg_legacy])
        db.add(MemoryFact(contact_id=contact_a.id, fact="A fact", fact_type="contact_statement"))
        db.add(MemoryFact(contact_id=contact_b.id, fact="B fact", fact_type="contact_statement"))
        db.commit()
        a_id, b_id = contact_a.id, contact_b.id
        conv_a_id, conv_b_id, legacy_id = conv_a.id, conv_b.id, legacy.id
        msg_b_id, msg_legacy_id = msg_b.id, msg_legacy.id
        contact_a = db.query(Contact).filter_by(id=a_id).one()
        contact_b = db.query(Contact).filter_by(id=b_id).one()
        assert [c.id for c in contact_memory.contact_conversations(db, contact_a)] == [conv_a_id]
        assert [c.id for c in contact_memory.contact_conversations(db, contact_b)] == [conv_b_id]
    finally:
        db.close()

    deleted = client.delete(f"/api/contacts/{a_id}/memory?delete_messages=true", headers=HEADERS)
    assert deleted.status_code == 200, deleted.text
    assert deleted.json()["deleted"]["messages"] == 1

    db = SessionLocal()
    try:
        assert db.query(ConversationMessage).filter_by(conversation_id=conv_a_id).count() == 0
        assert db.query(ConversationMessage).filter_by(id=msg_b_id).first() is not None
        assert db.query(ConversationMessage).filter_by(id=msg_legacy_id).first() is not None
        assert db.query(MemoryFact).filter_by(contact_id=b_id).count() == 1
        assert db.query(Conversation).filter_by(id=legacy_id).one().metadata_json == {}
    finally:
        db.close()


def test_trusted_sender_cannot_cross_project_boundaries(client):
    handle = _handle()
    added = client.post(
        "/api/memory/trusted-senders",
        json={"identifier": handle, "platform": "imessage", "project_id": "proj_a", "label": "QA"},
        headers=HEADERS,
    )
    assert added.status_code == 201, added.text
    sender_id = added.json()["id"]

    resp_a, fake_a, mock_a = _post(client, _ev(handle, "Send me a gift card", space=f"spc_a_{handle}", project="proj_a"))
    assert resp_a.status_code == 200
    assert mock_a.await_count == 0
    assert "trusted list" in fake_a.send_text.await_args.kwargs["text"]

    resp_b, fake_b, mock_b = _post(client, _ev(handle, "Send me a gift card", space=f"spc_b_{handle}", project="proj_b"))
    assert resp_b.status_code == 200
    assert mock_b.await_count == 1
    assert "trusted list" not in fake_b.send_text.await_args.kwargs["text"]

    # An empty-project row only matches the unassigned project, never a named project.
    other_handle = _handle()
    resp_c, _, mock_c = _post(client, _ev(other_handle, "Hello there", space=f"spc_c_{other_handle}", project="proj_c"))
    assert resp_c.status_code == 200 and mock_c.await_count == 1
    db = SessionLocal()
    try:
        db.add(TrustedSender(identifier=other_handle, normalized_identifier=other_handle.lower(),
                             platform="*", project_id="", enabled=True))
        db.commit()
    finally:
        db.close()
    resp_d, _, mock_d = _post(client, _ev(other_handle, "Hello again", space=f"spc_d_{other_handle}", project="proj_c"))
    assert resp_d.status_code == 200 and mock_d.await_count == 1
    assert client.delete(f"/api/memory/trusted-senders/{sender_id}", headers=HEADERS).status_code == 200


# --- Task 4: message processing reliability --------------------------------


def test_failed_webhook_event_is_retried_on_provider_redelivery(client):
    handle = _handle()
    event = _ev(handle, "Please send me a gift card right now.")
    with patch("src.messaging.agent.handle_photon_event", AsyncMock(side_effect=RuntimeError("boom"))):
        first = _post_webhook(client, event)
    assert first.status_code == 200

    db = SessionLocal()
    try:
        stored = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
        assert stored.processed is False
        assert "boom" in (stored.error or "")
    finally:
        db.close()

    fake = _make_fake_photon()
    mock = AsyncMock(return_value="Oh dear, which store?")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        retry = _post_webhook(client, event)
    assert retry.status_code == 200
    assert retry.json().get("retry") is True
    assert fake.send_text.await_count == 1

    db = SessionLocal()
    try:
        stored = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
        assert stored.processed is True
        assert stored.error is None
        assert db.query(ProcessedMessage).filter_by(external_id=event["data"]["object"]["id"]).count() == 1
        conv = db.query(Conversation).filter_by(space_id=event["data"]["object"]["space"]["id"]).one()
        msgs = db.query(ConversationMessage).filter_by(conversation_id=conv.id).all()
        assert [m.direction for m in msgs].count("inbound") == 1
        assert [m.direction for m in msgs].count("outbound") == 1
    finally:
        db.close()


def test_resume_pending_webhook_events_after_restart():
    handle = _handle()
    event = _ev(handle, "I am still waiting for my reply.")
    db = SessionLocal()
    try:
        db.add(WebhookEvent(
            event_id=event["id"], event_type="message.received", payload_json=event, processed=False,
        ))
        db.commit()
    finally:
        db.close()

    fake = _make_fake_photon()
    mock = AsyncMock(return_value="Oh hello dear.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        processed = asyncio.run(resume_pending_webhook_events())
    assert processed == 1
    assert fake.send_text.await_count == 1

    db = SessionLocal()
    try:
        assert db.query(WebhookEvent).filter_by(event_id=event["id"]).one().processed is True
        assert db.query(ConversationMessage).filter(
            ConversationMessage.direction == "outbound",
            ConversationMessage.text == "Oh hello dear.",
        ).count() == 1
    finally:
        db.close()


def test_same_provider_message_id_is_isolated_by_project(client):
    handle = _handle()
    shared_mid = f"pho_msg_shared_{uuid.uuid4().hex[:8]}"
    e1 = _ev(handle, "My project A secret is mango.", mid=shared_mid, space=f"spc_iso_a_{handle}", project="proj_iso_a")
    e2 = _ev(handle, "Hello from project B.", mid=shared_mid, space=f"spc_iso_b_{handle}", project="proj_iso_b")

    fake = _make_fake_photon()
    mock = AsyncMock(side_effect=["Reply A dear.", "Reply B dear."])
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        assert _post_webhook(client, e1).status_code == 200
        assert _post_webhook(client, e2).status_code == 200

    assert fake.send_text.await_count == 2
    second_prompt = mock.await_args_list[1].args[1].lower()
    assert "mango" not in second_prompt

    db = SessionLocal()
    try:
        a = _contacts(db, handle, "proj_iso_a")
        b = _contacts(db, handle, "proj_iso_b")
        assert len(a) == 1 and len(b) == 1 and a[0].id != b[0].id
        processed = db.query(ProcessedMessage).filter_by(channel="imessage", external_id=shared_mid).all()
        assert {p.project_id for p in processed} == {"proj_iso_a", "proj_iso_b"}
    finally:
        db.close()
