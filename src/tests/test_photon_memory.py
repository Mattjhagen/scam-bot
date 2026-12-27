"""Tests for durable Photon conversation memory and operational controls.

Covers memory recall, rolling summaries, source references, project isolation,
restart persistence, concurrent messages, webhook deduplication, persona
consistency, trusted senders, retention/deletion, log phone masking and native
Photon image delivery.
"""

import asyncio
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.log_redaction import PhoneRedactionFilter, mask_phone, mask_phone_numbers
from src.core.models import (
    Contact,
    ContactMemory,
    Conversation,
    ConversationMessage,
    MemoryFact,
    MemoryRetentionPolicy,
    MemorySummarySegment,
    ProcessedMessage,
    SyntheticSessionMemory,
    TrustedSender,
)
from src.main import app
from src.memory import contact_memory, policy, retrieval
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


def _digits(n=6):
    return str(uuid.uuid4().int)[:n]


def _handle():
    return "+1415" + _digits(6)


def _ev(handle, text, *, space=None, mid=None, platform="imessage", agent_id="pho_usr_agent_mem2", project="pho_prj_mem2"):
    uid = uuid.uuid4().hex[:10]
    mid = mid or f"pho_msg_{uid}"
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=mid, platform=platform, handle=handle,
        space_id=space or f"pho_spc_{handle}", agent_id=agent_id,
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    return event


def _send(client, handle, text, reply, *, space=None, platform="imessage", event=None, reply_mock=None, fake=None):
    fake = fake or _make_fake_photon()
    mock = reply_mock or AsyncMock(return_value=reply)
    event = event or _ev(handle, text, space=space, platform=platform)
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, event)
        assert response.status_code == 200, response.text
    return fake, mock


def _contact_for(db, handle, platform="imessage", project=None):
    rows = db.query(Contact).filter_by(normalized_phone=handle, platform=platform).order_by(Contact.id.asc()).all()
    if project is None:
        return rows[-1] if rows else None
    matches = [r for r in rows if (r.metadata_json or {}).get("project_id") == project]
    return matches[-1] if matches else None


# --- 1. Recall, rolling summaries and source references ---


def test_memory_recall_rolling_summary_and_source_refs(client):
    handle = _handle()
    _send(client, handle, "My secret word is pineapple and I live in Ohio.", "Oh, I see dear.")
    for i in range(max(4, settings.MEMORY_RECENT_MESSAGES + 6)):
        _send(client, handle, f"Small talk message number {i} about the weather.", "Mm hmm dear.")
    _, mock = _send(client, handle, "Do you remember my secret word from before?", "You told me pineapple, dear.")
    prompt = mock.await_args.args[1]
    assert "pineapple" in prompt.lower()
    assert "Summary so far" in prompt

    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        memory = db.query(ContactMemory).filter_by(contact_id=contact.id).first()
        assert memory.long_term_summary
        segments = db.query(MemorySummarySegment).filter_by(contact_id=contact.id).all()
        assert segments, "older messages should be compressed into rolling segments"
        assert "Earlier conversation segments" in (memory.long_term_summary or "")
        facts = db.query(MemoryFact).filter_by(contact_id=contact.id).all()
        fact = next(f for f in facts if "pineapple" in f.fact.lower())
        assert fact.source_message_id is not None
        source = db.query(ConversationMessage).filter_by(id=fact.source_message_id).first()
        assert source is not None and source.direction == "inbound"
        assert "pineapple" in (source.text or "").lower()

        ctx = retrieval.retrieve_context(db, contact, None, "secret word pineapple")
        assert any("pineapple" in f.lower() for f in ctx["established_facts"]["contact_statements"])
    finally:
        db.close()

    detail = client.get(f"/api/contacts/{contact.id}/memory", headers=HEADERS)
    assert detail.status_code == 200
    body = detail.json()
    assert body["facts"]["all"] and any(f["source_message_id"] for f in body["facts"]["all"])
    assert body["memory"]["long_term_summary"]
    assert body["summary_segments"]
    assert body["classification"]["label"]


# --- 2. Conversation isolation by sender, platform and project ---


def test_memory_isolated_by_contact_platform_and_project(client):
    handle_a, handle_b = _handle(), _handle()
    _send(client, handle_a, "My secret code is mango.", "Okay dear.",
          event=_ev(handle_a, "My secret code is mango.", project="proj_one"))
    _send(client, handle_a, "My other code is papaya.", "Hello there.",
          event=_ev(handle_a, "My other code is papaya.", space=f"space2_{handle_a}", project="proj_two"))
    _, mock_b = _send(client, handle_b, "Hi there", "Oh, hello? Who is this please?",
                      event=_ev(handle_b, "Hi there", project="proj_one"))
    prompt_b = mock_b.await_args.args[1]
    assert "mango" not in prompt_b.lower()
    assert "new contact" in prompt_b.lower()

    # Same handle, different project => different contact identity and no mango leakage.
    _, mock_a2 = _send(client, handle_a, "Do you remember the code?", "No dear, what code?",
                       event=_ev(handle_a, "Do you remember the code?", space=f"space2_{handle_a}", project="proj_two"))
    prompt_a2 = mock_a2.await_args.args[1]
    assert "mango" not in prompt_a2.lower()

    # Same verified phone on WhatsApp inside the same project shares the contact's memory.
    _, mock_wa = _send(client, handle_a, "Hello on whatsapp", "Hello dear.",
                       event=_ev(handle_a, "Hello on whatsapp", platform="whatsapp", project="proj_one"))
    assert "mango" in mock_wa.await_args.args[1].lower()

    db = SessionLocal()
    try:
        p1 = _contact_for(db, handle_a, project="proj_one")
        p2 = _contact_for(db, handle_a, project="proj_two")
        wa_rows = db.query(Contact).filter_by(normalized_phone=handle_a, platform="whatsapp").all()
        wa = [r for r in wa_rows if (r.metadata_json or {}).get("project_id") == "proj_one"]
        assert p1 and p2 and not wa
        assert p1.id != p2.id
        assert "whatsapp" in contact_memory.contact_platforms(p1)
        facts_p1 = [f.fact for f in db.query(MemoryFact).filter_by(contact_id=p1.id).all()]
        facts_p2 = [f.fact for f in db.query(MemoryFact).filter_by(contact_id=p2.id).all()]
        assert any("mango" in f.lower() for f in facts_p1)
        assert not any("mango" in f.lower() for f in facts_p2)
    finally:
        db.close()


# --- 3. Restart persistence ---


def test_context_restored_after_restart(client):
    handle = _handle()
    _send(client, handle, "My late husband was Frank and I live in Ohio.", "That sounds nice, dear.")
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        contact_id = contact.id
    finally:
        db.close()

    # New application lifespan + new DB session simulates Docker restart / reboot.
    with TestClient(app) as restarted:
        resp = restarted.get(f"/api/contacts/{contact_id}/memory", headers=HEADERS)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert any("Frank" in f for f in data["facts"]["contact_statements"])
        assert any("Ohio" in f for f in data["facts"]["contact_statements"])
        assert data["memory"]["long_term_summary"]
        history = restarted.get(f"/api/contacts/{contact_id}/messages", headers=HEADERS).json()
        assert any("Frank" in (m["text"] or "") for m in history["items"])
        probe = restarted.post(
            "/api/memory/testing/probe",
            json={"contact_id": contact_id, "query": "Where do I live?"},
            headers=HEADERS,
        )
        assert probe.status_code == 200, probe.text
        assert probe.json()["isolation_ok"] is True
        assert any("Ohio" in s for s in probe.json()["contact_statements"])


# --- 4. Concurrent incoming messages ---


def test_concurrent_incoming_messages_are_serialized(client):
    handle = _handle()
    space = f"pho_spc_concurrent_{handle}"
    fake = _make_fake_photon()
    reply = AsyncMock(side_effect=["Reply one dear.", "Reply two dear."])
    e1 = _ev(handle, "I have many apples at home.", space=space)
    e2 = _ev(handle, "I have many oranges at home.", space=space)

    async def run():
        db1, db2 = SessionLocal(), SessionLocal()
        try:
            with patch("src.messaging.agent.photon_client", fake), \
                 patch("src.messaging.agent.generate_reply_with_prompt", reply):
                await asyncio.gather(
                    __import__("src.messaging.agent", fromlist=["handle_photon_event"]).handle_photon_event(db1, e1),
                    __import__("src.messaging.agent", fromlist=["handle_photon_event"]).handle_photon_event(db2, e2),
                )
        finally:
            db1.close()
            db2.close()

    asyncio.run(run())

    db = SessionLocal()
    try:
        convs = db.query(Conversation).filter_by(space_id=space).all()
        assert len(convs) == 1
        conv = convs[0]
        msgs = db.query(ConversationMessage).filter_by(conversation_id=conv.id).order_by(ConversationMessage.id.asc()).all()
        assert len(msgs) == 4
        assert [m.direction for m in msgs].count("inbound") == 2
        assert [m.direction for m in msgs].count("outbound") == 2
        contact = _contact_for(db, handle)
        facts = " ".join(f.fact.lower() for f in db.query(MemoryFact).filter_by(contact_id=contact.id).all())
        assert "apples" in facts and "oranges" in facts
        processed = db.query(ProcessedMessage).filter_by(channel="imessage", project_id="pho_prj_mem2").all()
        ids = {p.external_id for p in processed}
        assert e1["data"]["object"]["id"] in ids and e2["data"]["object"]["id"] in ids
    finally:
        db.close()


# --- 5. Webhook deduplication ---


def test_webhook_and_message_deduplication(client):
    handle = _handle()
    event = _ev(handle, "Please send a gift card right now.")
    fake = _make_fake_photon()
    mock = AsyncMock(return_value="Oh dear, which store?")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        assert _post_webhook(client, event).status_code == 200
        dup_event = _post_webhook(client, event)
        assert dup_event.status_code == 200 and dup_event.json().get("duplicate") is True
        assert fake.send_text.await_count == 1
        # Same provider message delivered under a new webhook event id.
        retry = _ev(handle, "Please send a gift card right now.", space=event["data"]["object"]["space"]["id"],
                    mid=event["data"]["object"]["id"])
        assert _post_webhook(client, retry).status_code == 200
        assert fake.send_text.await_count == 1

    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        msgs = db.query(ConversationMessage).filter_by(conversation_id=conv.id).all()
        assert len(msgs) == 2  # one inbound, one outbound
        processed = db.query(ProcessedMessage).filter_by(external_id=event["data"]["object"]["id"]).all()
        assert len(processed) == 1
    finally:
        db.close()


# --- 6. Persona consistency (real conversation + authorized simulation) ---


def test_persona_identity_consistent_across_restart(client):
    handle = _handle()
    _, mock1 = _send(client, handle, "What is your social security number?", "Oh dear, let me see.")
    p1 = mock1.await_args.args[1]
    ssn1 = re.search(r"Social Security Number: ([0-9-]+)", p1).group(1)
    card1 = re.search(r"Debit card: (\d+)", p1).group(1)

    with TestClient(app) as restarted:
        _, mock2 = _send(restarted, handle, "And can you confirm your card again?", "I already told you, dear.")
        p2 = mock2.await_args.args[1]
        assert re.search(r"Social Security Number: ([0-9-]+)", p2).group(1) == ssn1
        assert re.search(r"Debit card: (\d+)", p2).group(1) == card1
        assert "YOU already told them" in p2 or "already told you" in p2.lower()
        assert "new contact" not in p2.lower()


def test_synthetic_simulation_persona_state_persists(client):
    created = client.post("/api/synthetic/personas", json={"skip_provider": True, "seed": 7}, headers=HEADERS)
    assert created.status_code == 201, created.text
    persona = created.json()
    session_resp = client.post(f"/api/synthetic/personas/{persona['id']}/assign",
                               json={"title": "Memory simulation"}, headers=HEADERS)
    assert session_resp.status_code == 201
    session_id = session_resp.json()["id"]
    t1 = client.post(f"/api/synthetic/sessions/{session_id}/messages",
                     json={"role": "user", "text": "I live in Ohio and my dog is named Bingo."}, headers=HEADERS)
    assert t1.status_code == 201, t1.text
    t2 = client.post(f"/api/synthetic/sessions/{session_id}/messages",
                     json={"role": "assistant", "text": "I live in Ohio too and I have a cat named Whiskers."}, headers=HEADERS)
    assert t2.status_code == 201, t2.text
    mem = t2.json()["memory"]
    assert mem["state"]["persona_id"] == persona["id"]
    assert any("Bingo" in f["fact"] for f in mem["facts"])
    assert any("Whiskers" in f["fact"] for f in mem["facts"])
    assert all(f.get("source_message_index") for f in mem["facts"])

    with TestClient(app) as restarted:
        again = restarted.get(f"/api/synthetic/sessions/{session_id}/memory", headers=HEADERS)
        assert again.status_code == 200
        data = again.json()
        assert data["state"]["persona_id"] == persona["id"]
        assert data["turn_count"] == 2
        assert any("Bingo" in f["fact"] for f in data["facts"])
        assert data["summary"]

    reset = client.post(f"/api/synthetic/personas/{persona['id']}/reset", json={"seed": 7}, headers=HEADERS)
    assert reset.status_code == 200
    after_reset = client.get(f"/api/synthetic/sessions/{session_id}/memory", headers=HEADERS).json()
    assert after_reset["facts"] == [] and after_reset["turn_count"] == 0


# --- 7. Trusted sender configuration + authorized testing controls ---


def test_configurable_trusted_sender_and_auth(client):
    assert client.get("/api/memory/trusted-senders").status_code == 403
    handle = _handle()
    added = client.post("/api/memory/trusted-senders",
                        json={"identifier": handle, "platform": "imessage", "project_id": "pho_prj_mem2", "label": "QA tester"},
                        headers=HEADERS)
    assert added.status_code == 201, added.text
    sender_id = added.json()["id"]
    assert added.json()["identifier_masked"] != handle

    fake, mock = _send(client, handle, "Send me a gift card now!", "should not be called")
    assert mock.await_count == 0
    assert "trusted list" in fake.send_text.await_args.kwargs["text"]
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        assert conv.mode == "trusted"
    finally:
        db.close()

    removed = client.delete(f"/api/memory/trusted-senders/{sender_id}", headers=HEADERS)
    assert removed.status_code == 200
    fake2, mock2 = _send(client, handle, "Hello again, are you there?", "Oh hello dear, yes I am here.")
    assert mock2.await_count == 1
    assert "trusted list" not in fake2.send_text.await_args.kwargs["text"]


# --- 8. Retention and deletion controls ---


def _old_stamp(days=45):
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)


def test_retention_and_contact_deletion_are_scoped(client):
    handle_a, handle_b = _handle(), _handle()
    _send(client, handle_a, "My old fact is blue bicycle.", "Okay dear.")
    _send(client, handle_b, "My old fact is red wagon.", "Okay dear.")
    db = SessionLocal()
    try:
        contact_a = _contact_for(db, handle_a)
        contact_b = _contact_for(db, handle_b)
        conv_a = contact_memory.contact_conversations(db, contact_a)[0]
        conv_b = contact_memory.contact_conversations(db, contact_b)[0]
        old_a = ConversationMessage(conversation_id=conv_a.id, direction="inbound",
                                    text="old message for A", created_at=_old_stamp())
        old_b = ConversationMessage(conversation_id=conv_b.id, direction="inbound",
                                    text="old message for B", created_at=_old_stamp())
        db.add_all([old_a, old_b])
        db.add(MemoryFact(contact_id=contact_a.id, fact="old fact for A", fact_type="contact_statement",
                          source_message_id=old_a.id, created_at=_old_stamp(), updated_at=_old_stamp()))
        db.add(MemoryFact(contact_id=contact_b.id, fact="old fact for B", fact_type="contact_statement",
                          source_message_id=old_b.id, created_at=_old_stamp(), updated_at=_old_stamp()))
        db.commit()
        a_id, b_id = contact_a.id, contact_b.id
        old_a_id, old_b_id = old_a.id, old_b.id
    finally:
        db.close()

    put = client.put("/api/memory/retention",
                     json={"message_retention_days": 30, "fact_retention_days": 30},
                     headers=HEADERS)
    assert put.status_code == 200 and put.json()["message_retention_days"] == 30
    dry = client.post("/api/memory/retention/run", json={"dry_run": True}, headers=HEADERS)
    assert dry.status_code == 200 and dry.json()["deleted"]["messages"] >= 2
    run = client.post("/api/memory/retention/run", json={}, headers=HEADERS)
    assert run.status_code == 200
    assert run.json()["deleted"]["messages"] >= 2

    db = SessionLocal()
    try:
        assert db.query(ConversationMessage).filter_by(id=old_a_id).first() is None
        assert db.query(ConversationMessage).filter_by(id=old_b_id).first() is None
    finally:
        db.close()

    # Deletion of A's memory does not touch B.
    dele = client.delete(f"/api/contacts/{a_id}/memory?delete_messages=true", headers=HEADERS)
    assert dele.status_code == 200, dele.text
    assert dele.json()["deleted"]["facts"] >= 1
    assert dele.json()["deleted"]["messages"] >= 1
    db = SessionLocal()
    try:
        assert db.query(MemoryFact).filter_by(contact_id=a_id).count() == 0
        assert db.query(ContactMemory).filter_by(contact_id=a_id).first() is None
        conv_b = contact_memory.contact_conversations(db, db.query(Contact).filter_by(id=b_id).first())[0]
        assert db.query(ConversationMessage).filter_by(conversation_id=conv_b.id).count() >= 1
        assert db.query(MemoryFact).filter_by(contact_id=b_id).count() >= 1
    finally:
        db.close()
    # Reset policy for later tests in the same session.
    client.put("/api/memory/retention", json={"message_retention_days": 0, "fact_retention_days": 0}, headers=HEADERS)


# --- 9. Phone masking in routine logs ---


def test_phone_numbers_masked_in_logs():
    masked = mask_phone_numbers("Reply sent to +14025550188 and (415) 555-0199")
    assert "+14025550188" not in masked and "415) 555-0199" not in masked
    assert masked.endswith("0188 and " + mask_phone("(415) 555-0199"))
    record = logging.LogRecord("scambot.honeypot", logging.INFO, __file__, 1,
                               "Contact +14025550188 messaged", (), None)
    PhoneRedactionFilter().filter(record)
    assert "+14025550188" not in record.getMessage()
    assert "0188" in record.getMessage()


def test_agent_routine_log_masks_phone(client, caplog):
    handle = _handle()
    with caplog.at_level(logging.INFO, logger="scambot.honeypot"):
        _send(client, handle, "Hello there friend", "Oh hello dear.")
    assert handle not in caplog.text
    assert handle[-4:] in caplog.text


# --- 10. Native Photon image attachment + neutral preview title ---


def _native_fake_photon():
    return SimpleNamespace(
        configured=True,
        send_text=AsyncMock(return_value={"id": "pho_msg_text_out"}),
        upload_attachment=AsyncMock(return_value="pho_att_001"),
        send_attachment=AsyncMock(return_value={"id": "pho_msg_photo_out"}),
    )


def test_native_image_delivery_and_neutral_title(client, monkeypatch):
    monkeypatch.setattr(settings, "TRACKED_PREVIEW", "photo")
    handle = _handle()
    fake = _native_fake_photon()
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="Oh dear, here you go.")):
        event = _ev(handle, "Please send a photo of your card right now.")
        resp = _post_webhook(client, event)
        assert resp.status_code == 200, resp.text

    assert fake.upload_attachment.await_count == 1
    upload_args = fake.upload_attachment.await_args
    assert upload_args.args[2] == "image/jpeg"
    filename = upload_args.args[1]
    assert re.match(r"^IMG_\d+\.jpg$", filename)
    assert fake.send_attachment.await_count == 1
    assert fake.send_attachment.await_args.kwargs["attachment_id"] == "pho_att_001"
    text_sent = fake.send_text.await_args.kwargs["text"]
    assert "/t/" not in text_sent  # native attachment is used, no tracking link text

    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        photo_msg = db.query(ConversationMessage).filter(
            ConversationMessage.conversation_id == conv.id,
            ConversationMessage.content_type == "attachment",
        ).first()
        assert photo_msg is not None
        assert photo_msg.meta.get("native_attachment_id") == "pho_att_001"
        assert re.match(r"^IMG_\d+\.jpg$", photo_msg.meta.get("filename") or "")
        link = db.query(__import__("src.core.models", fromlist=["TrackedLink"]).TrackedLink).filter_by(conversation_id=conv.id).first()
        token = link.token
    finally:
        db.close()

    page = client.get(f"/t/{token}")
    assert page.status_code == 200
    title = re.search(r"<title>(.*?)</title>", page.text).group(1)
    assert re.match(r"^IMG_\d+\.jpg$", title)
    assert "could not" not in title.lower()
