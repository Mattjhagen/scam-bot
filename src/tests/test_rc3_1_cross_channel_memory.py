"""Synthetic RC3.1 cross-channel regression: iMessage memory recalled on WhatsApp.

Reproduces the December 27, 2026 production acceptance failure:
the operator told PackieAI on iMessage that their favorite color was purple,
then asked on the WhatsApp shared line whether PackieAI remembered it.
PackieAI asked them to remind it instead of recalling purple.
"""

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
)
from src.main import app
from src.memory import contact_memory, retrieval
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _make_fake_photon, _post_webhook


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


def _project():
    return "pho_prj_cross_" + uuid.uuid4().hex[:8]


def _ev(handle, text, *, space, platform, project, agent_id=None):
    uid = uuid.uuid4().hex[:10]
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=f"pho_msg_{uid}", platform=platform,
        handle=handle, space_id=space, agent_id=agent_id or f"pho_usr_agent_{platform}",
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    return event


def _send(client, handle, text, reply, *, space, platform, project):
    fake = _make_fake_photon()
    mock = AsyncMock(return_value=reply)
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, _ev(handle, text, space=space, platform=platform, project=project))
        assert response.status_code == 200, response.text
    return fake, mock


def _contacts_for(db, handle, project):
    return [
        c for c in db.query(Contact).filter_by(normalized_phone=handle).order_by(Contact.id.asc()).all()
        if contact_memory.recorded_project(c.metadata_json) == project
    ]


def test_whatsapp_recalls_favorite_color_learned_on_imessage(client):
    handle = _handle()
    project = _project()
    imessage_space = f"pho_spc_imsg_{uuid.uuid4().hex[:8]}"
    whatsapp_space = f"pho_spc_wa_{uuid.uuid4().hex[:8]}"

    # Authorized iMessage test: the operator states their favorite color.
    _send(
        client, handle, "My favorite color is purple.",
        "Purple is a lovely color, dear.",
        space=imessage_space, platform="imessage", project=project,
    )

    db = SessionLocal()
    try:
        contacts = _contacts_for(db, handle, project)
        assert len(contacts) == 1
        imessage_contact = contacts[0]
        assert imessage_contact.platform == "imessage"
        facts = db.query(MemoryFact).filter_by(contact_id=imessage_contact.id, fact_type="contact_statement").all()
        assert any("purple" in f.fact.lower() for f in facts)
    finally:
        db.close()

    # Same operator asks through the WhatsApp shared line (same Photon number).
    _, mock_wa = _send(
        client, handle, "Do you remember what my favorite color is?",
        "You told me your favorite color is purple, dear.",
        space=whatsapp_space, platform="whatsapp", project=project,
    )
    prompt = mock_wa.await_args.args[1].lower()
    assert "purple" in prompt
    assert "favorite color" in prompt
    assert "new contact" not in prompt

    db = SessionLocal()
    try:
        contacts = _contacts_for(db, handle, project)
        assert len(contacts) == 1, "WhatsApp must resolve to the same contact, not a new one"
        contact = contacts[0]
        assert contact.id == imessage_contact.id
        assert {"imessage", "whatsapp"}.issubset(set(contact_memory.contact_platforms(contact)))
        convs = contact_memory.contact_conversations(db, contact)
        assert {c.channel for c in convs} == {"imessage", "whatsapp"}
        assert all((c.metadata_json or {}).get("contact_id") == contact.id for c in convs)
        context = retrieval.retrieve_context(db, contact, None, "Do you remember what my favorite color is?")
        assert any("purple" in f.lower() for f in context["established_facts"]["contact_statements"])
    finally:
        db.close()

    # Deterministic fallback must also recall purple when the model returns nothing.
    fake_fb, mock_fb = _send(
        client, handle, "What is my favorite color?",
        "",
        space=whatsapp_space, platform="whatsapp", project=project,
    )
    sent = fake_fb.send_text.await_args.kwargs["text"].lower()
    assert "purple" in sent
    assert "remind me" not in sent
    assert "purple" in mock_fb.await_args.args[1].lower()


def test_cross_channel_memory_stays_project_isolated(client):
    handle = _handle()
    project_a, project_b = _project(), _project()
    _send(
        client, handle, "My favorite color is purple.",
        "Purple is a lovely color, dear.",
        space=f"pho_spc_a_{handle}", platform="imessage", project=project_a,
    )
    _, mock_b = _send(
        client, handle, "Do you remember what my favorite color is?",
        "I am not sure, dear.",
        space=f"pho_spc_b_{handle}", platform="whatsapp", project=project_b,
    )
    prompt_b = mock_b.await_args.args[1].lower()
    assert "purple" not in prompt_b
    assert "new contact" in prompt_b

    other_handle = _handle()
    _, mock_other = _send(
        client, other_handle, "Do you remember what my favorite color is?",
        "I am not sure, dear.",
        space=f"pho_spc_other_{other_handle}", platform="whatsapp", project=project_a,
    )
    assert "purple" not in mock_other.await_args.args[1].lower()

    db = SessionLocal()
    try:
        a = _contacts_for(db, handle, project_a)
        b = _contacts_for(db, handle, project_b)
        assert len(a) == 1 and len(b) == 1 and a[0].id != b[0].id
        assert "purple" not in (contact_memory.serialize_memory(db, b[0])["memory"]["long_term_summary"] or "").lower()
    finally:
        db.close()


def test_existing_duplicate_channel_contacts_are_consolidated(client):
    handle = _handle()
    project = _project()
    imessage_space = f"pho_spc_old_im_{uuid.uuid4().hex[:8]}"
    whatsapp_space = f"pho_spc_old_wa_{uuid.uuid4().hex[:8]}"

    _send(
        client, handle, "My favorite color is purple.",
        "Purple is a lovely color, dear.",
        space=imessage_space, platform="imessage", project=project,
    )

    # Simulate the pre-fix production state: a second WhatsApp-scoped contact row.
    db = SessionLocal()
    try:
        canonical = _contacts_for(db, handle, project)[0]
        duplicate = Contact(
            contact_uid="CT-" + uuid.uuid4().hex[:10].upper(),
            phone_number=handle, normalized_phone=handle, platform="whatsapp",
            metadata_json={"project_id": project},
        )
        db.add(duplicate)
        db.flush()
        db.add(ContactMemory(contact_id=duplicate.id, short_term_context={}, established_facts=[], unresolved_topics=[]))
        db.add(MemoryFact(contact_id=duplicate.id, fact="My other fact is blue.", fact_type="contact_statement", confidence=0.6))
        wa_conv = Conversation(
            channel="whatsapp", space_id=whatsapp_space, agent_id="pho_usr_agent_whatsapp",
            peer_handle=handle, metadata_json={"contact_id": duplicate.id, "project_id": project},
        )
        db.add(wa_conv)
        db.commit()
        canonical_id, duplicate_id, wa_conv_id = canonical.id, duplicate.id, wa_conv.id
    finally:
        db.close()

    _, mock_wa = _send(
        client, handle, "Do you remember what my favorite color is?",
        "You told me purple, dear.",
        space=whatsapp_space, platform="whatsapp", project=project,
    )
    prompt = mock_wa.await_args.args[1].lower()
    assert "purple" in prompt and "blue" in prompt

    db = SessionLocal()
    try:
        assert db.query(Contact).filter_by(id=duplicate_id).first() is None
        contacts = _contacts_for(db, handle, project)
        assert len(contacts) == 1 and contacts[0].id == canonical_id
        conv = db.query(Conversation).filter_by(id=wa_conv_id).one()
        assert (conv.metadata_json or {}).get("contact_id") == canonical_id
        facts = [f.fact.lower() for f in db.query(MemoryFact).filter_by(contact_id=canonical_id).all()]
        assert any("purple" in f for f in facts) and any("blue" in f for f in facts)
        assert db.query(MemoryFact).filter_by(contact_id=duplicate_id).count() == 0
    finally:
        db.close()


def test_only_verified_phone_identity_merges_across_platforms():
    project = _project()
    phone = _handle()
    # Long, clearly non-phone handle: short alphanumeric strings can look like vanity phone numbers.
    username = "telegram_user_" + uuid.uuid4().hex + uuid.uuid4().hex
    db = SessionLocal()
    try:
        first = contact_memory.get_or_create_contact(db, "imessage", phone, project_id=project)
        second = contact_memory.get_or_create_contact(db, "whatsapp", phone, project_id=project)
        assert first.id == second.id
        assert set(contact_memory.contact_platforms(first)) == {"imessage", "whatsapp"}

        tg = contact_memory.get_or_create_contact(db, "telegram", username, project_id=project)
        wa = contact_memory.get_or_create_contact(db, "whatsapp", username, project_id=project)
        assert tg.id != wa.id
        assert contact_memory.contact_platforms(tg) == ["telegram"]
        assert contact_memory.contact_platforms(wa) == ["whatsapp"]
        db.rollback()
    finally:
        db.close()
