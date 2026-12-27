"""RC4 Phase 3: conversation memory reliability tests (synthetic)."""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import Contact, ContactMemory, Conversation, ConversationMessage, MemoryFact
from src.main import app
from src.memory import contact_memory, response_validator, retrieval
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _make_fake_photon, _post_webhook

HEADERS = {"X-API-Key": "test-api-key"}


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
    return "pho_prj_rc4mem_" + uuid.uuid4().hex[:8]


def _ev(handle, text, *, project, space=None, platform="imessage", uid=None):
    uid = uid or uuid.uuid4().hex[:10]
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=f"pho_msg_{uid}", platform=platform,
        handle=handle, space_id=space or f"pho_spc_{handle}", agent_id="pho_usr_agent_rc4mem",
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    event["data"]["object"]["createdAt"] = datetime.now(timezone.utc).isoformat()
    return event


def _send(client, handle, text, reply, *, project, space=None, platform="imessage"):
    fake = _make_fake_photon()
    mock = AsyncMock(return_value=reply)
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, _ev(handle, text, project=project, space=space, platform=platform))
        assert response.status_code == 200, response.text
    return fake, mock


def _contact_for(db, handle, project):
    return next(
        c for c in db.query(Contact).filter_by(normalized_phone=handle).order_by(Contact.id.asc()).all()
        if contact_memory.recorded_project(c.metadata_json) == project
    )


def test_facts_claims_and_chronology_are_distinguished(client):
    handle = _handle()
    project = _project()
    space = f"pho_spc_{handle}"
    _send(client, handle, "My favorite color is purple.", "Purple is lovely, dear.", project=project, space=space)
    _send(client, handle, "I will pay the fee tomorrow, I promise.", "Oh dear, okay.", project=project, space=space)
    _send(client, handle, "What do you remember about me?", "You told me your favorite color is purple, dear.", project=project, space=space)

    db = SessionLocal()
    try:
        contact = _contact_for(db, handle, project)
        facts = db.query(MemoryFact).filter_by(contact_id=contact.id).all()
        by_type = {}
        for f in facts:
            by_type.setdefault(f.fact_type, []).append(f.fact)
        assert any("purple" in f.lower() for f in by_type.get("contact_statement", []))
        assert any("i will pay" in f.lower() for f in by_type.get("unverified_claim", []))
        assert not any("i will pay" in f.lower() for f in by_type.get("contact_statement", []))

        context = retrieval.retrieve_context(db, contact, None, "What is my favorite color?")
        assert context["established_facts"]["verified_facts"] == []
        assert any("purple" in f.lower() for f in context["established_facts"]["contact_statements"])
        assert any("i will pay" in f.lower() for f in context["established_facts"]["unverified_claims"])
        # Chronological order is preserved oldest -> newest (inbound and outbound interleaved).
        recent = context["recent_messages"]
        recent_inbound = [m["text"] for m in recent if m["direction"] == "inbound"]
        assert recent_inbound == [
            "My favorite color is purple.",
            "I will pay the fee tomorrow, I promise.",
            "What do you remember about me?",
        ]
        assert [m["direction"] for m in recent[:2]] == ["inbound", "outbound"]
        prompt = retrieval.build_memory_prompt(context)
        assert "Things THEY already told you (user-stated information, not verified truth)" in prompt
        assert "Unverified claims or assumptions from them (NOT confirmed; do not treat as fact)" in prompt
        assert "Messages are ordered oldest to newest" in prompt
        assert "Answer the latest inbound message directly" in prompt
        # Summary separates claims from statements.
        memory = db.query(ContactMemory).filter_by(contact_id=contact.id).one()
        assert "Unverified claims / assumptions" in (memory.long_term_summary or "")
    finally:
        db.close()


def test_operator_verify_and_correct_fact_with_recall_and_isolation(client):
    handle = _handle()
    project = _project()
    other_handle = _handle()
    _send(client, handle, "My favorite color is purple and I live in Ohio.", "Lovely, dear.", project=project)
    _send(client, other_handle, "My favorite color is green.", "Nice, dear.", project=project)

    db = SessionLocal()
    try:
        contact = _contact_for(db, handle, project)
        other = _contact_for(db, other_handle, project)
        fact = db.query(MemoryFact).filter_by(contact_id=contact.id, fact_type="contact_statement").first()
        assert fact is not None
        other_fact = db.query(MemoryFact).filter_by(contact_id=other.id, fact_type="contact_statement").first()
        contact_id, fact_id, other_id, other_fact_id = contact.id, fact.id, other.id, other_fact.id
    finally:
        db.close()

    assert client.post(f"/api/contacts/{contact_id}/facts/{fact_id}/verify", json={}).status_code == 403
    verified = client.post(
        f"/api/contacts/{contact_id}/facts/{fact_id}/verify",
        json={"reviewer": "synthetic-operator", "note": "confirmed on call"}, headers=HEADERS,
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["verified"]["fact_type"] == "verified_fact"
    assert verified.json()["verified"]["confidence"] == 1.0

    # Cross-contact isolation: verifying another contact's fact through this contact fails.
    wrong = client.post(f"/api/contacts/{contact_id}/facts/{other_fact_id}/verify", json={}, headers=HEADERS)
    assert wrong.status_code == 404

    # Verified facts take precedence in deterministic recall and are clearly labelled in prompts.
    db = SessionLocal()
    try:
        contact = db.query(Contact).filter_by(id=contact_id).one()
        other = db.query(Contact).filter_by(id=other_id).one()
        context = retrieval.retrieve_context(db, contact, None, "What is my favorite color?")
        assert any("purple" in f.lower() for f in context["established_facts"]["verified_facts"])
        prompt = retrieval.build_memory_prompt(context)
        assert "Verified facts (confirmed by an operator; rely on these)" in prompt
        assert "purple" in prompt
        recall_context = {
            "has_history": True,
            "established_facts": {
                "verified_facts": ["My favorite color is purple."],
                "contact_statements": ["My favorite color is purple."],
            },
            "recent_outbound": [],
        }
        assert response_validator.safe_fallback(recall_context, "What is my favorite color?", "") == (
            "You told me your favorite color is purple."
        )
        other_ctx = retrieval.retrieve_context(db, other, None, "What is my favorite color?")
        assert not any("purple" in f.lower() for f in other_ctx["established_facts"]["verified_facts"])
        assert not any("purple" in f.lower() for f in other_ctx["established_facts"]["contact_statements"])
    finally:
        db.close()

    # Operator correction keeps history and adds a verified fact.
    corrected = client.post(
        f"/api/contacts/{contact_id}/facts/{fact_id}/correct",
        json={"text": "My favorite color is blue and I live in Ohio.", "reviewer": "synthetic-operator"}, headers=HEADERS,
    )
    assert corrected.status_code == 200, corrected.text
    body = corrected.json()
    assert body["correction"]["superseded"]["fact_type"] == "superseded_fact"
    assert body["correction"]["corrected"]["fact_type"] == "verified_fact"
    assert "blue" in body["correction"]["corrected"]["fact"].lower()
    assert any("blue" in f.lower() for f in body["memory"]["facts"]["verified_facts"])
    assert any("purple" in f.lower() for f in body["memory"]["facts"]["superseded_facts"])

    db = SessionLocal()
    try:
        contact = db.query(Contact).filter_by(id=contact_id).one()
        context = retrieval.retrieve_context(db, contact, None, "What is my favorite color?")
        assert any("blue" in f.lower() for f in context["established_facts"]["verified_facts"])
        assert not any("purple" in f.lower() for f in context["established_facts"]["verified_facts"])
        assert not any("purple" in f.lower() for f in context["established_facts"]["contact_statements"])
        other_fact_row = db.query(MemoryFact).filter_by(id=other_fact_id).one()
        assert other_fact_row.fact_type == "contact_statement"  # untouched
    finally:
        db.close()


def test_old_verified_facts_are_retrievable_months_later(client):
    handle = _handle()
    project = _project()
    _send(client, handle, "My membership code is ZEBRA365.", "Noted, dear.", project=project)
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle, project)
        conv = contact_memory.contact_conversations(db, contact)[0]
        fact = db.query(MemoryFact).filter_by(contact_id=contact.id).first()
        fact.fact_type = "verified_fact"
        fact.confidence = 1.0
        old_dt = datetime.now(timezone.utc) - timedelta(days=200)
        fact.created_at = old_dt
        fact.updated_at = old_dt
        original = db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="inbound").first()
        original.created_at = old_dt
        for i in range(16):
            db.add(ConversationMessage(
                conversation_id=conv.id, direction="inbound" if i % 2 == 0 else "outbound",
                text=f"Recent filler {i} about cooking.", content_type="text",
                created_at=datetime.now(timezone.utc) - timedelta(hours=30 - i),
            ))
        db.commit()
        context = retrieval.retrieve_context(db, contact, conv, "What is my membership code?")
        assert any("ZEBRA365" in f for f in context["established_facts"]["verified_facts"])
        assert any("ZEBRA365" in (m.get("text") or "") for m in context["relevant_history"])
        prompt = retrieval.build_memory_prompt(context)
        assert "ZEBRA365" in prompt and "Verified facts" in prompt
    finally:
        db.close()
