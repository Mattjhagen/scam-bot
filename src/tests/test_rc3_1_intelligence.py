"""RC3.1 intelligence tests: older memory, evidence-based classification, review and time state."""

import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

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
    MemorySummarySegment,
    ScamClassification,
)
from src.intelligence import scam_classifier
from src.main import app
from src.memory import contact_memory, response_validator, retrieval

HEADERS = {"X-API-Key": "test-api-key"}


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _seed_contact(db, *, project="project-int", metadata=None):
    uid = uuid.uuid4().hex[:8]
    now = datetime.now(timezone.utc)
    handle = "+1415" + str(uuid.uuid4().int)[:6]
    contact = Contact(
        contact_uid="CT-" + uid.upper(), normalized_phone=handle, platform="imessage",
        first_seen_at=now, last_seen_at=now, metadata_json={"project_id": project, **(metadata or {})},
    )
    db.add(contact)
    db.flush()
    conv = Conversation(
        channel="imessage", space_id=f"pho_spc_int_{uid}", peer_handle=handle,
        mode="honeypot", status="active", metadata_json={"contact_id": contact.id, "project_id": project},
        first_message_at=now, last_message_at=now,
    )
    db.add(conv)
    db.flush()
    db.add(ContactMemory(contact_id=contact.id, short_term_context={}, established_facts=[], unresolved_topics=[]))
    db.flush()
    return contact, conv


def test_memory_retrieval_from_30_90_365_day_old_conversations():
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        for age in (30, 90, 365):
            contact, conv = _seed_contact(db, project=f"project-old-{age}")
            code = f"ZEBRA{age}"
            old_dt = now - timedelta(days=age)
            old = ConversationMessage(
                conversation_id=conv.id, direction="inbound", sender_handle=contact.normalized_phone,
                text=f"My membership code is {code} and my favorite color is plum.", content_type="text",
                created_at=old_dt,
            )
            db.add(old)
            db.flush()
            db.add(MemoryFact(
                contact_id=contact.id, fact=f"My membership code is {code}.", fact_type="contact_statement",
                source_message_id=old.id, source_type="inbound_message", confidence=0.6,
                created_at=old_dt, updated_at=old_dt,
            ))
            db.add(MemorySummarySegment(
                contact_id=contact.id, start_message_id=old.id, end_message_id=old.id,
                message_count=1, summary=f"Contact: My membership code is {code}.",
            ))
            for i in range(18):
                db.add(ConversationMessage(
                    conversation_id=conv.id, direction="outbound" if i % 2 else "inbound",
                    text=f"Recent filler message {i} about cooking and gardening.",
                    content_type="text", created_at=now - timedelta(hours=20 - i),
                ))
            db.commit()

            ctx = retrieval.retrieve_context(db, contact, conv, f"What is my membership code {code}?", now=now)
            assert any(code in (m.get("text") or "") for m in ctx["relevant_history"]), f"{age}-day message missing"
            assert any(code in (f.get("fact") or "") for f in ctx["relevant_facts"]), f"{age}-day fact missing"
            assert any(code in (s.get("summary") or "") for s in ctx["relevant_segments"]), f"{age}-day segment missing"
            prompt = retrieval.build_memory_prompt(ctx)
            assert code in prompt
            assert "Relevant earlier messages" in prompt
            assert "Relevant stored facts" in prompt
            old_source = next(m for m in ctx["relevant_history"] if code in (m.get("text") or ""))
            assert old_source["source_message_id"] == old.id
    finally:
        db.close()


def test_insufficient_evidence_never_invents_a_remembered_fact(client):
    db = SessionLocal()
    try:
        contact, conv = _seed_contact(db, project="project-empty")
        db.commit()
        ctx = retrieval.retrieve_context(db, contact, conv, "What did I tell you my favorite color was?")
        assert ctx["has_history"] is False
        answer = response_validator.safe_fallback(ctx, "What did I tell you my favorite color was?")
        assert "purple" not in answer.lower()
        assert "you told me" not in answer.lower()
        assert response_validator.is_fallback_text(answer) is True
    finally:
        db.close()

    result = scam_classifier.classify_texts([(1, "Hi, how are you today? The weather is nice.")])
    assert result["primary_category"] == "unclassified"
    assert result["label"] in ("unclassified", "insufficient_evidence")
    assert result["confidence"] == 0.0
    assert result["categories"] == {}
    assert result["confidence_type"] == "heuristic"
    assert result["calibrated_probability"] is None


def test_memory_facts_and_segments_are_preserved_by_default(monkeypatch):
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        contact, conv = _seed_contact(db, project="project-preserve")
        for i in range(100):
            db.add(MemoryFact(
                contact_id=contact.id, fact=f"My unique fact number {i} is preserved.",
                fact_type="contact_statement", confidence=0.6, created_at=now, updated_at=now,
            ))
        for i in range(12):
            db.add(MemorySummarySegment(
                contact_id=contact.id, start_message_id=10000 + i, end_message_id=10000 + i,
                message_count=1, summary=f"Old summary segment {i}",
            ))
        for i in range(25):
            db.add(ConversationMessage(
                conversation_id=conv.id, direction="inbound" if i % 2 == 0 else "outbound",
                text=f"Message {i} for rolling segments.", content_type="text", created_at=now - timedelta(days=20 - i),
            ))
        db.commit()
        segment_id = db.query(MemorySummarySegment).filter_by(contact_id=contact.id).order_by(MemorySummarySegment.id.asc()).first().id

        monkeypatch.setattr(settings, "MEMORY_FACT_HARD_CAP", 0)
        monkeypatch.setattr(settings, "MEMORY_SEGMENT_HARD_CAP", 0)
        contact_memory._trim_facts(db, contact)
        contact_memory._update_rolling_segments(db, contact)
        db.commit()
        assert db.query(MemoryFact).filter_by(contact_id=contact.id).count() == 100
        assert db.query(MemorySummarySegment).filter_by(contact_id=contact.id).count() >= 12
        assert db.query(MemorySummarySegment).filter_by(id=segment_id).first() is not None

        # Positive hard caps are explicit opt-in and still work when an operator chooses them.
        monkeypatch.setattr(settings, "MEMORY_FACT_HARD_CAP", 5)
        monkeypatch.setattr(settings, "MEMORY_SEGMENT_HARD_CAP", 3)
        contact_memory._trim_facts(db, contact)
        contact_memory._update_rolling_segments(db, contact)
        db.commit()
        assert db.query(MemoryFact).filter_by(contact_id=contact.id).count() == 5
        assert db.query(MemorySummarySegment).filter_by(contact_id=contact.id).count() <= 3
    finally:
        db.close()


def test_classifier_overlapping_categories_evidence_and_contradictions():
    messages = [
        (10, "I have a guaranteed return investment in bitcoin and USDT trading platform. Pay a small processing fee to release your profit."),
        (11, "Please verify your account with the code; this is Microsoft support and your computer is infected, install TeamViewer."),
        (12, "Send the money by wire transfer or gift card."),
        (13, "There is no fee and no crypto, I do not work for Microsoft."),
    ]
    result = scam_classifier.classify_texts(messages)
    all_cats = {result["primary_category"], *result["secondary_categories"]}
    for expected in ("investment_crypto", "advance_fee", "tech_support", "financial", "phishing",
                     "impersonation", "money_transfer"):
        assert expected in all_cats, f"missing overlapping category {expected}"
    assert result["confidence_type"] == "heuristic"
    assert result["calibrated_probability"] is None
    for cat in all_cats:
        info = result["categories"][cat]
        assert info["confidence_type"] == "heuristic"
        assert info["calibrated_probability"] is None
        assert info["supporting_message_ids"]
        assert set(info["supporting_message_ids"]).issubset({10, 11, 12, 13})
        assert info["evidence_details"]
        assert all("message_id" in e and "quote" in e and "phrase" in e for e in info["evidence_details"])
    assert result["evidence_details"]["investment_crypto"]
    contradictions = result["contradictory_evidence"]
    assert contradictions and any(c["phrase"] == "no fee" and c["message_id"] == 13 for c in contradictions)
    advance = result["categories"]["advance_fee"]
    assert advance["contradiction_score"] > 0
    assert advance["confidence"] < advance["confidence_before_contradictions"]
    # Evidence is still attached to the original source message.
    assert 10 in result["categories"]["investment_crypto"]["supporting_message_ids"]
    assert 11 in result["categories"]["tech_support"]["supporting_message_ids"]


def test_classification_history_snapshots_review_and_api(client):
    db = SessionLocal()
    try:
        contact, conv = _seed_contact(db, project="project-classify")
        db.add(ConversationMessage(
            conversation_id=conv.id, direction="inbound", text="Hi, how are you today?",
            content_type="text", created_at=datetime.now(timezone.utc) - timedelta(days=2),
        ))
        db.commit()
        first = scam_classifier.classify_contact(db, contact, commit=True)
        assert first["label"] in ("unclassified", "insufficient_evidence")

        disputed = ConversationMessage(
            conversation_id=conv.id, direction="inbound",
            text="Guaranteed return investment in bitcoin. Pay a small processing fee by gift card.",
            content_type="text", created_at=datetime.now(timezone.utc) - timedelta(days=1),
        )
        db.add(disputed)
        db.commit()
        second = scam_classifier.classify_contact(db, contact, commit=True)
        assert second["primary_category"] in ("investment_crypto", "financial", "advance_fee")
        history = scam_classifier.classification_history(db, contact.id)
        assert len(history) >= 2
        current_rows = db.query(ScamClassification).filter_by(contact_id=contact.id, is_current=True).all()
        assert current_rows and all(r.is_current for r in current_rows)
        assert len([r for r in history if r["is_current"]]) == len(current_rows)
        snapshots = scam_classifier.classification_snapshots(db, contact.id)
        assert len(snapshots) >= 2
        assert snapshots[-1]["confidence_type"] == "heuristic"
        assert snapshots[-1]["calibrated_probability"] is None
        assert snapshots[-1]["evidence_details"]
        current = scam_classifier.current_classification(db, contact.id)
        assert current["confidence_type"] == "heuristic"
        assert current["calibrated_probability"] is None
        assert current["operator_review"]["status"] == "unreviewed"
        contact_id = contact.id
    finally:
        db.close()

    review = client.post(
        f"/api/contacts/{contact_id}/classification/review",
        json={"review_status": "needs_more_evidence", "reviewer": "synthetic-operator", "note": "Check screenshots."},
        headers=HEADERS,
    )
    assert review.status_code == 200, review.text
    body = review.json()
    assert body["operator_review"]["status"] == "needs_more_evidence"
    assert body["operator_review"]["reviewed_by"] == "synthetic-operator"
    assert body["current"]["operator_review"]["note"] == "Check screenshots."
    assert body["current"]["confidence_type"] == "heuristic"


def test_time_dependent_conversation_state_and_scheduled_actions_are_prompted():
    now = datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        contact, conv = _seed_contact(db, project="project-time")
        old_dt = now - timedelta(days=45)
        db.add(ConversationMessage(
            conversation_id=conv.id, direction="inbound", sender_handle=contact.normalized_phone,
            text="My favorite color is purple.", content_type="text", created_at=old_dt,
        ))
        conv.metadata_json = {
            **(conv.metadata_json or {}),
            "scheduled_actions": [
                {"action": "operator follow-up call", "scheduled_at": (now + timedelta(days=2)).isoformat(), "status": "pending"},
                {"action": "cancelled reminder", "scheduled_at": (now - timedelta(days=1)).isoformat(), "status": "cancelled"},
            ],
        }
        db.commit()
        ctx = retrieval.retrieve_context(db, contact, conv, "Do you remember what I told you?", now=now)
        assert ctx["returning"] is True
        assert 44.9 <= ctx["gap_days"] <= 45.1
        assert len(ctx["scheduled_actions"]) == 2
        assert ctx["conversation_state"]["mode"] == "honeypot"
        prompt = retrieval.build_memory_prompt(ctx)
        assert "Operator-recorded scheduled actions" in prompt
        assert "operator follow-up call" in prompt
        assert "cancelled reminder" in prompt
        assert "45 days ago" in prompt

        contact2, conv2 = _seed_contact(db, project="project-time-empty")
        db.commit()
        ctx2 = retrieval.retrieve_context(db, contact2, conv2, "Hello?", now=now)
        assert ctx2["scheduled_actions"] == []
        assert "Operator-recorded scheduled actions: none." in retrieval.build_memory_prompt(ctx2)
    finally:
        db.close()
