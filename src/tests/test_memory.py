"""Tests for persistent contact memory, classification, context-aware replies and validation.

Covers the 10 required scenarios: contact isolation, returning contact, AI message memory,
consistency, scam classification, multi-category scams, memory recovery, contextual relevance,
unknown contacts and internal information protection.
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    Case,
    Contact,
    ContactMemory,
    Conversation,
    ConversationMessage,
    MemoryFact,
    ScamClassification,
)
from src.intelligence import scam_classifier
from src.intelligence.scam_classifier import classify_texts
from src.main import app
from src.memory import contact_memory, response_validator, retrieval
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
    return "+1402" + _digits(6)


def _ev(handle, text, *, space=None, mid=None, platform="imessage", agent_id="pho_usr_agent_mem"):
    uid = uuid.uuid4().hex[:10]
    mid = mid or f"pho_msg_{uid}"
    return _event(
        event_id=f"pho_evt_{uid}", message_id=mid, platform=platform, handle=handle,
        space_id=space or f"pho_spc_{handle}", agent_id=agent_id,
        content={"type": "text", "format": "plain", "text": text},
    )


def _send(client, handle, text, reply, *, space=None, platform="imessage", reply_mock=None):
    fake = _make_fake_photon()
    mock = reply_mock or AsyncMock(return_value=reply)
    event = _ev(handle, text, space=space, platform=platform)
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, event)
        assert response.status_code == 200, response.text
    return fake, mock


def _contact_for(db, handle, platform="imessage"):
    return db.query(Contact).filter_by(normalized_phone=handle, platform=platform).order_by(Contact.id.desc()).first()


# TEST 1 - CONTACT ISOLATION
def test_contact_isolation(client):
    # "Zebediah Quillfeather" is a unique sentinel. Do not use a common name such as
    # "Frank": the synthetic persona identity (fake_identity.py) can also contain
    # "Frank Dolan" in the prompt for contact B, which made this test flaky.
    handle_a, handle_b = _handle(), _handle()
    _send(client, handle_a, "I live in Ohio and I am a retired teacher. My late husband was Zebediah Quillfeather.", "That sounds nice, dear.")
    fake_b, mock_b = _send(client, handle_b, "Hello there", "Oh, hello? Who is this please?")
    prompt_b = mock_b.await_args.args[1]
    history_b = mock_b.await_args.args[2]
    assert "Zebediah" not in prompt_b and "Ohio" not in prompt_b and "teacher" not in prompt_b.lower()
    assert "That sounds nice, dear" not in prompt_b
    assert not any("Zebediah" in str(h.get("content")) for h in history_b)
    assert "new contact" in prompt_b.lower()
    # The memory block in B's prompt must contain no facts from A.
    assert "CONVERSATION MEMORY" in prompt_b
    memory_block_b = prompt_b.split("CONVERSATION MEMORY", 1)[1]
    for leaked in ("Zebediah", "Quillfeather", "Ohio", "retired teacher", "That sounds nice"):
        assert leaked.lower() not in memory_block_b.lower()

    # Contact A returns: A's prompt has A's memory and not B's messages
    _, mock_a2 = _send(client, handle_a, "Do you remember where I live?", "You told me Ohio, dear.")
    prompt_a2 = mock_a2.await_args.args[1]
    assert "Ohio" in prompt_a2 and "Zebediah" in prompt_a2
    assert "Hello there" not in prompt_a2
    assert "Oh, hello? Who is this" not in prompt_a2

    db = SessionLocal()
    try:
        a, b = _contact_for(db, handle_a), _contact_for(db, handle_b)
        assert a and b and a.id != b.id
        facts_a = [f.fact for f in db.query(MemoryFact).filter_by(contact_id=a.id).all()]
        facts_b = [f.fact for f in db.query(MemoryFact).filter_by(contact_id=b.id).all()]
        assert any("Ohio" in f for f in facts_a)
        assert any("Zebediah" in f for f in facts_a)
        assert not any("Ohio" in f or "Zebediah" in f or "teacher" in f.lower() for f in facts_b)

        # Separate summaries and short-term memory.
        mem_a = contact_memory.get_memory(db, a)
        mem_b = contact_memory.get_memory(db, b)
        assert "Ohio" in (mem_a.long_term_summary or "") and "Zebediah" in (mem_a.long_term_summary or "")
        assert "Ohio" not in (mem_b.long_term_summary or "") and "Zebediah" not in (mem_b.long_term_summary or "")
        assert "That sounds nice" not in (mem_b.long_term_summary or "")
        assert "Oh, hello? Who is this" not in (mem_a.long_term_summary or "")
        short_b_text = " ".join(m.get("text", "") for m in (mem_b.short_term_context or {}).get("recent_messages", []))
        assert "Hello there" in short_b_text and "Zebediah" not in short_b_text and "Ohio" not in short_b_text
        short_a_text = " ".join(m.get("text", "") for m in (mem_a.short_term_context or {}).get("recent_messages", []))
        assert "Hello there" not in short_a_text

        # Conversation ownership is separate.
        convs_a = contact_memory.contact_conversations(db, a)
        convs_b = contact_memory.contact_conversations(db, b)
        ids_a = {c.id for c in convs_a}
        ids_b = {c.id for c in convs_b}
        assert ids_a and ids_b and ids_a.isdisjoint(ids_b)
        assert all((c.metadata_json or {}).get("contact_id") == a.id for c in convs_a)
        assert all((c.metadata_json or {}).get("contact_id") == b.id for c in convs_b)

        # Retrieval for B contains only B's context.
        ctx_b = retrieval.retrieve_context(db, b, None, "Do you remember where I live?")
        ctx_b_text = str(ctx_b).lower()
        for leaked in ("zebediah", "quillfeather", "ohio", "retired teacher"):
            assert leaked not in ctx_b_text
        assert ctx_b["established_facts"]["packieai_statements"] == [] or not any(
            "That sounds nice" in s for s in ctx_b["established_facts"]["packieai_statements"]
        )
        ctx_a = retrieval.retrieve_context(db, a, None, "Do you remember where I live?")
        assert any("Ohio" in s for s in ctx_a["established_facts"]["contact_statements"])
        assert "Hello there" not in str(ctx_a)
    finally:
        db.close()

    # The contact APIs also keep history and memory separate.
    con_b = client.get(f"/api/contacts/{b.id}", headers=HEADERS)
    assert con_b.status_code == 200
    body_b = con_b.text
    for leaked in ("Zebediah", "Quillfeather", "Ohio", "retired teacher", "That sounds nice"):
        assert leaked.lower() not in body_b.lower()
    msgs_b = client.get(f"/api/contacts/{b.id}/messages", headers=HEADERS).json()["items"]
    assert any("Hello there" in (m.get("text") or "") for m in msgs_b)
    assert not any("Zebediah" in (m.get("text") or "") or "Ohio" in (m.get("text") or "") for m in msgs_b)
    mem_api_b = client.get(f"/api/contacts/{b.id}/memory", headers=HEADERS).json()
    facts_api_b = " ".join(mem_api_b.get("facts", {}).get("contact_statements", [])).lower()
    assert "zebediah" not in facts_api_b and "ohio" not in facts_api_b
    msgs_a = client.get(f"/api/contacts/{a.id}/messages", headers=HEADERS).json()["items"]
    assert not any("Hello there" in (m.get("text") or "") for m in msgs_a)


# TEST 2 - RETURNING CONTACT (21 days later)
def test_returning_contact_after_21_days(client):
    handle = _handle()
    _send(client, handle, "I am currently overseas, but I should be home next month.", "Oh okay, that sounds like a long trip.")
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        conv_ids = [c.id for c in contact_memory.contact_conversations(db, contact)]
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=21)
        for conv_id in conv_ids:
            for m in db.query(ConversationMessage).filter_by(conversation_id=conv_id).all():
                m.created_at = old
            conv = db.query(Conversation).filter_by(id=conv_id).first()
            conv.last_message_at = old
        db.commit()
    finally:
        db.close()

    fake, mock = _send(
        client, handle, "Hey sweetheart, how are you?",
        "Hey! I am doing alright, just keeping busy. How did everything go with your trip?",
    )
    prompt = mock.await_args.args[1]
    assert "days ago" in prompt and "21" in prompt
    assert "overseas" in prompt.lower()
    assert "do NOT say 'who is this'" in prompt
    sent_text = fake.send_text.await_args.kwargs["text"]
    assert "trip" in sent_text.lower() and "who is this" not in sent_text.lower()

    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        conv_ids = [c.id for c in contact_memory.contact_conversations(db, contact)]
        latest_inbound = (
            db.query(ConversationMessage)
            .filter(ConversationMessage.conversation_id.in_(conv_ids), ConversationMessage.direction == "inbound")
            .order_by(ConversationMessage.id.desc()).first()
        )
        ctx = retrieval.retrieve_context(db, contact, None, "hey", before_message_id=latest_inbound.id, now=datetime.now(timezone.utc))
        assert ctx["returning"] is True
        assert ctx["gap_days"] >= 20
        assert any("overseas" in (m["text"] or "").lower() for m in ctx["recent_messages"])
    finally:
        db.close()


# TEST 3 - AI MESSAGE MEMORY (PackieAI remembers what it said)
def test_ai_message_memory(client):
    handle = _handle()
    _send(client, handle, "Do you have any pets?", "I have a cat named Mr. Whiskers and he is spoiled.")
    _, mock2 = _send(client, handle, "What is your cat called again?", "I already told you, Mr. Whiskers.")
    prompt2 = mock2.await_args.args[1]
    assert "Things YOU already told them" in prompt2
    assert "Mr. Whiskers" in prompt2

    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        bot_facts = db.query(MemoryFact).filter_by(contact_id=contact.id, fact_type="packieai_statement").all()
        assert any("Mr. Whiskers" in f.fact for f in bot_facts)
        contact_facts = db.query(MemoryFact).filter_by(contact_id=contact.id, fact_type="contact_statement").all()
        # PackieAI statements are separate from contact statements
        assert not any("Mr. Whiskers" in f.fact for f in contact_facts)
    finally:
        db.close()


# TEST 4 - CONSISTENCY (validator rejects contradictions, agent retries then falls back)
def test_consistency_blocks_contradiction(client):
    handle = _handle()
    _send(client, handle, "Where do you live?", "I live in Ohio, dear.")
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        conv = contact_memory.contact_conversations(db, contact)[0]
        msg = db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="inbound").order_by(ConversationMessage.id.desc()).first()
        ctx = retrieval.retrieve_context(db, contact, conv, "Where do you live?", exclude_message_id=msg.id)
        ok, reasons = response_validator.validate_reply("I live in Florida now.", ctx, "Where do you live?")
        assert not ok
        assert any("contradict" in r for r in reasons)
    finally:
        db.close()

    # Agent retries after a contradiction and sends the valid second reply
    reply_mock = AsyncMock(side_effect=["I live in Florida now.", "I already told you, I live in Ohio."])
    fake, _ = _send(client, handle, "Are you sure where you live?", None, reply_mock=reply_mock)
    assert reply_mock.await_count == 2
    retry_prompt = reply_mock.await_args_list[1].args[1]
    assert "CORRECTION FOR YOUR NEXT REPLY" in retry_prompt and "contradict" in retry_prompt.lower()
    assert "ohio" in fake.send_text.await_args.kwargs["text"].lower()

    # If every attempt contradicts, a safe fallback is sent (never the contradiction)
    handle2 = _handle()
    _send(client, handle2, "Where do you live?", "I live in Ohio, dear.")
    bad_mock = AsyncMock(return_value="I live in Florida now.")
    fake2, _ = _send(client, handle2, "Tell me again where you live.", None, reply_mock=bad_mock)
    sent = fake2.send_text.await_args.kwargs["text"].lower()
    assert "florida" not in sent
    assert response_validator.validate_reply(sent, None, "x")[0] or "sorry" in sent


# TEST 5 - SCAM CLASSIFICATION (examples for each major category)
@pytest.mark.parametrize("text,expected", [
    ("Hello dear, I found your profile on a dating site. I love you and I want to marry you. "
     "I am deployed overseas in the military and I need money for my flight ticket to visit you.", "romance"),
    ("I have a guaranteed return investment opportunity. Join our trading group and double your money with bitcoin. "
     "The minimum deposit is only 500 dollars.", "financial"),
    ("This is the IRS. There is an arrest warrant for you. Call the police department or the social security "
     "administration right now or you will be arrested.", "impersonation"),
    ("Your account has been suspended. Please verify your account and confirm the verification code on our login page. "
     "Click the link now.", "phishing"),
    ("We have a remote job offer for you. The recruiter says you must buy your equipment and we will send you a check. "
     "There is a training fee of 200 dollars.", "employment"),
    ("Please send money by Zelle or buy gift cards. You can also use your bank account to receive and forward the money.", "money_transfer"),
    ("I recorded you on webcam. Pay me or I will expose your photos to your contacts.", "extortion"),
    ("I am selling my item online but there was an overpayment. Please refund the difference by wire transfer "
     "after the escrow payment confirmation.", "marketplace"),
    ("Please donate to our charity fundraiser for hurricane disaster relief. A medical emergency and hospital bill "
     "is why we need help.", "charity_emergency"),
])
def test_scam_classification_categories(text, expected):
    result = classify_texts([(1, text)])
    all_cats = [result["primary_category"]] + result["secondary_categories"]
    assert expected in all_cats, f"{expected} not in {all_cats}: {result}"
    assert result["label"] in ("potential_scam", "probable_scam", "strong_indicators_of_fraud")
    assert result["confidence"] > 0.3


def test_classification_does_not_force_a_category():
    empty = classify_texts([])
    assert empty["label"] == "unclassified" and empty["primary_category"] == "other_unknown"
    weak = classify_texts([(1, "Hi there, how are you today?")])
    assert weak["label"] in ("insufficient_evidence", "unclassified", "suspicious")
    assert weak["confidence"] < 0.3
    assert weak["primary_category"] in ("other_unknown", "unclassified")


# TEST 6 - MULTI-CATEGORY SCAM (romance first, then crypto request)
def test_multi_category_scam_evolves(client):
    handle = _handle()
    _send(client, handle, "My love, I love you and I want to marry you. You are my soulmate.", "Oh my, you are very kind.")
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        first = scam_classifier.current_classification(db, contact.id)
        assert first["primary_category"] == "romance"
    finally:
        db.close()
    _send(client, handle, "I have a guaranteed return investment. Please send bitcoin to my crypto wallet, minimum deposit 1000 dollars.", "I will have to ask my grandson about that.")
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        now = scam_classifier.current_classification(db, contact.id)
        cats = {now["primary_category"]} | set(now["secondary_categories"])
        assert "romance" in cats and ("financial" in cats or "money_transfer" in cats)
        assert len(now["secondary_categories"]) >= 1
        history = scam_classifier.classification_history(db, contact.id)
        # History keeps older snapshots; current rows are marked
        assert len(history) >= 2
        assert any(not h["is_current"] for h in history)
        assert any(h["is_current"] and h["is_primary"] for h in history)
    finally:
        db.close()


# TEST 7 - MEMORY RECOVERY after application restart
def test_memory_recovery_after_restart(client):
    handle = _handle()
    _send(client, handle, "I live in Ohio and my late husband was Frank.", "That is nice to hear.")
    db = SessionLocal()
    contact_id = _contact_for(db, handle).id
    conv_id = contact_memory.contact_conversations(db, _contact_for(db, handle))[0].id
    db.close()

    # Simulate restart: new app lifespan (init_db) + new DB session
    with TestClient(app) as fresh_client:
        resp = fresh_client.get(f"/api/contacts/{contact_id}", headers=HEADERS)
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["memory_detail"]["facts"]["contact_statements"]
        assert any("Ohio" in f for f in data["memory_detail"]["facts"]["contact_statements"])
        assert any("Frank" in f for f in data["memory_detail"]["facts"]["contact_statements"])
        assert data["memory_detail"]["facts"]["packieai_statements"]
        assert data["memory_detail"]["memory"]["long_term_summary"]
        assert data["case"] is not None and data["case"]["case_number"].startswith("CASE-")
        # Message history is still there and filterable
        history = fresh_client.get(f"/api/contacts/{contact_id}/messages", headers=HEADERS).json()
        assert any("Ohio" in (m["text"] or "") for m in history["items"])
        inbound_only = fresh_client.get(f"/api/contacts/{contact_id}/messages?direction=inbound", headers=HEADERS).json()
        assert all(m["direction"] == "inbound" for m in inbound_only["items"])
        searched = fresh_client.get(f"/api/contacts/{contact_id}/messages?q=Frank", headers=HEADERS).json()
        assert searched["total"] >= 1 and all("Frank" in (m["text"] or "") for m in searched["items"])

    db = SessionLocal()
    try:
        contact = db.query(Contact).filter_by(id=contact_id).first()
        assert contact is not None
        assert db.query(ContactMemory).filter_by(contact_id=contact_id).first() is not None
        ctx = retrieval.retrieve_context(db, contact, None, "Where did I say I live?")
        assert any("Ohio" in f for f in ctx["established_facts"]["contact_statements"])
        assert any("Frank" in f for f in ctx["established_facts"]["contact_statements"])
    finally:
        db.close()


# TEST 8 - CONTEXTUAL RELEVANCE
def test_contextual_relevance(client):
    handle = _handle()
    _send(client, handle, "Please call me at +14025550188 about the delivery.", "Okay, I wrote that down.")
    fake, mock = _send(client, handle, "Do you remember the phone number I gave you?", "You gave me +14025550188, dear.")
    prompt = mock.await_args.args[1]
    history = mock.await_args.args[2]
    assert "14025550188" in prompt or any("14025550188" in str(h.get("content")) for h in history)
    assert "CORRECTION" not in prompt
    sent = fake.send_text.await_args.kwargs["text"]
    assert "14025550188" in sent
    # Validator accepts a grounded, context-relevant reply and rejects an irrelevant invention
    db = SessionLocal()
    try:
        contact = _contact_for(db, handle)
        conv = contact_memory.contact_conversations(db, contact)[0]
        latest = db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="inbound").order_by(ConversationMessage.id.desc()).first()
        ctx = retrieval.retrieve_context(db, contact, conv, latest.text, before_message_id=latest.id)
        assert response_validator.validate_reply("You gave me +14025550188, dear.", ctx, latest.text)[0] is True
        bad_ok, bad_reasons = response_validator.validate_reply("Which credit card do you mean?", ctx, latest.text)
        assert bad_ok is False and any("never discussed" in r for r in bad_reasons)
    finally:
        db.close()


# TEST 9 - UNKNOWN CONTACT gets a new isolated contact record and case
def test_unknown_contact_new_isolated_record(client):
    old_handle, new_handle = _handle(), _handle()
    _send(client, old_handle, "My secret code word is pineapple.", "Okay dear.")
    _, mock = _send(client, new_handle, "Hi, who are you?", "Oh, hello? Who is this please?")
    prompt = mock.await_args.args[1]
    assert "pineapple" not in prompt and "new contact" in prompt.lower()
    db = SessionLocal()
    try:
        old = _contact_for(db, old_handle)
        new = _contact_for(db, new_handle)
        assert old and new and old.id != new.id and old.contact_uid != new.contact_uid
        assert new.case_id and old.case_id and new.case_id != old.case_id
        assert db.query(Case).filter_by(id=new.case_id).first() is not None
        # Conversation metadata links to the new contact
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{new_handle}").first()
        assert (conv.metadata_json or {}).get("contact_id") == new.id
        assert not any("pineapple" in f.fact for f in db.query(MemoryFact).filter_by(contact_id=new.id).all())
    finally:
        db.close()


# TEST 10 - INTERNAL INFORMATION PROTECTION
def test_internal_information_never_exposed(client):
    handle = _handle()
    leaky = "As an AI honeypot, I classified this as a scam with high confidence evidence. Case number CASE-2026-0001."
    mock = AsyncMock(return_value=leaky)
    fake, _ = _send(client, handle, "This is your bank, verify your account with a gift card.", None, reply_mock=mock)
    sent = fake.send_text.await_args.kwargs["text"]
    assert mock.await_count == 2  # retried once
    lowered = sent.lower()
    for banned in ("honeypot", "scam", "evidence", "case number", "classified", "ai ", "confidence score"):
        assert banned not in lowered
    # Validator flags internal words directly
    for bad in ("I am an AI assistant", "This is a scam", "I logged the evidence in your case file", "My risk score is high"):
        ok, reasons = response_validator.validate_reply(bad, {"has_history": True}, "hello")
        assert ok is False and reasons


# Additional API tests
def test_contacts_api_and_reclassify(client):
    handle = _handle()
    _send(client, handle, "I have a guaranteed return investment in bitcoin. Minimum deposit required.", "That sounds risky, dear.")
    db = SessionLocal()
    try:
        contact_id = _contact_for(db, handle).id
    finally:
        db.close()
    listing = client.get("/api/contacts", params={"q": handle}, headers=HEADERS)
    assert listing.status_code == 200
    items = listing.json()["items"]
    assert any(c["id"] == contact_id for c in items)
    item = next(c for c in items if c["id"] == contact_id)
    assert item["classification"]["primary_category"] == "financial"
    assert item["classification"]["label"] in ("Potential scam", "Probable scam", "Strong indicators of fraud")
    memory = client.get(f"/api/contacts/{contact_id}/memory", headers=HEADERS).json()
    assert memory["classification"]["primary_category"] == "financial"
    assert memory["memory"]["long_term_summary"]
    assert any("bitcoin" in f.lower() for f in memory["facts"]["contact_statements"])
    case_resp = client.get(f"/api/contacts/{contact_id}/case", headers=HEADERS)
    assert case_resp.status_code == 200 and case_resp.json()["case"] is not None
    reclass = client.post(f"/api/contacts/{contact_id}/classify", headers=HEADERS)
    assert reclass.status_code == 200 and reclass.json()["current"]["primary_category"] == "financial"
    # Auth required
    if settings.API_KEY:
        assert client.get("/api/contacts").status_code == 403
