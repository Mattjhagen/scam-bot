"""Synthetic RC4 verification-message tests.

All messages, codes, owners and push subscriptions are synthetic. Photon, AI and
push delivery are mocked. No code is submitted anywhere and no live service is used.
"""

import io
import json
import logging
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from src.config import settings
from src.core import cf_access, schema
from src.core.database import SessionLocal, engine
from src.core.log_redaction import mask_verification_codes
from src.core.models import (
    AIGenerationJob,
    Contact,
    ContactMemory,
    Conversation,
    ConversationMessage,
    ConversationMemoryFact,
    EvidenceItem,
    IntelEntity,
    MemoryFact,
    NotificationSettings,
    OperatorAlert,
    OutboxMessage,
    VerificationAccessLog,
    VerificationMessage,
    VerificationMessageOwner,
    WebhookEvent,
)
from src.main import app
from src.memory import contact_memory, retrieval
from src.messaging import agent as messaging_agent, verification
from src.notifications import push
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _make_fake_photon, _post_webhook
from src.tests.test_rc4_pwa_push import _browser_subscription

HEADERS = {"X-API-Key": "test-api-key"}
CODE = "482913"


@pytest.fixture(autouse=True)
def webhook_secret(monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "ENV", "testing")
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _uid() -> str:
    return uuid.uuid4().hex[:10]


def _event_for(project, *, text, message_id, event_id, space_id=None, handle=None, platform="imessage"):
    event = _event(
        message_id=message_id,
        event_id=event_id,
        platform=platform,
        handle=handle or ("+1415" + str(uuid.uuid4().int)[:7]),
        space_id=space_id or ("pho_spc_" + _uid()),
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    return event


def _make_known_owner(owner, project=None):
    db = SessionLocal()
    try:
        db.add(NotificationSettings(owner=owner, master_enabled=True, event_preferences={}))
        db.commit()
    finally:
        db.close()


def _ingest(client, project, text, *, message_id=None, event_id=None, space_id=None, handle=None):
    mid = message_id or ("pho_msg_" + _uid())
    eid = event_id or ("pho_evt_" + _uid())
    event = _event_for(project, text=text, message_id=mid, event_id=eid, space_id=space_id, handle=handle)
    fake = _make_fake_photon()
    with patch("src.messaging.agent.photon_client", fake):
        resp = _post_webhook(client, event)
    assert resp.status_code == 200, resp.text
    return resp, fake, event


def _rows(model, *criteria):
    db = SessionLocal()
    try:
        query = db.query(model)
        for criterion in criteria:
            query = query.filter(criterion)
        return query.all()
    finally:
        db.close()


def _dump(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(value, default=str, sort_keys=True)


# --- Classification -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected_class,expected_code",
    [
        ("Your bank verification code is 482913. Do not share it.", "confirmed", CODE),
        ("Your login code: 482-913", "confirmed", "482-913"),
        ("G-482913 is your Google verification code", "confirmed", "G-482913"),
        ("Never share your verification code with anyone.", "suspected", None),
        ("482913 expires in 5 minutes. Do not share it.", "suspected", CODE),
        ("Please verify your account and confirm the verification code on our login page.", "suspected", None),
        ("Your code is 482913.", "ambiguous", CODE),
        ("Use code 482913 at checkout", "ambiguous", CODE),
        ("482913", "ambiguous", CODE),
        ("Meeting at 5pm tomorrow about the invoice", "none", None),
        ("I have 5000 dollars saved", "none", None),
        ("Your verification code for 2026 is 482913", "confirmed", CODE),
        ("Your verification code is AB12CD", "confirmed", "AB12CD"),
        ("Your verification code is 123", "confirmed", "123"),
        ("Use 482913 to sign in", "suspected", CODE),
        ("Enter 482913 to continue", "suspected", CODE),
        ("Approve login by entering 482913", "suspected", CODE),
        ("Your temporary password is 482913", "confirmed", CODE),
        ("Hi, please use 482913 to sign in before 5pm. Want coffee after?", "suspected", CODE),
        ("Your verification code is AB12CD. Meet me at 5.", "confirmed", "AB12CD"),
        ("Your verification code is four eight two nine one three", "suspected", None),
        ("Please verify your account with a gift card.", "none", None),
        ("My membership code is ZEBRA365.", "none", None),
    ],
)
def test_classifier_confirmed_suspected_ambiguous_and_normal(text, expected_class, expected_code):
    result = verification.classify_text(text)
    assert result["classification"] == expected_class
    assert result["primary_code"] == expected_code


def test_prepare_event_never_stores_plaintext_code_and_marker_round_trips():
    event = _event_for("pho_prj_redact", text="Your verification code is 482913. Do not share it.",
                       message_id="pho_msg_redact", event_id="pho_evt_redact")
    stored = verification.prepare_event_for_storage(event)
    dumped = json.dumps(stored, sort_keys=True)
    assert CODE not in dumped
    stored_text = stored["data"]["object"]["content"]["text"]
    assert "[verification code hidden]" in stored_text and CODE not in stored_text
    assert "Do not share it." in stored_text
    assert stored["_packieai_verification"]["code_encrypted"]
    assert CODE not in stored["_packieai_verification"]["code_encrypted"]
    info = verification.inspect_event(stored)
    assert info["classification"] == "confirmed"
    assert info["primary_code"] == CODE
    assert CODE not in json.dumps(verification.strip_event_marker(stored))


# --- No AI reply, redaction, alerts ---------------------------------------------------------


def test_confirmed_verification_sends_no_ai_reply_and_keeps_code_out_of_all_sinks(client, caplog):
    caplog.set_level(logging.DEBUG)
    _make_known_owner("api-key-operator")
    project = "pho_prj_verify_" + _uid()
    text = "Your bank verification code is 482913. Do not share it."
    resp, fake, event = _ingest(client, project, text)
    assert resp.json().get("ok") is True
    assert fake.send_text.await_count == 0

    db = SessionLocal()
    try:
        convs = db.query(Conversation).filter_by(space_id=event["data"]["object"]["space"]["id"]).all()
        assert len(convs) == 1
        conv = convs[0]
        messages = db.query(ConversationMessage).filter_by(conversation_id=conv.id).all()
        assert [m.direction for m in messages] == ["inbound"]
        assert "[verification code hidden]" in messages[0].text and CODE not in messages[0].text
        assert "Do not share it." in messages[0].text
        assert messages[0].meta.get("suppress_memory") is True
        assert messages[0].meta.get("verification_uid")
        assert db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="outbound").count() == 0
        assert db.query(AIGenerationJob).filter_by(conversation_id=conv.id).count() == 0
        assert db.query(OutboxMessage).filter_by(conversation_id=conv.id).count() == 0

        record = db.query(VerificationMessage).filter_by(project_id=project).one()
        assert record.classification == "confirmed"
        assert record.code_status == "available"
        assert record.code_encrypted and CODE not in record.code_encrypted
        assert verification.decrypt_code(record.code_encrypted) == CODE
        assert record.verification_uid not in ("", None)

        owners = db.query(VerificationMessageOwner).filter_by(verification_id=record.id).all()
        assert [o.owner for o in owners] == ["api-key-operator"]
        alerts = db.query(OperatorAlert).filter_by(project_id=project).all()
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.event_type == "verification_message"
        assert alert.owner == "api-key-operator"
        assert alert.title == "Verification message alert"
        assert "code is not included" in alert.body.lower()
        assert alert.metadata_json.get("verification_uid") == record.verification_uid
        assert db.query(WebhookEvent).filter_by(event_id=event["id"]).one().processed is True

        # No code in any stored sink or alert metadata.
        webhook = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
        assert CODE not in _dump(webhook.payload_json)
        assert "_packieai_verification" not in (webhook.payload_json or {})
        assert CODE not in _dump(alert.title) and CODE not in _dump(alert.body) and CODE not in _dump(alert.metadata_json)
        assert CODE not in _dump(messages[0].meta)
        for item in db.query(EvidenceItem).all():
            assert CODE not in _dump(item.content_text)
            assert CODE not in _dump(item.meta_json)
        for entity in db.query(IntelEntity).all():
            assert CODE not in _dump(entity.value) and CODE not in _dump(entity.raw_value) and CODE not in _dump(entity.notes)
        for mem in db.query(ContactMemory).all():
            assert CODE not in _dump(mem.short_term_context)
            assert CODE not in _dump(mem.long_term_summary)
        assert db.query(MemoryFact).count() == 0
        assert db.query(ConversationMemoryFact).count() == 0
        for log in db.query(VerificationAccessLog).all():
            assert CODE not in _dump(log.detail)
        assert verification.serialize_verification(record)["code_available"] is True
        assert "code" not in verification.serialize_verification(record)
        assert CODE not in _dump(verification.serialize_verification(record))
    finally:
        db.close()
    assert CODE not in caplog.text


@pytest.mark.parametrize(
    "text,expected_class,expected_review",
    [
        ("Never share your verification code with anyone.", "suspected", False),
        ("Use code 482913 at checkout", "ambiguous", True),
    ],
)
def test_suspected_and_ambiguous_messages_get_no_reply_and_ambiguous_needs_review(
    client, text, expected_class, expected_review
):
    _make_known_owner("api-key-operator")
    project = "pho_prj_verify_" + _uid()
    _resp, fake, event = _ingest(client, project, text)
    assert fake.send_text.await_count == 0
    db = SessionLocal()
    try:
        record = db.query(VerificationMessage).filter_by(project_id=project).one()
        assert record.classification == expected_class
        assert record.review_required is expected_review
        assert record.review_status == ("pending" if expected_review else "not_required")
        alert = db.query(OperatorAlert).filter_by(project_id=project).one()
        assert alert.event_type == "verification_message"
        assert alert.metadata_json.get("classification") == expected_class
        assert alert.metadata_json.get("review_required") is expected_review
        assert CODE not in _dump(alert.title) + _dump(alert.body) + _dump(alert.metadata_json)
        assert db.query(AIGenerationJob).count() == 0
        assert db.query(OutboxMessage).count() == 0
        if expected_review:
            assert CODE not in (db.query(WebhookEvent).filter_by(event_id=event["id"]).one().payload_json or {}).get(
                "data", {}
            ).get("object", {}).get("content", {}).get("text", "")
    finally:
        db.close()


def test_verification_alert_notification_text_never_contains_code(client, monkeypatch):
    private_pem, public_b64 = push.generate_vapid_keys()
    monkeypatch.setattr(settings, "PUSH_NOTIFICATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "PUSH_VAPID_PRIVATE_KEY", private_pem)
    monkeypatch.setattr(settings, "PUSH_VAPID_PUBLIC_KEY", public_b64)
    monkeypatch.setattr(settings, "PUSH_VAPID_SUBJECT", "mailto:test-operator@example.com")
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "s" * 32)
    _make_known_owner("api-key-operator")

    project = "pho_prj_verify_" + _uid()
    _ingest(client, project, "Your verification code is 482913. Do not share it.")
    registered = client.post(
        "/api/notifications/subscriptions", headers=HEADERS,
        json={"subscription": _browser_subscription(), "label": "Synthetic phone"},
    )
    assert registered.status_code == 201, registered.text
    sent = []
    db = SessionLocal()
    try:
        summary = push.dispatch_pending_alerts(db, sender=lambda endpoint, p256dh, auth, payload: sent.append(payload))
        assert summary["sent"] == 1
        assert len(sent) == 1
        payload = sent[0]
        assert payload["event_type"] == "verification_message"
        assert payload["title"] == "Verification message alert"
        assert "code is not included" in payload["body"].lower()
        assert CODE not in json.dumps(payload)
    finally:
        db.close()


def test_operator_reveal_and_copy_are_audited_and_never_submit_code(client):
    _make_known_owner("api-key-operator")
    project = "pho_prj_verify_" + _uid()
    _resp, fake, _event = _ingest(client, project, "Your verification code is 482913. Do not share it.")
    db = SessionLocal()
    try:
        record = db.query(VerificationMessage).filter_by(project_id=project).one()
        uid = record.verification_uid
    finally:
        db.close()

    listed = client.get(f"/api/verification-messages?project_id={project}", headers=HEADERS)
    assert listed.status_code == 200
    assert listed.headers.get("cache-control", "").startswith("no-store")
    item = listed.json()["items"][0]
    assert item["verification_uid"] == uid and item["code_available"] is True
    assert "code" not in item and CODE not in json.dumps(listed.json())

    revealed = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=HEADERS,
        json={"project_id": project, "action": "reveal"},
    )
    assert revealed.status_code == 200, revealed.text
    assert revealed.headers.get("cache-control", "").startswith("no-store")
    assert revealed.json()["code"] == CODE
    assert "never uses or submits" in revealed.json()["notice"]

    copied = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=HEADERS,
        json={"project_id": project, "action": "copy"},
    )
    assert copied.status_code == 200 and copied.json()["action"] == "copy" and copied.json()["code"] == CODE
    marked = client.post(
        f"/api/verification-messages/{uid}/review", headers=HEADERS, json={"project_id": project},
    )
    assert marked.status_code == 200 and marked.json()["review_status"] == "reviewed"

    # No automatic use/submission path ran.
    assert fake.send_text.await_count == 0
    db = SessionLocal()
    try:
        actions = [row.action for row in db.query(VerificationAccessLog).filter_by(verification_uid=uid).all()]
        assert "captured" in actions and "revealed" in actions and "copied" in actions and "reviewed" in actions
        for row in db.query(VerificationAccessLog).filter_by(verification_uid=uid).all():
            assert CODE not in (row.detail or "")
        assert db.query(OutboxMessage).count() == 0
        assert db.query(AIGenerationJob).count() == 0
    finally:
        db.close()


# --- Duplicate events -----------------------------------------------------------------------


def test_duplicate_webhook_and_repeated_text_do_not_duplicate_record_or_alert(client):
    _make_known_owner("api-key-operator")
    project = "pho_prj_verify_" + _uid()
    space = "pho_spc_" + _uid()
    text = "Your verification code is 482913. Do not share it."
    event = _event_for(project, text=text, message_id="pho_msg_dup_1", event_id="pho_evt_dup_1", space_id=space)
    fake = _make_fake_photon()
    with patch("src.messaging.agent.photon_client", fake):
        first = _post_webhook(client, event)
        second = _post_webhook(client, event)
    assert first.status_code == 200 and second.status_code == 200
    assert second.json().get("duplicate") is True

    # Same text with a new provider message/event id inside the duplicate window.
    event2 = _event_for(project, text=text, message_id="pho_msg_dup_2", event_id="pho_evt_dup_2", space_id=space)
    with patch("src.messaging.agent.photon_client", fake):
        third = _post_webhook(client, event2)
    assert third.status_code == 200

    db = SessionLocal()
    try:
        assert db.query(VerificationMessage).filter_by(project_id=project).count() == 1
        assert db.query(OperatorAlert).filter_by(project_id=project).count() == 1
        assert db.query(ConversationMessage).filter_by(direction="inbound").count() == 1
        assert fake.send_text.await_count == 0
    finally:
        db.close()


# --- Owner, user and project access control -------------------------------------------------


def _cf_headers(token):
    return {"Cf-Access-Jwt-Assertion": token}


def _enable_cf(monkeypatch):
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")

    def fake(token, team_domain=None, aud=None):
        if token == "owner-a":
            return {"email": "owner-a@example.com", "sub": "a"}
        if token == "owner-b":
            return {"email": "owner-b@example.com", "sub": "b"}
        return None

    monkeypatch.setattr(cf_access, "verify_access_jwt", fake)


def test_cross_user_and_cross_project_access_are_denied_and_audited(client, monkeypatch):
    _make_known_owner("owner-a@example.com")
    project = "pho_prj_verify_" + _uid()
    other_project = "pho_prj_other_" + _uid()
    _resp, fake, _event = _ingest(client, project, "Your verification code is 482913. Do not share it.")
    _enable_cf(monkeypatch)

    a_headers = _cf_headers("owner-a")
    b_headers = _cf_headers("owner-b")
    assert client.get("/api/notifications", headers=a_headers).status_code == 200
    csrf = client.cookies.get("packieai_csrf")
    assert csrf
    a_post = {**a_headers, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}
    b_post = {**b_headers, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}

    db = SessionLocal()
    try:
        uid = db.query(VerificationMessage).filter_by(project_id=project).one().verification_uid
    finally:
        db.close()

    # Unauthenticated and wrong key are rejected.
    assert client.get(f"/api/verification-messages?project_id={project}").status_code == 403
    assert client.get(f"/api/verification-messages?project_id={project}", headers={"X-API-Key": "wrong"}).status_code == 403
    assert client.post(f"/api/verification-messages/{uid}/reveal", json={"project_id": project}).status_code == 403

    # Owner A sees only their project and record; owner B sees nothing.
    a_list = client.get(f"/api/verification-messages?project_id={project}", headers=a_headers)
    assert a_list.status_code == 200 and [i["verification_uid"] for i in a_list.json()["items"]] == [uid]
    assert client.get(f"/api/verification-messages?project_id={other_project}", headers=a_headers).json()["items"] == []
    assert client.get("/api/verification-messages?project_id=", headers=a_headers).status_code == 422
    b_list = client.get(f"/api/verification-messages?project_id={project}", headers=b_headers)
    assert b_list.status_code == 200 and b_list.json()["items"] == []
    # With Cloudflare Access configured, a bare API key is blocked by the gate and
    # can never read owner A's verification records.
    api_key_blocked = client.get(f"/api/verification-messages?project_id={project}", headers=HEADERS)
    assert api_key_blocked.status_code == 403 and CODE not in api_key_blocked.text

    # Cross-user reveal/copy/review attempts are hidden as 404 and audited.
    b_reveal = client.post(f"/api/verification-messages/{uid}/reveal", headers=b_post, json={"project_id": project})
    assert b_reveal.status_code == 404 and CODE not in b_reveal.text
    b_review = client.post(f"/api/verification-messages/{uid}/review", headers=b_post, json={"project_id": project})
    assert b_review.status_code == 404

    # Cross-project attempt by the authorized owner is also hidden as 404.
    wrong_project = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=a_post,
        json={"project_id": other_project, "action": "reveal"},
    )
    assert wrong_project.status_code == 404 and CODE not in wrong_project.text
    missing = client.post(
        "/api/verification-messages/vr_missing/reveal", headers=a_post, json={"project_id": project},
    )
    assert missing.status_code == 404

    # Correct owner and project works.
    ok = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=a_post, json={"project_id": project, "action": "reveal"},
    )
    assert ok.status_code == 200 and ok.json()["code"] == CODE

    db = SessionLocal()
    try:
        logs = db.query(VerificationAccessLog).filter_by(verification_uid=uid).all()
        denied = [(r.owner, r.detail) for r in logs if r.action == "access_denied"]
        assert ("owner-b@example.com", "owner_not_authorized") in denied
        assert ("owner-a@example.com", "project_mismatch") in denied
        assert any(r.action == "revealed" and r.owner == "owner-a@example.com" for r in logs)
        for row in logs:
            assert CODE not in (row.detail or "")
        assert fake.send_text.await_count == 0
    finally:
        db.close()


# --- Retention, encryption failure and redaction guards ------------------------------------


def test_configured_retention_and_expired_code_are_erased_and_not_revealable(client, monkeypatch):
    _make_known_owner("api-key-operator")
    monkeypatch.setattr(settings, "VERIFICATION_CODE_RETENTION_SECONDS", 120)
    project = "pho_prj_verify_" + _uid()
    _ingest(client, project, "Your verification code is 482913. Do not share it.")
    db = SessionLocal()
    try:
        record = db.query(VerificationMessage).filter_by(project_id=project).one()
        assert (record.expires_at - record.created_at).total_seconds() == 120
        uid = record.verification_uid
        record.created_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=121)
        record.expires_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()

    expired = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=HEADERS,
        json={"project_id": project, "action": "reveal"},
    )
    assert expired.status_code == 410
    assert CODE not in expired.text

    db = SessionLocal()
    try:
        record = db.query(VerificationMessage).filter_by(verification_uid=uid).one()
        assert record.code_encrypted is None
        assert record.code_status == "expired"
        assert record.code_purged_at is not None
        logs = db.query(VerificationAccessLog).filter_by(verification_uid=uid).all()
        assert any(row.action == "expired" for row in logs)
        assert any(row.action == "reveal_expired" for row in logs)
        for row in logs:
            assert CODE not in (row.detail or "")
    finally:
        db.close()
    listed = client.get(f"/api/verification-messages?project_id={project}", headers=HEADERS).json()
    assert listed["items"][0]["code_available"] is False
    assert listed["items"][0]["code_status"] == "expired"
    assert CODE not in json.dumps(listed)


def test_missing_encryption_key_does_not_store_plaintext_code(client, monkeypatch):
    _make_known_owner("api-key-operator")
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "")
    project = "pho_prj_verify_" + _uid()
    _resp, fake, event = _ingest(client, project, "Your verification code is 482913. Do not share it.")
    db = SessionLocal()
    try:
        record = db.query(VerificationMessage).filter_by(project_id=project).one()
        assert record.code_encrypted is None
        assert record.code_status == "encryption_unavailable"
        assert record.code_error == "encryption_key_unavailable"
        webhook = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
        assert CODE not in _dump(webhook.payload_json)
        message = db.query(ConversationMessage).filter_by(direction="inbound").one()
        assert CODE not in (message.text or "") and CODE not in _dump(message.meta)
        assert fake.send_text.await_count == 0
    finally:
        db.close()
    uid = None
    db = SessionLocal()
    try:
        uid = db.query(VerificationMessage).filter_by(project_id=project).one().verification_uid
    finally:
        db.close()
    resp = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=HEADERS, json={"project_id": project},
    )
    assert resp.status_code == 409 and CODE not in resp.text


def test_log_filter_public_feed_and_memory_backfill_redact_codes(monkeypatch):
    sample = "Your verification code is 482913. Do not share it."
    masked = mask_verification_codes(sample)
    assert CODE not in masked and "[verification code masked]" in masked
    assert verification.redact_free_text(sample).count(verification.CODE_PLACEHOLDER) == 1
    assert CODE not in verification.redact_free_text(sample)

    # A redacted verification message must not enter contact memory through backfill.
    db = SessionLocal()
    try:
        project = "pho_prj_verify_" + _uid()
        conv = Conversation(
            channel="imessage", space_id="pho_spc_" + _uid(), agent_id="pho_usr_agent",
            peer_handle="+1415" + str(uuid.uuid4().int)[:7], mode="honeypot",
            metadata_json={"project_id": project},
        )
        db.add(conv)
        db.flush()
        msg = ConversationMessage(
            conversation_id=conv.id, direction="inbound", sender_handle=conv.peer_handle,
            text="Your verification code is [verification code hidden].",
            content_type="text", meta={"suppress_memory": True, "verification_uid": "vr_test"},
        )
        db.add(msg)
        db.commit()
        contact_memory.backfill_missing_contacts(db)
        assert db.query(MemoryFact).count() == 0
        assert db.query(ConversationMemoryFact).count() == 0
        for mem in db.query(ContactMemory).all():
            assert CODE not in _dump(mem.short_term_context)
    finally:
        db.close()


def test_schema_adds_verification_tables_without_alembic():
    report = schema.schema_report(engine)
    names = set(inspect(engine).get_table_names())
    for table in schema.VERIFICATION_ADDED_TABLES:
        assert table in names, f"missing {table}"
        assert table not in report["missing_verification_tables"]
    assert report["has_alembic_version"] is False
    assert len(names) == 43 + len(schema.RC4_ADDED_TABLES) + len(schema.HARDENING_ADDED_TABLES) + len(
        schema.VERIFICATION_ADDED_TABLES
    )
    for table in ("verification_messages", "verification_message_owners", "verification_access_logs"):
        assert report["columns"][table]


def test_unfamiliar_mixed_and_unextractable_messages_never_leak_into_sinks_exports_or_logs(
    client, monkeypatch, caplog
):
    from fastapi import HTTPException

    from src.api import admin_routes

    caplog.set_level(logging.DEBUG)
    _make_known_owner("api-key-operator")
    # Avoid live TTS while still exercising the bundle export path.
    async def no_audio(db, conv, provider=None):
        raise HTTPException(status_code=503, detail="synthetic TTS disabled")

    monkeypatch.setattr(admin_routes, "_render_conversation_audio", no_audio)

    samples = [
        ("Your verification code is AB12CD. Do not share it.", "AB12CD", "confirmed", "[verification code hidden]"),
        ("Your verification code is 123. Do not share it.", "123", "confirmed", "[verification code hidden]"),
        (
            "Hi, please use 482913 to sign in before 5pm. Want coffee after?",
            "482913", "suspected", "[verification code hidden]",
        ),
        (
            "Your verification code is four eight two nine one three. Do not share it.",
            "four eight two nine one three", "suspected", verification.VERIFICATION_TEXT_PLACEHOLDER,
        ),
    ]
    for text, secret, expected_class, expected_placeholder in samples:
        long_code = len(secret) >= 4
        project = "pho_prj_verify_" + _uid()
        reply_mock = AsyncMock(return_value="Synthetic reply that must not be used")
        with patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
            _resp, fake, event = _ingest(client, project, text)
        assert fake.send_text.await_count == 0
        assert reply_mock.await_count == 0
        db = SessionLocal()
        try:
            conv = db.query(Conversation).filter_by(
                space_id=event["data"]["object"]["space"]["id"]
            ).one()
            record = db.query(VerificationMessage).filter_by(project_id=project).one()
            assert record.classification == expected_class
            message = db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="inbound").one()
            assert expected_placeholder in (message.text or "")
            assert secret not in (message.text or "")
            # Short numeric codes can match random UIDs/ciphertext, so check structured
            # text fields for those samples instead of whole serialized blobs.
            meta = {k: v for k, v in (message.meta or {}).items() if long_code or k != "verification_uid"}
            assert secret not in _dump(meta)
            webhook = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
            payload_content = (((webhook.payload_json or {}).get("data") or {}).get("object") or {}).get("content")
            assert secret not in _dump(payload_content)
            assert expected_placeholder in _dump(payload_content)
            if long_code:
                assert secret not in _dump(webhook.payload_json)
                assert secret not in _dump(record.code_encrypted)
            alert = db.query(OperatorAlert).filter_by(project_id=project).one()
            alert_meta = {
                k: v for k, v in (alert.metadata_json or {}).items()
                if long_code or k != "verification_uid"
            }
            assert secret not in _dump(alert.title) + _dump(alert.body) + _dump(alert_meta)
            evidence = db.query(EvidenceItem).filter_by(conversation_id=conv.id).one()
            assert secret not in _dump(evidence.content_text)
            assert any(
                marker in (evidence.content_text or "")
                for marker in (verification.CODE_PLACEHOLDER, verification.VERIFICATION_TEXT_PLACEHOLDER)
            )
            assert db.query(AIGenerationJob).count() == 0
            assert db.query(OutboxMessage).count() == 0
            assert db.query(IntelEntity).count() == 0
            assert db.query(MemoryFact).count() == 0
            assert db.query(ContactMemory).count() == 0
            contact_id = (conv.metadata_json or {}).get("contact_id")
            conv_id, evidence_id = conv.id, evidence.id
        finally:
            db.close()

        # Exports and contact history use the same redacted stored text. Check
        # structured message text so a 3-digit code cannot match timestamps.
        transcript = client.get(f"/api/conversations/{conv_id}/transcript.txt", headers=HEADERS)
        assert transcript.status_code == 200
        assert expected_placeholder in transcript.text
        assert f"Scammer: {text}" not in transcript.text
        assert f"verification code is {secret}" not in transcript.text
        if long_code:
            assert secret not in transcript.text
        bundle = client.get(f"/api/conversations/{conv_id}/bundle.zip", headers=HEADERS)
        assert bundle.status_code == 200
        with zipfile.ZipFile(io.BytesIO(bundle.content)) as zf:
            for name in zf.namelist():
                data = zf.read(name)
                if name == "messages.json":
                    for item in json.loads(data):
                        assert secret not in (item.get("text") or "")
                        assert secret not in _dump(item.get("meta"))
                elif name == "transcript.txt":
                    decoded = data.decode("utf-8")
                    assert expected_placeholder in decoded
                    if long_code:
                        assert secret not in decoded
                    else:
                        assert f"Scammer: {text}" not in decoded
                elif long_code:
                    assert secret.encode() not in data, f"code leaked in bundle member {name}"
        evidence_export = client.post(
            "/api/evidence/export", headers=HEADERS, json={"evidence_ids": [evidence_id]},
        )
        assert evidence_export.status_code == 200
        with zipfile.ZipFile(io.BytesIO(evidence_export.content)) as zf:
            for name in zf.namelist():
                data = zf.read(name)
                if name.startswith("records/") and name.endswith(".json"):
                    record_data = json.loads(data)
                    assert secret not in _dump(record_data.get("content_text"))
                    record_meta = {
                        k: v for k, v in (record_data.get("meta") or {}).items()
                        if long_code or k != "verification_uid"
                    }
                    assert secret not in _dump(record_meta)
                elif long_code:
                    assert secret.encode() not in data, f"code leaked in evidence export {name}"
        if contact_id:
            messages = client.get(f"/api/contacts/{contact_id}/messages", headers=HEADERS)
            assert messages.status_code == 200
            assert expected_placeholder in messages.text
            for item in messages.json().get("items", []):
                assert secret not in (item.get("text") or "")
        if long_code:
            assert secret not in caplog.text
        else:
            assert text not in caplog.text
            code_log_lines = [
                line for line in caplog.text.splitlines()
                if "verification" in line.lower() or "code" in line.lower()
            ]
            assert all(secret not in line for line in code_log_lines)


def test_encryption_key_change_marks_code_unavailable_and_audits_decrypt_failure(client, monkeypatch):
    _make_known_owner("api-key-operator")
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "a" * 32)
    project = "pho_prj_verify_" + _uid()
    _resp, fake, _event = _ingest(client, project, "Your verification code is 482913. Do not share it.")
    db = SessionLocal()
    try:
        record = db.query(VerificationMessage).filter_by(project_id=project).one()
        uid = record.verification_uid
    finally:
        db.close()

    available = client.get(f"/api/verification-messages?project_id={project}", headers=HEADERS)
    assert available.status_code == 200
    assert available.json()["items"][0]["code_available"] is True

    # A changed server key must not expose a code or claim it is available.
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "b" * 32)
    unavailable = client.get(f"/api/verification-messages?project_id={project}", headers=HEADERS)
    assert unavailable.status_code == 200
    item = unavailable.json()["items"][0]
    assert item["code_available"] is False
    assert item["code_status"] == "encryption_unavailable"
    assert CODE not in unavailable.text

    failed = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=HEADERS,
        json={"project_id": project, "action": "copy"},
    )
    assert failed.status_code == 503 and CODE not in failed.text
    db = SessionLocal()
    try:
        logs = db.query(VerificationAccessLog).filter_by(verification_uid=uid).all()
        assert any(row.action == "decrypt_failed" for row in logs)
        assert db.query(OutboxMessage).count() == 0
        assert db.query(AIGenerationJob).count() == 0
    finally:
        db.close()

    # Restoring the original key makes the still-unexpired code readable again.
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "a" * 32)
    restored = client.post(
        f"/api/verification-messages/{uid}/reveal", headers=HEADERS,
        json={"project_id": project, "action": "reveal"},
    )
    assert restored.status_code == 200 and restored.json()["code"] == CODE
    assert fake.send_text.await_count == 0


def test_verification_messages_are_excluded_from_ai_history_and_retrieval(client):
    _make_known_owner("api-key-operator")
    project = "pho_prj_verify_" + _uid()
    _resp, fake, event = _ingest(
        client, project, "Hi, please use 482913 to sign in before 5pm. Want coffee after?"
    )
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(
            space_id=event["data"]["object"]["space"]["id"]
        ).one()
        # Simulate a contact record created later by backfill/normal traffic; the
        # stored verification message must still stay out of AI history/retrieval.
        contact = db.query(Contact).first()
        if contact is None:
            contact = contact_memory.get_or_create_contact(
                db, conv.channel, conv.peer_handle, conv, project_id=project
            )
            db.commit()
        direct_history = messaging_agent._conversation_history(db, conv)
        contact_history = messaging_agent._contact_history(db, contact, conv)
        assert direct_history == [] and contact_history == []
        context = retrieval.retrieve_context(db, contact, conv, "what appointment did we discuss?")
        blob = _dump(context)
        assert "482913" not in blob
        assert verification.CODE_PLACEHOLDER not in blob
        assert verification.VERIFICATION_TEXT_PLACEHOLDER not in blob
        assert context["has_history"] is False
        assert context["recent_messages"] == []
        prompt = retrieval.build_memory_prompt(context)
        assert "482913" not in prompt and "verification" not in prompt.lower()
    finally:
        db.close()
    assert fake.send_text.await_count == 0


def test_failed_verification_processing_keeps_no_code_in_error_or_logs_and_retry_succeeds(
    client, monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    _make_known_owner("api-key-operator")
    project = "pho_prj_verify_" + _uid()
    event = _event_for(
        project, text="Your verification code is 482913. Do not share it.",
        message_id="pho_msg_retry_1", event_id="pho_evt_retry_1",
        space_id="pho_spc_" + _uid(),
    )
    with patch(
        "src.messaging.agent.handle_photon_event",
        side_effect=RuntimeError("synthetic failure with verification code 482913"),
    ):
        first = _post_webhook(client, event)
    assert first.status_code == 200
    db = SessionLocal()
    try:
        failed = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
        assert failed.processed is False
        assert "482913" not in (failed.error or "")
        assert verification.CODE_PLACEHOLDER in (failed.error or "")
        assert "482913" not in _dump(failed.payload_json)
        assert failed.payload_json.get("_packieai_verification", {}).get("code_encrypted")
        assert db.query(VerificationMessage).filter_by(project_id=project).count() == 0
        assert db.query(ConversationMessage).count() == 0
    finally:
        db.close()
    assert "482913" not in caplog.text

    # Provider redelivery of the same event retries and finishes once, with no reply.
    fake = _make_fake_photon()
    with patch("src.messaging.agent.photon_client", fake):
        second = _post_webhook(client, event)
    assert second.status_code == 200 and second.json().get("retry") is True
    db = SessionLocal()
    try:
        done = db.query(WebhookEvent).filter_by(event_id=event["id"]).one()
        assert done.processed is True and done.error is None
        assert "_packieai_verification" not in (done.payload_json or {})
        assert db.query(VerificationMessage).filter_by(project_id=project).count() == 1
        assert db.query(OperatorAlert).filter_by(project_id=project).count() == 1
        assert db.query(ConversationMessage).filter_by(direction="inbound").count() == 1
        assert db.query(ConversationMessage).filter_by(direction="outbound").count() == 0
        assert db.query(AIGenerationJob).count() == 0
        assert db.query(OutboxMessage).count() == 0
    finally:
        db.close()
    assert fake.send_text.await_count == 0
