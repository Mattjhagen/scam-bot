"""RC4 hardening tests: worker safety, owner isolation, push keys and schema.

Uses synthetic data, independent SQLite connections/threads and mocked senders.
No live push service, provider or production system is used.
"""

import asyncio
import base64
import json
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text

from src.ai import provider_manager
from src.config import settings
from src.core import cf_access, db_lease, schema
from src.core.database import Base, SessionLocal
from src.core.models import (
    AIGenerationJob,
    Conversation,
    ConversationMessage,
    NotificationSettings,
    OperatorAlert,
    OutboxMessage,
    PushSubscription,
)
from src.main import app
from src.messaging import inbox_control, outbox
from src.notifications import push
from src.tests.test_rc4_ai_provider import _job, _seed_job

HEADERS = {"X-API-Key": "test-api-key"}
STATIC = Path(__file__).resolve().parents[1] / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
SW = (STATIC / "sw.js").read_text(encoding="utf-8")


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _browser_subscription():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    )
    auth = os.urandom(16)
    return {
        "endpoint": "https://fcm.googleapis.com/fcm/send/synthetic-" + uuid.uuid4().hex,
        "keys": {"p256dh": _b64(public), "auth": _b64(auth)},
    }


def _enable_push(monkeypatch):
    private_pem, public_b64 = push.generate_vapid_keys()
    monkeypatch.setattr(settings, "ENV", "testing")
    monkeypatch.setattr(settings, "PUSH_NOTIFICATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "PUSH_VAPID_PRIVATE_KEY", private_pem)
    monkeypatch.setattr(settings, "PUSH_VAPID_PUBLIC_KEY", public_b64)
    monkeypatch.setattr(settings, "PUSH_VAPID_SUBJECT", "mailto:test-operator@example.com")
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "s" * 32)
    return private_pem, public_b64


def _new_conversation(project=None, mode="ai"):
    project = project or "pho_prj_hard_" + uuid.uuid4().hex[:8]
    db = SessionLocal()
    try:
        conv = Conversation(
            channel="imessage",
            space_id="pho_spc_" + uuid.uuid4().hex[:8],
            agent_id="pho_usr_agent_hard",
            peer_handle="+1415" + str(uuid.uuid4().int)[:6],
            mode="honeypot",
            message_count=0,
            metadata_json={"project_id": project, "reply_mode": mode},
        )
        db.add(conv)
        db.commit()
        db.refresh(conv)
        return conv.id, project
    finally:
        db.close()


def _enqueue_row(project, key=None, **kwargs):
    key = key or f"hard-{uuid.uuid4().hex}"
    db = SessionLocal()
    try:
        row, created = outbox.enqueue_message(
            db, project_id=project, channel="imessage", idempotency_key=key,
            payload={"space_id": "pho_spc_hard", "sender_id": "pho_usr_agent_hard", "text": "Synthetic hardening message"},
            **kwargs,
        )
        db.commit()
        return row.id
    finally:
        db.close()


class _SlowClient:
    def __init__(self, delay=0.3, fail=False):
        self.configured = True
        self.delay = delay
        self.fail = fail
        self.calls = 0
        self.keys = []
        self.lock = threading.Lock()
        self.started = threading.Event()

    async def send_text(self, **kwargs):
        with self.lock:
            self.calls += 1
            self.keys.append(kwargs.get("idempotency_key"))
        self.started.set()
        await asyncio.sleep(self.delay)
        if self.fail:
            raise RuntimeError("synthetic transport failure")
        return {"id": "pho_msg_hard_" + uuid.uuid4().hex[:8]}


# --- Phase 1: leases, claims, restarts, manual mode -----------------------------------------


def test_outbox_claim_is_exclusive_across_independent_connections():
    _, project = _new_conversation()
    row_id = _enqueue_row(project, key="hard-claim-exclusive")
    barrier = threading.Barrier(2)
    results = []

    def worker():
        db = SessionLocal()
        try:
            barrier.wait(timeout=5)
            row = outbox._claim(db, row_id)
            results.append(row.id if row is not None else None)
        finally:
            db.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert results.count(row_id) == 1
    assert results.count(None) == 1
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=row_id).one()
        assert row.attempt_count == 1 and row.lease_until is not None
    finally:
        db.close()


def test_recovery_preserves_live_lease_from_another_connection():
    _, project = _new_conversation()
    row_id = _enqueue_row(project, key="hard-live-lease")
    db = SessionLocal()
    try:
        assert outbox._claim(db, row_id) is not None  # lease held by a live worker
    finally:
        db.close()
    summary = outbox.recover_outbox(clear_leases=True)
    assert summary["queued_leases_cleared"] == 0
    assert summary["live_leases_preserved"] >= 1
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=row_id).one()
        assert row.state == outbox.QUEUED and row.lease_until is not None
    finally:
        db.close()


def test_concurrent_dispatch_of_same_row_sends_once():
    _, project = _new_conversation()
    row_id = _enqueue_row(project, key="hard-concurrent-dispatch")
    client = _SlowClient(delay=0.25)
    results = []

    def worker():
        results.append(asyncio.run(outbox.dispatch_message(row_id, client=client)))

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert client.calls == 1
    assert client.keys == ["hard-concurrent-dispatch"]
    assert all(r is not None for r in results)
    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(id=row_id).one().state == outbox.SUBMITTED
    finally:
        db.close()


def test_manual_switch_cancels_queued_automated_reply_and_dispatch_does_not_send():
    conv_id, project = _new_conversation()
    row_id = _enqueue_row(
        project, key="hard-manual-cancel", conversation_id=conv_id,
        metadata={"automated": True, "source": "ai_auto"},
    )
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=conv_id).one()
        result = asyncio.run(inbox_control.switch_reply_mode(db, conv, inbox_control.MANUAL, actor="test"))
        assert row_id in result["handoff"]["cancelled_outbox_ids"]
        assert result["may_still_be_delivered"] is False
        assert db.query(OutboxMessage).filter_by(id=row_id).one().state == outbox.CANCELLED
    finally:
        db.close()
    client = _SlowClient(delay=0.01)
    result = asyncio.run(outbox.dispatch_message(row_id, client=client))
    assert client.calls == 0
    assert result["state"] == outbox.CANCELLED


def test_manual_switch_does_not_cancel_live_inflight_lease_and_reports_may_arrive():
    conv_id, project = _new_conversation()
    row_id = _enqueue_row(
        project, key="hard-manual-inflight", conversation_id=conv_id,
        metadata={"automated": True, "source": "ai_auto"},
    )
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=row_id).one()
        row.lease_until = outbox._utcnow() + timedelta(minutes=2)
        db.commit()
        conv = db.query(Conversation).filter_by(id=conv_id).one()
        result = asyncio.run(inbox_control.switch_reply_mode(db, conv, inbox_control.MANUAL, actor="test"))
        assert result["may_still_be_delivered"] is True
        assert any(item["id"] == row_id and item["may_still_be_delivered"] for item in result["handoff"]["already_submitted"])
        fresh = db.query(OutboxMessage).filter_by(id=row_id).one()
        assert fresh.state == outbox.QUEUED and fresh.lease_until is not None
    finally:
        db.close()


def test_manual_switch_waits_for_inflight_dispatch_and_reports_submitted():
    conv_id, project = _new_conversation()
    row_id = _enqueue_row(
        project, key="hard-manual-race", conversation_id=conv_id,
        metadata={"automated": True, "source": "ai_auto"},
    )
    client = _SlowClient(delay=0.4)
    dispatch_result = {}

    def worker():
        dispatch_result["value"] = asyncio.run(outbox.dispatch_message(row_id, client=client))

    thread = threading.Thread(target=worker)
    thread.start()
    assert client.started.wait(timeout=5)
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=conv_id).one()
        result = asyncio.run(inbox_control.switch_reply_mode(db, conv, inbox_control.MANUAL, actor="test"))
        assert client.calls == 1
        assert result["may_still_be_delivered"] is True
        assert any(item["id"] == row_id for item in result["handoff"]["already_submitted"])
        assert db.query(OutboxMessage).filter_by(id=row_id).one().state == outbox.SUBMITTED
    finally:
        db.close()
        thread.join(timeout=15)
    assert dispatch_result["value"]["state"] == outbox.SUBMITTED


def test_cancelled_while_provider_inflight_is_reported_as_unknown_may_arrive():
    conv_id, project = _new_conversation()
    row_id = _enqueue_row(
        project, key="hard-cancel-race", conversation_id=conv_id,
        metadata={"automated": True, "source": "ai_auto"},
    )
    client = _SlowClient(delay=0.3)
    holder = {}

    def worker():
        holder["result"] = asyncio.run(outbox.dispatch_message(row_id, client=client))

    thread = threading.Thread(target=worker)
    thread.start()
    assert client.started.wait(timeout=5)
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=row_id).one()
        row.cancelled_at = outbox._utcnow()
        row.cancelled_by = "test-operator"
        outbox._record_transition(row, outbox.CANCELLED, "cancelled during send", actor="test")
        db.commit()
    finally:
        db.close()
    thread.join(timeout=15)
    db = SessionLocal()
    try:
        fresh = db.query(OutboxMessage).filter_by(id=row_id).one()
        assert fresh.state == outbox.UNKNOWN
        assert fresh.last_error_code == "CANCELLED_DURING_DISPATCH"
        assert "may still arrive" in fresh.explanation.lower()
    finally:
        db.close()
    assert client.calls == 1


def test_worker_leader_lease_blocks_second_instance_and_renews():
    assert db_lease.acquire_lease(db_lease.LEADER_LEASE, "other-live-instance", 60) is True
    try:
        assert db_lease.is_worker_leader() is False
        assert db_lease.renew_worker_leader() is False
    finally:
        db_lease.release_lease(db_lease.LEADER_LEASE, "other-live-instance")
    try:
        assert db_lease.claim_worker_leader() is True
        assert db_lease.is_worker_leader() is True
        assert db_lease.renew_worker_leader() is True
    finally:
        db_lease.release_lease(db_lease.LEADER_LEASE, db_lease.INSTANCE_ID)


def test_generation_recovery_preserves_live_leases_and_claim_is_exclusive():
    live_run = _seed_job()
    expired_run = _seed_job()
    live_queued = _seed_job()
    expired_queued = _seed_job()
    db = SessionLocal()
    try:
        now = provider_manager._utcnow()
        row = db.query(AIGenerationJob).filter_by(job_id=live_run["job_id"]).one()
        row.state = provider_manager.RUNNING
        row.request_started_at = now - timedelta(minutes=1)
        row.lease_until = now + timedelta(minutes=5)
        row = db.query(AIGenerationJob).filter_by(job_id=expired_run["job_id"]).one()
        row.state = provider_manager.RUNNING
        row.request_started_at = now - timedelta(minutes=10)
        row.lease_until = now - timedelta(minutes=1)
        row = db.query(AIGenerationJob).filter_by(job_id=live_queued["job_id"]).one()
        row.state = provider_manager.QUEUED
        row.lease_until = now + timedelta(minutes=5)
        row = db.query(AIGenerationJob).filter_by(job_id=expired_queued["job_id"]).one()
        row.state = provider_manager.QUEUED
        row.lease_until = now - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    result = provider_manager.recover_generation_jobs()
    assert result["live_running_leases_preserved"] == 1
    assert result["live_queued_leases_preserved"] == 1
    assert result["running_unknown_held_for_review"] == 1
    assert _job(live_run["job_id"]).state == "running"
    assert _job(expired_run["job_id"]).state == "operator_review"
    assert _job(expired_run["job_id"]).outcome == "unknown"
    assert _job(live_queued["job_id"]).lease_until is not None
    assert _job(expired_queued["job_id"]).lease_until is None

    # Concurrent claim with independent connections: only one worker gets the job.
    claim_seed = _seed_job()
    db = SessionLocal()
    try:
        row = db.query(AIGenerationJob).filter_by(job_id=claim_seed["job_id"]).one()
        row.state = provider_manager.QUEUED
        row.next_attempt_at = provider_manager._utcnow()
        row.lease_until = None
        db.commit()
    finally:
        db.close()
    barrier = threading.Barrier(2)
    claimed = []

    def claimer():
        session = SessionLocal()
        try:
            barrier.wait(timeout=5)
            got = provider_manager._claim_job(session, claim_seed["job_id"])
            claimed.append(bool(got))
        finally:
            session.close()

    threads = [threading.Thread(target=claimer) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert claimed.count(True) == 1
    assert claimed.count(False) == 1


# --- Phase 2: owner isolation and shared API-key policy ------------------------------------


def test_owner_isolation_for_settings_silence_alerts_read_state_and_dispatch(client, monkeypatch):
    _enable_push(monkeypatch)
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")

    def fake(token, team_domain=None, aud=None):
        if token == "owner-a":
            return {"email": "owner-a@example.com", "sub": "a"}
        if token == "owner-b":
            return {"email": "owner-b@example.com", "sub": "b"}
        return None

    monkeypatch.setattr(cf_access, "verify_access_jwt", fake)
    a_headers = {"Cf-Access-Jwt-Assertion": "owner-a"}
    b_headers = {"Cf-Access-Jwt-Assertion": "owner-b"}
    assert client.get("/api/notifications", headers=a_headers).status_code == 200
    csrf = client.cookies.get("packieai_csrf")
    a_post = {**a_headers, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}
    b_post = {**b_headers, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}

    sub_a = _browser_subscription()
    sub_b = _browser_subscription()
    reg_a = client.post("/api/notifications/subscriptions", headers=a_post, json={"subscription": sub_a, "label": "A phone"})
    reg_b = client.post("/api/notifications/subscriptions", headers=b_post, json={"subscription": sub_b, "label": "B phone"})
    assert reg_a.status_code == 201 and reg_b.status_code == 201

    # A changes preferences, quiet hours and silence.
    assert client.patch("/api/notifications/settings", headers=a_post, json={
        "master_enabled": True, "event_preferences": {"incoming_message": False},
        "quiet_hours_enabled": True, "quiet_start": "00:00", "quiet_end": "23:59", "timezone": "UTC",
    }).status_code == 200
    assert client.post("/api/notifications/silence", headers=a_post, json={"indefinite": True}).status_code == 200

    # B's settings are untouched by A's changes.
    b_status = client.get("/api/notifications", headers=b_headers).json()
    assert b_status["settings"]["master_enabled"] is True
    assert b_status["settings"]["event_preferences"]["incoming_message"] is True
    assert b_status["settings"]["quiet_hours_enabled"] is False
    assert b_status["settings"]["silence_active"] is False
    assert [d["subscription_id"] for d in b_status["subscriptions"]] == [reg_b.json()["subscription_id"]]
    assert b_status["alerts"]["total"] == 0

    # A client-supplied owner field is ignored; the verified identity is used.
    reg_extra = client.post(
        "/api/notifications/subscriptions", headers=b_post,
        json={"subscription": _browser_subscription(), "label": "B second", "owner": "owner-a@example.com"},
    )
    assert reg_extra.status_code == 201
    assert reg_extra.json()["label"] == "B second"
    db = SessionLocal()
    try:
        row = db.query(PushSubscription).filter_by(subscription_id=reg_extra.json()["subscription_id"]).one()
        assert row.owner == "owner-b@example.com"
    finally:
        db.close()
    # Cleanup extra device so B has exactly one active device for the dispatch assertion.
    client.delete(
        f"/api/notifications/subscriptions/{reg_extra.json()['subscription_id']}",
        headers={**b_post, "Cf-Access-Jwt-Assertion": "owner-b"},
    )

    # System events fan out to both owners. A is silenced, B is not.
    db = SessionLocal()
    try:
        alert_a = push.record_event(db, "incoming_message", owner="owner-a@example.com", dedupe_key="iso-1")
        alert_b = push.record_event(db, "incoming_message", owner="owner-b@example.com", dedupe_key="iso-1")
        db.commit()
        assert alert_a.owner == "owner-a@example.com" and alert_b.owner == "owner-b@example.com"
        assert alert_a.push_status == "suppressed"
        assert alert_b.push_status == "pending"
        sent_to = []

        def fake_sender(endpoint, p256dh, auth, payload):
            sent_to.append(endpoint)
            return 201

        summary = push.dispatch_pending_alerts(db, sender=fake_sender)
        assert summary["sent"] == 1
        assert sent_to == [sub_b["endpoint"]]
        db.refresh(alert_a)
        db.refresh(alert_b)
        assert alert_a.push_status == "suppressed"  # history preserved while silenced
        assert alert_b.push_status == "sent"
    finally:
        db.close()

    # B cannot list or mark A's alert read, and A can still read own history.
    a_alerts = client.get("/api/notifications/alerts", headers=a_headers).json()
    b_alerts = client.get("/api/notifications/alerts", headers=b_headers).json()
    assert alert_a.alert_id in [a["alert_id"] for a in a_alerts["items"]]
    assert alert_a.alert_id not in [a["alert_id"] for a in b_alerts["items"]]
    mark = client.post("/api/notifications/alerts/read", headers=b_post, json={"alert_ids": [alert_a.alert_id]})
    assert mark.status_code == 200 and mark.json()["updated"] == 0
    a_mark = client.post("/api/notifications/alerts/read", headers=a_post, json={"alert_ids": [alert_a.alert_id]})
    assert a_mark.status_code == 200 and a_mark.json()["updated"] == 1

    # With Cloudflare Access enabled, a bare API key does not bypass the Access gate.
    assert client.get("/api/notifications", headers=HEADERS).status_code == 403
    # API-key-only access (gate disabled) is a separate shared owner, not any CF operator.
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "")
    key_status = client.get("/api/notifications", headers=HEADERS).json()
    assert key_status["owner_scope"] == "shared_api_key_owner"
    assert key_status["subscriptions"] == []
    assert key_status["alerts"]["total"] == 0


# --- Phase 3: push secrets and VAPID validation ---------------------------------------------


def test_production_requires_dedicated_settings_secret_key_and_no_fallback(monkeypatch):
    _enable_push(monkeypatch)
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "API_KEY", "test-api-key")
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "")
    status = push.push_secret_status()
    assert status["configured"] is False
    assert status["source"] == "missing_settings_secret_key"
    assert status["insecure_fallback"] is False
    errors = push.validate_startup_configuration(require_database=False)
    assert "missing_settings_secret_key" in errors
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(settings, "SETTINGS_SECRET_KEY", "short")
        assert push.push_secret_status()["configured"] is False
        assert "settings_secret_key_too_short" in push.validate_startup_configuration()
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "k" * 32)
    status = push.push_secret_status()
    assert status["configured"] is True
    assert status["source"] == "settings_secret_key"
    assert status["insecure_fallback"] is False
    assert push.validate_startup_configuration(require_database=False) == []


def test_changed_secret_does_not_discard_subscriptions_and_is_reported(monkeypatch):
    _enable_push(monkeypatch)
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "A" * 32)
    db = SessionLocal()
    try:
        serialized, error = push.register_subscription(
            db, {"subscription": _browser_subscription()}, "owner-key@example.com", user_agent="pytest",
        )
        assert error is None and serialized is not None
        sub_id = serialized["subscription_id"]
        alert = push.record_event(db, "incoming_message", owner="owner-key@example.com", dedupe_key="key-change-1")
        db.commit()
        assert alert.push_status == "pending"
        # Change the key to a different valid secret.
        monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "B" * 32)
        assert "existing_subscription_key_mismatch" in push.validate_startup_configuration(require_database=True)
        calls = []

        def fake_sender(*args):
            calls.append(args)
            return 201

        summary = push.dispatch_pending_alerts(db, sender=fake_sender)
        assert summary["failed"] == 1 and summary["subscription_key_errors"] == 1
        assert calls == []
        db.refresh(alert)
        assert alert.push_status == "failed" and alert.push_reason == "subscription_key_error"
        row = db.query(PushSubscription).filter_by(subscription_id=sub_id).one()
        # Never silently replace or discard a subscription needed for decryption.
        assert row.disabled_at is None
        assert row.endpoint_encrypted and row.p256dh_encrypted and row.auth_encrypted
    finally:
        db.close()


def test_vapid_pair_and_subject_validation_do_not_disclose_keys(monkeypatch):
    _enable_push(monkeypatch)
    _private_a, public_a = push.generate_vapid_keys()
    private_b, _public_b = push.generate_vapid_keys()
    monkeypatch.setattr(settings, "PUSH_VAPID_PRIVATE_KEY", private_b)
    monkeypatch.setattr(settings, "PUSH_VAPID_PUBLIC_KEY", public_a)
    result = push.validate_vapid_configuration()
    assert result["pair_match"] is False
    assert "vapid_pair_mismatch" in result["errors"]
    assert push.push_configured() is False
    blob = json.dumps(result)
    assert "BEGIN PRIVATE KEY" not in blob
    assert private_b.splitlines()[1][:20] not in blob
    assert public_a not in blob

    monkeypatch.setattr(settings, "PUSH_VAPID_PRIVATE_KEY", private_b)
    monkeypatch.setattr(settings, "PUSH_VAPID_PUBLIC_KEY", _b64(
        serialization.load_pem_private_key(private_b.encode(), password=None).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
        )
    ))
    monkeypatch.setattr(settings, "PUSH_VAPID_SUBJECT", "mailto:admin@packieai.local")
    result = push.validate_vapid_configuration()
    assert result["pair_match"] is True
    assert result["subject_valid"] is False
    assert "vapid_subject_invalid" in result["errors"]
    monkeypatch.setattr(settings, "PUSH_VAPID_SUBJECT", "mailto:operator@example.com")
    assert push.validate_vapid_configuration()["errors"] == []
    # VAPID Authorization always carries the public key derived from the private key.
    assert push.vapid_public_key() == settings.PUSH_VAPID_PUBLIC_KEY


# --- Phase 4: push claim and bounded delivery -----------------------------------------------


def test_concurrent_alert_claims_send_once_and_expired_claim_is_not_resent(monkeypatch):
    _enable_push(monkeypatch)
    db = SessionLocal()
    try:
        serialized, error = push.register_subscription(
            db, {"subscription": _browser_subscription()}, push.DEFAULT_OWNER,
        )
        assert error is None
        alert = push.record_event(db, "verification_message", dedupe_key="claim-concurrent-1")
        db.commit()
        alert_id = alert.id
    finally:
        db.close()

    barrier = threading.Barrier(2)
    calls = []
    lock = threading.Lock()

    def fake_sender(endpoint, p256dh, auth, payload):
        with lock:
            calls.append(payload.get("tag"))
        time.sleep(0.15)
        return 201

    def worker():
        session = SessionLocal()
        try:
            barrier.wait(timeout=5)
            push.dispatch_pending_alerts(session, sender=fake_sender)
        finally:
            session.close()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert len(calls) == 1
    db = SessionLocal()
    try:
        row = db.query(OperatorAlert).filter_by(id=alert_id).one()
        assert row.push_status == "sent" and row.push_success_count == 1
        assert row.push_claim_token is None and row.push_claim_until is None
        # An expired claim left by a crashed worker is marked unknown, never resent.
        interrupted = push.record_event(db, "needs_human_review", dedupe_key="claim-expired-1")
        interrupted.push_status = "dispatching"
        interrupted.push_claim_token = "dead-worker"
        interrupted.push_claim_until = outbox._utcnow() - timedelta(minutes=1)
        db.commit()
        summary = push.dispatch_pending_alerts(db, sender=fake_sender)
        assert summary["interrupted_claims"] == 1
        db.refresh(interrupted)
        assert interrupted.push_status == "failed"
        assert interrupted.push_reason == "dispatch_interrupted_unknown"
        assert len(calls) == 1
    finally:
        db.close()


def test_dispatch_reports_service_acceptance_not_confirmed_display_and_preserves_history(monkeypatch):
    _enable_push(monkeypatch)
    db = SessionLocal()
    try:
        serialized, _ = push.register_subscription(db, {"subscription": _browser_subscription()}, push.DEFAULT_OWNER)
        assert serialized is not None
        push.update_settings(db, {"master_enabled": False})
        silenced = push.record_event(db, "incoming_message", dedupe_key="ack-history-1")
        db.commit()
        assert silenced.push_status == "suppressed" and silenced.push_reason == "master_off"
        listed = push.list_alerts(db)
        assert any(a["alert_id"] == silenced.alert_id for a in listed["items"])
        serialized_alert = push.serialize_alert(silenced)
        assert serialized_alert["delivery_confirmed"] is False
        assert serialized_alert["push_service_accepted"] is False
        assert "does not confirm" in serialized_alert["delivery_note"].lower()
    finally:
        db.close()


# --- Phase 5: service worker and offline sign-out ------------------------------------------


def test_service_worker_deletes_only_packieai_caches_and_waits_for_update():
    assert "const CACHE_PREFIX = 'packieai-';" in SW
    assert "key.startsWith(CACHE_PREFIX)" in SW
    assert "key !== CACHE" in SW
    assert "caches.delete(key)" in SW
    install_block = SW[SW.index("addEventListener('install'"):SW.index("addEventListener('activate'")]
    assert "self.skipWaiting" not in install_block
    assert "SKIP_WAITING" in SW
    assert "clients.claim()" in SW
    assert "updatefound" in HTML and "showUpdateBanner" in HTML
    assert "controllerchange" in HTML and "reloadOnControllerChange" in HTML
    assert "applyAppUpdate" in HTML
    # Cached shell files contain no secrets or user-specific data.
    manifest_text = (STATIC / "manifest.webmanifest").read_text(encoding="utf-8")
    for text_value in (HTML, SW, manifest_text):
        assert "BEGIN PRIVATE KEY" not in text_value
        assert "PUSH_VAPID_PRIVATE_KEY=" not in text_value
        assert "test-api-key" not in text_value
    assert "cache.put(url.pathname, copy)" in SW
    assert "cache.put(event.request" not in SW


def test_offline_or_expired_signout_queues_server_removal_retry_and_keeps_truthful_errors():
    assert "retryPendingUnsubscribe" in HTML
    assert "packieai_pending_unsubscribe" in HTML
    assert "serverRemovalPending" in HTML
    assert "server-side removal is best effort" in HTML.lower() or "server-side removal is best effort" in HTML
    assert "await api('/api/notifications/subscriptions/' + encodeURIComponent(subId), { method: 'DELETE' })" in HTML
    assert "You are offline. Nothing was sent." in HTML
    assert "Your session expired or is not authorized" in HTML
    assert "no offline action was replayed" in HTML
    assert "pendingSendQueue" not in HTML


# --- Phase 6: schema compatibility ----------------------------------------------------------


def _temp_engine(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'rc3_synthetic.db'}",
        connect_args={"check_same_thread": False},
    )
    return engine


def test_synthetic_rc3_database_upgrade_preserves_rows_and_adds_only_missing_tables(tmp_path):
    engine = _temp_engine(tmp_path)
    rc3_tables = [Base.metadata.tables[name] for name in schema.RC3_TABLES]
    Base.metadata.create_all(bind=engine, tables=rc3_tables)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO security_events (created_at, kind, severity, detail) VALUES "
            "('2026-01-01 00:00:00', 'synthetic_rc3_event', 'info', 'preserve me')"
        ))
        before_tables = set(inspect(conn).get_table_names())
    assert "alembic_version" not in before_tables
    assert len(before_tables) == 43

    # create_all creates the missing RC4 tables and leaves the RC3 rows intact.
    Base.metadata.create_all(bind=engine)
    report = schema.ensure_schema_compatibility(engine)
    assert isinstance(report["upgraded"], list)
    with engine.begin() as conn:
        after_tables = set(inspect(conn).get_table_names())
        row = conn.execute(text(
            "SELECT detail FROM security_events WHERE kind = 'synthetic_rc3_event'"
        )).fetchone()
    assert row is not None and row[0] == "preserve me"
    assert "alembic_version" not in after_tables
    for name in schema.RC4_ADDED_TABLES + schema.HARDENING_ADDED_TABLES + schema.VERIFICATION_ADDED_TABLES:
        assert name in after_tables
    assert len(after_tables) == 43 + len(schema.RC4_ADDED_TABLES) + len(schema.HARDENING_ADDED_TABLES) + len(schema.VERIFICATION_ADDED_TABLES)
    current = schema.schema_report(engine)
    assert current["missing_rc3_tables"] == []
    assert current["missing_rc4_tables"] == []
    assert current["missing_verification_tables"] == []


def test_create_all_cannot_repair_existing_table_columns_but_legacy_push_rows_are_upgraded(tmp_path):
    engine = _temp_engine(tmp_path)
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE notification_settings ("
            "id INTEGER PRIMARY KEY, master_enabled BOOLEAN NOT NULL DEFAULT 1, "
            "event_preferences JSON, silenced_until DATETIME, "
            "silenced_indefinitely BOOLEAN NOT NULL DEFAULT 0, silence_started_at DATETIME, "
            "silence_reason VARCHAR(120), quiet_hours_enabled BOOLEAN NOT NULL DEFAULT 0, "
            "quiet_start VARCHAR(5) NOT NULL DEFAULT '22:00', quiet_end VARCHAR(5) NOT NULL DEFAULT '07:00', "
            "timezone VARCHAR(80) NOT NULL DEFAULT 'UTC', updated_at DATETIME, updated_by VARCHAR(120))"
        ))
        conn.execute(text(
            "INSERT INTO notification_settings (id, master_enabled, event_preferences, quiet_hours_enabled, "
            "quiet_start, quiet_end, timezone, updated_by) VALUES (1, 0, '{\"incoming_message\": false}', 0, "
            "'22:00', '07:00', 'UTC', 'legacy-operator')"
        ))
        conn.execute(text(
            "CREATE TABLE operator_alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id VARCHAR(80) NOT NULL UNIQUE, "
            "event_type VARCHAR(40) NOT NULL, title VARCHAR(160) NOT NULL, body VARCHAR(300) NOT NULL, "
            "url VARCHAR(200) NOT NULL DEFAULT '/dashboard/', conversation_id INTEGER, project_id VARCHAR(120) NOT NULL DEFAULT '', "
            "dedupe_key VARCHAR(200) UNIQUE, push_status VARCHAR(40) NOT NULL DEFAULT 'pending', push_reason VARCHAR(120), "
            "push_attempted_at DATETIME, push_success_count INTEGER NOT NULL DEFAULT 0, "
            "push_failure_count INTEGER NOT NULL DEFAULT 0, created_at DATETIME, read_at DATETIME, metadata_json JSON)"
        ))
        conn.execute(text(
            "INSERT INTO operator_alerts (alert_id, event_type, title, body, url, push_status) "
            "VALUES ('al_legacy', 'incoming_message', 'Legacy alert', 'Preserved', '/dashboard/', 'sent')"
        ))
    # create_all alone does not add columns to existing tables.
    Base.metadata.create_all(bind=engine)
    inspector = inspect(engine)
    cols = {c["name"] for c in inspector.get_columns("notification_settings")}
    assert "owner" not in cols
    assert "owner" not in {c["name"] for c in inspector.get_columns("operator_alerts")}

    report = schema.ensure_schema_compatibility(engine)
    assert "notification_settings.owner" in report["upgraded"]
    assert "operator_alerts.owner" in report["upgraded"]
    report_again = schema.ensure_schema_compatibility(engine)
    assert report_again["upgraded"] == []

    inspector = inspect(engine)
    assert "owner" in {c["name"] for c in inspector.get_columns("notification_settings")}
    alert_cols = {c["name"] for c in inspector.get_columns("operator_alerts")}
    assert {"owner", "push_claim_token", "push_claim_until"} <= alert_cols
    with engine.begin() as conn:
        settings_owner, master = conn.execute(text(
            "SELECT owner, master_enabled FROM notification_settings WHERE id = 1"
        )).fetchone()
        alert_owner, alert_title = conn.execute(text(
            "SELECT owner, title FROM operator_alerts WHERE alert_id = 'al_legacy'"
        )).fetchone()
    assert settings_owner == "api-key-operator" and master == 0
    assert alert_owner == "api-key-operator" and alert_title == "Legacy alert"
