"""RC4 Phase 2: persistent transactional outbox regression tests (synthetic).

Covers states, approvals, manual cancellation, bounded safe retries, uncertain outcomes,
delivery status events, duplicate prevention, lease claims and restart recovery.
"""

import asyncio
import uuid
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import Conversation, ConversationMessage, OutboxMessage, WebhookEvent
from src.main import app
from src.messaging import outbox
from src.messaging.photon import API_VERSION, PhotonError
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


def _enqueue(db, key=None, **kwargs):
    key = key or f"test-{uuid.uuid4().hex}"
    kwargs.setdefault("payload", {"space_id": "pho_spc_outbox", "sender_id": "pho_usr_agent", "text": "Hello outbox"})
    row, created = outbox.enqueue_message(
        db, project_id="pho_prj_outbox", channel="imessage", idempotency_key=key, **kwargs,
    )
    db.commit()
    return row, created


def test_webhook_reply_creates_durable_outbox_and_delivery_event_updates_it(client, monkeypatch):
    monkeypatch.setattr(settings, "OUTBOX_ENABLED", True)
    monkeypatch.setattr(settings, "OUTBOX_REQUIRE_APPROVAL", False)
    fake = _make_fake_photon()
    fake.send_text = AsyncMock(return_value={"id": "pho_msg_out_1", "status": "accepted"})
    event = _event(
        event_id="pho_evt_rc4_outbox_1", message_id="pho_msg_in_rc4_outbox_1",
        content={"type": "text", "format": "plain", "text": "Hello, are you there?"},
    )
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="Oh hello dear, yes.")):
        response = _post_webhook(client, event)
        assert response.status_code == 200
    assert fake.send_text.await_count == 1
    assert fake.send_text.await_args.kwargs["idempotency_key"] == "reply-pho_msg_in_rc4_outbox_1"

    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).one()
        assert row.state == outbox.SUBMITTED
        assert row.sent if hasattr(row, "sent") else True
        assert row.provider_message_id == "pho_msg_out_1"
        assert row.attempt_count == 1 and row.max_attempts == settings.OUTBOX_MAX_ATTEMPTS
        assert row.submitted_at is not None
        assert row.explanation and "delivery" in row.explanation.lower()
        outbound = db.query(ConversationMessage).filter_by(direction="outbound").one()
        assert outbound.meta.get("outbox_id") == row.id
        assert outbound.meta.get("outbox_state") == outbox.SUBMITTED
        assert outbound.meta.get("response_key", "").startswith("response:")
        row_id = row.id
    finally:
        db.close()

    delivered = {
        "id": "pho_evt_rc4_outbox_delivered_1",
        "type": "message.delivered",
        "apiVersion": API_VERSION,
        "source": "imessage.photon",
        "timestamp": "2026-07-01T12:00:05.000Z",
        "data": {"projectId": "pho_prj_test", "object": {"id": "pho_msg_out_1", "status": "delivered"}},
    }
    with patch("src.messaging.agent.photon_client", fake):
        assert _post_webhook(client, delivered).status_code == 200
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=row_id).one()
        assert row.state == outbox.DELIVERED and row.delivered_at is not None
        assert any(t["to"] == outbox.DELIVERED for t in (row.metadata_json or {}).get("transitions", []))
    finally:
        db.close()


def test_pending_approval_approve_cancel_and_endpoint_auth(client):
    db = SessionLocal()
    try:
        row, created = _enqueue(db, key="approval-1", requires_approval=True)
        row_id = row.id
        assert created is True and row.state == outbox.PENDING_APPROVAL
    finally:
        db.close()

    fake = SimpleNamespace(configured=True, send_text=AsyncMock(return_value={"id": "should_not_send"}))
    assert asyncio.run(outbox.dispatch_due_outbox(client=fake)) == []
    assert fake.send_text.await_count == 0

    assert client.get("/api/outbox").status_code == 403
    assert client.post(f"/api/outbox/{row_id}/cancel", json={}).status_code == 403
    listing = client.get("/api/outbox", headers=HEADERS)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1 and body["items"][0]["state"] == outbox.PENDING_APPROVAL
    assert body["items"][0]["explanation"]

    approved = client.post(f"/api/outbox/{row_id}/approve", json={}, headers=HEADERS)
    assert approved.status_code == 200 and approved.json()["state"] == outbox.QUEUED
    cancelled = client.post(f"/api/outbox/{row_id}/cancel", json={"reason": "operator test"}, headers=HEADERS)
    assert cancelled.status_code == 200
    assert cancelled.json()["state"] == outbox.CANCELLED
    assert cancelled.json()["cancelled_at"]
    assert asyncio.run(outbox.dispatch_due_outbox(client=fake)) == []
    assert fake.send_text.await_count == 0

    # A submitted/delivered message cannot be cancelled safely.
    db = SessionLocal()
    try:
        sent, _ = _enqueue(db, key="approval-2")
        sent.state = outbox.SUBMITTED
        sent.provider_message_id = "pho_msg_already_sent"
        sent.submitted_at = outbox._utcnow()
        db.commit()
        sent_id = sent.id
    finally:
        db.close()
    blocked = client.post(f"/api/outbox/{sent_id}/cancel", json={}, headers=HEADERS)
    assert blocked.status_code == 409
    assert "cannot be cancelled safely" in blocked.json()["detail"].lower()
    assert client.post(f"/api/outbox/{sent_id}/approve", json={}, headers=HEADERS).status_code == 409
    assert client.post(f"/api/outbox/{sent_id}/retry", json={}, headers=HEADERS).status_code == 409


def test_safe_rate_limit_retries_with_backoff_then_fails_bounded(monkeypatch):
    monkeypatch.setattr(settings, "OUTBOX_BASE_BACKOFF_SECONDS", 10.0)
    monkeypatch.setattr(settings, "OUTBOX_MAX_BACKOFF_SECONDS", 60.0)
    db = SessionLocal()
    try:
        row, _ = _enqueue(db, key="retry-1", max_attempts=2)
        row_id = row.id
    finally:
        db.close()

    calls = []

    async def rate_limited(**kwargs):
        calls.append(kwargs["idempotency_key"])
        raise PhotonError("rate limited", status_code=429, body={"code": "RATE_LIMITED", "title": "Rate Limited"})

    fake = SimpleNamespace(configured=True, send_text=rate_limited)
    first = asyncio.run(outbox.dispatch_message(row_id, client=fake))
    assert first["state"] == outbox.QUEUED
    assert first["attempt_count"] == 1
    assert first["next_attempt_at"] is not None
    assert "Retry 1 of 2" in first["explanation"]
    # Not due yet: no immediate retry.
    assert asyncio.run(outbox.dispatch_due_outbox(client=fake)) == []
    assert len(calls) == 1

    db = SessionLocal()
    try:
        pending = db.query(OutboxMessage).filter_by(id=row_id).one()
        pending.next_attempt_at = outbox._utcnow() - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()
    second = asyncio.run(outbox.dispatch_message(row_id, client=fake))
    assert second["state"] == outbox.FAILED
    assert second["attempt_count"] == 2
    assert second["last_error_code"] == "RATE_LIMITED"
    assert "retry limit" in second["explanation"].lower()
    # Same idempotency key on every attempt; no blind new key.
    assert calls == ["retry-1", "retry-1"]
    assert asyncio.run(outbox.dispatch_due_outbox(client=fake)) == []
    assert len(calls) == 2


def test_uncertain_transport_outcome_is_unknown_and_never_auto_retried(client):
    db = SessionLocal()
    try:
        row, _ = _enqueue(db, key="unknown-1")
        row_id = row.id
    finally:
        db.close()
    failing = SimpleNamespace(configured=True, send_text=AsyncMock(side_effect=PhotonError("connection reset")))
    result = asyncio.run(outbox.dispatch_message(row_id, client=failing))
    assert result["state"] == outbox.UNKNOWN
    assert result["sent"] is False
    assert "not retried automatically" in result["explanation"].lower()
    assert asyncio.run(outbox.dispatch_due_outbox(client=failing)) == []
    assert failing.send_text.await_count == 1

    # Photon 504 OPERATION_OUTCOME_UNKNOWN is also uncertain, never auto-retried.
    db = SessionLocal()
    try:
        row2, _ = _enqueue(db, key="unknown-504")
        row2_id = row2.id
    finally:
        db.close()
    gateway = SimpleNamespace(configured=True, send_text=AsyncMock(side_effect=PhotonError(
        "gateway timeout", status_code=504, body={"code": "OPERATION_OUTCOME_UNKNOWN"},
    )))
    res2 = asyncio.run(outbox.dispatch_message(row2_id, client=gateway))
    assert res2["state"] == outbox.UNKNOWN and res2["last_error_code"] == "OPERATION_OUTCOME_UNKNOWN"

    # Explicit operator retry is allowed and reuses the same idempotency key.
    retry = client.post(f"/api/outbox/{row_id}/retry", json={"reason": "provider checked"}, headers=HEADERS)
    assert retry.status_code == 200 and retry.json()["state"] == outbox.QUEUED
    working = SimpleNamespace(configured=True, send_text=AsyncMock(return_value={"id": "pho_msg_retry_ok"}))
    results = asyncio.run(outbox.dispatch_due_outbox(client=working))
    assert [r["id"] for r in results] == [row_id]
    assert results[0]["state"] == outbox.SUBMITTED
    assert working.send_text.await_args.kwargs["idempotency_key"] == "unknown-1"

    # Operator can cancel unknown rows instead.
    cancelled = client.post(f"/api/outbox/{row2_id}/cancel", json={"reason": "checked, do not resend"}, headers=HEADERS)
    assert cancelled.status_code == 200 and cancelled.json()["state"] == outbox.CANCELLED


def test_provider_rejection_marks_failed_with_explanation_and_no_retry():
    db = SessionLocal()
    try:
        row, _ = _enqueue(db, key="reject-1")
        row_id = row.id
    finally:
        db.close()
    fake = SimpleNamespace(configured=True, send_text=AsyncMock(side_effect=PhotonError(
        "unsupported", status_code=422,
        body={"code": "UNSUPPORTED_CONTENT", "title": "Unsupported Content", "detail": "Attachment not supported on WhatsApp Business"},
    )))
    result = asyncio.run(outbox.dispatch_message(row_id, client=fake))
    assert result["state"] == outbox.FAILED
    assert result["last_error_code"] == "UNSUPPORTED_CONTENT"
    assert "not sent" in result["explanation"].lower()
    assert "Attachment not supported" in result["explanation"]
    assert result["sent"] is False
    assert asyncio.run(outbox.dispatch_due_outbox(client=fake)) == []
    assert fake.send_text.await_count == 1


def test_provider_not_configured_marks_failed_without_sending():
    db = SessionLocal()
    try:
        row, _ = _enqueue(db, key="unconfigured-1")
        row_id = row.id
    finally:
        db.close()
    result = asyncio.run(outbox.dispatch_message(row_id, client=SimpleNamespace(configured=False)))
    assert result["state"] == outbox.FAILED
    assert result["last_error_code"] == "PROVIDER_NOT_CONFIGURED"
    assert "not configured" in result["explanation"].lower()


def test_duplicate_idempotency_key_returns_existing_and_claim_is_exclusive():
    db = SessionLocal()
    try:
        row1, created1 = _enqueue(db, key="dup-1")
        row2, created2 = _enqueue(db, key="dup-1")
        assert created1 is True and created2 is False
        assert row1.id == row2.id
        assert db.query(OutboxMessage).filter_by(idempotency_key="dup-1").count() == 1
        # Provider Idempotency-Key is scoped per Photon project, so another project may use the same key.
        other, created_other = outbox.enqueue_message(
            db, project_id="pho_prj_other", channel="imessage", idempotency_key="dup-1",
            payload={"space_id": "s", "sender_id": "a", "text": "other project"},
        )
        db.commit()
        assert created_other is True and other.id != row1.id
        assert db.query(OutboxMessage).filter_by(idempotency_key="dup-1").count() == 2
        first = outbox._claim(db, row1.id)
        assert first is not None and first.attempt_count == 1
        assert first.lease_until is not None
        second = outbox._claim(db, row1.id)
        assert second is None
    finally:
        db.close()


def test_restart_recovery_clears_expired_leases_and_preserves_live_leases(monkeypatch):
    monkeypatch.setattr(settings, "OUTBOX_STALE_SUBMITTED_SECONDS", 60)
    db = SessionLocal()
    try:
        expired, _ = _enqueue(db, key="recover-expired")
        expired.lease_until = outbox._utcnow() - timedelta(minutes=1)  # crashed worker, lease expired
        live, _ = _enqueue(db, key="recover-live")
        live.lease_until = outbox._utcnow() + timedelta(minutes=5)  # another live worker owns this
        stale, _ = _enqueue(db, key="recover-stale")
        stale.state = outbox.SUBMITTED
        stale.provider_message_id = "pho_msg_old_submitted"
        stale.submitted_at = outbox._utcnow() - timedelta(hours=2)
        stale.lease_until = None
        pending, _ = _enqueue(db, key="recover-pending", requires_approval=True)
        db.commit()
        expired_id, live_id, stale_id, pending_id = expired.id, live.id, stale.id, pending.id
    finally:
        db.close()

    # Even an old clear_leases=True call must never clear a live lease held elsewhere.
    summary = outbox.recover_outbox(clear_leases=True)
    assert summary["queued_leases_cleared"] >= 1
    assert summary["live_leases_preserved"] >= 1
    assert summary["stale_submitted_marked_unknown"] == 1

    fake = SimpleNamespace(configured=True, send_text=AsyncMock(return_value={"id": "pho_msg_recovered"}))
    results = asyncio.run(outbox.dispatch_due_outbox(client=fake))
    assert [r["id"] for r in results] == [expired_id]
    assert fake.send_text.await_count == 1
    assert fake.send_text.await_args.kwargs["idempotency_key"] == "recover-expired"

    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(id=expired_id).one().state == outbox.SUBMITTED
        live_row = db.query(OutboxMessage).filter_by(id=live_id).one()
        assert live_row.state == outbox.QUEUED and live_row.lease_until is not None
        stale_row = db.query(OutboxMessage).filter_by(id=stale_id).one()
        assert stale_row.state == outbox.UNKNOWN
        assert stale_row.last_error_code == "NO_DELIVERY_RECEIPT"
        assert db.query(OutboxMessage).filter_by(id=pending_id).one().state == outbox.PENDING_APPROVAL
    finally:
        db.close()
    # Unknown is not retried on the next worker pass; the live lease is still not touched.
    assert asyncio.run(outbox.dispatch_due_outbox(client=fake)) == []
    assert fake.send_text.await_count == 1


def test_delivery_events_are_monotonic_and_failure_is_explained():
    db = SessionLocal()
    try:
        row, _ = _enqueue(db, key="status-1")
        row.state = outbox.SUBMITTED
        row.provider_message_id = "pho_msg_status_1"
        row.submitted_at = outbox._utcnow()
        row2, _ = _enqueue(db, key="status-2")
        row2.state = outbox.SUBMITTED
        row2.provider_message_id = "pho_msg_status_2"
        row2.submitted_at = outbox._utcnow()
        db.commit()
        id1, id2 = row.id, row2.id

        delivered = {"type": "message.delivered", "data": {"object": {"id": "pho_msg_status_1"}}}
        assert outbox.apply_status_event(db, delivered)["state"] == outbox.DELIVERED
        accepted = {"type": "message.accepted", "data": {"object": {"id": "pho_msg_status_1"}}}
        assert outbox.apply_status_event(db, accepted)["state"] == outbox.DELIVERED
        failed_after = {"type": "message.failed", "data": {"object": {"id": "pho_msg_status_1"}}}
        assert outbox.apply_status_event(db, failed_after)["state"] == outbox.DELIVERED

        failure_event = {
            "type": "message.failed",
            "data": {"object": {"id": "pho_msg_status_2", "failure": {"code": "DELIVERY_FAILED", "detail": "Recipient not on WhatsApp"}}},
        }
        result = outbox.apply_status_event(db, failure_event)
        assert result["state"] == outbox.FAILED
        assert result["last_error_code"] == "DELIVERY_FAILED"
        assert "Recipient not on WhatsApp" in result["explanation"]
        assert outbox.apply_status_event(db, delivered | {"data": {"object": {"id": "pho_msg_status_2"}}})["state"] == outbox.FAILED
        assert outbox.apply_status_event(db, {"type": "message.delivered", "data": {"object": {"id": "pho_msg_missing"}}}) is None

        db.refresh(outbox_row := db.query(OutboxMessage).filter_by(id=id1).one())
        assert outbox_row.state == outbox.DELIVERED
        db.refresh(db.query(OutboxMessage).filter_by(id=id2).one())
    finally:
        db.close()


def test_attachment_outbox_uses_send_attachment_with_stable_key():
    db = SessionLocal()
    try:
        row, _ = _enqueue(
            db, key="att-1", content_type="attachment",
            payload={"space_id": "pho_spc_att", "sender_id": "pho_usr_agent", "attachment_id": "pho_att_1"},
        )
        row_id = row.id
    finally:
        db.close()
    fake = SimpleNamespace(configured=True, send_attachment=AsyncMock(return_value={"id": "pho_msg_att_out"}))
    result = asyncio.run(outbox.dispatch_message(row_id, client=fake))
    assert result["state"] == outbox.SUBMITTED
    assert result["provider_message_id"] == "pho_msg_att_out"
    assert fake.send_attachment.await_args.kwargs["attachment_id"] == "pho_att_1"
    assert fake.send_attachment.await_args.kwargs["idempotency_key"] == "att-1"
