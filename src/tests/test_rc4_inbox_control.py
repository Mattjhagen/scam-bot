"""RC4 human intervention in PackieAI Inbox: AI/Manual mode, manual composer, handoff, security.

All contacts, messages and providers are synthetic or mocked. No live Photon calls are made.
"""

import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    Contact,
    Conversation,
    ConversationMessage,
    OutboxMessage,
    SecurityEvent,
)
from src.main import app
from src.memory import retrieval
from src.messaging import inbox_control, outbox
from src.messaging.photon import PhotonError
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _post_webhook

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
    return "pho_prj_inbox_" + uuid.uuid4().hex[:8]


def _fake(send_return=None, send_side_effect=None):
    return SimpleNamespace(
        configured=True,
        send_text=AsyncMock(return_value=send_return if send_return is not None else {"id": "pho_msg_manual_1"}, side_effect=send_side_effect),
    )


def _inbound_event(handle, text, *, project, space=None, platform="imessage", uid=None):
    uid = uid or uuid.uuid4().hex[:10]
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=f"pho_msg_{uid}", platform=platform,
        handle=handle, space_id=space or f"pho_spc_{handle}", agent_id=f"pho_usr_agent_{uid[:6]}",
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    event["data"]["object"]["createdAt"] = datetime.now(timezone.utc).isoformat()
    return event


def _delivery_event(provider_id, event_type, *, project, platform="imessage", failure=None):
    uid = uuid.uuid4().hex[:8]
    obj = {"id": provider_id, "projectId": project, "platform": platform, "status": event_type.split(".")[-1]}
    if failure:
        obj["failure"] = failure
    return {
        "id": f"pho_evt_{event_type.replace('.', '_')}_{uid}",
        "type": event_type,
        "apiVersion": "2026-07-01",
        "source": f"{platform}.photon",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": {"projectId": project, "object": obj},
    }


def _seed_conversation(client, handle=None, project=None, text="Hello there, dear.", platform="imessage", space=None):
    """Create a conversation by delivering one signed inbound webhook (with a mocked Photon client)."""
    handle = handle or _handle()
    project = project or _project()
    space = space or f"pho_spc_{handle}_{uuid.uuid4().hex[:4]}"
    fake = _fake({"id": f"pho_msg_ai_{uuid.uuid4().hex[:6]}"})
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="Oh dear, tell me more.")):
        resp = _post_webhook(client, _inbound_event(handle, text, project=project, space=space, platform=platform))
        assert resp.status_code == 200, resp.text
    db = SessionLocal()
    try:
        conv = next(
            c for c in db.query(Conversation).filter_by(space_id=space).order_by(Conversation.id.asc()).all()
            if str((c.metadata_json or {}).get("project_id") or "") == project
        )
        return conv.id, handle, project, space
    finally:
        db.close()


def _db_conversation(cid):
    db = SessionLocal()
    try:
        return db.query(Conversation).filter_by(id=cid).one()
    finally:
        db.close()


def _make_conversation(channel="whatsapp_business", status="active", project=None):
    project = project or _project()
    handle = _handle()
    db = SessionLocal()
    try:
        conv = Conversation(
            channel=channel, space_id=f"pho_spc_{uuid.uuid4().hex[:8]}", agent_id="pho_usr_agent_wa",
            peer_handle=handle, mode="honeypot", status=status,
            metadata_json={"platform": channel, "project_id": project},
            first_message_at=datetime.now(timezone.utc), last_message_at=datetime.now(timezone.utc),
        )
        db.add(conv)
        db.commit()
        db.refresh(conv)
        return conv.id, handle, project
    finally:
        db.close()


def _mode(client, cid, mode, **extra):
    return client.post(f"/api/inbox/conversations/{cid}/mode", headers=HEADERS, json={"mode": mode, **extra})


def _send(client, cid, text, *, fake=None, **extra):
    payload = {"text": text, **extra}
    if fake is None:
        return client.post(f"/api/inbox/conversations/{cid}/messages", headers=HEADERS, json=payload)
    with patch("src.messaging.agent.photon_client", fake):
        return client.post(f"/api/inbox/conversations/{cid}/messages", headers=HEADERS, json=payload)


# --- Mode persistence and isolation ---------------------------------------------------------


def test_manual_mode_persists_across_restart_and_survives_reopen(monkeypatch):
    with TestClient(app) as client:
        cid, handle, project, space = _seed_conversation(client)
        assert _db_conversation(cid).metadata_json.get("reply_mode") in (None, "ai")
        resp = _mode(client, cid, "manual")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["reply_mode"] == "manual" and body["changed"] is True
        assert body["auto_reply_triggered"] is False
        # The seeded automated reply was already submitted, so the handoff reports it may still arrive.
        assert body["handoff"]["notes"]
        assert any("may still be delivered" in note for note in body["handoff"]["notes"])
        assert body["may_still_be_delivered"] is True
        # Audit event for the mode change.
        db = SessionLocal()
        try:
            events = db.query(SecurityEvent).filter_by(kind="conversation_mode_changed").all()
            assert len(events) == 1
            assert f"conversation={cid}" in (events[0].detail or "")
            assert "from=ai to=manual" in (events[0].detail or "")
        finally:
            db.close()

    # Restart: a fresh app lifespan must load the persisted mode.
    with TestClient(app) as client2:
        detail = client2.get(f"/api/conversations/{cid}", headers=HEADERS).json()
        assert detail["reply_mode"] == "manual"
        assert detail["inbox_control"]["reply_mode"] == "manual"
        # Inbound is still recorded, but no automated reply is generated or sent.
        fake = _fake({"id": "should_not_send"})
        gen = AsyncMock(return_value="should not be generated")
        with patch("src.messaging.agent.photon_client", fake), \
             patch("src.messaging.agent.generate_reply_with_prompt", gen):
            r = _post_webhook(client2, _inbound_event(handle, "Are you there?", project=project, space=space))
            assert r.status_code == 200
        assert fake.send_text.await_count == 0
        gen.assert_not_called()
        db = SessionLocal()
        try:
            texts = [m.text for m in db.query(ConversationMessage).filter_by(conversation_id=cid, direction="inbound").all()]
            assert "Are you there?" in texts
            assert db.query(OutboxMessage).filter_by(conversation_id=cid, idempotency_key="reply-pho_msg_in_1").count() == 0
        finally:
            db.close()
        # Mode still manual after processing inbound.
        assert _db_conversation(cid).metadata_json.get("reply_mode") == "manual"


def test_mode_switch_only_affects_one_conversation_and_never_auto_replies(client):
    cid_a, handle_a, project, space_a = _seed_conversation(client, text="Hello from A")
    cid_b, handle_b, project_b, space_b = _seed_conversation(client, text="Hello from B")
    resp = _mode(client, cid_a, "manual")
    assert resp.status_code == 200
    assert _db_conversation(cid_a).metadata_json.get("reply_mode") == "manual"
    assert _db_conversation(cid_b).metadata_json.get("reply_mode") in (None, "ai")

    # Conversation B still uses the automated workflow.
    fake_b = _fake({"id": "pho_b_reply_1"})
    gen = AsyncMock(return_value="Glad to hear from you, dear.")
    with patch("src.messaging.agent.photon_client", fake_b), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen):
        r = _post_webhook(client, _inbound_event(handle_b, "How are you today?", project=project_b, space=space_b))
        assert r.status_code == 200
    assert fake_b.send_text.await_count == 1
    gen.assert_awaited()

    # Conversation A still records inbound without replying.
    fake_a = _fake({"id": "pho_a_should_not_send"})
    gen_a = AsyncMock(return_value="should not be generated")
    with patch("src.messaging.agent.photon_client", fake_a), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen_a):
        r = _post_webhook(client, _inbound_event(handle_a, "Still there?", project=project, space=space_a))
        assert r.status_code == 200
    assert fake_a.send_text.await_count == 0
    gen_a.assert_not_called()


def test_switching_back_to_ai_does_not_send_until_next_inbound(client):
    cid, handle, project, space = _seed_conversation(client)
    assert _mode(client, cid, "manual").status_code == 200
    fake = _fake({"id": "pho_after_mode_change"})
    gen = AsyncMock(return_value="Back in AI mode.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen):
        r = _mode(client, cid, "ai")
        assert r.status_code == 200
        body = r.json()
        assert body["reply_mode"] == "ai" and body["changed"] is True
        assert body["auto_reply_triggered"] is False
        assert "next inbound message will receive an AI reply" in body["handoff"]["notes"][0]
        assert fake.send_text.await_count == 0
        gen.assert_not_called()
        # Next inbound triggers the normal automated reply.
        r = _post_webhook(client, _inbound_event(handle, "Are you back?", project=project, space=space))
        assert r.status_code == 200
    assert fake.send_text.await_count == 1
    gen.assert_awaited_once()


# --- Safe handoff, cancellation and races ---------------------------------------------------


def _queued_ai_row(cid, project, channel="imessage", key=None, requires_approval=False):
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=cid).one()
        row, _ = outbox.enqueue_message(
            db, project_id=project, channel=channel, conversation_id=cid,
            idempotency_key=key or f"reply-ai-{uuid.uuid4().hex[:8]}",
            payload={"space_id": conv.space_id, "sender_id": conv.agent_id or "", "text": "AI queued reply"},
            requires_approval=requires_approval,
            metadata={"automated": True, "source": "ai_auto", "reply_type": "model"},
        )
        db.commit()
        db.refresh(row)
        return row.id
    finally:
        db.close()


def test_switch_to_manual_cancels_unsent_ai_replies_and_reports_submitted(client):
    cid, handle, project, space = _seed_conversation(client)
    queued_id = _queued_ai_row(cid, project)
    pending_id = _queued_ai_row(cid, project, requires_approval=True)
    # An already-submitted automated reply cannot be recalled.
    db = SessionLocal()
    try:
        submitted = OutboxMessage(
            project_id=project, provider="photon", channel="imessage", conversation_id=cid,
            idempotency_key=f"reply-submitted-{uuid.uuid4().hex[:6]}", content_type="text",
            payload_json={"space_id": space, "text": "Already sent"}, state=outbox.SUBMITTED,
            attempt_count=1, max_attempts=5, submitted_at=outbox._utcnow(),
            metadata_json={"automated": True, "source": "ai_auto", "transitions": []},
        )
        db.add(submitted)
        db.commit()
        submitted_id = submitted.id
    finally:
        db.close()

    resp = _mode(client, cid, "manual")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    handoff = body["handoff"]
    assert sorted(handoff["cancelled_outbox_ids"]) == sorted([queued_id, pending_id])
    # Includes the earlier submitted seed reply: it was already accepted by the provider.
    submitted_ids = {x["id"] for x in handoff["already_submitted"]}
    assert submitted_id in submitted_ids
    assert all(x["may_still_be_delivered"] is True for x in handoff["already_submitted"])
    assert body["may_still_be_delivered"] is True
    notes = " ".join(handoff["notes"])
    assert "cancelled before sending" in notes
    assert "may still be delivered" in notes
    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(id=queued_id).one().state == outbox.CANCELLED
        assert db.query(OutboxMessage).filter_by(id=pending_id).one().state == outbox.CANCELLED
        assert db.query(OutboxMessage).filter_by(id=submitted_id).one().state == outbox.SUBMITTED
    finally:
        db.close()

    # Dispatching due work after the switch sends nothing and never retries the submitted row.
    fake = _fake({"id": "should_not_send"})
    asyncio.run(outbox.dispatch_due_outbox(limit=50, client=fake))
    fake.send_text.assert_not_awaited()


def test_ai_reply_enqueued_after_manual_switch_is_cancelled_not_sent(client):
    cid, handle, project, space = _seed_conversation(client)
    assert _mode(client, cid, "manual").status_code == 200
    # Simulates an AI generation that finished after the mode switch became effective.
    row_id = _queued_ai_row(cid, project)
    fake = _fake({"id": "must_not_send"})
    result = asyncio.run(outbox.dispatch_message(row_id, client=fake))
    fake.send_text.assert_not_awaited()
    assert result["state"] == outbox.CANCELLED
    assert "Manual mode" in result["explanation"]
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=row_id).one()
        assert row.state == outbox.CANCELLED
        assert row.attempt_count == 0  # never claimed for a provider call
        assert (row.metadata_json.get("transitions") or [])[-1]["actor"] == "system"
    finally:
        db.close()
    # Manual messages still send in Manual mode.
    fake_manual = _fake({"id": "pho_manual_ok"})
    sent = _send(client, cid, "Operator here.", fake=fake_manual)
    assert sent.status_code == 200, sent.text
    assert fake_manual.send_text.await_count == 1


def test_concurrent_dispatch_and_manual_switch_are_ordered_by_control_lock(client, monkeypatch):
    cid, handle, project, space = _seed_conversation(client)
    monkeypatch.setattr(settings, "OUTBOX_BASE_BACKOFF_SECONDS", 0.01)
    row_id = _queued_ai_row(cid, project)

    async def scenario():
        started = asyncio.Event()
        release = asyncio.Event()

        async def slow_send(space_id, sender_id, text, idempotency_key=None):
            started.set()
            await release.wait()
            return {"id": "pho_race_submitted"}

        fake = SimpleNamespace(configured=True, send_text=AsyncMock(side_effect=slow_send))
        dispatch_task = asyncio.create_task(outbox.dispatch_message(row_id, client=fake))
        await asyncio.wait_for(started.wait(), 2)
        db = SessionLocal()
        try:
            conv = db.query(Conversation).filter_by(id=cid).one()
            switch_task = asyncio.create_task(
                inbox_control.switch_reply_mode(db, conv, "manual", actor="synthetic-op", project_id=project)
            )
            # The switch must wait for the in-flight dispatch to finish before it takes effect.
            await asyncio.sleep(0.05)
            assert not switch_task.done()
            release.set()
            dispatch_result, switch_result = await asyncio.gather(dispatch_task, switch_task)
        finally:
            db.close()
        return fake, dispatch_result, switch_result

    fake, dispatch_result, switch_result = asyncio.run(scenario())
    assert dispatch_result["state"] == outbox.SUBMITTED
    assert switch_result["reply_mode"] == "manual"
    assert row_id in [x["id"] for x in switch_result["handoff"]["already_submitted"]]
    assert switch_result["may_still_be_delivered"] is True
    assert any("may still be delivered" in note for note in switch_result["handoff"]["notes"])
    assert fake.send_text.await_count == 1

    # After the switch returned, no further automated dispatch can start.
    second_id = _queued_ai_row(cid, project)
    again = asyncio.run(outbox.dispatch_message(second_id, client=fake))
    assert again["state"] == outbox.CANCELLED
    assert fake.send_text.await_count == 1


def test_concurrent_mode_changes_are_serialized_and_audited(client):
    cid, handle, project, space = _seed_conversation(client)

    async def flip(mode, actor):
        db = SessionLocal()
        try:
            conv = db.query(Conversation).filter_by(id=cid).one()
            return await inbox_control.switch_reply_mode(db, conv, mode, actor=actor, project_id=project)
        finally:
            db.close()

    async def scenario():
        return await asyncio.gather(flip("manual", "op-1"), flip("ai", "op-2"))

    results = asyncio.run(scenario())
    # Each change observed the previous persisted mode, so no update was lost.
    assert {r["reply_mode"] for r in results} == {"manual", "ai"}
    assert sorted(r["changed"] for r in results) == [True, True]
    final_mode = _db_conversation(cid).metadata_json.get("reply_mode")
    assert final_mode in ("ai", "manual")
    db = SessionLocal()
    try:
        events = db.query(SecurityEvent).filter_by(kind="conversation_mode_changed").all()
        assert len(events) == 2
    finally:
        db.close()


# --- Manual composer and delivery outcomes --------------------------------------------------


def test_manual_send_records_history_and_never_marks_submitted_as_delivered(client):
    cid, handle, project, space = _seed_conversation(client)
    monkeypatch_secret = "sk_live_provider_secret_do_not_leak"
    settings.PHOTON_API_KEY = monkeypatch_secret

    fake = _fake({"id": "pho_manual_42"})
    resp = _send(client, cid, "  Hello, this is the operator.  ", fake=fake, actor="analyst-jane",
                 idempotency_key="first-send")
    assert resp.status_code == 200, resp.text
    assert monkeypatch_secret not in resp.text
    assert settings.PHOTON_WEBHOOK_SECRET not in resp.text
    body = resp.json()
    assert body["state"] == outbox.SUBMITTED
    assert body["state_label"] == "Submitted"
    assert body["delivered"] is False
    assert body["accepted_not_delivered"] is True
    assert body["may_still_be_delivered"] is True
    assert body["provider_message_id"] == "pho_manual_42"
    assert body["outbox"]["delivered_at"] is None
    assert body["duplicate_request"] is False
    # Provider call used the conversation's own space and sender binding.
    _, kwargs = fake.send_text.await_args
    assert kwargs["space_id"] == space
    assert kwargs["text"] == "Hello, this is the operator."
    assert kwargs["idempotency_key"] == body["outbox"]["idempotency_key"]

    # History preserves operator, timestamp, text, provider id and delivery outcome.
    detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    out = [m for m in detail["messages"] if m["direction"] == "outbound" and (m["meta"] or {}).get("source") == "operator_manual"]
    assert len(out) == 1
    msg = out[0]
    assert msg["text"] == "Hello, this is the operator."
    assert msg["operator"] == "analyst-jane"
    assert msg["provider_message_id"] == "pho_manual_42"
    assert msg["external_id"] == "pho_manual_42"
    assert msg["delivery_status"] == "submitted"
    assert msg["delivery_label"] == "Submitted - not delivered yet"
    assert msg["created_at"] and msg["meta"]["message_timestamp"]
    # Audit event without message body.
    db = SessionLocal()
    try:
        events = db.query(SecurityEvent).filter_by(kind="manual_message_sent").all()
        assert len(events) == 1
        assert "analyst-jane" == events[0].actor
        assert "outbox_id=" in (events[0].detail or "")
        assert "Hello, this is the operator." not in (events[0].detail or "")
    finally:
        db.close()

    # A delivery receipt upgrades the outbox row and the history record.
    r = _post_webhook(client, _delivery_event("pho_manual_42", "message.delivered", project=project))
    assert r.status_code == 200
    after = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    msg2 = [m for m in after["messages"] if m["id"] == msg["id"]][0]
    assert msg2["delivery_status"] == "delivered"
    assert msg2["delivery_label"] == "Delivered"
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=body["outbox"]["id"]).one()
        assert row.state == outbox.DELIVERED and row.delivered_at is not None
    finally:
        db.close()

    # Same client idempotency key returns the existing record and does not send again.
    again = _send(client, cid, "Hello, this is the operator.", fake=fake, actor="analyst-jane",
                  idempotency_key="first-send")
    assert again.status_code == 200
    assert again.json()["duplicate_request"] is True
    assert again.json()["state"] == outbox.DELIVERED
    assert fake.send_text.await_count == 1


def test_failed_and_unknown_manual_sends_are_not_automatically_resent(client):
    cid, handle, project, space = _seed_conversation(client)

    # Provider rejects the request: failed, not sent.
    rejected = _fake(send_side_effect=PhotonError(
        "Rejected", status_code=400, body={"code": "INVALID_REQUEST", "title": "Bad request", "detail": "recipient cannot be messaged"},
    ))
    r_fail = _send(client, cid, "This one is rejected.", fake=rejected)
    assert r_fail.status_code == 200, r_fail.text
    fail = r_fail.json()
    assert fail["state"] == outbox.FAILED
    assert fail["sent"] is False
    assert fail["delivered"] is False
    assert "recipient cannot be messaged" in fail["explanation"]

    # Transport error after submission: unknown outcome, may or may not be delivered.
    broken = _fake(send_side_effect=RuntimeError("connection reset after send"))
    r_unknown = _send(client, cid, "This one is uncertain.", fake=broken)
    assert r_unknown.status_code == 200, r_unknown.text
    unknown = r_unknown.json()
    assert unknown["state"] == outbox.UNKNOWN
    assert unknown["sent"] is False
    assert unknown["delivered"] is False
    assert unknown["may_still_be_delivered"] is True
    assert "not retried automatically" in unknown["explanation"].lower()

    detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    by_text = {m["text"]: m for m in detail["messages"] if m["direction"] == "outbound"}
    assert by_text["This one is rejected."]["delivery_status"] == outbox.FAILED
    assert by_text["This one is uncertain."]["delivery_status"] == outbox.UNKNOWN
    assert by_text["This one is uncertain."]["delivery_label"].startswith("Unknown outcome")

    # Automatic due dispatch and a restart must not resend failed or unknown rows.
    fake_due = _fake({"id": "never"})
    asyncio.run(outbox.dispatch_due_outbox(limit=50, client=fake_due))
    fake_due.send_text.assert_not_awaited()
    with TestClient(app) as restarted:
        with patch("src.messaging.agent.photon_client", fake_due):
            restarted.post("/api/outbox/dispatch", headers=HEADERS)
    fake_due.send_text.assert_not_awaited()
    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(id=fail["outbox"]["id"]).one().state == outbox.FAILED
        assert db.query(OutboxMessage).filter_by(id=unknown["outbox"]["id"]).one().state == outbox.UNKNOWN
    finally:
        db.close()


def test_manual_send_survives_restart_and_recovers_queued_outbox(client):
    cid, handle, project, space = _seed_conversation(client)
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=cid).one()
        row, created = outbox.enqueue_message(
            db, project_id=project, channel=conv.channel, conversation_id=cid,
            idempotency_key="manual-recovery-key", payload={"space_id": space, "sender_id": conv.agent_id or "", "text": "Queued before crash"},
            requires_approval=False,
            metadata={"automated": False, "source": "operator_manual", "reply_type": "operator_manual", "operator": "op-restart"},
        )
        assert created
        now = datetime.now(timezone.utc)
        message = ConversationMessage(
            conversation_id=cid, direction="outbound", sender_handle=None, text="Queued before crash",
            content_type="text", meta={"source": "operator_manual", "operator": "op-restart", "outbox_id": row.id,
                                       "outbox_state": "queued", "delivery_outcome": "queued", "timestamp": now.isoformat()},
            created_at=now,
        )
        db.add(message)
        db.flush()
        meta = dict(row.metadata_json or {})
        meta["outbound_message_id"] = message.id
        row.metadata_json = meta
        row_id, message_id = row.id, message.id
        db.commit()
    finally:
        db.close()

    fake = _fake({"id": "pho_recovered_1"})
    with TestClient(app) as restarted:
        with patch("src.messaging.agent.photon_client", fake):
            dispatch = restarted.post("/api/outbox/dispatch", headers=HEADERS)
        assert dispatch.status_code == 200, dispatch.text
        assert fake.send_text.await_count == 1
        detail = restarted.get(f"/api/conversations/{cid}", headers=HEADERS).json()
        msg = [m for m in detail["messages"] if m["id"] == message_id][0]
        assert msg["operator"] == "op-restart"
        assert msg["delivery_status"] == outbox.SUBMITTED
        assert msg["provider_message_id"] == "pho_recovered_1"
        db = SessionLocal()
        try:
            assert db.query(OutboxMessage).filter_by(id=row_id).one().state == outbox.SUBMITTED
        finally:
            db.close()
        # Dispatching again does not duplicate the send.
        with patch("src.messaging.agent.photon_client", fake):
            restarted.post("/api/outbox/dispatch", headers=HEADERS)
        assert fake.send_text.await_count == 1


# --- Channel restrictions, windows and content limits ---------------------------------------


def test_whatsapp_business_window_and_content_restrictions(client):
    cid, handle, project = _make_conversation(channel="whatsapp_business")
    fake = _fake({"id": "pho_wa_1"})

    # No inbound message: the 24h customer service window is closed.
    resp = _send(client, cid, "Hello from operator", fake=fake)
    assert resp.status_code == 409
    assert "24 hours" in resp.json()["detail"]
    assert fake.send_text.await_count == 0
    control = client.get(f"/api/inbox/conversations/{cid}/control", headers=HEADERS).json()
    assert control["capability"]["can_send"] is False
    assert control["capability"]["whatsapp_window"]["open"] is False

    # Old inbound message: still closed.
    db = SessionLocal()
    try:
        db.add(ConversationMessage(
            conversation_id=cid, direction="inbound", sender_handle=handle, text="old hello",
            content_type="text", created_at=datetime.now(timezone.utc) - timedelta(hours=25),
        ))
        db.commit()
    finally:
        db.close()
    resp = _send(client, cid, "Hello from operator", fake=fake)
    assert resp.status_code == 409
    assert "24 hours" in resp.json()["detail"]
    fake.send_text.assert_not_awaited()

    # Recent inbound message: window is open; text send is allowed.
    db = SessionLocal()
    try:
        db.add(ConversationMessage(
            conversation_id=cid, direction="inbound", sender_handle=handle, text="fresh hello",
            content_type="text", created_at=datetime.now(timezone.utc) - timedelta(hours=1),
        ))
        db.commit()
    finally:
        db.close()
    control = client.get(f"/api/inbox/conversations/{cid}/control", headers=HEADERS).json()
    assert control["capability"]["can_send"] is True
    assert control["capability"]["whatsapp_window"]["open"] is True

    # Attachments and non-text content are refused with a clear error.
    att = _send(client, cid, "photo", fake=fake, content_type="attachment", attachment_id="att_1")
    assert att.status_code == 422
    assert "attachments are not supported" in att.json()["detail"].lower()
    fake.send_text.assert_not_awaited()

    ok = _send(client, cid, "Allowed inside the window.", fake=fake)
    assert ok.status_code == 200, ok.text
    assert ok.json()["state"] == outbox.SUBMITTED
    assert ok.json()["delivered"] is False


def test_unsupported_channel_closed_conversation_and_text_validation(client):
    # Unsupported channel: clear error and no provider call.
    cid_email, handle_e, project_e = _make_conversation(channel="email")
    fake = _fake({"id": "pho_email_1"})
    resp = _send(client, cid_email, "Hello by email", fake=fake)
    assert resp.status_code == 422
    assert "not supported on the email channel" in resp.json()["detail"]
    fake.send_text.assert_not_awaited()

    # Closed conversation refuses sends until reopened.
    cid, handle, project, space = _seed_conversation(client)
    closed = client.patch(f"/api/conversations/{cid}", headers=HEADERS, json={"status": "closed"})
    assert closed.status_code == 200
    resp = _send(client, cid, "Hello", fake=fake)
    assert resp.status_code == 409
    assert "closed" in resp.json()["detail"].lower()
    fake.send_text.assert_not_awaited()
    client.patch(f"/api/conversations/{cid}", headers=HEADERS, json={"status": "active"})

    # Empty and too-long messages are rejected before any new queue row exists.
    db = SessionLocal()
    try:
        before_rows = db.query(OutboxMessage).filter_by(conversation_id=cid).count()
    finally:
        db.close()
    assert _send(client, cid, "   ", fake=fake).status_code == 422
    max_len = settings.INBOX_MANUAL_MAX_LENGTH
    too_long = _send(client, cid, "x" * (max_len + 1), fake=fake)
    assert too_long.status_code == 422
    assert "too long" in too_long.json()["detail"].lower()
    bad_key = _send(client, cid, "Hello", fake=fake, idempotency_key="bad key with spaces")
    assert bad_key.status_code == 422
    fake.send_text.assert_not_awaited()
    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(conversation_id=cid).count() == before_rows
    finally:
        db.close()


# --- Context handoff after switching back to AI --------------------------------------------


def test_ai_context_includes_manual_and_inbound_with_delivery_distinction(client):
    cid, handle, project, space = _seed_conversation(client)
    assert _mode(client, cid, "manual").status_code == 200

    # 1) Manual message that gets delivered.
    delivered = _fake({"id": "pho_manual_delivered"})
    r1 = _send(client, cid, "The operator confirmed the bank details.", fake=delivered, actor="op-context")
    assert r1.status_code == 200
    _post_webhook(client, _delivery_event("pho_manual_delivered", "message.delivered", project=project))
    # 2) Manual message rejected by the provider (failed).
    rejected = _fake(send_side_effect=PhotonError("bad", status_code=400, body={"code": "INVALID_REQUEST", "detail": "blocked"}))
    assert _send(client, cid, "This failed message was never seen.", fake=rejected).json()["state"] == outbox.FAILED
    # 3) Manual message with unknown outcome.
    broken = _fake(send_side_effect=RuntimeError("timeout"))
    assert _send(client, cid, "This unknown message may not be seen.", fake=broken).json()["state"] == outbox.UNKNOWN
    # 4) Inbound message is recorded in Manual mode (no reply).
    with patch("src.messaging.agent.photon_client", _fake()), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock()) as gen_manual:
        r = _post_webhook(client, _inbound_event(handle, "Manual inbound question?", project=project, space=space))
        assert r.status_code == 200
    gen_manual.assert_not_called()

    # Switch back to AI: no automatic reply yet.
    fake_ai = _fake({"id": "pho_ai_context_reply"})
    gen_ai = AsyncMock(return_value="Sure, tell me more, dear.")
    with patch("src.messaging.agent.photon_client", fake_ai), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen_ai):
        r = _mode(client, cid, "ai")
        assert r.status_code == 200
        assert fake_ai.send_text.await_count == 0
        gen_ai.assert_not_called()
        # Next inbound gets an AI answer with the full context.
        r = _post_webhook(client, _inbound_event(handle, "What did we agree about the bank details?", project=project, space=space))
        assert r.status_code == 200
    assert gen_ai.await_count == 1
    inbound_text, system_prompt, history = gen_ai.await_args.args
    assert inbound_text == "What did we agree about the bank details?"
    assistant_turns = [h["content"] for h in history if h["role"] == "assistant"]
    assert any("Operator manual message - delivered" in t and "bank details" in t for t in assistant_turns)
    assert any("delivery FAILED; the contact did not receive it" in t and "never seen" in t for t in assistant_turns)
    assert any("delivery UNKNOWN; do not assume the contact saw it" in t and "may not be seen" in t for t in assistant_turns)
    user_turns = [h["content"] for h in history if h["role"] == "user"]
    assert any("Manual inbound question?" in t for t in user_turns)
    assert "do not assume the contact received or read them" in system_prompt
    assert fake_ai.send_text.await_count == 1

    # Retrieval context and prompt also clearly distinguish manual messages and delivery outcomes.
    db = SessionLocal()
    try:
        contact = db.query(Contact).filter_by(normalized_phone=handle).first()
        conv = db.query(Conversation).filter_by(id=cid).one()
        ctx = retrieval.retrieve_context(db, contact, conv, "bank details")
        manual_items = [m for m in ctx["recent_messages"] if (m.get("source") == "operator_manual")]
        states = {m["text"]: m.get("delivery_status") for m in manual_items}
        assert states["The operator confirmed the bank details."] == outbox.DELIVERED
        assert states["This failed message was never seen."] == outbox.FAILED
        assert states["This unknown message may not be seen."] == outbox.UNKNOWN
        prompt = retrieval.build_memory_prompt(ctx)
        assert "Operator (manual, op-context)" in prompt or "Operator (manual" in prompt
        assert "delivery FAILED" in prompt
        assert "delivery UNKNOWN" in prompt
        assert "messages marked failed" in prompt.lower()
    finally:
        db.close()


# --- Security and project/conversation isolation -------------------------------------------


def test_inbox_endpoints_require_authentication(client):
    cid, handle, project, space = _seed_conversation(client)
    for headers in ({}, {"X-API-Key": "wrong-key"}):
        assert client.post(f"/api/inbox/conversations/{cid}/mode", json={"mode": "manual"}, headers=headers).status_code == 403
        assert client.post(f"/api/inbox/conversations/{cid}/messages", json={"text": "hi"}, headers=headers).status_code == 403
        assert client.get(f"/api/inbox/conversations/{cid}/control", headers=headers).status_code == 403
    assert _db_conversation(cid).metadata_json.get("reply_mode") in (None, "ai")
    assert client.post("/api/inbox/conversations/999999/mode", headers=HEADERS, json={"mode": "manual"}).status_code == 404
    assert client.post("/api/inbox/conversations/999999/messages", headers=HEADERS, json={"text": "hi"}).status_code == 404


def test_cross_project_and_cross_conversation_access_is_blocked(client):
    # Same handle, two projects: one conversation in project A and one in project B.
    handle = _handle()
    shared_space = f"pho_spc_shared_{uuid.uuid4().hex[:5]}"
    cid_a, _, project_a, space_a = _seed_conversation(client, handle=handle, space=shared_space, text="Hello project A")
    cid_b, _, project_b, space_b = _seed_conversation(client, handle=handle, space=shared_space, text="Hello project B")
    assert cid_a != cid_b and project_a != project_b

    fake = _fake({"id": "pho_project_manual"})
    # Mode change and send with a mismatched project id are rejected and touch nothing.
    wrong_mode = _mode(client, cid_a, "manual", project_id=project_b)
    assert wrong_mode.status_code == 403
    wrong_send = _send(client, cid_a, "Cross project attempt", fake=fake, project_id=project_b)
    assert wrong_send.status_code == 403
    fake.send_text.assert_not_awaited()
    assert _db_conversation(cid_a).metadata_json.get("reply_mode") in (None, "ai")

    # Queue an AI reply in project B; switching project A to Manual must not cancel it.
    row_b = _queued_ai_row(cid_b, project_b)
    resp = _mode(client, cid_a, "manual", project_id=project_a)
    assert resp.status_code == 200
    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(id=row_b).one().state == outbox.QUEUED
    finally:
        db.close()

    # Manual send only creates rows/messages for its own conversation and project.
    sent = _send(client, cid_a, "Only for conversation A", fake=fake, project_id=project_a, actor="op-a")
    assert sent.status_code == 200, sent.text
    row_a = sent.json()["outbox"]
    assert row_a["project_id"] == project_a and row_a["conversation_id"] == cid_a
    detail_b = client.get(f"/api/conversations/{cid_b}", headers=HEADERS).json()
    assert not any(m["text"] == "Only for conversation A" for m in detail_b["messages"])
    assert _db_conversation(cid_a).metadata_json.get("reply_mode") == "manual"
    assert _db_conversation(cid_b).metadata_json.get("reply_mode") in (None, "ai")


def test_inbox_dashboard_has_mode_and_manual_composer_controls():
    from pathlib import Path

    html = (Path(__file__).resolve().parents[1] / "static" / "index.html").read_text(encoding="utf-8")
    for needle in (
        'id="thread-reply-mode-badge"',  # clear current mode in the thread
        "Manual mode - AI replies paused",
        "AI mode - automatic replies on",
        "setReplyMode(",
        "function sendManualMessage(",
        'id="' + "' + p + '" + '-manual-text"',
        "inboxHandoffNoticeHtml(",
        "handoff-notice",
        "renderSendStatusHtml(",
        "Submitted - not delivered yet",
        "Unknown outcome - may or may not be delivered",
        "Failed - not sent",
    ):
        assert needle in html, f"inbox UI missing {needle}"
    # No native confirm() calls were introduced for the new controls.
    script = html[html.index("async function sendManualMessage("):html.index("async function reloadSelectedConversation(")]
    assert "confirm(" not in script


def test_manual_message_metadata_does_not_expose_provider_credentials(client):
    cid, handle, project, space = _seed_conversation(client)
    fake = _fake({"id": "pho_meta_check"})
    resp = _send(client, cid, "Check response fields", fake=fake, actor="op-sec")
    assert resp.status_code == 200
    text = resp.text
    for secret in (settings.PHOTON_API_KEY, settings.PHOTON_WEBHOOK_SECRET, settings.API_KEY, "Authorization"):
        if secret:
            assert str(secret) not in text
    detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).text
    for secret in (settings.PHOTON_API_KEY, settings.PHOTON_WEBHOOK_SECRET, settings.API_KEY, "Authorization"):
        if secret:
            assert str(secret) not in detail
