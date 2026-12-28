"""RC4 conversation continuity, durable memory, style and reply scheduling tests.

Synthetic contacts, messages and mocked providers only. No live messages are sent.
"""

import asyncio
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from zoneinfo import ZoneInfo
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    AIGenerationJob,
    Contact,
    Conversation,
    ConversationMemoryFact,
    ConversationMessage,
    ConversationScheduledAction,
    ContactMemory,
    MemoryFact,
    OutboxMessage,
)
from src.main import app
from src.memory import conversation_memory, retrieval
from src.messaging import conversation_style, inbox_control, outbox, scheduler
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
    return "pho_prj_cont_" + uuid.uuid4().hex[:8]


def _fake(send_return=None, send_side_effect=None):
    return SimpleNamespace(
        configured=True,
        send_text=AsyncMock(
            return_value=send_return if send_return is not None else {"id": "pho_msg_cont_1"},
            side_effect=send_side_effect,
        ),
    )


def _inbound_event(handle, text, *, project, space=None, platform="imessage", uid=None):
    uid = uid or uuid.uuid4().hex[:10]
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=f"pho_msg_{uid}", platform=platform,
        handle=handle, space_id=space or f"pho_spc_{handle}_{uuid.uuid4().hex[:4]}",
        agent_id=f"pho_usr_agent_{uid[:6]}",
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = project
    event["data"]["object"]["projectId"] = project
    event["data"]["object"]["createdAt"] = datetime.now(timezone.utc).isoformat()
    return event


def _send_webhook(client, handle, text, *, project=None, space=None, platform="imessage", fake=None, reply="Oh dear, tell me more."):
    handle = handle or _handle()
    project = project or _project()
    space = space or f"pho_spc_{handle}_{uuid.uuid4().hex[:4]}"
    fake = fake or _fake({"id": f"pho_msg_ai_{uuid.uuid4().hex[:6]}"})
    mock = AsyncMock(return_value=reply)
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, _inbound_event(handle, text, project=project, space=space, platform=platform))
        assert response.status_code == 200, response.text
    return space, project, fake, mock


def _seed(client, *, handle=None, project=None, text="Hello there, dear.", platform="imessage", space=None, reply="Oh dear, tell me more."):
    space, project, fake, mock = _send_webhook(
        client, handle or _handle(), text, project=project, space=space, platform=platform, reply=reply,
    )
    db = SessionLocal()
    try:
        conv = next(
            c for c in db.query(Conversation).filter_by(space_id=space).order_by(Conversation.id.asc()).all()
            if str((c.metadata_json or {}).get("project_id") or "") == project
        )
        return conv.id, conv.peer_handle, project, space, mock
    finally:
        db.close()


def _conv(cid):
    db = SessionLocal()
    try:
        return db.query(Conversation).filter_by(id=cid).one()
    finally:
        db.close()


def _facts(cid):
    db = SessionLocal()
    try:
        return db.query(ConversationMemoryFact).filter_by(conversation_id=cid).order_by(ConversationMemoryFact.id.asc()).all()
    finally:
        db.close()


def _delivery_event(provider_id, event_type, *, project, platform, failure=None):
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


# --- Durable conversation memory -----------------------------------------------------------


def test_conversation_memory_extracts_attribution_claims_and_inferred_facts(client):
    cid, handle, project, space, mock = _seed(
        client,
        text=(
            "My name is Alice. I love gardening. I work night shifts at the hospital. "
            "I will visit my sister tomorrow."
        ),
        reply="That sounds nice, Alice.",
    )
    facts = _facts(cid)
    by_key = {f.fact_key: f for f in facts}
    assert "name" in by_key and "Alice" in by_key["name"].fact_text
    assert "interest:gardening" in by_key
    assert "work_schedule" in by_key and "work_schedule_inferred" in by_key
    assert "plan" in by_key
    assert by_key["name"].attribution == conversation_memory.CONTACT_STATED
    assert by_key["name"].status == conversation_memory.STATED
    assert by_key["work_schedule_inferred"].attribution == conversation_memory.INFERRED
    assert by_key["work_schedule_inferred"].status == conversation_memory.INFERRED_STATUS
    assert by_key["plan"].status == conversation_memory.CLAIM
    for fact in facts:
        assert fact.project_id == project
        assert fact.source_message_id is not None
        assert fact.source_timestamp is not None
        assert fact.confidence is not None
    # The prompt labels claims and inferred notes, and contains no invented memory.
    prompt = mock.await_args.args[1]
    assert "CONVERSATION-SCOPED FACTS" in prompt
    assert "CLAIM - unverified" in prompt
    assert "INFERRED - a guess" in prompt
    assert "CONVERSATION STYLE" in prompt


def test_recall_after_simulated_weeks_and_months_and_no_invented_memory(client, monkeypatch):
    cid, handle, project, space, _ = _seed(
        client, text="My name is Alice. I love gardening and I work in a bakery.", reply="Lovely.",
    )
    old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=95)
    db = SessionLocal()
    try:
        for m in db.query(ConversationMessage).filter_by(conversation_id=cid).all():
            m.created_at = old
        for f in db.query(ConversationMemoryFact).filter_by(conversation_id=cid).all():
            f.source_timestamp = old
            f.created_at = old
        conv = db.query(Conversation).filter_by(id=cid).one()
        contact = db.query(Contact).filter_by(normalized_phone=handle).order_by(Contact.id.desc()).first()
        assert contact is not None
        db.commit()
        future = datetime.now(timezone.utc) + timedelta(days=95)
        ctx = retrieval.retrieve_context(db, contact, conv, "Do you remember my gardening hobby?", now=future)
        recalled = ctx["conversation_memory_facts"]
        assert any("gardening" in f["fact"].lower() for f in recalled)
        match = next(f for f in recalled if "gardening" in f["fact"].lower())
        assert match["age_days"] >= 80
        assert match["source_timestamp"]
        prompt = retrieval.build_memory_prompt(ctx)
        assert "gardening" in prompt.lower()
        assert "age " in prompt and "days" in prompt
        empty = conversation_memory.retrieve_facts(db, None, "anything")
        assert empty == []
        block = conversation_memory.build_prompt_block([])
        assert "Do not invent a memory" in block
    finally:
        db.close()


def test_conflicting_facts_superseded_operator_corrects_and_removes(client):
    handle, project = _handle(), _project()
    space = f"pho_spc_{handle}_1"
    _send_webhook(client, handle, "I live in Ohio.", project=project, space=space, reply="Ohio is nice.")
    cid, _, _, _, _ = _seed(client, handle=handle, project=project, space=space, text="I moved to Texas.", reply="Texas is warm.")
    facts = _facts(cid)
    locations = [f for f in facts if f.fact_key == "location"]
    assert len(locations) == 2
    old = next(f for f in locations if "Ohio" in f.fact_text)
    new = next(f for f in locations if "Texas" in f.fact_text)
    assert old.status == conversation_memory.SUPERSEDED
    assert new.status == conversation_memory.STATED

    # Retrieval never returns the superseded fact as current truth.
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=cid).one()
        recalled = conversation_memory.retrieve_facts(db, conv, "Where do I live?")
        texts = " ".join(f["fact"] for f in recalled)
        assert "Texas" in texts and "Ohio" not in texts
    finally:
        db.close()

    # Unauthenticated access fails.
    assert client.get(f"/api/inbox/conversations/{cid}/memory").status_code in (401, 403)
    detail = client.get(f"/api/inbox/conversations/{cid}/memory", headers=HEADERS)
    assert detail.status_code == 200
    body = detail.json()
    assert body["active_count"] >= 1 and body["superseded_count"] >= 1

    corrected = client.patch(
        f"/api/inbox/conversations/{cid}/memory/facts/{new.id}", headers=HEADERS,
        json={"text": "I live in Austin, Texas.", "note": "Operator confirmed the correction."},
    )
    assert corrected.status_code == 200, corrected.text
    fact = corrected.json()["fact"]
    assert "Austin, Texas" in fact["fact"]
    assert fact["status"] == conversation_memory.OPERATOR_CONFIRMED
    assert fact["attribution"] == conversation_memory.OPERATOR_STATED
    assert fact["source_type"] == "operator_correction"
    assert fact["source_message_id"] is not None

    removed = client.delete(f"/api/inbox/conversations/{cid}/memory/facts/{old.id}", headers=HEADERS)
    assert removed.status_code == 200
    after = client.get(f"/api/inbox/conversations/{cid}/memory", headers=HEADERS).json()
    assert all(f["id"] != old.id for f in after["facts"])
    assert any("Austin, Texas" in f["fact"] for f in after["facts"])
    assert client.delete(f"/api/inbox/conversations/{cid}/memory/facts/999999", headers=HEADERS).status_code == 404


def test_manual_operator_message_failed_delivery_is_stored_but_never_assumed_seen(client):
    cid, handle, project, space, _ = _seed(client, text="Hello there.", reply="Oh hello.")
    mode = client.post(f"/api/inbox/conversations/{cid}/mode", headers=HEADERS, json={"mode": "manual"})
    assert mode.status_code == 200, mode.text
    fake = _fake(send_side_effect=RuntimeError("synthetic transport failure"))
    with patch("src.messaging.agent.photon_client", fake):
        sent = client.post(
            f"/api/inbox/conversations/{cid}/messages", headers=HEADERS,
            json={"text": "My name is Morgan and I love sailing.", "idempotency_key": "manual-fail-1"},
        )
    assert sent.status_code == 200, sent.text
    body = sent.json()
    assert body["state"] == outbox.UNKNOWN
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=cid).one()
        msg = db.query(ConversationMessage).filter_by(conversation_id=cid, direction="outbound").order_by(ConversationMessage.id.desc()).first()
        assert msg is not None and msg.text == "My name is Morgan and I love sailing."
        assert (msg.meta or {}).get("source") == "operator_manual"
        assert (msg.meta or {}).get("delivery_outcome") == outbox.UNKNOWN
        facts = db.query(ConversationMemoryFact).filter_by(conversation_id=cid, source_message_id=msg.id).all()
        assert facts and all(f.attribution == conversation_memory.OPERATOR_STATED for f in facts)
        assert all(f.delivery_status == outbox.UNKNOWN for f in facts)
        contact = db.query(Contact).filter_by(normalized_phone=handle).order_by(Contact.id.desc()).first()
        ctx = retrieval.retrieve_context(db, contact, conv, "Did I tell you about sailing?")
        prompt = retrieval.build_memory_prompt(ctx)
        assert "NOT confirmed as received" in prompt
        assert "do not assume the contact saw this" in prompt.lower()
        recent = str(ctx.get("recent_messages"))
        assert "Morgan" in recent and "unknown" in recent.lower()
        # A later successful manual send is still only 'submitted', never delivered.
        fake_ok = _fake({"id": "pho_msg_manual_ok"})
        with patch("src.messaging.agent.photon_client", fake_ok):
            sent2 = client.post(
                f"/api/inbox/conversations/{cid}/messages", headers=HEADERS,
                json={"text": "I enjoy reading mystery books.", "idempotency_key": "manual-ok-1"},
            )
        assert sent2.status_code == 200 and sent2.json()["state"] == outbox.SUBMITTED
        ok_msg = db.query(ConversationMessage).filter_by(conversation_id=cid, text="I enjoy reading mystery books.").first()
        assert ok_msg is not None
        db.expire_all()
        ok_facts = db.query(ConversationMemoryFact).filter_by(conversation_id=cid, source_message_id=ok_msg.id).all()
        assert ok_facts and all(f.delivery_status == outbox.SUBMITTED for f in ok_facts)
        prompt2 = retrieval.build_memory_prompt(retrieval.retrieve_context(db, contact, conv, "Do I enjoy reading?"))
        assert "submitted/accepted, not confirmed delivered" in prompt2
    finally:
        db.close()


def test_memories_are_separate_for_contacts_projects_and_same_channel_conversations(client):
    project = _project()
    handle_a, handle_b = _handle(), _handle()
    _send_webhook(client, handle_a, "I love mangoes.", project=project, space=f"spc_{handle_a}_a", reply="Mangoes are nice.")
    *_, mock_b = _send_webhook(client, handle_b, "Hello there.", project=project, reply="Oh hello.")
    assert "mangoes" not in mock_b.await_args.args[1].lower()

    # Same handle, different project: no cross-project memory.
    other_project = _project()
    *_, mock_other = _send_webhook(client, handle_a, "Hello from the other project.", project=other_project, reply="Oh hello.")
    assert "mangoes" not in mock_other.await_args.args[1].lower()

    # Same handle and project but another conversation on the same channel: no leak.
    _send_webhook(client, handle_a, "I love mangoes in this thread.", project=project, space=f"spc_{handle_a}_one", reply="Nice.")
    *_, mock_two = _send_webhook(client, handle_a, "Hello again.", project=project, space=f"spc_{handle_a}_two", reply="Oh hello.")
    prompt_two = mock_two.await_args.args[1].lower()
    assert "mangoes" not in prompt_two
    assert "love mangoes in this thread" not in prompt_two


# --- Conversation quality and style --------------------------------------------------------


def test_latest_message_style_and_prompt_continuity(client):
    cid, handle, project, space, _ = _seed(client, text="I love gardening and my name is Alice.", reply="Gardening is nice.")
    fake = _fake({"id": "pho_msg_latest"})
    mock = AsyncMock(return_value="I am sorry your cat is sick. Is it eating?")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        r = _post_webhook(client, _inbound_event(handle, "My cat is sick and I have two questions. What should I do?", project=project, space=space))
        assert r.status_code == 200
    # Provider receives the latest message as the user turn, not an unrelated old topic.
    assert mock.await_args.args[0] == "My cat is sick and I have two questions. What should I do?"
    prompt = mock.await_args.args[1]
    history = str(mock.await_args.args[2])
    assert "gardening" in (prompt + history).lower()
    assert "CONVERSATION STYLE: balanced" in prompt
    assert "Answer the latest inbound message directly" in prompt
    assert "address the important ones first" in prompt
    assert "Avoid repetitive questions" in prompt
    assert "Do not promise a specific return time" in prompt
    assert "Do not claim an activity occurred" in prompt
    assert "Do not impersonate a real person" in prompt

    # Style is per conversation, persists, and rejects invalid values.
    assert client.get(f"/api/inbox/conversations/{cid}/style", headers=HEADERS).json()["style"] == "balanced"
    resp = client.post(f"/api/inbox/conversations/{cid}/style", headers=HEADERS, json={"style": "outgoing"})
    assert resp.status_code == 200 and resp.json()["style"] == "outgoing"
    assert (client.get(f"/api/conversations/{cid}", headers=HEADERS).json()["style"]["style"]) == "outgoing"
    assert client.post(f"/api/inbox/conversations/{cid}/style", headers={"X-API-Key": "wrong"}, json={"style": "outgoing"}).status_code in (401, 403)
    assert client.post(f"/api/inbox/conversations/{cid}/style", headers=HEADERS, json={"style": "sassy"}).status_code == 422
    with TestClient(app) as restarted:
        assert restarted.get(f"/api/inbox/conversations/{cid}/style", headers=HEADERS).json()["style"] == "outgoing"
    assert "more outgoing and talkative" in conversation_style.style_prompt("outgoing").lower()
    assert "more reserved and concise" in conversation_style.style_prompt("reserved").lower()


# --- Pacing, availability, scheduling ------------------------------------------------------


class _FixedRng:
    def __init__(self, random_value=0.5, uniform_value=5.0):
        self.random_value = random_value
        self.uniform_value = uniform_value

    def random(self):
        return self.random_value

    def uniform(self, a, b):
        return self.uniform_value


def test_pacing_timezone_availability_and_compute_delay(client, monkeypatch):
    cid, handle, project, space, _ = _seed(client, text="Hello.", reply="Oh hello.")
    monkeypatch.setattr(settings, "ENV", "testing")
    assert scheduler.compute_delay("hello") == 0.0
    resp = client.post(
        f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS,
        json={
            "reply_delay_min": 10, "reply_delay_max": 10, "long_break_chance": 0,
            "availability_enabled": True, "availability_start": "09:00", "availability_end": "17:00",
            "timezone": "America/New_York", "available_days": [0, 1, 2, 3, 4, 5, 6],
        },
    )
    assert resp.status_code == 200, resp.text
    pacing = resp.json()
    assert pacing["reply_delay_min"] == 10 and pacing["timezone"] == "America/New_York"
    conv = _conv(cid)
    rng = _FixedRng(uniform_value=0.1)
    assert scheduler.compute_delay("hello", rng, conversation=conv, force=True) == 10.0
    # Winter: 02:00 UTC is 21:00 the previous day in New York. Next window is 09:00 EST = 14:00 UTC.
    winter = datetime(2026, 1, 15, 2, 0, tzinfo=timezone.utc)
    assert scheduler.next_available_time(winter, scheduler.get_pacing(conv)) == datetime(2026, 1, 15, 14, 0, tzinfo=timezone.utc)
    # Summer: 09:00 EDT = 13:00 UTC.
    summer = datetime(2026, 7, 15, 2, 0, tzinfo=timezone.utc)
    assert scheduler.next_available_time(summer, scheduler.get_pacing(conv)) == datetime(2026, 7, 15, 13, 0, tzinfo=timezone.utc)
    assert scheduler.in_available_window(datetime(2026, 1, 15, 14, 0, tzinfo=timezone.utc), scheduler.get_pacing(conv)) is True
    # Long break is optional and uses its own configured range.
    long_resp = client.post(
        f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS,
        json={"reply_delay_min": 1, "reply_delay_max": 5, "long_break_chance": 1.0, "long_break_min": 300, "long_break_max": 400},
    )
    assert long_resp.status_code == 200
    conv = _conv(cid)
    assert scheduler.compute_delay("hello", _FixedRng(random_value=0.0, uniform_value=350.0), conversation=conv, force=True) == 350.0
    assert client.post(f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS, json={"timezone": "Mars/Olympus"}).status_code == 422
    assert client.post(f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS, json={"reply_delay_min": 20, "reply_delay_max": 10}).status_code == 422
    reset = client.post(f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS, json={"reset": True})
    assert reset.status_code == 200 and reset.json()["timezone"] == settings.REPLY_AVAILABILITY_TIMEZONE


def test_schedule_persists_reason_due_version_status_and_operator_controls(client):
    cid, handle, project, space, _ = _seed(client, text="Hello.", reply="Oh hello.")
    client.post(
        f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS,
        json={"availability_enabled": True, "availability_start": "09:00", "availability_end": "17:00", "timezone": "America/New_York"},
    )
    payload = {
        "text": "How is your garden doing?", "reason": "Check the garden topic in a day",
        "due_at": "2026-01-15T02:00:00+00:00", "idempotency_key": "garden-followup-1",
    }
    created = client.post(f"/api/inbox/conversations/{cid}/followups", headers=HEADERS, json=payload)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["created"] is True
    assert body["reason"] == payload["reason"]
    assert body["status"] == scheduler.SCHEDULED
    assert body["source_conversation_version"] >= 1
    assert body["source_inbound_message_id"] is not None
    assert body["was_availability_adjusted"] is True
    assert body["due_at"].startswith("2026-01-15T14:00:00")
    action_id = body["action_id"]
    dup = client.post(f"/api/inbox/conversations/{cid}/followups", headers=HEADERS, json=payload)
    assert dup.status_code == 201 and dup.json()["created"] is False and dup.json()["action_id"] == action_id
    listed = client.get(f"/api/inbox/conversations/{cid}/followups", headers=HEADERS).json()
    assert listed["next_scheduled_action"]["action_id"] == action_id
    conv_detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    assert conv_detail["next_scheduled_action"]["action_id"] == action_id
    assert conv_detail["scheduled_actions"][0]["status"] == scheduler.SCHEDULED
    assert conv_detail["style"]["style"] == "balanced"
    assert "pacing" in conv_detail
    cancelled = client.post(f"/api/inbox/conversations/{cid}/followups/{action_id}/cancel", headers=HEADERS)
    assert cancelled.status_code == 200 and cancelled.json()["status"] == scheduler.CANCELLED
    assert client.get(f"/api/inbox/conversations/{cid}/followups", headers=HEADERS).json()["next_scheduled_action"] is None

    # Operator disables proactive follow-ups: existing pending actions cancel and new ones are refused.
    second = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "Checking in.", "reason": "Check in later", "due_at": "2026-01-16T15:00:00+00:00", "idempotency_key": "second-1"},
    )
    assert second.status_code == 201
    disabled = client.post(f"/api/inbox/conversations/{cid}/followups/settings", headers=HEADERS, json={"enabled": False})
    assert disabled.status_code == 200 and disabled.json()["followups_enabled"] is False
    assert second.json()["action_id"] in disabled.json()["cancelled_action_ids"]
    blocked = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "Nope.", "reason": "Disabled", "due_at": "2026-01-17T15:00:00+00:00"},
    )
    assert blocked.status_code == 409
    row = SessionLocal().query(ConversationScheduledAction).filter_by(action_id=second.json()["action_id"]).one()
    assert row.status == scheduler.CANCELLED and row.cancelled_reason == "followups_disabled"
    enabled = client.post(f"/api/inbox/conversations/{cid}/followups/settings", headers=HEADERS, json={"enabled": True})
    assert enabled.status_code == 200 and enabled.json()["followups_enabled"] is True


def test_due_followup_uses_outbox_duplicate_prevention_restart_and_delivery_event(client):
    cid, handle, project, space, _ = _seed(client, text="I love gardening. My name is Alice.", reply="Lovely.")
    due = datetime.now(timezone.utc) + timedelta(minutes=5)
    resp = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "I enjoy gardening and my name is Alice.", "reason": "Garden check", "due_at": due.isoformat(), "idempotency_key": "due-1"},
    )
    assert resp.status_code == 201, resp.text
    action_id = resp.json()["action_id"]
    fake = _fake({"id": "pho_msg_followup_1", "status": "sent"})
    results = asyncio.run(scheduler.run_due_actions(now=due + timedelta(minutes=1), client=fake))
    assert len(results) == 1 and results[0]["action_id"] == action_id
    action = results[0]
    assert action["status"] == scheduler.SUBMITTED
    assert action["outbox_state"] == outbox.SUBMITTED
    assert fake.send_text.await_count == 1
    db = SessionLocal()
    try:
        row = db.query(OutboxMessage).filter_by(id=action["outbox_id"]).one()
        assert row.idempotency_key == f"followup:{cid}:{action_id}"
        assert (row.metadata_json or {}).get("source") == "scheduled_followup"
        msg = db.query(ConversationMessage).filter_by(conversation_id=cid, direction="outbound").order_by(ConversationMessage.id.desc()).first()
        assert (msg.meta or {}).get("source") == "scheduled_followup"
        assert (msg.meta or {}).get("delivery_outcome") == outbox.SUBMITTED
        facts = db.query(ConversationMemoryFact).filter_by(conversation_id=cid, source_message_id=msg.id).all()
        assert facts and all(f.delivery_status == outbox.SUBMITTED for f in facts)
        project_id, channel = row.project_id, row.channel
        provider_id = row.provider_message_id
    finally:
        db.close()
    # Re-running due work and simulating a restart must not send again.
    assert asyncio.run(scheduler.run_due_actions(now=due + timedelta(minutes=2), client=fake)) == []
    scheduler.recover_scheduled_actions()
    assert asyncio.run(scheduler.run_due_actions(now=due + timedelta(minutes=3), client=fake)) == []
    assert fake.send_text.await_count == 1
    # A delivery event moves both the outbox row and the scheduled action to delivered.
    event = _delivery_event(provider_id, "message.delivered", project=project_id, platform=channel)
    with TestClient(app) as restarted:
        resp = _post_webhook(restarted, event)
        assert resp.status_code == 200
    listed = client.get(f"/api/inbox/conversations/{cid}/followups", headers=HEADERS).json()
    delivered = next(a for a in listed["items"] if a["action_id"] == action_id)
    assert delivered["status"] == scheduler.DELIVERED
    assert delivered["outbox_state"] == outbox.DELIVERED
    db = SessionLocal()
    try:
        # No second history message and no duplicate outbox row.
        assert db.query(OutboxMessage).filter(OutboxMessage.conversation_id == cid).count() >= 1
        assert db.query(OutboxMessage).filter(OutboxMessage.idempotency_key == f"followup:{cid}:{action_id}").count() == 1
        assert db.query(ConversationMessage).filter_by(conversation_id=cid, text="I enjoy gardening and my name is Alice.").count() == 1
    finally:
        db.close()


def test_new_inbound_manual_mode_and_closed_conversation_cancel_stale_followups(client):
    cid, handle, project, space, _ = _seed(client, text="Hello there.", reply="Oh hello.")
    due = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    first = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "Still there?", "reason": "Nudge", "due_at": due, "idempotency_key": "stale-1"},
    )
    assert first.status_code == 201
    _send_webhook(client, handle, "I am back with a new question.", project=project, space=space, reply="Sure, go ahead.")
    listed = client.get(f"/api/inbox/conversations/{cid}/followups", headers=HEADERS).json()
    stale = next(a for a in listed["items"] if a["action_id"] == first.json()["action_id"])
    assert stale["status"] == scheduler.STALE and stale["cancelled_reason"] == "new_inbound"
    fake = _fake({"id": "should_not_send"})
    assert asyncio.run(scheduler.run_due_actions(now=datetime.fromisoformat(due) + timedelta(minutes=1), client=fake)) == []
    assert fake.send_text.await_count == 0

    # Manual mode cancels a pending action.
    second = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "Manual switch test", "reason": "Nudge two", "due_at": due},
    )
    assert second.status_code == 201
    switched = client.post(f"/api/inbox/conversations/{cid}/mode", headers=HEADERS, json={"mode": "manual"})
    assert switched.status_code == 200
    assert second.json()["action_id"] in switched.json()["handoff"]["cancelled_scheduled_action_ids"]
    row2 = SessionLocal().query(ConversationScheduledAction).filter_by(action_id=second.json()["action_id"]).one()
    assert row2.status == scheduler.CANCELLED and row2.cancelled_reason == "manual_mode"
    client.post(f"/api/inbox/conversations/{cid}/mode", headers=HEADERS, json={"mode": "ai"})

    # Closing the conversation cancels a pending action.
    third = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "Close test", "reason": "Nudge three", "due_at": due},
    )
    assert third.status_code == 201
    closed = client.patch(f"/api/conversations/{cid}", headers=HEADERS, json={"status": "closed"})
    assert closed.status_code == 200
    db = SessionLocal()
    try:
        row3 = db.query(ConversationScheduledAction).filter_by(action_id=third.json()["action_id"]).one()
        assert row3.status == scheduler.CANCELLED and row3.cancelled_reason == "conversation_closed"
        # Even if a row was not cancelled yet, Manual mode at send time blocks dispatch.
        db.query(ConversationScheduledAction).filter_by(action_id=third.json()["action_id"]).update(
            {"status": scheduler.SCHEDULED, "cancelled_reason": None, "cancelled_at": None},
        )
        conv = db.query(Conversation).filter_by(id=cid).one()
        conv.status = "active"
        meta = dict(conv.metadata_json or {})
        meta["reply_mode"] = "manual"
        meta["pacing"] = {"availability_enabled": False}
        conv.metadata_json = meta
        db.commit()
    finally:
        db.close()
    fake2 = _fake({"id": "never_send_manual"})
    asyncio.run(scheduler.run_due_actions(now=datetime.fromisoformat(due) + timedelta(minutes=2), client=fake2))
    assert fake2.send_text.await_count == 0
    db = SessionLocal()
    try:
        row3 = db.query(ConversationScheduledAction).filter_by(action_id=third.json()["action_id"]).one()
        assert row3.status == scheduler.CANCELLED and row3.cancelled_reason == "manual_mode"
    finally:
        db.close()


def test_availability_postpones_due_action_and_whatsapp_window_expiry_never_sends(client):
    # Availability: due outside the local window is postponed, not sent.
    cid, handle, project, space, _ = _seed(client, text="Hello there.", reply="Oh hello.")
    client.post(
        f"/api/inbox/conversations/{cid}/pacing", headers=HEADERS,
        json={"availability_enabled": True, "availability_start": "09:00", "availability_end": "17:00", "timezone": "America/New_York"},
    )
    # Use a relative date so the first action cannot become due during the
    # WhatsApp check later in this test when the wall clock moves past it.
    base_day = (datetime.now(timezone.utc) + timedelta(days=2)).date()
    due = datetime(base_day.year, base_day.month, base_day.day, 2, 0, tzinfo=timezone.utc)
    created = client.post(
        f"/api/inbox/conversations/{cid}/followups", headers=HEADERS,
        json={"text": "Good morning.", "reason": "Morning check", "due_at": (due - timedelta(hours=1)).isoformat()},
    )
    assert created.status_code == 201
    # The API already shifted due to 14:00 UTC. Simulate a row that became due outside the window.
    db = SessionLocal()
    try:
        action = db.query(ConversationScheduledAction).filter_by(action_id=created.json()["action_id"]).one()
        action.due_at = due.replace(tzinfo=None)
        db.commit()
    finally:
        db.close()
    fake = _fake({"id": "postponed_should_not_send"})
    results = asyncio.run(scheduler.run_due_actions(now=due, client=fake))
    assert fake.send_text.await_count == 0
    assert len(results) == 1 and results[0]["status"] == scheduler.SCHEDULED
    expected_due = datetime(
        base_day.year, base_day.month, base_day.day, 9, 0, tzinfo=ZoneInfo("America/New_York")
    ).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    assert results[0]["due_at"].startswith(expected_due)

    # WhatsApp Business: an expired customer-service window cancels/expires the follow-up with no send.
    wcid, whandle, wproject, wspace, _ = _seed(
        client, platform="whatsapp_business", text="Hello on WhatsApp.", reply="Hello dear.",
    )
    wdue = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
    wcreated = client.post(
        f"/api/inbox/conversations/{wcid}/followups", headers=HEADERS,
        json={"text": "Following up on WhatsApp.", "reason": "Window test", "due_at": wdue, "idempotency_key": "wa-window-1"},
    )
    assert wcreated.status_code == 201, wcreated.text
    db = SessionLocal()
    try:
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=25)
        db.query(ConversationMessage).filter_by(conversation_id=wcid, direction="inbound").update({ConversationMessage.created_at: old})
        db.commit()
    finally:
        db.close()
    wfake = _fake({"id": "whatsapp_never_send"})
    wresults = asyncio.run(scheduler.run_due_actions(now=datetime.now(timezone.utc) + timedelta(minutes=2), client=wfake))
    assert wfake.send_text.await_count == 0
    match = next(a for a in wresults if a["action_id"] == wcreated.json()["action_id"])
    assert match["status"] == scheduler.EXPIRED
    assert match["cancelled_reason"] == "provider_window_closed"
    db = SessionLocal()
    try:
        assert db.query(OutboxMessage).filter_by(conversation_id=wcid, idempotency_key=f"followup:{wcid}:{wcreated.json()['action_id']}").count() == 0
    finally:
        db.close()


def test_dashboard_controls_and_status_distinction_are_present(client):
    cid, handle, project, space, _ = _seed(client, text="My name is Alice and I love gardening.", reply="Lovely.")
    detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    assert detail["style"]["style"] == "balanced"
    assert detail["pacing"]["reply_delay_min"] is not None
    assert detail["followups_enabled"] is True
    assert "scheduled_actions" in detail and "latest_ai_draft" in detail
    control = client.get(f"/api/inbox/conversations/{cid}/control", headers=HEADERS).json()
    assert control["style"]["style"] == "balanced"
    assert control["next_scheduled_action"] is None
    assert control["latest_ai_draft"] is not None
    html = client.get("/dashboard/").text
    for marker in (
        "Continuity controls", "Conversation memory", "Conversation style", "Next scheduled action",
        "saveConversationStyle", "cancelScheduledAction", "saveConversationPacing", "scheduleFollowup",
        "correctMemoryFact", "deleteMemoryFact", "Scheduled and sent actions", "Latest AI draft",
        "Scheduled - not sent yet", "Submitted - not delivered yet", "Delivered", "Failed - not sent",
    ):
        assert marker in html
    # Conversation detail shows an AI draft status, not a delivered status.
    db = SessionLocal()
    try:
        job = db.query(AIGenerationJob).filter_by(conversation_id=cid).order_by(AIGenerationJob.id.desc()).first()
        assert job is not None and job.draft_text
    finally:
        db.close()
