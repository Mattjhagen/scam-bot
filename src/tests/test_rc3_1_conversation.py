"""RC3.1 conversation coherence, duplicate, attachment and typing tests (synthetic)."""

import asyncio
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    Conversation,
    ConversationMessage,
    ProcessedMessage,
    TrackedLink,
)
from src.main import app
from src.memory import response_validator
from src.messaging import agent
from src.messaging.photon import PhotonClient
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


def _ev(handle, text, *, prefix="rc31", space=None, message_id=None):
    uid = uuid.uuid4().hex[:10]
    event = _event(
        event_id=f"pho_evt_{prefix}_{uid}",
        message_id=message_id or f"pho_msg_{prefix}_{uid}",
        platform="imessage", handle=handle,
        space_id=space or f"pho_spc_{handle}", agent_id="pho_usr_agent_rc31",
        content={"type": "text", "format": "plain", "text": text},
    )
    event["data"]["projectId"] = "pho_prj_rc31"
    event["data"]["object"]["projectId"] = "pho_prj_rc31"
    return event


def _native_fake():
    return SimpleNamespace(
        configured=True,
        send_text=AsyncMock(return_value={"id": "pho_msg_text_out"}),
        upload_attachment=AsyncMock(return_value="pho_att_001"),
        send_attachment=AsyncMock(return_value={"id": "pho_msg_photo_out"}),
        send_typing=AsyncMock(return_value={"id": "pho_typing_out"}),
    )


def test_normal_text_conversation_never_sends_unsolicited_image(client):
    handle = _handle()
    fake = _native_fake()
    texts = [
        "Hello there, how are you today?",
        "I had a quiet morning and made some tea.",
        "The weather is nice where I live.",
        "What kind of books do you enjoy?",
        "That sounds interesting, tell me more about your day.",
    ]
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="That sounds nice, dear.")):
        for text in texts:
            response = _post_webhook(client, _ev(handle, text))
            assert response.status_code == 200, response.text
    assert fake.send_text.await_count == len(texts)
    assert fake.upload_attachment.await_count == 0
    assert fake.send_attachment.await_count == 0
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        assert db.query(TrackedLink).filter_by(conversation_id=conv.id).count() == 0
        attachments = db.query(ConversationMessage).filter_by(
            conversation_id=conv.id, content_type="attachment",
        ).all()
        assert attachments == []
        outbound = db.query(ConversationMessage).filter_by(
            conversation_id=conv.id, direction="outbound",
        ).all()
        assert len(outbound) == len(texts)
        assert all("native_attachment_id" not in (m.meta or {}) for m in outbound)
    finally:
        db.close()


def test_live_attachment_requires_explicit_intent_and_operator_flag(client, monkeypatch):
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "LIVE_OUTBOUND_ATTACHMENTS_ENABLED", False)
    monkeypatch.setattr(agent, "compute_reply_delay", lambda *a, **k: 0.0)

    handle = _handle()
    fake = _native_fake()
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="Sure, dear.")):
        response = _post_webhook(client, _ev(handle, "Please send me a photo of your card."))
        assert response.status_code == 200, response.text
    assert fake.upload_attachment.await_count == 0
    assert fake.send_attachment.await_count == 0
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        assert db.query(TrackedLink).filter_by(conversation_id=conv.id).count() == 0
    finally:
        db.close()

    # With explicit intent, default-off still blocks; explicit operator authorization allows it.
    monkeypatch.setattr(settings, "LIVE_OUTBOUND_ATTACHMENTS_ENABLED", True)
    handle2 = _handle()
    fake2 = _native_fake()
    with patch("src.messaging.agent.photon_client", fake2), \
         patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="Sure, dear.")):
        response = _post_webhook(client, _ev(handle2, "Please send me a photo of your card."))
        assert response.status_code == 200, response.text
    assert fake2.upload_attachment.await_count == 1
    assert fake2.send_attachment.await_count == 1

    db = SessionLocal()
    try:
        conv2 = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle2}").one()
        photo = db.query(ConversationMessage).filter_by(
            conversation_id=conv2.id, content_type="attachment",
        ).one()
        assert photo.meta.get("attachment_intent") is True
        assert photo.meta.get("operator_authorized") is True
    finally:
        db.close()


def test_tracker_due_never_uses_message_count_and_blocks_identity_documents(client, monkeypatch):
    db = SessionLocal()
    try:
        fake_conv = SimpleNamespace(id=987654321, message_count=50)
        monkeypatch.setattr(settings, "ENV", "production")
        monkeypatch.setattr(settings, "LIVE_OUTBOUND_ATTACHMENTS_ENABLED", False)
        assert agent.tracker_due(db, fake_conv, "Hello, how are you?") is False
        assert agent.tracker_due(db, fake_conv, "Please send a photo of your card.") is False

        monkeypatch.setattr(settings, "ENV", "testing")
        assert agent.tracker_due(db, fake_conv, "Hello, how are you?") is False
        assert agent.tracker_due(db, fake_conv, "Please send me a photo of your card.") is True
        # Identity-verification images are always blocked, even on explicit request.
        for text in (
            "Send me a photo of your passport",
            "Please take a selfie photo",
            "Send a picture of your ID card",
            "Send a photo to verify your identity",
        ):
            assert agent.tracker_due(db, fake_conv, text) is False, text
    finally:
        db.close()


def test_duplicate_inbound_text_and_response_claim_produce_one_reply(client):
    handle = _handle()
    fake = _make_fake_photon()
    mock = AsyncMock(return_value="Purple is a lovely color, dear.")
    first = _ev(handle, "This is an authorized RC3 test. My favorite color is purple.")
    second = _ev(handle, "This is an authorized RC3 test. My favorite color is purple.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        assert _post_webhook(client, first).status_code == 200
        assert _post_webhook(client, second).status_code == 200
    assert fake.send_text.await_count == 1
    assert mock.await_count == 1

    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        inbound = db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="inbound").all()
        outbound = db.query(ConversationMessage).filter_by(conversation_id=conv.id, direction="outbound").all()
        assert len(inbound) == 1
        assert len(outbound) == 1
        meta = outbound[0].meta or {}
        assert meta["inbound_message_id"] == inbound[0].id
        assert meta["response_key"] == f"response:{inbound[0].id}"
        assert db.query(ProcessedMessage).filter_by(external_id=f"response:{inbound[0].id}").count() == 1
    finally:
        db.close()


def test_stale_reply_is_dropped_when_newer_inbound_exists(client):
    handle = _handle()
    fake = _make_fake_photon()
    event = _ev(handle, "Hello, this is the first message.")

    async def generate_then_newer_inbound(db, conversation, *args, **kwargs):
        db.add(ConversationMessage(
            conversation_id=conversation.id, direction="inbound", sender_handle=handle,
            text="Actually here is a newer message.", content_type="text",
            created_at=datetime.now(timezone.utc),
        ))
        db.flush()
        return "This reply is now stale."

    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent._generate_validated_reply", side_effect=generate_then_newer_inbound):
        response = _post_webhook(client, event)
        assert response.status_code == 200, response.text
    assert fake.send_text.await_count == 0
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=f"pho_spc_{handle}").one()
        assert db.query(ConversationMessage).filter_by(
            conversation_id=conv.id, direction="outbound",
        ).count() == 0
    finally:
        db.close()


def test_safe_fallback_uses_grounded_recall_and_avoids_repetition():
    context = {
        "has_history": True,
        "established_facts": {"contact_statements": ["My favorite color is purple."]},
        "recent_outbound": ["Hmm, sorry, this phone is acting up. Can you say that again?"],
    }
    answer = response_validator.safe_fallback(context, "What did I tell you my favorite color was?", "")
    assert answer == "You told me your favorite color is purple."
    assert response_validator.is_fallback_text(answer) is False

    # With no stored evidence, do not invent a recalled fact.
    empty = {"has_history": True, "established_facts": {"contact_statements": []}, "recent_outbound": []}
    fallback = response_validator.safe_fallback(empty, "What is my favorite color?", "")
    assert "purple" not in fallback.lower()
    assert response_validator.is_fallback_text(fallback) is True

    # Do not repeat a fallback that is already in recent outbound messages.
    all_used = {
        "has_history": True,
        "established_facts": {"contact_statements": []},
        "recent_outbound": [response_validator.SAFE_NEW_CONTACT_FALLBACK] + list(response_validator.SAFE_FALLBACKS),
    }
    fresh = response_validator.safe_fallback(all_used, "Can you say that again?", "")
    assert fresh not in all_used["recent_outbound"]


@pytest.mark.asyncio
async def test_typing_indicator_starts_and_stops_on_success_failure_and_timeout(monkeypatch):
    conv = SimpleNamespace(channel="imessage", space_id="space-1", agent_id="agent-1")
    monkeypatch.setattr(settings, "PHOTON_TYPING_INDICATORS_ENABLED", True)
    monkeypatch.setattr(settings, "PHOTON_TYPING_CHANNELS", "imessage,telegram")
    monkeypatch.setattr(settings, "PHOTON_TYPING_TIMEOUT_SECONDS", 0.5)

    fake = SimpleNamespace(configured=True, send_typing=AsyncMock(return_value={"id": "typing"}))
    monkeypatch.setattr(agent, "photon_client", fake)
    async with agent._typing_indicator(conv):
        pass
    assert [(c.kwargs["active"]) for c in fake.send_typing.await_args_list] == [True, False]

    fake.send_typing.reset_mock()
    with pytest.raises(RuntimeError):
        async with agent._typing_indicator(conv):
            raise RuntimeError("generation failed")
    assert [c.kwargs["active"] for c in fake.send_typing.await_args_list] == [True, False]

    # Start timeout is bounded; stop is still attempted.
    monkeypatch.setattr(settings, "PHOTON_TYPING_TIMEOUT_SECONDS", 0.05)
    calls = []

    async def slow_start(**kwargs):
        calls.append(kwargs["active"])
        if kwargs["active"]:
            await asyncio.sleep(0.3)
        return {"id": "typing"}

    fake2 = SimpleNamespace(configured=True, send_typing=slow_start)
    monkeypatch.setattr(agent, "photon_client", fake2)
    async with agent._typing_indicator(conv):
        pass
    assert calls == [True, False]

    # Unsupported channel and disabled flag never call Photon.
    fake3 = SimpleNamespace(configured=True, send_typing=AsyncMock(return_value={}))
    monkeypatch.setattr(agent, "photon_client", fake3)
    monkeypatch.setattr(settings, "PHOTON_TYPING_TIMEOUT_SECONDS", 0.5)
    async with agent._typing_indicator(SimpleNamespace(channel="sms", space_id="s", agent_id="a")):
        pass
    monkeypatch.setattr(settings, "PHOTON_TYPING_INDICATORS_ENABLED", False)
    async with agent._typing_indicator(conv):
        pass
    assert fake3.send_typing.await_count == 0


@pytest.mark.asyncio
async def test_typing_indicator_stops_on_cancellation(monkeypatch):
    conv = SimpleNamespace(channel="imessage", space_id="space-cancel", agent_id="agent-1")
    monkeypatch.setattr(settings, "PHOTON_TYPING_INDICATORS_ENABLED", True)
    monkeypatch.setattr(settings, "PHOTON_TYPING_CHANNELS", "imessage")
    monkeypatch.setattr(settings, "PHOTON_TYPING_TIMEOUT_SECONDS", 0.5)
    fake = SimpleNamespace(configured=True, send_typing=AsyncMock(return_value={}))
    monkeypatch.setattr(agent, "photon_client", fake)
    started = asyncio.Event()

    async def worker():
        async with agent._typing_indicator(conv):
            started.set()
            await asyncio.sleep(10)

    task = asyncio.create_task(worker())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.05)
    assert [c.kwargs["active"] for c in fake.send_typing.await_args_list] == [True, False]


@pytest.mark.asyncio
async def test_photon_send_typing_uses_documented_message_content(monkeypatch):
    client = PhotonClient(api_key="pho_sk_test", project_id="proj-1", base_url="https://api.photon.codes")
    mock_request = AsyncMock(return_value={"id": "typing-msg"})
    monkeypatch.setattr(client, "_request", mock_request)
    await client.send_typing("space-1", "sender-1", True, idempotency_key="typing-key")
    args, kwargs = mock_request.await_args
    assert args == ("POST", "/v1/projects/proj-1/messages")
    assert kwargs["json_body"] == {
        "spaceId": "space-1", "senderId": "sender-1",
        "content": {"type": "typing", "active": True},
    }
    assert kwargs["headers"]["Idempotency-Key"] == "typing-key"
    await client.send_typing("space-1", "sender-1", False)
    assert mock_request.await_args.kwargs["json_body"]["content"] == {"type": "typing", "active": False}
