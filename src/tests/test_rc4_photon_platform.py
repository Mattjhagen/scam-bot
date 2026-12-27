"""RC4 Phase 1: Photon platform compatibility tests (synthetic, no live provider calls)."""

import time
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import Conversation, WebhookEvent
from src.main import app
from src.messaging import agent
from src.messaging.photon import (
    API_VERSION,
    PhotonClient,
    PhotonError,
    channel_supports_attachments,
    channel_supports_typing,
)
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _post_webhook


@pytest.fixture(autouse=True)
def webhook_secret(monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def test_problem_json_classifies_uncertain_and_safe_retry_errors():
    unknown = PhotonError(
        "gateway timeout", status_code=504,
        body='{"code": "OPERATION_OUTCOME_UNKNOWN", "title": "Operation Outcome Unknown", "status": 504}',
    )
    assert unknown.code == "OPERATION_OUTCOME_UNKNOWN"
    assert unknown.outcome_unknown is True and unknown.safe_retryable is False

    in_progress = PhotonError("busy", status_code=409, body={"code": "IDEMPOTENCY_REQUEST_IN_PROGRESS"})
    assert in_progress.outcome_unknown is True

    rate_limited = PhotonError("slow down", status_code=429, body={"code": "RATE_LIMITED", "title": "Rate Limited"})
    assert rate_limited.outcome_unknown is False and rate_limited.safe_retryable is True
    assert rate_limited.code == "RATE_LIMITED"

    rejected = PhotonError("bad content", status_code=422, body={"code": "UNSUPPORTED_CONTENT"})
    assert rejected.outcome_unknown is False and rejected.safe_retryable is False

    # Transport failures have no HTTP status: the request may have reached Photon.
    transport = PhotonError("connection reset")
    assert transport.outcome_unknown is True and transport.safe_retryable is False

    server_error = PhotonError("internal error", status_code=500, body={"code": "INTERNAL_ERROR"})
    assert server_error.outcome_unknown is True


def test_photon_send_text_uses_documented_version_and_idempotency_contract(monkeypatch):
    client = PhotonClient(api_key="pho_sk_test", project_id="pho_prj_test", base_url="https://api.photon.codes")
    mock_request = AsyncMock(return_value={"id": "pho_msg_out", "status": "accepted"})
    monkeypatch.setattr(client, "_request", mock_request)
    result = __import__("asyncio").run(
        client.send_text("pho_spc_1", "pho_usr_agent", "Hello", idempotency_key="reply-pho_msg_in")
    )
    assert result["id"] == "pho_msg_out"
    args, kwargs = mock_request.await_args
    assert args == ("POST", "/v1/projects/pho_prj_test/messages")
    assert kwargs["json_body"] == {
        "spaceId": "pho_spc_1", "senderId": "pho_usr_agent",
        "content": {"type": "text", "format": "plain", "text": "Hello"},
    }
    assert "parentMessageId" not in kwargs["json_body"]
    assert kwargs["headers"]["Photon-Version"] == API_VERSION
    assert kwargs["headers"]["Idempotency-Key"] == "reply-pho_msg_in"


def test_channel_capability_gates_match_platform_rules():
    assert channel_supports_attachments("imessage") is True
    assert channel_supports_attachments("sms") is True
    assert channel_supports_attachments("telegram") is True
    assert channel_supports_attachments("whatsapp") is True
    assert channel_supports_attachments("whatsapp_business") is False
    assert channel_supports_typing("imessage") is True
    assert channel_supports_typing("telegram") is True
    assert channel_supports_typing("whatsapp") is False
    assert channel_supports_typing("whatsapp_business") is False


def test_whatsapp_business_never_prepares_outbound_attachments(monkeypatch):
    monkeypatch.setattr(settings, "ENV", "testing")
    db = SessionLocal()
    try:
        conv = SimpleNamespace(id=99112233, message_count=1, channel="whatsapp_business")
        assert agent.tracker_due(db, conv, "Please send me a photo of your card.") is False
        wa = SimpleNamespace(id=99112234, message_count=1, channel="whatsapp")
        assert agent.tracker_due(db, wa, "Please send me a photo of your card.") is True
    finally:
        db.close()


def test_inbound_content_types_are_parsed_safely():
    text, ctype, meta = agent.parse_inbound_content({
        "type": "group",
        "parts": [
            {"type": "text", "text": "Look at this"},
            {"type": "attachment", "attachmentId": "pho_att_1"},
        ],
    })
    assert ctype == "group" and "Look at this" in text and meta["attachment_ids"] == ["pho_att_1"]

    voice_text, voice_type, voice_meta = agent.parse_inbound_content({"type": "voice", "attachmentId": "pho_att_v"})
    assert voice_type == "voice" and voice_meta.get("voice") is True and voice_meta["attachment_ids"] == ["pho_att_v"]

    sticker_text, sticker_type, _ = agent.parse_inbound_content({"type": "sticker", "attachmentId": "pho_att_s"})
    assert sticker_type == "sticker" and "sticker" in sticker_text

    unknown_text, unknown_type, _ = agent.parse_inbound_content({"type": "brand_new_type"})
    assert unknown_type == "brand_new_type" and unknown_text

    # Reactions are not conversational text and are ignored.
    assert agent.parse_inbound_content({"type": "reaction"}) is None


def test_webhook_ignores_unsupported_event_api_version(client):
    uid = uuid.uuid4().hex[:10]
    event = _event(
        event_id=f"pho_evt_{uid}", message_id=f"pho_msg_{uid}",
        content={"type": "text", "format": "plain", "text": "Hello from a future contract"},
    )
    event["apiVersion"] = "2099-01-01"
    response = _post_webhook(client, event)
    assert response.status_code == 200
    assert response.json().get("ignored") == "unsupported_api_version"

    db = SessionLocal()
    try:
        stored = db.query(WebhookEvent).filter_by(event_id=f"pho_evt_{uid}").first()
        assert stored is not None and stored.processed is True
        assert db.query(Conversation).count() == 0
    finally:
        db.close()


def test_webhook_status_event_is_stored_and_deduplicated(client):
    uid = uuid.uuid4().hex[:10]
    event = {
        "id": f"pho_evt_status_{uid}",
        "type": "message.delivered",
        "apiVersion": API_VERSION,
        "source": "imessage.photon",
        "timestamp": "2026-07-01T12:00:00.000Z",
        "data": {"projectId": "pho_prj_test", "object": {"id": f"pho_msg_out_{uid}", "status": "delivered"}},
    }
    fake = SimpleNamespace(configured=True, send_text=AsyncMock(return_value={"id": "never"}))
    with patch("src.messaging.agent.photon_client", fake):
        first = _post_webhook(client, event)
        assert first.status_code == 200
        assert "duplicate" not in first.json()
        second = _post_webhook(client, event)
        assert second.status_code == 200
        assert second.json().get("duplicate") is True
        assert fake.send_text.await_count == 0
    db = SessionLocal()
    try:
        stored = db.query(WebhookEvent).filter_by(event_id=event["id"]).first()
        assert stored is not None and stored.processed is True
        assert db.query(Conversation).count() == 0
    finally:
        db.close()
