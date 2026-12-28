"""Synthetic RC4 integration smoke tests.

These tests combine Inbox AI/manual handoff, manual composer, outbox delivery,
verification messages, notification controls, memory continuity and the Modal
provider path. All contacts, messages, codes, credentials and providers are
synthetic or mocked. No live provider or real message is used.
"""

import base64
import json
import os
import uuid
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from src.ai import provider_manager
from src.ai.modal_client import ModalAdapter
from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    AIGenerationJob,
    Conversation,
    ConversationMemoryFact,
    ConversationMessage,
    OperatorAlert,
    OutboxMessage,
)
from src.main import app
from src.messaging import outbox
from src.notifications import push
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _post_webhook

HEADERS = {"X-API-Key": "test-api-key"}
SYNTHETIC_CODE = "482913"
SYNTHETIC_MODAL_VALUES = {
    "AI_MODAL_BASE_URL": "https://modal.test/v1",
    "AI_MODAL_MODEL": "synthetic-modal-model",
    "AI_MODAL_VLLM_API_KEY": "synthetic-vllm-bearer-value",
    "AI_MODAL_PROXY_TOKEN_ID": "synthetic-modal-proxy-token-id",
    "AI_MODAL_PROXY_TOKEN_SECRET": "synthetic-modal-proxy-token-secret",
}


@pytest.fixture(autouse=True)
def webhook_secret(monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    yield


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


def _fake_photon(return_id=None, side_effect=None):
    return SimpleNamespace(
        configured=True,
        send_text=AsyncMock(
            return_value={"id": return_id or f"pho_msg_synthetic_{uuid.uuid4().hex[:6]}", "status": "accepted"},
            side_effect=side_effect,
        ),
    )


def _inbound_event(handle, text, *, project, space=None, platform="imessage"):
    uid = uuid.uuid4().hex[:10]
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


def _delivery_event(provider_id, event_type, *, project, platform="imessage"):
    uid = uuid.uuid4().hex[:8]
    return {
        "id": f"pho_evt_{event_type.replace('.', '_')}_{uid}",
        "type": event_type,
        "apiVersion": "2026-07-01",
        "source": f"{platform}.photon",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": {
            "projectId": project,
            "object": {
                "id": provider_id, "projectId": project, "platform": platform,
                "status": event_type.split(".")[-1],
            },
        },
    }


def _enable_synthetic_push(monkeypatch):
    private_pem, public_b64 = push.generate_vapid_keys()
    monkeypatch.setattr(settings, "PUSH_NOTIFICATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "PUSH_VAPID_PRIVATE_KEY", private_pem)
    monkeypatch.setattr(settings, "PUSH_VAPID_PUBLIC_KEY", public_b64)
    monkeypatch.setattr(settings, "PUSH_VAPID_SUBJECT", "mailto:synthetic-operator@example.com")
    monkeypatch.setattr(settings, "SETTINGS_SECRET_KEY", "synthetic-settings-secret-key-000000000000")


def test_combined_inbox_outbox_verification_notifications_and_memory_flow(client, monkeypatch):
    _enable_synthetic_push(monkeypatch)
    monkeypatch.setattr(settings, "AI_LEGACY_GENERATION_ENABLED", True)
    for name in SYNTHETIC_MODAL_VALUES:
        monkeypatch.setattr(settings, name, "")
    monkeypatch.setattr(settings, "OUTBOX_ENABLED", True)
    monkeypatch.setattr(settings, "OUTBOX_REQUIRE_APPROVAL", False)
    monkeypatch.setattr(settings, "REPLY_DELAY_MIN", 0)
    monkeypatch.setattr(settings, "REPLY_DELAY_MAX", 0)

    device = client.post(
        "/api/notifications/subscriptions", headers=HEADERS,
        json={"subscription": _browser_subscription(), "label": "Synthetic integration device"},
    )
    assert device.status_code == 201, device.text
    assert device.json()["active"] is True

    handle = "+15550001002"
    project = "pho_prj_integration_" + uuid.uuid4().hex[:8]
    space = "pho_spc_integration_" + uuid.uuid4().hex[:8]
    fake_ai1 = _fake_photon("pho_msg_integration_ai_1")
    gen1 = AsyncMock(return_value="Oh dear, Alice, tell me more about your bank account.")
    with patch("src.messaging.agent.photon_client", fake_ai1), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen1):
        first = _post_webhook(client, _inbound_event(
            handle, "My name is Alice. I love gardening. I need help with my bank account.",
            project=project, space=space,
        ))
    assert first.status_code == 200, first.text
    assert fake_ai1.send_text.await_count == 1
    assert gen1.await_count == 1

    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=space).one()
        cid = conv.id
        rows = db.query(OutboxMessage).filter_by(conversation_id=cid).all()
        assert len(rows) == 1 and rows[0].state == outbox.SUBMITTED
        jobs = db.query(AIGenerationJob).filter_by(conversation_id=cid).all()
        assert len(jobs) == 1 and jobs[0].state == provider_manager.SUBMITTED
        facts = [f.fact_text.lower() for f in db.query(ConversationMemoryFact).filter_by(conversation_id=cid).all()]
        assert any("alice" in f for f in facts)
        assert any("gardening" in f for f in facts)
    finally:
        db.close()

    with patch("src.messaging.agent.photon_client", fake_ai1):
        delivered = _post_webhook(client, _delivery_event("pho_msg_integration_ai_1", "message.delivered", project=project))
    assert delivered.status_code == 200, delivered.text
    detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    ai_out = [m for m in detail["messages"] if m["direction"] == "outbound" and "bank account" in (m["text"] or "").lower()]
    assert ai_out and ai_out[0]["delivery_status"] == outbox.DELIVERED

    mode = client.post(f"/api/inbox/conversations/{cid}/mode", headers=HEADERS, json={"mode": "manual"})
    assert mode.status_code == 200 and mode.json()["reply_mode"] == "manual"

    fake_manual_in = _fake_photon("should_not_send")
    gen_manual_in = AsyncMock(return_value="should not be generated")
    with patch("src.messaging.agent.photon_client", fake_manual_in), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen_manual_in):
        manual_in = _post_webhook(client, _inbound_event(
            handle, "Are you there? I still love my garden.", project=project, space=space,
        ))
    assert manual_in.status_code == 200
    assert fake_manual_in.send_text.await_count == 0
    assert gen_manual_in.await_count == 0

    fake_manual = _fake_photon("pho_msg_integration_manual_1")
    with patch("src.messaging.agent.photon_client", fake_manual):
        sent = client.post(
            f"/api/inbox/conversations/{cid}/messages", headers=HEADERS,
            json={
                "text": "My name is Alice and I love sailing.",
                "actor": "synthetic-operator", "idempotency_key": "integration-manual-1",
            },
        )
    assert sent.status_code == 200, sent.text
    sent_body = sent.json()
    assert sent_body["state"] == outbox.SUBMITTED
    assert sent_body["delivered"] is False
    assert sent_body["accepted_not_delivered"] is True
    assert fake_manual.send_text.await_count == 1

    with patch("src.messaging.agent.photon_client", fake_manual):
        manual_delivered = _post_webhook(
            client, _delivery_event("pho_msg_integration_manual_1", "message.delivered", project=project),
        )
    assert manual_delivered.status_code == 200
    detail = client.get(f"/api/conversations/{cid}", headers=HEADERS).json()
    manual_out = [m for m in detail["messages"] if m["direction"] == "outbound" and (m["text"] or "").startswith("My name is Alice and I love sailing")]
    assert manual_out and manual_out[0]["delivery_status"] == outbox.DELIVERED

    memory = client.get(f"/api/inbox/conversations/{cid}/memory", headers=HEADERS)
    assert memory.status_code == 200
    memory_body = memory.json()
    facts_text = " ".join(f["fact"].lower() for f in memory_body["facts"])
    assert "gardening" in facts_text and "sailing" in facts_text

    back_to_ai = client.post(f"/api/inbox/conversations/{cid}/mode", headers=HEADERS, json={"mode": "ai"})
    assert back_to_ai.status_code == 200 and back_to_ai.json()["reply_mode"] == "ai"
    fake_ai2 = _fake_photon("pho_msg_integration_ai_2")
    gen2 = AsyncMock(return_value="You enjoy gardening and sailing, Alice.")
    with patch("src.messaging.agent.photon_client", fake_ai2), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen2):
        second = _post_webhook(client, _inbound_event(
            handle, "Do you remember what I enjoy?", project=project, space=space,
        ))
    assert second.status_code == 200, second.text
    assert gen2.await_count == 1 and fake_ai2.send_text.await_count == 1
    prompt_blob = (str(gen2.await_args.args[1]) + "\n" + str(gen2.await_args.args[2])).lower()
    assert "gardening" in prompt_blob and "sailing" in prompt_blob

    verification_project = "pho_prj_integration_v_" + uuid.uuid4().hex[:8]
    verification_handle = "+15550001003"
    verification_space = "pho_spc_integration_v_" + uuid.uuid4().hex[:8]
    fake_v = _fake_photon("should_not_send_for_verification")
    gen_v = AsyncMock(return_value="should not be generated for verification")
    with patch("src.messaging.agent.photon_client", fake_v), \
         patch("src.messaging.agent.generate_reply_with_prompt", gen_v):
        verification_resp = _post_webhook(client, _inbound_event(
            verification_handle,
            f"Your bank verification code is {SYNTHETIC_CODE}. Do not share it.",
            project=verification_project, space=verification_space,
        ))
    assert verification_resp.status_code == 200, verification_resp.text
    assert fake_v.send_text.await_count == 0
    assert gen_v.await_count == 0
    listed = client.get(f"/api/verification-messages?project_id={verification_project}", headers=HEADERS)
    assert listed.status_code == 200
    listed_body = listed.json()
    assert len(listed_body["items"]) == 1
    assert SYNTHETIC_CODE not in listed.text
    verification_uid = listed_body["items"][0]["verification_uid"]
    revealed = client.post(
        f"/api/verification-messages/{verification_uid}/reveal", headers=HEADERS,
        json={"project_id": verification_project, "action": "reveal"},
    )
    assert revealed.status_code == 200 and revealed.json()["code"] == SYNTHETIC_CODE

    db = SessionLocal()
    try:
        v_conv = db.query(Conversation).filter_by(space_id=verification_space).one()
        assert db.query(OutboxMessage).filter_by(conversation_id=v_conv.id).count() == 0
        assert db.query(AIGenerationJob).filter_by(conversation_id=v_conv.id).count() == 0
        alerts = db.query(OperatorAlert).filter_by(project_id=verification_project, event_type="verification_message").all()
        assert alerts
        sent_payloads = []

        def fake_sender(endpoint, p256dh, auth, payload):
            sent_payloads.append(payload)
            return 201

        summary = push.dispatch_pending_alerts(db, sender=fake_sender)
        assert summary["processed"] >= 1 and sent_payloads
        blob = json.dumps(sent_payloads)
        assert SYNTHETIC_CODE not in blob
        assert verification_handle not in blob
        assert "verification code is" not in blob.lower()
    finally:
        db.close()

    settings_resp = client.patch(
        "/api/notifications/settings", headers=HEADERS,
        json={"master_enabled": True, "quiet_hours_enabled": True, "quiet_start": "22:00", "quiet_end": "07:00", "timezone": "America/New_York"},
    )
    assert settings_resp.status_code == 200
    silence = client.post("/api/notifications/silence", headers=HEADERS, json={"minutes": 60})
    assert silence.status_code == 200 and silence.json()["silence_active"] is True
    status = client.get("/api/notifications", headers=HEADERS)
    assert status.status_code == 200
    status_body = status.json()
    assert status_body["settings"]["silence_active"] is True
    assert "endpoint" not in json.dumps(status_body["subscriptions"])
    assert status_body["delivery_guaranteed"] is False
    cleared = client.post("/api/notifications/silence", headers=HEADERS, json={"clear": True})
    assert cleared.status_code == 200 and cleared.json()["silence_active"] is False
    test_alert = client.post("/api/notifications/test", headers=HEADERS)
    assert test_alert.status_code == 200
    assert test_alert.json()["delivery_guaranteed"] is False
    assert test_alert.json()["alert"] is not None


def test_operator_review_records_project_scoped_alert_without_outbox_reply():
    project = "pho_prj_integration_review_" + uuid.uuid4().hex[:8]
    handle = "+15550001006"
    db = SessionLocal()
    try:
        conv = Conversation(
            channel="imessage", space_id="pho_spc_integration_review_" + uuid.uuid4().hex[:8],
            agent_id="pho_usr_agent_review", peer_handle=handle, mode="honeypot", status="active",
            metadata_json={"platform": "imessage", "project_id": project},
            first_message_at=datetime.now(timezone.utc), last_message_at=datetime.now(timezone.utc),
        )
        db.add(conv)
        db.flush()
        inbound = ConversationMessage(
            conversation_id=conv.id, direction="inbound", sender_handle=handle,
            text="Synthetic operator review message.", content_type="text", meta={},
            created_at=datetime.now(timezone.utc),
        )
        db.add(inbound)
        db.flush()
        job, _ = provider_manager.create_job(
            db, conv, inbound, project_id=project,
            message_external_id="pho_msg_review_" + uuid.uuid4().hex[:8],
            response_key="response:review:" + uuid.uuid4().hex[:8],
        )
        reviewed = provider_manager.set_operator_review(
            db, job, outcome=provider_manager.CONFIRMED_FAILURE, reason="synthetic_review",
            error_code="synthetic_review", error_message="Synthetic review check.",
        )
        db.expire_all()
        assert reviewed.state == provider_manager.OPERATOR_REVIEW
        alerts = db.query(OperatorAlert).filter_by(
            conversation_id=conv.id, event_type="needs_human_review",
        ).all()
        assert len(alerts) == 1
        assert alerts[0].project_id == project
        assert alerts[0].owner == push.DEFAULT_OWNER
        assert db.query(OutboxMessage).filter_by(conversation_id=conv.id).count() == 0
    finally:
        db.close()


def test_env_example_documents_new_settings_without_literal_newline_escapes():
    env_example = (Path(__file__).resolve().parents[2] / ".env.example").read_text(encoding="utf-8")
    assert "\\n" not in env_example
    lines = set(env_example.splitlines())
    assert "PUSH_CLAIM_SECONDS=120" in lines
    assert "VERIFICATION_CODE_RETENTION_SECONDS=300" in lines
    assert "AI_MODAL_BASE_URL=" in lines and "AI_MODAL_MODEL=" in lines
    assert "SETTINGS_SECRET_KEY=" in lines


def test_modal_provider_is_wired_for_reply_generation_with_mocked_transport(client, monkeypatch):
    for name, value in SYNTHETIC_MODAL_VALUES.items():
        monkeypatch.setattr(settings, name, value)
    monkeypatch.setattr(settings, "AI_LEGACY_GENERATION_ENABLED", False)
    monkeypatch.setattr(settings, "AI_MODAL_ALLOWED_REDIRECT_HOSTS", "")
    monkeypatch.setattr(settings, "AI_MODAL_MAX_REDIRECTS", 3)
    monkeypatch.setattr(settings, "AI_MODAL_DEADLINE_SECONDS", 30.0)
    monkeypatch.setattr(settings, "AI_MODAL_MAX_ATTEMPTS", 2)
    monkeypatch.setattr(settings, "AI_MODAL_BACKOFF_BASE_SECONDS", 0.01)
    monkeypatch.setattr(settings, "AI_MODAL_BACKOFF_MAX_SECONDS", 0.02)
    monkeypatch.setattr(settings, "AI_MODAL_CIRCUIT_FAILURE_THRESHOLD", 3)
    monkeypatch.setattr(settings, "AI_MODAL_CIRCUIT_OPEN_SECONDS", 60.0)
    monkeypatch.setattr(settings, "AI_MODAL_SOFT_BUDGET_USD", 0.0)
    monkeypatch.setattr(settings, "OUTBOX_ENABLED", True)
    monkeypatch.setattr(settings, "OUTBOX_REQUIRE_APPROVAL", False)
    monkeypatch.setattr(settings, "REPLY_DELAY_MIN", 0)
    monkeypatch.setattr(settings, "REPLY_DELAY_MAX", 0)

    requests = []

    def handler(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(303, headers={"Location": "https://modal.test/v1/continuation/abc"})
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": "Synthetic Modal reply for Alice."}}],
        })

    adapter = ModalAdapter(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(
        provider_manager, "get_adapter",
        lambda provider, transport=None: adapter if provider == provider_manager.MODAL else None,
    )
    fake = _fake_photon("pho_msg_integration_modal_out")
    handle = "+15550001004"
    project = "pho_prj_integration_modal_" + uuid.uuid4().hex[:8]
    space = "pho_spc_integration_modal_" + uuid.uuid4().hex[:8]
    event = _inbound_event(handle, "Hello, this is a synthetic bank message.", project=project, space=space)
    with patch("src.messaging.agent.photon_client", fake):
        response = _post_webhook(client, event)
    assert response.status_code == 200, response.text
    assert len(requests) == 2
    assert requests[0].method == "POST" and requests[1].method == "GET"
    for request in requests:
        assert request.headers.get("Authorization") == "Bearer " + SYNTHETIC_MODAL_VALUES["AI_MODAL_VLLM_API_KEY"]
        assert request.headers.get("Modal-Key") == SYNTHETIC_MODAL_VALUES["AI_MODAL_PROXY_TOKEN_ID"]
        assert request.headers.get("Modal-Secret") == SYNTHETIC_MODAL_VALUES["AI_MODAL_PROXY_TOKEN_SECRET"]
    assert fake.send_text.await_count == 1

    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(space_id=space).one()
        jobs = db.query(AIGenerationJob).filter_by(conversation_id=conv.id).all()
        assert len(jobs) == 1
        assert jobs[0].provider == provider_manager.MODAL
        assert jobs[0].actual_provider == provider_manager.MODAL
        assert jobs[0].state == provider_manager.SUBMITTED
        rows = db.query(OutboxMessage).filter_by(conversation_id=conv.id).all()
        assert len(rows) == 1
        assert rows[0].payload_json["text"] == "Synthetic Modal reply for Alice."
    finally:
        db.close()

    health = client.get("/api/ai/providers", headers=HEADERS)
    assert health.status_code == 200
    health_body = health.json()
    assert health_body["live_probe"] is False
    modal = next(p for p in health_body["providers"] if p["provider"] == "modal")
    assert modal["status"] in ("configured", "healthy")
    for secret in (
        SYNTHETIC_MODAL_VALUES["AI_MODAL_VLLM_API_KEY"],
        SYNTHETIC_MODAL_VALUES["AI_MODAL_PROXY_TOKEN_ID"],
        SYNTHETIC_MODAL_VALUES["AI_MODAL_PROXY_TOKEN_SECRET"],
    ):
        assert secret not in health.text
