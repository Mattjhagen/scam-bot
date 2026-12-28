"""RC4 AI provider manager tests.

All contacts, messages and providers are synthetic. HTTP redirects use the real
httpx.AsyncClient with an in-process MockTransport. No real Modal, Groq or Ollama
call is made and no charge is created.
"""

import asyncio
import logging
import os
import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from src.ai import modal_client, provider_manager
from src.ai.modal_client import ModalAdapter, ProviderCallResult, estimate_modal_cost
from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    AIGenerationJob,
    AIProviderState,
    Conversation,
    ConversationMessage,
    OutboxMessage,
)
from src.main import app
from src.messaging import agent, outbox
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _post_webhook
from src.tests.test_rc4_inbox_control import _inbound_event

HEADERS = {"X-API-Key": "test-api-key"}
SECRET_VLLM = "vllm-secret-value-1234"
SECRET_TOKEN_ID = "tok-id-5678"
SECRET_TOKEN_SECRET = "tok-secret-9012"


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def modal_test_settings(monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "AI_MODAL_BASE_URL", "https://modal.test/v1")
    monkeypatch.setattr(settings, "AI_MODAL_MODEL", "test-model")
    monkeypatch.setattr(settings, "AI_MODAL_VLLM_API_KEY", SECRET_VLLM)
    monkeypatch.setattr(settings, "AI_MODAL_PROXY_TOKEN_ID", SECRET_TOKEN_ID)
    monkeypatch.setattr(settings, "AI_MODAL_PROXY_TOKEN_SECRET", SECRET_TOKEN_SECRET)
    monkeypatch.setattr(settings, "AI_MODAL_ALLOWED_REDIRECT_HOSTS", "")
    monkeypatch.setattr(settings, "AI_MODAL_MAX_REDIRECTS", 3)
    monkeypatch.setattr(settings, "AI_MODAL_DEADLINE_SECONDS", 300.0)
    monkeypatch.setattr(settings, "AI_MODAL_MAX_ATTEMPTS", 3)
    monkeypatch.setattr(settings, "AI_MODAL_BACKOFF_BASE_SECONDS", 0.01)
    monkeypatch.setattr(settings, "AI_MODAL_BACKOFF_MAX_SECONDS", 0.02)
    monkeypatch.setattr(settings, "AI_MODAL_CIRCUIT_FAILURE_THRESHOLD", 3)
    monkeypatch.setattr(settings, "AI_MODAL_CIRCUIT_OPEN_SECONDS", 60.0)
    monkeypatch.setattr(settings, "AI_MODAL_SOFT_BUDGET_USD", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_GPU_USD_PER_SECOND", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_CPU_USD_PER_SECOND", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_MEMORY_USD_PER_GB_SECOND", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_STARTUP_USD_PER_SECOND", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_QUEUE_USD_PER_SECOND", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_INPUT_USD_PER_1M_TOKENS", 0.0)
    monkeypatch.setattr(settings, "AI_MODAL_OUTPUT_USD_PER_1M_TOKENS", 0.0)
    monkeypatch.setattr(settings, "AI_FALLBACK_GROQ_ENABLED", False)
    monkeypatch.setattr(settings, "AI_FALLBACK_OLLAMA_ENABLED", False)
    monkeypatch.setattr(settings, "AI_LEGACY_GENERATION_ENABLED", False)
    monkeypatch.setattr(settings, "OUTBOX_ENABLED", True)
    yield


def _ok_response(text="Synthetic generated reply.", usage=None):
    body = {"choices": [{"message": {"role": "assistant", "content": text}}]}
    if usage:
        body["usage"] = usage
    return httpx.Response(200, json=body)


def _patch_modal(monkeypatch, handler):
    adapter = ModalAdapter(transport=httpx.MockTransport(handler))
    monkeypatch.setattr(provider_manager, "get_adapter", lambda provider, transport=None: adapter if provider == provider_manager.MODAL else None)
    return adapter


def _fake_photon(send_return=None, send_side_effect=None):
    return SimpleNamespace(
        configured=True,
        send_text=AsyncMock(
            return_value=send_return if send_return is not None else {"id": "pho_msg_out_ai_1"},
            side_effect=send_side_effect,
        ),
    )


def _seed_job(text="Hello, this is your bank fraud department.", provider="modal"):
    project = "pho_prj_ai_" + uuid.uuid4().hex[:8]
    handle = "+1415" + str(uuid.uuid4().int)[:6]
    db = SessionLocal()
    try:
        conv = Conversation(
            channel="imessage", space_id=f"pho_spc_{uuid.uuid4().hex[:8]}", agent_id="pho_usr_agent_ai",
            peer_handle=handle, mode="honeypot", status="active",
            metadata_json={"platform": "imessage", "project_id": project},
            first_message_at=datetime.now(timezone.utc), last_message_at=datetime.now(timezone.utc),
        )
        db.add(conv)
        db.flush()
        inbound = ConversationMessage(
            conversation_id=conv.id, direction="inbound", sender_handle=handle, text=text,
            content_type="text", external_id="pho_msg_in_" + uuid.uuid4().hex[:8],
            meta={}, created_at=datetime.now(timezone.utc),
        )
        db.add(inbound)
        db.flush()
        job, _ = provider_manager.create_job(
            db, conv, inbound, project_id=project, message_external_id=inbound.external_id,
            response_key=f"response:{inbound.id}", provider=provider,
        )
        return {"job_id": job.job_id, "conversation_id": conv.id, "message_id": inbound.id, "project_id": project, "handle": handle}
    finally:
        db.close()


def _job(job_id):
    db = SessionLocal()
    try:
        db.expire_all()
        return db.query(AIGenerationJob).filter_by(job_id=job_id).one()
    finally:
        db.close()


def _outbox_rows(conversation_id):
    db = SessionLocal()
    try:
        return db.query(OutboxMessage).filter_by(conversation_id=conversation_id).all()
    finally:
        db.close()


class FakeFallback:
    name = "groq"
    approved = True

    def __init__(self):
        self.calls = 0

    async def generate(self, messages, *, deadline_seconds=None, max_tokens=160):
        self.calls += 1
        return ProviderCallResult(ok=True, text="Approved fallback reply.", provider=self.name, latency_ms=5, usage={})


# --- Modal client: 303 continuation, redirect safety, headers, costs ----------------------

@pytest.mark.asyncio
async def test_modal_303_is_continued_with_get_and_all_three_headers(monkeypatch):
    monkeypatch.setattr(settings, "AI_MODAL_ALLOWED_REDIRECT_HOSTS", "*.modal.test")
    monkeypatch.setattr(settings, "AI_MODAL_GPU_USD_PER_SECOND", 1.0)
    monkeypatch.setattr(settings, "AI_MODAL_CPU_USD_PER_SECOND", 0.5)
    monkeypatch.setattr(settings, "AI_MODAL_MEMORY_USD_PER_GB_SECOND", 0.25)
    monkeypatch.setattr(settings, "AI_MODAL_STARTUP_USD_PER_SECOND", 0.1)
    monkeypatch.setattr(settings, "AI_MODAL_INPUT_USD_PER_1M_TOKENS", 1.0)
    monkeypatch.setattr(settings, "AI_MODAL_OUTPUT_USD_PER_1M_TOKENS", 2.0)
    requests = []

    def handler(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(303, headers={"Location": "https://cold.modal.test/v1/generations/job-1"})
        return _ok_response("Cold-start reply.", usage={
            "prompt_tokens": 10, "completion_tokens": 20,
            "gpu_seconds": 2, "cpu_seconds": 1, "memory_gb_seconds": 4, "startup_seconds": 5,
        })

    adapter = ModalAdapter(transport=httpx.MockTransport(handler))
    result = await adapter.generate([{"role": "user", "content": "hello"}], deadline_seconds=5)
    assert result.ok is True and result.text == "Cold-start reply."
    assert result.response_meta["redirect_hops"] == 1
    assert len(requests) == 2
    assert requests[0].method == "POST" and requests[1].method == "GET"
    assert requests[1].content in (b"", None)
    for request in requests:
        assert request.headers["Authorization"] == f"Bearer {SECRET_VLLM}"
        assert request.headers["Modal-Key"] == SECRET_TOKEN_ID
        assert request.headers["Modal-Secret"] == SECRET_TOKEN_SECRET
    assert requests[1].url.host == "cold.modal.test"
    estimate = estimate_modal_cost(result.usage, 1000)
    assert estimate["is_estimate"] is True and estimate["authoritative_source"] == "Modal billing"
    assert estimate["components"]["gpu_seconds"] == 2
    assert estimate["components"]["cpu_seconds"] == 1
    assert estimate["components"]["memory_gb_seconds"] == 4
    assert estimate["components"]["startup_seconds"] == 5
    assert estimate["estimated_cost_usd"] == pytest.approx(4.00005)


@pytest.mark.asyncio
@pytest.mark.parametrize("location,code", [
    ("https://evil.example/continue", "redirect_untrusted_host"),
    ("http://modal.test/continue", "redirect_insecure_scheme"),
    ("https://modal.test:8443/continue", "redirect_invalid"),
])
async def test_modal_303_to_untrusted_target_is_not_followed_and_never_gets_credentials(location, code):
    requests = []

    def handler(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(303, headers={"Location": location})
        raise AssertionError("untrusted redirect must not be followed")

    adapter = ModalAdapter(transport=httpx.MockTransport(handler))
    result = await adapter.generate([{"role": "user", "content": "hello"}], deadline_seconds=5)
    assert len(requests) == 1
    assert result.ok is False and result.unknown is True and result.confirmed_failure is False
    assert result.error_code == code
    assert SECRET_VLLM not in (result.error_message or "")
    assert SECRET_TOKEN_SECRET not in (result.error_message or "")


@pytest.mark.asyncio
async def test_modal_303_redirect_loop_is_bounded():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(303, headers={"Location": "https://modal.test/v1/same"})

    adapter = ModalAdapter(transport=httpx.MockTransport(handler))
    result = await adapter.generate([{"role": "user", "content": "hello"}], deadline_seconds=5)
    assert result.unknown is True and result.error_code == "redirect_limit_exceeded"
    assert len(calls) == 4  # initial POST + 3 allowed continuations


@pytest.mark.asyncio
async def test_modal_insecure_base_url_and_missing_config_never_call():
    settings.AI_MODAL_BASE_URL = "http://modal.test/v1"
    adapter = ModalAdapter(transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(AssertionError("no call"))))
    result = await adapter.generate([{"role": "user", "content": "x"}], deadline_seconds=5)
    assert result.confirmed_failure is True and result.retryable is False
    assert result.error_code == "modal_url_insecure"


# --- Jobs, retries, circuit breaker, unknown outcomes, fallback --------------------------

@pytest.mark.asyncio
async def test_job_is_persisted_before_provider_call_and_submitted_once(monkeypatch, caplog):
    seen_at_request = {}

    def handler(request):
        db = SessionLocal()
        try:
            row = db.query(AIGenerationJob).order_by(AIGenerationJob.id.desc()).first()
            seen_at_request["state"] = row.state
            seen_at_request["attempt_count"] = row.attempt_count
            seen_at_request["request_started_at"] = row.request_started_at
        finally:
            db.close()
        return _ok_response("Persisted job reply.")

    _patch_modal(monkeypatch, handler)
    fake = _fake_photon()
    seed = _seed_job()
    caplog.set_level(logging.INFO)
    with patch("src.messaging.agent.photon_client", fake):
        job = await agent.process_generation_job(seed["job_id"])
        await agent.process_generation_job(seed["job_id"])
        await agent.resume_pending_generation_jobs()
    assert seen_at_request["state"] == "running"
    assert seen_at_request["attempt_count"] == 1
    assert seen_at_request["request_started_at"] is not None
    assert job.state == "submitted" and job.outcome == "success"
    rows = _outbox_rows(seed["conversation_id"])
    assert len(rows) == 1
    assert fake.send_text.await_count == 1
    text = (caplog.text or "")
    assert "bank fraud department" not in text
    assert SECRET_VLLM not in text and SECRET_TOKEN_SECRET not in text


@pytest.mark.asyncio
async def test_invalid_credentials_are_confirmed_failure_open_circuit_and_keep_secrets_out(monkeypatch, caplog, client):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(401, json={"error": "bad key"})

    _patch_modal(monkeypatch, handler)
    seed = _seed_job()
    caplog.set_level(logging.DEBUG)
    job = await agent.process_generation_job(seed["job_id"])
    assert job.state == "operator_review"
    assert job.outcome == "confirmed_failure" and job.last_error_code == "invalid_credentials"
    assert job.attempt_count == 1  # non-retryable
    assert len(calls) == 1
    db = SessionLocal()
    try:
        state = db.query(AIProviderState).filter_by(provider="modal").one()
        assert state.circuit_state == "open" and state.consecutive_failures == 1
    finally:
        db.close()

    # A new job does not call Modal while the circuit is open.
    seed2 = _seed_job()
    job2 = await agent.process_generation_job(seed2["job_id"])
    assert job2.state == "operator_review" and job2.operator_reason == "circuit_open"
    assert len(calls) == 1

    for secret in (SECRET_VLLM, SECRET_TOKEN_ID, SECRET_TOKEN_SECRET):
        assert secret not in (job.last_error or "")
        assert secret not in (caplog.text or "")
    health = client.get("/api/ai/providers/health", headers=HEADERS)
    assert health.status_code == 200
    for secret in (SECRET_VLLM, SECRET_TOKEN_ID, SECRET_TOKEN_SECRET):
        assert secret not in health.text
    assert "bank fraud department" not in health.text
    modal = next(p for p in health.json()["providers"] if p["provider"] == "modal")
    assert modal["status"] == "circuit_open"
    assert modal["live_probe"] is False
    assert modal["credentials_configured"] == {
        "vllm_bearer_key": True, "modal_proxy_token_id": True, "modal_proxy_token_secret": True,
    }


@pytest.mark.asyncio
async def test_confirmed_failures_retry_bounded_with_backoff_then_open_circuit(monkeypatch):
    monkeypatch.setattr(settings, "AI_MODAL_MAX_ATTEMPTS", 4)
    monkeypatch.setattr(settings, "AI_MODAL_CIRCUIT_FAILURE_THRESHOLD", 2)
    monkeypatch.setattr(settings, "AI_MODAL_BACKOFF_BASE_SECONDS", 2.0)
    monkeypatch.setattr(settings, "AI_MODAL_BACKOFF_MAX_SECONDS", 5.0)
    calls = []
    delays = []

    def handler(request):
        calls.append(request)
        return httpx.Response(503, json={"error": "cold"})

    async def fake_sleep(seconds):
        delays.append(seconds)
        # Advance simulated time so a scheduled retry becomes due.
        db = SessionLocal()
        try:
            db.query(AIGenerationJob).filter_by(state="retry_wait").update({
                AIGenerationJob.next_attempt_at: provider_manager._utcnow() - timedelta(seconds=1),
            })
            db.commit()
        finally:
            db.close()

    _patch_modal(monkeypatch, handler)
    monkeypatch.setattr(provider_manager, "_sleep", fake_sleep)
    seed = _seed_job()
    job = await agent.process_generation_job(seed["job_id"])
    assert job.state == "operator_review"
    assert job.outcome == "confirmed_failure" and job.last_error_code == "provider_unavailable"
    assert job.attempt_count == 2 and len(calls) == 2
    assert len(delays) == 1 and 0 < delays[0] <= 2.0  # base backoff, bounded; no retry after circuit opens

    seed2 = _seed_job()
    job2 = await agent.process_generation_job(seed2["job_id"])
    assert job2.state == "operator_review" and job2.operator_reason == "circuit_open"
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_deadline_is_unknown_no_auto_retry_and_can_use_approved_fallback(monkeypatch):
    monkeypatch.setattr(settings, "AI_MODAL_DEADLINE_SECONDS", 0.05)
    calls = []

    async def slow_handler(request):
        calls.append(request)
        await asyncio.sleep(0.3)
        return _ok_response("Late Modal reply.")

    _patch_modal(monkeypatch, slow_handler)
    seed = _seed_job()
    job = await agent.process_generation_job(seed["job_id"])
    assert job.state == "operator_review"
    assert job.outcome == "unknown" and job.operator_reason == "deadline_exceeded"
    assert job.attempt_count == 1 and len(calls) == 1
    assert not _outbox_rows(seed["conversation_id"])  # no invented reply

    # With a verified fallback, the deadline permits fallback. The late primary result
    # must not produce a second reply or change the fallback draft.
    fallback = FakeFallback()
    monkeypatch.setattr(provider_manager, "get_fallback_adapters", lambda: [fallback])
    seed2 = _seed_job()
    fake = _fake_photon({"id": "pho_fallback_out"})
    with patch("src.messaging.agent.photon_client", fake):
        job2 = await agent.process_generation_job(seed2["job_id"])
        await agent.process_generation_job(seed2["job_id"])
        await agent.resume_pending_generation_jobs()
        await asyncio.sleep(0.35)  # allow any late work to finish
    assert job2.state == "submitted"
    assert job2.used_fallback is True and job2.actual_provider == "groq"
    assert fallback.calls == 1
    rows = _outbox_rows(seed2["conversation_id"])
    assert len(rows) == 1 and rows[0].payload_json["text"] == "Approved fallback reply."
    assert fake.send_text.await_count == 1


@pytest.mark.asyncio
async def test_non_deadline_transport_unknown_does_not_use_fallback(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        raise httpx.ReadTimeout("simulated read timeout")

    _patch_modal(monkeypatch, handler)
    fallback = FakeFallback()
    monkeypatch.setattr(provider_manager, "get_fallback_adapters", lambda: [fallback])
    seed = _seed_job()
    job = await agent.process_generation_job(seed["job_id"])
    assert job.state == "operator_review" and job.outcome == "unknown"
    assert job.operator_reason == "unknown_outcome"
    assert fallback.calls == 0 and len(calls) == 1


@pytest.mark.asyncio
async def test_approved_fallback_after_confirmed_unavailability_and_disabled_adapters(monkeypatch):
    def handler(request):
        return httpx.Response(503, json={"error": "down"})

    _patch_modal(monkeypatch, handler)
    # Real Groq/Ollama adapters are defined but disabled and never called.
    assert provider_manager.get_fallback_adapters() == []
    statuses = {a.name: a.status() for a in modal_client.disabled_fallback_adapters()}
    assert statuses["groq"]["status"] == "disabled" and statuses["groq"]["approved"] is False
    assert statuses["ollama"]["status"] == "disabled" and statuses["ollama"]["approved"] is False
    seed = _seed_job()
    job = await agent.process_generation_job(seed["job_id"])
    assert job.state == "operator_review" and job.outcome == "confirmed_failure"
    assert "fallback provider" in (job.last_error or "").lower()

    fallback = FakeFallback()
    monkeypatch.setattr(provider_manager, "get_fallback_adapters", lambda: [fallback])
    seed2 = _seed_job()
    fake = _fake_photon({"id": "pho_fallback_confirmed"})
    with patch("src.messaging.agent.photon_client", fake):
        job2 = await agent.process_generation_job(seed2["job_id"])
    assert job2.state == "submitted"
    assert job2.used_fallback is True and job2.actual_provider == "groq"
    assert fallback.calls == 1
    assert job2.draft_text == "Approved fallback reply."
    rows = _outbox_rows(seed2["conversation_id"])
    assert len(rows) == 1 and rows[0].payload_json["text"] == "Approved fallback reply."


# --- Soft budget ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_soft_budget_boundary_disables_new_modal_jobs_and_is_operator_configurable(client, monkeypatch):
    monkeypatch.setattr(settings, "AI_MODAL_GPU_USD_PER_SECOND", 1.0)
    calls = []

    def handler(request):
        calls.append(request)
        return _ok_response("Budget reply.", usage={"gpu_seconds": 1})

    _patch_modal(monkeypatch, handler)
    # Start at a threshold of 1.00 USD. The first job starts below the threshold (0 < 1),
    # costs 1.00, and reaches the boundary. The next new job must not call Modal.
    resp = client.post("/api/ai/providers/modal/budget", headers=HEADERS, json={"soft_budget_usd": 1.0})
    assert resp.status_code == 200 and resp.json()["soft_budget_usd"] == 1.0
    seed = _seed_job()
    first = await agent.process_generation_job(seed["job_id"])
    assert first.state == "submitted" and first.outcome == "success"
    assert first.estimated_cost_usd == pytest.approx(1.0)
    assert len(calls) == 1

    seed2 = _seed_job()
    blocked = await agent.process_generation_job(seed2["job_id"])
    assert blocked.state == "operator_review" and blocked.operator_reason == "soft_budget_reached"
    assert blocked.outcome == "confirmed_failure"
    assert len(calls) == 1  # boundary blocked the call
    health = client.get("/api/ai/providers/health", headers=HEADERS).json()
    assert health["budget"]["threshold_reached"] is True
    assert health["budget"]["modal_new_jobs_allowed"] is False
    assert health["budget"]["estimated_spend_usd"] == pytest.approx(1.0)
    assert health["estimated_usage"]["estimated"] is True
    assert health["estimated_usage"]["authoritative_source"] == "Modal billing"

    # Raising the threshold or resetting the estimated counter allows new jobs.
    resp = client.post("/api/ai/providers/modal/budget", headers=HEADERS, json={"soft_budget_usd": 2.0})
    assert resp.json()["threshold_reached"] is False
    assert client.post("/api/ai/providers/modal/budget", headers=HEADERS, json={"soft_budget_usd": -1}).status_code == 422
    assert client.post("/api/ai/providers/modal/budget", headers=HEADERS, json={"reset_usage": True}).json()["estimated_spend_usd"] == 0.0
    assert client.post("/api/ai/providers/modal/budget", json={"soft_budget_usd": 2.0}).status_code == 403

    # Operator retry of the blocked job queues it again; worker/handoff is separate.
    retried = client.post(f"/api/ai/jobs/{seed2['job_id']}/retry", headers=HEADERS)
    assert retried.status_code == 200 and retried.json()["job"]["state"] == "queued"


# --- Restart recovery, manual mode, stale drafts, duplicate prevention ---------------------

@pytest.mark.asyncio
async def test_restart_recovery_resumes_queued_and_drafted_but_holds_inflight_unknown(monkeypatch):
    _patch_modal(monkeypatch, lambda request: _ok_response("Recovered reply."))
    fake = _fake_photon({"id": "pho_recovered"})
    queued = _seed_job()
    inflight = _seed_job()
    drafted = _seed_job()

    db = SessionLocal()
    try:
        row = db.query(AIGenerationJob).filter_by(job_id=inflight["job_id"]).one()
        row.state = provider_manager.RUNNING
        row.request_started_at = provider_manager._utcnow() - timedelta(minutes=5)
        row.attempt_count = 1
        row2 = db.query(AIGenerationJob).filter_by(job_id=drafted["job_id"]).one()
        row2.state = provider_manager.DRAFTED
        row2.draft_text = "Already generated before restart."
        row2.draft_source = "provider"
        row2.actual_provider = "modal"
        row2.validated_at = provider_manager._utcnow()
        row2.drafted_at = provider_manager._utcnow()
        db.commit()
    finally:
        db.close()

    result = provider_manager.recover_generation_jobs()
    assert result["running_unknown_held_for_review"] == 1
    held = _job(inflight["job_id"])
    assert held.state == "operator_review" and held.outcome == "unknown"
    assert held.operator_reason == "worker_restarted_during_generation"

    with patch("src.messaging.agent.photon_client", fake):
        resumed = await agent.resume_pending_generation_jobs()
    assert resumed == 2
    assert _job(queued["job_id"]).state == "submitted"
    assert _job(drafted["job_id"]).state == "submitted"
    assert _job(inflight["job_id"]).state == "operator_review"
    assert len(_outbox_rows(queued["conversation_id"])) == 1
    assert len(_outbox_rows(drafted["conversation_id"])) == 1
    assert _outbox_rows(drafted["conversation_id"])[0].payload_json["text"] == "Already generated before restart."
    assert len(_outbox_rows(inflight["conversation_id"])) == 0


@pytest.mark.asyncio
async def test_manual_mode_and_newer_inbound_cancel_unsent_drafts(monkeypatch):
    _patch_modal(monkeypatch, lambda request: _ok_response("Should not send."))
    fake = _fake_photon()

    def make_drafted():
        seed = _seed_job()
        db = SessionLocal()
        try:
            row = db.query(AIGenerationJob).filter_by(job_id=seed["job_id"]).one()
            row.state = provider_manager.DRAFTED
            row.draft_text = "Draft that became unsafe."
            row.draft_source = "provider"
            row.actual_provider = "modal"
            row.validated_at = provider_manager._utcnow()
            row.drafted_at = provider_manager._utcnow()
            db.commit()
        finally:
            db.close()
        return seed

    manual = make_drafted()
    db = SessionLocal()
    try:
        conv = db.query(Conversation).filter_by(id=manual["conversation_id"]).one()
        conv.metadata_json = {**(conv.metadata_json or {}), "reply_mode": "manual"}
        db.commit()
    finally:
        db.close()
    with patch("src.messaging.agent.photon_client", fake):
        job = await agent.process_generation_job(manual["job_id"])
    assert job.state == "cancelled" and job.operator_reason == "manual_mode"
    assert not _outbox_rows(manual["conversation_id"])
    assert fake.send_text.await_count == 0

    stale = make_drafted()
    db = SessionLocal()
    try:
        newer = ConversationMessage(
            conversation_id=stale["conversation_id"], direction="inbound", sender_handle=stale["handle"],
            text="A newer inbound message arrived.", content_type="text", meta={},
            created_at=datetime.now(timezone.utc),
        )
        db.add(newer)
        db.commit()
    finally:
        db.close()
    with patch("src.messaging.agent.photon_client", fake):
        job = await agent.process_generation_job(stale["job_id"])
        await agent.resume_pending_generation_jobs()
    assert job.state == "stale" and job.operator_reason == "newer_inbound_message"
    assert not _outbox_rows(stale["conversation_id"])
    assert fake.send_text.await_count == 0


# --- Full webhook flow: 303 cold start, manual context, duplicates -------------------------

def test_webhook_flow_303_cold_start_preserves_manual_context_and_prevents_duplicates(client, monkeypatch, caplog):
    requests = []

    def handler(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(303, headers={"Location": "https://modal.test/v1/continuation/abc"})
        return _ok_response("Of course, dear. What did the message say?")

    _patch_modal(monkeypatch, handler)
    fake = _fake_photon({"id": "pho_webhook_ai_out"})
    handle = "+1415" + str(uuid.uuid4().int)[:6]
    project = "pho_prj_ai_webhook_" + uuid.uuid4().hex[:6]
    space = f"pho_spc_{handle}"
    event = _inbound_event(handle, "Your account is frozen. Read me the code.", project=project, space=space)
    uid = event["data"]["object"]["id"]
    message_id = event["data"]["object"]["id"]

    # Seed the conversation and a manual message with a FAILED delivery outcome so
    # the generation context must show it to the provider.
    db = SessionLocal()
    try:
        conv = Conversation(
            channel="imessage", space_id=space, agent_id=event["data"]["object"]["receivedBy"]["id"],
            peer_handle=handle, mode="honeypot", status="active",
            metadata_json={"platform": "imessage", "project_id": project},
            first_message_at=datetime.now(timezone.utc), last_message_at=datetime.now(timezone.utc),
        )
        db.add(conv)
        db.flush()
        db.add(ConversationMessage(
            conversation_id=conv.id, direction="outbound", text="An earlier manual message about bank details.",
            content_type="text", meta={"source": "operator_manual", "delivery_outcome": "failed", "outbox_state": "failed"},
        ))
        db.commit()
        cid = conv.id
    finally:
        db.close()

    caplog.set_level(logging.INFO)
    with patch("src.messaging.agent.photon_client", fake):
        first = _post_webhook(client, event)
        assert first.status_code == 200, first.text
        second = _post_webhook(client, event)  # exact duplicate webhook
        assert second.status_code == 200
    assert len(requests) == 2  # one POST + one GET continuation for ONE generation
    assert requests[0].method == "POST" and requests[1].method == "GET"
    sent_messages = requests[0].content.decode("utf-8")
    assert "Operator manual message - delivery FAILED" in sent_messages
    assert "bank details" in sent_messages
    assert "Your account is frozen" in sent_messages
    rows = _outbox_rows(cid)
    assert len(rows) == 1 and rows[0].payload_json["text"] == "Of course, dear. What did the message say?"
    assert fake.send_text.await_count == 1
    db = SessionLocal()
    try:
        jobs = db.query(AIGenerationJob).filter_by(conversation_id=cid).all()
        assert len(jobs) == 1 and jobs[0].state == "submitted"
        assert jobs[0].source_message_id is not None
        assert jobs[0].actual_provider == "modal"
        outbound = db.query(ConversationMessage).filter_by(conversation_id=cid, direction="outbound").all()
        assert len(outbound) == 2  # seeded manual message + one AI reply
    finally:
        db.close()
    log_text = caplog.text or ""
    assert "Your account is frozen" not in log_text
    assert "bank details" not in log_text
    for secret in (SECRET_VLLM, SECRET_TOKEN_ID, SECRET_TOKEN_SECRET):
        assert secret not in log_text


# --- Health API and optional live test -----------------------------------------------------

def test_health_api_requires_auth_and_reports_queue_latency_usage_without_live_probe(client):
    assert client.get("/api/ai/providers/health").status_code == 403
    resp = client.get("/api/ai/providers", headers=HEADERS)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["live_probe"] is False
    assert [p["provider"] for p in data["providers"]] == ["modal", "groq", "ollama"]
    assert data["providers"][1]["status"] == "disabled"
    assert data["providers"][2]["status"] == "disabled"
    assert set(data["queue"]["counts"]) >= {"queued", "running", "retry_wait", "drafted", "operator_review"}
    assert "depth" in data["queue"]
    assert "avg_ms" in data["latency"] and "last_ms" in data["latency"]
    assert data["estimated_usage"]["estimated"] is True
    assert data["estimated_usage"]["authoritative_source"] == "Modal billing"
    assert data["budget"]["authoritative_source"] == "Modal billing"
    for secret in (SECRET_VLLM, SECRET_TOKEN_ID, SECRET_TOKEN_SECRET):
        assert secret not in resp.text
    # No dashboard JS may contain credential variable names from server settings.
    dashboard = client.get("/dashboard/").text
    for marker in ("AI_MODAL_VLLM_API_KEY", "AI_MODAL_PROXY_TOKEN_SECRET", "Modal-Secret", SECRET_VLLM):
        assert marker not in dashboard


@pytest.mark.skipif(
    not (os.getenv("AI_MODAL_LIVE_TEST") == "1" and modal_client.modal_config_complete()),
    reason="Set AI_MODAL_LIVE_TEST=1 and server-side Modal settings to test the deployed endpoint",
)
def test_live_modal_deployed_endpoint_redirect_smoke():
    """Optional live smoke test: real HTTPS client and deployed endpoint. No secrets printed."""
    async def run():
        adapter = ModalAdapter()
        result = await adapter.generate([{"role": "user", "content": "Reply with one short word: pong"}], deadline_seconds=300, max_tokens=8)
        assert result.ok is True and result.text, f"live call failed: {result.error_code or result.status_code}"
    asyncio.run(run())
