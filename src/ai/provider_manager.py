"""RC4 AI provider manager: durable generation jobs, Modal retries, circuit breaker,
fallback policy, soft budget and operational health.

This module builds on the existing conversation, memory, outbox and transcript code.
It does not create a second outbox. A generated draft is handed to the existing
transactional outbox only after a fresh Manual-mode and stale-draft check.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid

from ..core import db_lease
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import settings
from ..core.database import SessionLocal
from ..core.models import AIGenerationJob, AIProviderState, Conversation, ConversationMessage
from . import modal_client
from .modal_client import MODAL, ModalAdapter, ProviderCallResult, disabled_fallback_adapters, estimate_modal_cost

logger = logging.getLogger("scambot.ai")

# Job states
QUEUED = "queued"
RUNNING = "running"
RETRY_WAIT = "retry_wait"
DRAFTED = "drafted"
SUBMITTED = "submitted"
OPERATOR_REVIEW = "operator_review"
CANCELLED = "cancelled"
STALE = "stale"
ALL_STATES = (QUEUED, RUNNING, RETRY_WAIT, DRAFTED, SUBMITTED, OPERATOR_REVIEW, CANCELLED, STALE)
ACTIVE_STATES = (QUEUED, RUNNING, RETRY_WAIT)
RESUMABLE_STATES = (QUEUED, RETRY_WAIT, DRAFTED)

# Job outcomes
SUCCESS = "success"
CONFIRMED_FAILURE = "confirmed_failure"
UNKNOWN = "unknown"


def _utcnow() -> datetime:
    """Naive UTC matching the DateTime columns used across the application."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return _aware(dt).isoformat() if dt is not None else None


def _cfg(name: str, default: Any = None) -> Any:
    return getattr(settings, name, default)


async def _sleep(seconds: float) -> None:
    """Indirection so tests can verify backoff without waiting or patching global asyncio."""
    await asyncio.sleep(seconds)


def conversation_generation_lock(conversation_id: Any):
    """Database-backed per-conversation generation lock (works across processes)."""
    return db_lease.conversation_lock("generation", conversation_id)


def modal_mode() -> bool:
    """Any Modal configuration switches generation to the Modal-only provider manager."""
    return modal_client.modal_any_config()


def provider_for_new_job() -> str:
    if modal_mode():
        return MODAL
    if bool(_cfg("AI_LEGACY_GENERATION_ENABLED", False)):
        return "legacy"
    return MODAL


def get_adapter(provider: str, transport=None):
    if provider == MODAL:
        return ModalAdapter(transport=transport)
    return None


def get_fallback_adapters() -> list:
    """Approved fallbacks only. Groq and Ollama stay disabled until they are verified."""
    return [adapter for adapter in disabled_fallback_adapters() if getattr(adapter, "approved", False)]


def _meta(job: AIGenerationJob) -> dict:
    return dict(job.metadata_json or {})


def _job_project_id(job: AIGenerationJob) -> str:
    """Project scope stored in job metadata; jobs have no project_id column."""
    return str((job.metadata_json or {}).get("project_id") or "").strip()[:120]


def _set_meta(job: AIGenerationJob, **updates) -> None:
    meta = _meta(job)
    meta.update(updates)
    job.metadata_json = meta


def _job_max_attempts() -> int:
    return max(1, int(_cfg("AI_MODAL_MAX_ATTEMPTS", 3) or 3))


def _fresh(db: Session, job_id: str) -> Optional[AIGenerationJob]:
    try:
        db.expire_all()
    except Exception:
        pass
    return db.query(AIGenerationJob).filter_by(job_id=job_id).first()


def get_job(db: Session, job_id: str) -> Optional[AIGenerationJob]:
    return _fresh(db, job_id)


# --- Jobs ---------------------------------------------------------------------------------

def create_job(
    db: Session,
    conversation: Conversation,
    source_message: ConversationMessage,
    *,
    project_id: Optional[str] = None,
    contact_id: Optional[int] = None,
    message_external_id: Optional[str] = None,
    response_key: Optional[str] = None,
    provider: Optional[str] = None,
    commit: bool = True,
) -> tuple[AIGenerationJob, bool]:
    """Create (or return) the one durable job for this inbound source message.

    The caller normally lets this function commit so the inbound message, memory,
    response claim and the job row exist on disk before any provider call starts.
    """
    existing = (
        db.query(AIGenerationJob)
        .filter_by(conversation_id=conversation.id, source_message_id=source_message.id)
        .first()
    )
    if existing is not None:
        return existing, False
    provider = provider or provider_for_new_job()
    now = _utcnow()
    job = AIGenerationJob(
        job_id="gen_" + uuid.uuid4().hex,
        conversation_id=conversation.id,
        source_message_id=source_message.id,
        provider=provider,
        model=str(_cfg("AI_MODAL_MODEL", "") or "") or None,
        state=QUEUED,
        attempt_count=0,
        max_attempts=_job_max_attempts(),
        next_attempt_at=now,
        created_at=now,
        updated_at=now,
        metadata_json={
            "project_id": project_id or "",
            "channel": conversation.channel,
            "peer_handle": conversation.peer_handle,
            "contact_id": contact_id,
            "message_external_id": message_external_id,
            "response_key": response_key,
            "validation_round": 0,
            "retry_round_attempts": 0,
        },
    )
    db.add(job)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        existing = (
            db.query(AIGenerationJob)
            .filter_by(conversation_id=conversation.id, source_message_id=source_message.id)
            .first()
        )
        if existing is not None:
            return existing, False
        raise
    if commit:
        db.commit()
        db.refresh(job)
    return job, True


def mark_static_draft(db: Session, job: AIGenerationJob, text: str, *, source: str = "static") -> AIGenerationJob:
    now = _utcnow()
    cleaned = _clean_reply(text)
    job.provider = "static"
    job.actual_provider = "static"
    job.state = DRAFTED
    job.draft_text = cleaned
    job.draft_source = source
    job.outcome = SUCCESS
    job.validated_at = now
    job.drafted_at = now
    job.updated_at = now
    db.commit()
    db.refresh(job)
    return job


def _clean_reply(reply: str) -> str:
    import re
    text = re.sub(r"^\s*[-*•]\s+", "", (reply or "").strip())
    if len(text) > 900:
        text = text[:897].rstrip() + "..."
    return text


def cancel_job(db: Session, job_id: str, reason: str, *, actor: str = "system") -> Optional[AIGenerationJob]:
    job = _fresh(db, job_id)
    if job is None:
        return None
    if job.state == SUBMITTED:
        return job
    now = _utcnow()
    job.state = CANCELLED
    job.operator_reason = (reason or "cancelled")[:120]
    job.lease_until = None
    job.next_attempt_at = None
    job.finished_at = now
    job.updated_at = now
    _set_meta(job, cancelled_by=actor, cancelled_reason=reason)
    db.commit()
    db.refresh(job)
    return job


def mark_stale(db: Session, job: AIGenerationJob, reason: str = "newer_inbound_message") -> AIGenerationJob:
    now = _utcnow()
    job.state = STALE
    job.operator_reason = reason[:120]
    job.lease_until = None
    job.next_attempt_at = None
    job.finished_at = now
    job.updated_at = now
    db.commit()
    db.refresh(job)
    return job


def set_operator_review(
    db: Session,
    job: AIGenerationJob,
    *,
    outcome: str,
    reason: str,
    error_code: Optional[str] = None,
    error_message: Optional[str] = None,
) -> AIGenerationJob:
    now = _utcnow()
    job.state = OPERATOR_REVIEW
    job.outcome = outcome
    job.operator_reason = (reason or "operator_review")[:120]
    job.last_error_code = (error_code or reason or "operator_review")[:80]
    job.last_error = (error_message or "The job needs operator review before a reply can be sent.")[:300]
    job.lease_until = None
    job.next_attempt_at = None
    job.finished_at = now
    job.updated_at = now
    db.commit()
    db.refresh(job)
    try:
        from ..notifications import push as notifications_push
        notifications_push.record_event(
            db, "needs_human_review",
            conversation_id=job.conversation_id, project_id=_job_project_id(job),
            dedupe_key=f"review:{job.job_id}", source="generation_job",
        )
        db.commit()
    except Exception:
        db.rollback()
    return job


def retry_job(db: Session, job_id: str, *, actor: str = "operator") -> tuple[Optional[AIGenerationJob], Optional[str]]:
    job = _fresh(db, job_id)
    if job is None:
        return None, "not_found"
    if job.state != OPERATOR_REVIEW:
        return job, "not_retryable"
    now = _utcnow()
    meta = _meta(job)
    meta["manual_retry_count"] = int(meta.get("manual_retry_count") or 0) + 1
    meta["manual_retry_by"] = actor
    meta["manual_retry_at"] = _iso(now)
    meta["retry_round_attempts"] = 0
    job.metadata_json = meta
    job.state = QUEUED
    job.outcome = None
    job.operator_reason = None
    job.last_error_code = None
    job.last_error = None
    job.draft_text = None
    job.draft_source = None
    job.used_fallback = False
    job.validated_at = None
    job.drafted_at = None
    job.finished_at = None
    job.attempt_count = 0
    job.max_attempts = _job_max_attempts()
    job.attempt_started_at = None
    job.request_started_at = None
    job.lease_until = None
    job.next_attempt_at = now
    job.updated_at = now
    db.commit()
    db.refresh(job)
    return job, None


def recover_generation_jobs() -> dict:
    """Startup recovery for unfinished generation jobs.

    queued, retry_wait and drafted jobs remain resumable. A job found in running
    after a restart is an unknown outcome once its HTTP request had started; it is
    held for operator review and is not retried automatically.
    """
    db = SessionLocal()
    try:
        now = _utcnow()
        # Only inspect running jobs whose lease has expired or was never set. A job with
        # an unexpired lease belongs to a live worker and must not be changed at startup.
        live_running = db.query(AIGenerationJob).filter(
            AIGenerationJob.state == RUNNING,
            AIGenerationJob.lease_until.isnot(None),
            AIGenerationJob.lease_until >= now,
        ).count()
        running = db.query(AIGenerationJob).filter(
            AIGenerationJob.state == RUNNING,
            or_(AIGenerationJob.lease_until.is_(None), AIGenerationJob.lease_until < now),
        ).all()
        requeued = 0
        unknown = 0
        for job in running:
            if job.request_started_at is not None:
                _apply_operator_review(
                    job, outcome=UNKNOWN, reason="worker_restarted_during_generation",
                    error_code="worker_restarted_during_generation",
                    error_message="The worker restarted after the provider request started. The generation outcome is unknown and was not retried automatically.",
                )
                unknown += 1
                try:
                    from ..notifications import push as notifications_push
                    notifications_push.record_event(
                        db, "needs_human_review",
                        conversation_id=job.conversation_id, project_id=_job_project_id(job),
                        dedupe_key=f"review:{job.job_id}", source="generation_recovery",
                    )
                except Exception:
                    pass
            else:
                job.state = QUEUED
                job.lease_until = None
                job.attempt_started_at = None
                job.next_attempt_at = now
                job.updated_at = now
                requeued += 1
        # Clear only EXPIRED leases. A live lease belongs to another worker.
        live_queued = db.query(AIGenerationJob).filter(
            AIGenerationJob.state.in_((QUEUED, RETRY_WAIT)),
            AIGenerationJob.lease_until.isnot(None),
            AIGenerationJob.lease_until >= now,
        ).count()
        cleared = (
            db.query(AIGenerationJob)
            .filter(
                AIGenerationJob.state.in_((QUEUED, RETRY_WAIT)),
                AIGenerationJob.lease_until.isnot(None),
                AIGenerationJob.lease_until < now,
            )
            .update({AIGenerationJob.lease_until: None, AIGenerationJob.updated_at: now}, synchronize_session=False)
        )
        db.commit()
        return {
            "running_requeued": requeued,
            "running_unknown_held_for_review": unknown,
            "live_running_leases_preserved": int(live_running or 0),
            "live_queued_leases_preserved": int(live_queued or 0),
            "leases_cleared": int(cleared or 0),
        }
    finally:
        db.close()


def _apply_operator_review(job: AIGenerationJob, *, outcome: str, reason: str, error_code: Optional[str] = None, error_message: Optional[str] = None) -> None:
    now = _utcnow()
    job.state = OPERATOR_REVIEW
    job.outcome = outcome
    job.operator_reason = (reason or "operator_review")[:120]
    job.last_error_code = (error_code or reason or "operator_review")[:80]
    job.last_error = (error_message or "The job needs operator review before a reply can be sent.")[:300]
    job.lease_until = None
    job.next_attempt_at = None
    job.finished_at = now
    job.updated_at = now


# --- Provider state, circuit breaker and budget --------------------------------------------

def get_or_create_state(db: Session, provider: str = MODAL) -> AIProviderState:
    row = db.query(AIProviderState).filter_by(provider=provider).first()
    if row is None:
        row = AIProviderState(provider=provider, circuit_state="closed", consecutive_failures=0)
        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            row = db.query(AIProviderState).filter_by(provider=provider).first()
        else:
            db.refresh(row)
    return row


def circuit_allows(db: Session, provider: str = MODAL) -> tuple[bool, str]:
    row = db.query(AIProviderState).filter_by(provider=provider).first()
    if row is None or row.circuit_state == "closed":
        return True, "closed"
    now = _utcnow()
    if row.circuit_state == "open" and row.open_until is not None and now < row.open_until:
        return False, "open"
    # Open window elapsed (half-open) or already half-open: allow one bounded trial.
    if row.circuit_state != "half_open":
        row.circuit_state = "half_open"
        row.updated_at = now
        db.commit()
    return True, "half_open"


def record_success(db: Session, provider: str = MODAL, *, latency_ms: Optional[int] = None) -> None:
    row = get_or_create_state(db, provider)
    now = _utcnow()
    row.circuit_state = "closed"
    row.consecutive_failures = 0
    row.opened_at = None
    row.open_until = None
    row.last_error_code = None
    row.last_success_at = now
    if latency_ms is not None:
        row.last_latency_ms = int(latency_ms)
    row.updated_at = now
    db.commit()


def record_failure(
    db: Session, provider: str = MODAL, *, error_code: Optional[str] = None,
    nonretryable: bool = False, latency_ms: Optional[int] = None,
) -> AIProviderState:
    row = get_or_create_state(db, provider)
    now = _utcnow()
    threshold = max(1, int(_cfg("AI_MODAL_CIRCUIT_FAILURE_THRESHOLD", 3) or 3))
    open_seconds = max(1.0, float(_cfg("AI_MODAL_CIRCUIT_OPEN_SECONDS", 60) or 60))
    was_half_open = row.circuit_state == "half_open"
    row.consecutive_failures = int(row.consecutive_failures or 0) + 1
    row.last_failure_at = now
    row.last_error_code = (error_code or "provider_error")[:80]
    if latency_ms is not None:
        row.last_latency_ms = int(latency_ms)
    if nonretryable or was_half_open or row.consecutive_failures >= threshold:
        row.circuit_state = "open"
        row.opened_at = now
        row.open_until = now + timedelta(seconds=open_seconds)
    else:
        row.circuit_state = "closed"
    row.updated_at = now
    db.commit()
    db.refresh(row)
    if row.circuit_state == "open":
        try:
            from ..notifications import push as notifications_push
            notifications_push.record_event(
                db, "provider_outage",
                dedupe_key=f"provider_outage:{provider}:{now.strftime('%Y%m%d%H')}", source="provider_manager",
            )
            db.commit()
        except Exception:
            db.rollback()
    return row


def budget_status(db: Session) -> dict:
    row = db.query(AIProviderState).filter_by(provider=MODAL).first()
    threshold = row.soft_budget_usd if row is not None and row.soft_budget_usd is not None else float(_cfg("AI_MODAL_SOFT_BUDGET_USD", 0) or 0)
    threshold = max(0.0, float(threshold or 0))
    reset_at = row.budget_reset_at if row is not None else None
    query = db.query(func.coalesce(func.sum(AIGenerationJob.estimated_cost_usd), 0.0)).filter(
        AIGenerationJob.provider == MODAL,
        AIGenerationJob.estimated_cost_usd.isnot(None),
    )
    if reset_at is not None:
        query = query.filter(AIGenerationJob.created_at >= reset_at)
    spend = float(query.scalar() or 0.0)
    spend = round(spend, 8)
    reached = threshold > 0 and spend >= round(threshold, 8)
    return {
        "soft_budget_usd": threshold,
        "threshold_source": "operator" if row is not None and row.soft_budget_usd is not None else "environment",
        "estimated_spend_usd": spend,
        "estimated_spend": True,
        "authoritative_source": "Modal billing",
        "note": "Spending is an application estimate. Modal billing is authoritative.",
        "threshold_reached": reached,
        "modal_new_jobs_allowed": not reached,
        "remaining_usd": round(max(0.0, threshold - spend), 8) if threshold > 0 else None,
        "budget_reset_at": _iso(reset_at),
    }


def set_budget(db: Session, *, soft_budget_usd: Optional[float] = None, reset_usage: bool = False, clear_override: bool = False) -> dict:
    row = get_or_create_state(db, MODAL)
    now = _utcnow()
    if clear_override:
        row.soft_budget_usd = None
    elif soft_budget_usd is not None:
        value = float(soft_budget_usd)
        if value < 0 or value != value or value in (float("inf"), float("-inf")):
            raise ValueError("soft_budget_usd must be a finite number of 0 or more")
        row.soft_budget_usd = round(value, 6)
    if reset_usage:
        row.budget_reset_at = now
    row.updated_at = now
    db.commit()
    return budget_status(db)


def _record_provider_cost(db: Session, job: AIGenerationJob, result: ProviderCallResult) -> dict:
    breakdown = estimate_modal_cost(result.usage, result.latency_ms)
    job.latency_ms = int(result.latency_ms or 0)
    usage = result.usage or {}
    job.prompt_tokens = int(usage["prompt_tokens"]) if usage.get("prompt_tokens") is not None else None
    job.completion_tokens = int(usage["completion_tokens"]) if usage.get("completion_tokens") is not None else None
    job.estimated_cost_usd = breakdown["estimated_cost_usd"]
    job.cost_breakdown_json = breakdown
    return breakdown


def _claim_job(db: Session, job_id: str) -> Optional[AIGenerationJob]:
    now = _utcnow()
    lease_seconds = max(60.0, float(_cfg("AI_MODAL_DEADLINE_SECONDS", 300) or 300) + 90.0)
    updated = (
        db.query(AIGenerationJob)
        .filter(
            AIGenerationJob.job_id == job_id,
            AIGenerationJob.state.in_((QUEUED, RETRY_WAIT)),
            (AIGenerationJob.next_attempt_at.is_(None)) | (AIGenerationJob.next_attempt_at <= now),
            (AIGenerationJob.lease_until.is_(None)) | (AIGenerationJob.lease_until < now),
        )
        .update(
            {
                AIGenerationJob.state: RUNNING,
                AIGenerationJob.lease_until: now + timedelta(seconds=lease_seconds),
                AIGenerationJob.attempt_started_at: now,
                AIGenerationJob.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    if not updated:
        return None
    return _fresh(db, job_id)


def _begin_request(db: Session, job_id: str) -> Optional[AIGenerationJob]:
    job = _fresh(db, job_id)
    if job is None or job.state != RUNNING:
        return job
    now = _utcnow()
    meta = _meta(job)
    meta["retry_round_attempts"] = int(meta.get("retry_round_attempts") or 0) + 1
    job.metadata_json = meta
    job.attempt_count = int(job.attempt_count or 0) + 1
    job.request_started_at = now
    job.next_attempt_at = None
    job.updated_at = now
    db.commit()
    db.refresh(job)
    return job


async def _try_fallback(db: Session, job_id: str, messages: list, max_tokens: int) -> Optional[AIGenerationJob]:
    """Try approved fallback adapters. Real Groq/Ollama adapters are disabled and excluded."""
    adapters = get_fallback_adapters()
    if not adapters:
        return None
    job = _fresh(db, job_id)
    if job is None:
        return None
    deadline = max(0.05, float(_cfg("AI_MODAL_DEADLINE_SECONDS", 300) or 300))
    last_code = None
    last_message = None
    for adapter in adapters:
        try:
            result = await adapter.generate(messages, deadline_seconds=deadline, max_tokens=max_tokens)
        except Exception as exc:  # never expose exception text (may contain request data)
            result = ProviderCallResult(
                ok=False, unknown=True, provider=getattr(adapter, "name", "fallback"),
                error_code="fallback_error",
                error_message=f"Fallback adapter failed ({type(exc).__name__}). The outcome is unknown.",
            )
        job = _fresh(db, job_id)
        if job is None:
            return None
        if result.ok and result.text:
            now = _utcnow()
            job.actual_provider = getattr(adapter, "name", "fallback")
            job.used_fallback = True
            job.state = DRAFTED
            job.outcome = SUCCESS
            job.draft_text = _clean_reply(result.text)
            job.draft_source = "provider"
            job.validated_at = None
            job.drafted_at = now
            job.finished_at = None
            job.last_error_code = None
            job.last_error = None
            job.operator_reason = None
            job.lease_until = None
            job.next_attempt_at = None
            job.updated_at = now
            job.latency_ms = int(result.latency_ms or 0)
            job.prompt_tokens = int((result.usage or {}).get("prompt_tokens")) if (result.usage or {}).get("prompt_tokens") is not None else None
            job.completion_tokens = int((result.usage or {}).get("completion_tokens")) if (result.usage or {}).get("completion_tokens") is not None else None
            job.estimated_cost_usd = None
            job.cost_breakdown_json = {
                "estimated_cost_usd": None, "is_estimate": True,
                "authoritative_source": "provider billing",
                "note": "Fallback provider cost estimate is not configured.",
                "components": {},
            }
            _set_meta(job, fallback_provider=job.actual_provider, fallback_used_at=_iso(now))
            db.commit()
            db.refresh(job)
            return job
        last_code = result.error_code or "fallback_failed"
        last_message = result.error_message
        if result.unknown:
            # An uncertain fallback result must not start another provider chain.
            break
    job = _fresh(db, job_id)
    if job is not None:
        _set_meta(job, fallback_last_error_code=last_code, fallback_provider=None)
        db.commit()
    return None


async def generate_with_provider(db: Session, job_id: str, messages: list, *, max_tokens: int = 160) -> Optional[AIGenerationJob]:
    """Run one logical Modal generation for a job, with bounded retries and fallback.

    The job row is committed before each provider call. Confirmed failures are
    retried only within the attempt bound. Unknown outcomes (deadline or uncertain
    transport) are never retried automatically. A fallback may run after confirmed
    unavailability or the configured deadline; a late primary result can never
    overwrite the job once its state/attempt has moved on.
    """
    job = _fresh(db, job_id)
    if job is None or job.state not in (QUEUED, RETRY_WAIT):
        return job
    if job.provider != MODAL:
        return job

    while True:
        job = _fresh(db, job_id)
        if job is None or job.state not in (QUEUED, RETRY_WAIT):
            return job
        # Wait for a scheduled retry, then re-read state.
        if job.state == RETRY_WAIT and job.next_attempt_at is not None:
            delay = (_aware(job.next_attempt_at) - _aware(_utcnow())).total_seconds()
            if delay > 0:
                await _sleep(min(delay, 60.0))
                job = _fresh(db, job_id)
                if job is None or job.state not in (QUEUED, RETRY_WAIT):
                    return job

        # 1) Soft budget: disable new Modal calls when the estimate reaches the threshold.
        budget = budget_status(db)
        if budget["threshold_reached"]:
            _set_meta(job, modal_blocked_reason="soft_budget_reached")
            job.updated_at = _utcnow()
            db.commit()
            fallback = await _try_fallback(db, job_id, messages, max_tokens)
            if fallback is not None:
                return fallback
            job = _fresh(db, job_id)
            try:
                from ..notifications import push as notifications_push
                event_project = _job_project_id(job)
                notifications_push.record_event(
                    db, "budget_alert", project_id=event_project,
                    dedupe_key=f"budget:{event_project}:{_utcnow().strftime('%Y%m%d%H')}", source="provider_manager",
                )
                db.commit()
            except Exception:
                db.rollback()
            return set_operator_review(
                db, job, outcome=CONFIRMED_FAILURE, reason="soft_budget_reached",
                error_code="soft_budget_reached",
                error_message="The Modal soft spending threshold was reached. No new Modal job was started.",
            )

        # 2) Circuit breaker.
        allowed, circuit = circuit_allows(db, MODAL)
        if not allowed:
            _set_meta(job, modal_blocked_reason="circuit_open")
            job.updated_at = _utcnow()
            db.commit()
            fallback = await _try_fallback(db, job_id, messages, max_tokens)
            if fallback is not None:
                return fallback
            job = _fresh(db, job_id)
            return set_operator_review(
                db, job, outcome=CONFIRMED_FAILURE, reason="circuit_open",
                error_code="circuit_open",
                error_message="The Modal circuit breaker is open. No new Modal call was made.",
            )

        # 3) Attempt bound for this generation cycle.
        meta = _meta(job)
        round_attempts = int(meta.get("retry_round_attempts") or 0)
        max_attempts = int(job.max_attempts or _job_max_attempts())
        if round_attempts >= max_attempts:
            fallback = await _try_fallback(db, job_id, messages, max_tokens)
            if fallback is not None:
                return fallback
            job = _fresh(db, job_id)
            return set_operator_review(
                db, job, outcome=CONFIRMED_FAILURE, reason="attempts_exhausted",
                error_code=job.last_error_code or "attempts_exhausted",
                error_message="The bounded Modal retry limit was reached. The job needs operator review.",
            )

        # 4) Claim, persist the attempt, then persist the request start before the HTTP call.
        claimed = _claim_job(db, job_id)
        if claimed is None:
            # Scheduled time not due (clock rounding) or state changed by another worker.
            latest = _fresh(db, job_id)
            if latest is not None and latest.state == RETRY_WAIT:
                await _sleep(0.01)
                continue
            return latest
        job = _begin_request(db, job_id)
        if job is None or job.state != RUNNING:
            return job

        adapter = get_adapter(MODAL)
        deadline = max(0.05, float(_cfg("AI_MODAL_DEADLINE_SECONDS", 300) or 300))
        try:
            result = await adapter.generate(messages, deadline_seconds=deadline, max_tokens=max_tokens)
        except asyncio.CancelledError:
            # Leave the job in running with request_started_at set; restart recovery holds it.
            raise
        except Exception as exc:
            result = ProviderCallResult(
                ok=False, unknown=True, provider=MODAL, model=job.model,
                error_code="unexpected_client_error",
                error_message=f"The Modal client failed unexpectedly ({type(exc).__name__}). The outcome is unknown.",
            )

        job = _fresh(db, job_id)
        if job is None:
            return None
        # Late-result guard: if the job was cancelled or otherwise moved while the call
        # was in flight, discard the result. It must never create a second reply.
        if job.state != RUNNING or job.request_started_at is None:
            logger.info("[AI] Discarded late provider result for job=%s state=%s", job.job_id, job.state)
            return job

        breakdown = _record_provider_cost(db, job, result)
        if result.response_meta.get("request_id"):
            _set_meta(job, provider_request_id=str(result.response_meta["request_id"])[:160])
        _set_meta(job, last_latency_ms=int(result.latency_ms or 0))
        now = _utcnow()
        job.updated_at = now

        if result.ok and result.text:
            record_success(db, MODAL, latency_ms=result.latency_ms)
            job.actual_provider = MODAL
            job.state = DRAFTED
            job.outcome = SUCCESS
            job.draft_text = result.text.strip()
            job.draft_source = "provider"
            job.validated_at = None
            job.drafted_at = now
            job.finished_at = None
            job.last_error_code = None
            job.last_error = None
            job.operator_reason = None
            job.lease_until = None
            job.next_attempt_at = None
            _set_meta(job, fallback_from=None, primary_outcome=SUCCESS)
            db.commit()
            db.refresh(job)
            return job

        if result.unknown:
            record_failure(db, MODAL, error_code=result.error_code or "unknown_outcome", latency_ms=result.latency_ms)
            job.outcome = UNKNOWN
            job.last_error_code = (result.error_code or "unknown_outcome")[:80]
            job.last_error = (result.error_message or "The generation outcome is unknown.")[:300]
            job.lease_until = None
            job.next_attempt_at = None
            _set_meta(job, primary_outcome=UNKNOWN, primary_error_code=job.last_error_code)
            reason = "deadline_exceeded" if result.deadline_exceeded else "unknown_outcome"
            job.operator_reason = reason
            db.commit()
            # A configured deadline may use an approved fallback. Other unknown outcomes may not.
            if result.deadline_exceeded:
                fallback = await _try_fallback(db, job_id, messages, max_tokens)
                if fallback is not None:
                    _set_meta(fallback, fallback_from=MODAL, primary_outcome=UNKNOWN, primary_error_code=result.error_code or "deadline_exceeded")
                    fallback.metadata_json = dict(fallback.metadata_json or {})
                    db.commit()
                    return fallback
            job = _fresh(db, job_id)
            return set_operator_review(
                db, job, outcome=UNKNOWN, reason=reason,
                error_code=result.error_code or "unknown_outcome",
                error_message=result.error_message or "The generation outcome is unknown. It was not retried automatically.",
            )

        # Confirmed failure.
        nonretryable = (not result.retryable) or result.error_code in ("invalid_credentials", "modal_not_configured", "provider_rejected_request", "modal_url_insecure", "modal_url_invalid")
        state_row = record_failure(
            db, MODAL, error_code=result.error_code or "provider_error",
            nonretryable=nonretryable, latency_ms=result.latency_ms,
        )
        job.outcome = CONFIRMED_FAILURE
        job.last_error_code = (result.error_code or "provider_error")[:80]
        job.last_error = (result.error_message or "The provider reported a confirmed failure.")[:300]
        _set_meta(job, primary_outcome=CONFIRMED_FAILURE, primary_error_code=job.last_error_code)
        job.updated_at = now
        if result.retryable and not nonretryable:
            allowed, _ = circuit_allows(db, MODAL)
            if allowed and round_attempts < max_attempts:
                base = max(0.0, float(_cfg("AI_MODAL_BACKOFF_BASE_SECONDS", 2) or 0))
                cap = max(base, float(_cfg("AI_MODAL_BACKOFF_MAX_SECONDS", 30) or 30))
                backoff = min(cap, base * (2 ** max(0, round_attempts - 1)))
                job.state = RETRY_WAIT
                job.next_attempt_at = now + timedelta(seconds=backoff)
                job.lease_until = None
                db.commit()
                logger.warning(
                    "[AI] Confirmed Modal failure job=%s code=%s attempt=%s/%s; retry in %.2fs",
                    job.job_id, result.error_code, round_attempts, max_attempts, backoff,
                )
                continue
        # No more safe retries: try an approved fallback, otherwise hold for operator review.
        job.lease_until = None
        job.next_attempt_at = None
        db.commit()
        fallback = await _try_fallback(db, job_id, messages, max_tokens)
        if fallback is not None:
            _set_meta(fallback, fallback_from=MODAL, primary_outcome=CONFIRMED_FAILURE, primary_error_code=result.error_code or "provider_error")
            fallback.metadata_json = dict(fallback.metadata_json or {})
            db.commit()
            return fallback
        job = _fresh(db, job_id)
        no_fallback = not get_fallback_adapters()
        return set_operator_review(
            db, job, outcome=CONFIRMED_FAILURE,
            reason=result.error_code or "provider_unavailable",
            error_code=result.error_code or "provider_unavailable",
            error_message=(
                result.error_message or "The provider is unavailable."
            ) + (" No approved fallback provider is available." if no_fallback else ""),
        )


# --- Observability -------------------------------------------------------------------------

def _provider_state_health(db: Session) -> dict:
    row = db.query(AIProviderState).filter_by(provider=MODAL).first()
    now = _utcnow()
    circuit_state = row.circuit_state if row is not None else "closed"
    circuit_open = bool(
        row is not None and circuit_state == "open" and row.open_until is not None and now < row.open_until
    )
    half_open = bool(row is not None and (circuit_state == "half_open" or (circuit_state == "open" and not circuit_open)))
    return {
        "circuit_state": "open" if circuit_open else ("half_open" if half_open else "closed"),
        "circuit_open": circuit_open,
        "consecutive_failures": int(row.consecutive_failures or 0) if row is not None else 0,
        "open_until": _iso(row.open_until if circuit_open else None),
        "last_success_at": _iso(row.last_success_at) if row is not None else None,
        "last_failure_at": _iso(row.last_failure_at) if row is not None else None,
        "last_error_code": row.last_error_code if row is not None and circuit_open else None,
        "last_latency_ms": row.last_latency_ms if row is not None else None,
    }


def _modal_health(db: Session) -> dict:
    base, model, vllm_key, token_id, token_secret = modal_client.modal_config_values()
    any_config = modal_client.modal_any_config()
    complete = modal_client.modal_config_complete()
    state = _provider_state_health(db)
    if not any_config:
        status = "not_configured"
    elif not complete:
        status = "misconfigured"
    elif state["circuit_open"]:
        status = "circuit_open"
    elif state["circuit_state"] == "half_open":
        status = "half_open"
    elif state["consecutive_failures"] > 0:
        status = "degraded"
    elif state["last_success_at"]:
        status = "healthy"
    else:
        status = "configured"
    host = ""
    if base:
        try:
            from urllib.parse import urlparse
            host = urlparse(base).hostname or ""
        except Exception:
            host = ""
    return {
        "provider": MODAL,
        "enabled": True,
        "approved": True,
        "status": status,
        "usable": bool(complete and not state["circuit_open"]),
        "configured": complete,
        "config_present": any_config,
        "model_configured": bool(model),
        "endpoint_host": host or None,
        "credentials_configured": {
            "vllm_bearer_key": bool(vllm_key),
            "modal_proxy_token_id": bool(token_id),
            "modal_proxy_token_secret": bool(token_secret),
        },
        "required_headers": ["Authorization", "Modal-Key", "Modal-Secret"],
        "deadline_seconds": float(_cfg("AI_MODAL_DEADLINE_SECONDS", 300) or 300),
        "max_attempts": _job_max_attempts(),
        "min_containers_requirement": "Deployment must keep Modal min_containers=0. This app never sends a health-check request.",
        "live_probe": False,
        "note": (
            "Status comes from recorded attempts only. No request is sent to Modal, so a GPU is not woken. "
            "Modal billing is authoritative for cost."
        ),
        **state,
    }


def _queue_health(db: Session) -> dict:
    counts = {state: db.query(AIGenerationJob).filter_by(state=state).count() for state in ALL_STATES}
    return {
        "depth": int(counts.get(QUEUED, 0) + counts.get(RETRY_WAIT, 0) + counts.get(RUNNING, 0)),
        "awaiting_handoff": int(counts.get(DRAFTED, 0)),
        "needs_operator_review": int(counts.get(OPERATOR_REVIEW, 0)),
        "counts": counts,
    }


def _latency_health(db: Session) -> dict:
    rows = (
        db.query(AIGenerationJob.latency_ms)
        .filter(AIGenerationJob.latency_ms.isnot(None))
        .order_by(AIGenerationJob.id.desc())
        .limit(100)
        .all()
    )
    values = sorted(float(row[0]) for row in rows if row[0] is not None)
    if not values:
        return {"last_ms": None, "avg_ms": None, "p95_ms": None, "sample_size": 0}
    p95_index = min(len(values) - 1, max(0, int(round(0.95 * (len(values) - 1)))))
    return {
        "last_ms": int(values[-1]),
        "avg_ms": round(sum(values) / len(values), 1),
        "p95_ms": int(values[p95_index]),
        "sample_size": len(values),
    }


def _estimated_usage(db: Session) -> dict:
    rows = db.query(AIGenerationJob).filter(AIGenerationJob.provider == MODAL, AIGenerationJob.cost_breakdown_json.isnot(None)).all()
    components = {
        "gpu_seconds": 0.0, "cpu_seconds": 0.0, "memory_gb_seconds": 0.0,
        "startup_seconds": 0.0, "queue_seconds": 0.0, "duration_seconds": 0.0,
        "prompt_tokens": 0, "completion_tokens": 0,
    }
    seen = {key: False for key in components}
    cost = 0.0
    rates_configured = False
    for job in rows:
        breakdown = job.cost_breakdown_json or {}
        if breakdown.get("rates_configured"):
            rates_configured = True
        c = breakdown.get("components") or {}
        for key in components:
            value = c.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                components[key] += value
                seen[key] = True
        if job.estimated_cost_usd is not None:
            cost += float(job.estimated_cost_usd or 0.0)
    return {
        "estimated": True,
        "authoritative_source": "Modal billing",
        "note": "Estimated usage for Modal jobs only. Modal billing is authoritative for cost.",
        "rates_configured": rates_configured,
        "cost_usd_estimate": round(cost, 6),
        "components": {
            key: (round(value, 4) if isinstance(value, float) else value) if seen[key] else None
            for key, value in components.items()
        },
    }


def serialize_job(job: AIGenerationJob) -> dict:
    return {
        "job_id": job.job_id,
        "conversation_id": job.conversation_id,
        "source_message_id": job.source_message_id,
        "provider": job.provider,
        "actual_provider": job.actual_provider,
        "model": job.model,
        "state": job.state,
        "outcome": job.outcome,
        "attempt_count": int(job.attempt_count or 0),
        "max_attempts": int(job.max_attempts or 0),
        "used_fallback": bool(job.used_fallback),
        "operator_reason": job.operator_reason,
        "last_error_code": job.last_error_code,
        "last_error": job.last_error,
        "latency_ms": job.latency_ms,
        "prompt_tokens": job.prompt_tokens,
        "completion_tokens": job.completion_tokens,
        "estimated_cost_usd": job.estimated_cost_usd,
        "cost_estimate": bool(job.cost_breakdown_json),
        "next_attempt_at": _iso(job.next_attempt_at),
        "lease_until": _iso(job.lease_until),
        "attempt_started_at": _iso(job.attempt_started_at),
        "request_started_at": _iso(job.request_started_at),
        "created_at": _iso(job.created_at),
        "updated_at": _iso(job.updated_at),
        "drafted_at": _iso(job.drafted_at),
        "validated_at": _iso(job.validated_at),
        "finished_at": _iso(job.finished_at),
    }


def provider_health(db: Session) -> dict:
    """Authenticated operational view. Contains no message content and no secrets."""
    jobs = db.query(AIGenerationJob).order_by(AIGenerationJob.id.desc()).limit(20).all()
    return {
        "checked_at": _iso(_utcnow()),
        "live_probe": False,
        "note": "No live provider probe is sent. Recorded attempts only. Modal billing is authoritative; cost values are estimates.",
        "providers": [_modal_health(db)] + [adapter.status() for adapter in disabled_fallback_adapters()],
        "queue": _queue_health(db),
        "latency": _latency_health(db),
        "estimated_usage": _estimated_usage(db),
        "budget": budget_status(db),
        "recent_jobs": [serialize_job(job) for job in jobs],
    }


async def generation_worker_loop(interval: Optional[float] = None) -> None:
    """Background resume loop. Disabled in testing; startup recovery runs explicitly."""
    if str(_cfg("ENV", "")).lower() in ("testing", "test"):
        return
    from ..messaging import agent as agent_module

    poll = max(1.0, float(interval or _cfg("AI_GENERATION_POLL_SECONDS", 5) or 5))
    while True:
        try:
            if not db_lease.is_worker_leader():
                await asyncio.sleep(poll)
                continue
            await agent_module.resume_pending_generation_jobs(
                limit=max(1, int(_cfg("AI_GENERATION_BATCH_SIZE", 10) or 10)),
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[AI] Generation worker iteration failed: %s", type(exc).__name__)
        await asyncio.sleep(poll)
