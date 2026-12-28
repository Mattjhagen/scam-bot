"""Persistent transactional outbox for authorized outbound communications.

States:
    queued           -> waiting for dispatch
    pending_approval -> waiting for an operator to approve before dispatch
    submitted        -> provider accepted the send request (not yet delivery proof)
    accepted         -> provider reported acceptance as the strongest available confirmation
    delivered        -> provider reported delivery
    failed           -> provider rejected the message or retries were exhausted (known not delivered)
    cancelled        -> operator cancelled before submission
    unknown          -> delivery outcome is uncertain; NEVER retried automatically

Safety rules:
    * Rows are written in the same DB transaction as the inbound message they answer.
    * Every send uses one stable Idempotency-Key for the lifetime of the row.
    * Only explicit 429/RATE_LIMITED responses are retried automatically, with bounded
      attempts and exponential backoff.
    * Transport errors, 408/5xx, OPERATION_OUTCOME_UNKNOWN and IDEMPOTENCY_REQUEST_IN_PROGRESS
      become 'unknown'. Automatic dispatch skips them. An operator can inspect, cancel or
      explicitly retry them.
    * Duplicate enqueue with the same idempotency key returns the existing row.
"""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import settings
from ..core import db_lease
from ..core.database import SessionLocal
from ..core.models import Conversation, ConversationMessage, OutboxMessage
from ..core.security import log_event

logger = logging.getLogger("scambot.outbox")

QUEUED = "queued"
PENDING_APPROVAL = "pending_approval"
SUBMITTED = "submitted"
ACCEPTED = "accepted"
DELIVERED = "delivered"
FAILED = "failed"
CANCELLED = "cancelled"
UNKNOWN = "unknown"

ALL_STATES = (QUEUED, PENDING_APPROVAL, SUBMITTED, ACCEPTED, DELIVERED, FAILED, CANCELLED, UNKNOWN)
SENT_STATES = frozenset({SUBMITTED, ACCEPTED, DELIVERED})
# Monotonic delivery progress. A later state never downgrades a more advanced one.
DELIVERY_RANK = {SUBMITTED: 1, ACCEPTED: 2, DELIVERED: 3}
MAX_TRANSITIONS = 50

STATE_LABELS = {
    QUEUED: "Queued",
    PENDING_APPROVAL: "Pending approval",
    SUBMITTED: "Submitted",
    ACCEPTED: "Accepted",
    DELIVERED: "Delivered",
    FAILED: "Failed",
    CANCELLED: "Cancelled",
    UNKNOWN: "Unknown outcome",
}

CANCEL_BLOCKED_EXPLANATIONS = {
    "already_submitted": "The provider already accepted this message and delivery may still occur. It cannot be cancelled safely.",
    "already_delivered": "The provider already confirmed delivery. It cannot be cancelled.",
    "already_failed": "The message already failed and will not be sent again. Cancellation is not needed.",
}


def _utcnow() -> datetime:
    """Naive UTC matching the DateTime columns used across the application."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    value = _aware(dt)
    return value.astimezone(timezone.utc).isoformat() if value else None


def _record_transition(row: OutboxMessage, to_state: str, reason: str, actor: str = "system") -> None:
    meta = dict(row.metadata_json or {})
    transitions = list(meta.get("transitions") or [])
    transitions.append({
        "from": row.state,
        "to": to_state,
        "at": _iso(_utcnow()),
        "reason": str(reason or "")[:300],
        "actor": str(actor or "system")[:120],
    })
    meta["transitions"] = transitions[-MAX_TRANSITIONS:]
    row.metadata_json = meta
    row.state = to_state
    row.updated_at = _utcnow()


def explain_outcome(state: str, code: Optional[str] = None, last_error: Optional[str] = None, attempt: int = 0, max_attempts: int = 0) -> str:
    """Plain-language explanation for operators and the dashboard."""
    if state == QUEUED:
        if attempt > 0 and max_attempts > 0:
            return f"Waiting to retry (attempt {attempt} of {max_attempts}). Only safe rate-limited errors retry automatically."
        return "Queued for sending."
    if state == PENDING_APPROVAL:
        return "Waiting for operator approval before sending."
    if state == SUBMITTED:
        return "Photon accepted the send request. Delivery is confirmed only by a message.delivered event."
    if state == ACCEPTED:
        return "Photon reported acceptance. Waiting for the delivery receipt."
    if state == DELIVERED:
        return "Provider confirmed delivery."
    if state == CANCELLED:
        return "Cancelled by an operator before delivery. The message will not be sent."
    if state == UNKNOWN:
        return (
            "Delivery outcome is unknown. The message was not retried automatically to prevent a duplicate. "
            "Check the provider, explicitly retry with the same idempotency key, or cancel."
        )
    if state == FAILED:
        if code == "PROVIDER_NOT_CONFIGURED":
            return "Not sent: the Photon client is not configured."
        if code in ("RATE_LIMITED", "HTTP_429"):
            return "Provider rate limited the request and the retry limit was reached. The message was not sent."
        detail = (last_error or "").strip()
        base = f"Provider rejected the message ({code or 'error'}). It was not sent."
        return f"{base} Detail: {detail[:240]}" if detail else base
    return str(state)


def serialize(row: OutboxMessage) -> dict:
    return {
        "id": row.id,
        "project_id": row.project_id,
        "provider": row.provider,
        "channel": row.channel,
        "conversation_id": row.conversation_id,
        "contact_id": row.contact_id,
        "inbound_message_id": row.inbound_message_id,
        "idempotency_key": row.idempotency_key,
        "content_type": row.content_type,
        "text": (row.payload_json or {}).get("text"),
        "state": row.state,
        "state_label": STATE_LABELS.get(row.state, row.state),
        "sent": row.state in SENT_STATES,
        "attempt_count": row.attempt_count or 0,
        "max_attempts": row.max_attempts or 0,
        "next_attempt_at": _iso(row.next_attempt_at),
        "lease_until": _iso(row.lease_until),
        "provider_message_id": row.provider_message_id,
        "last_error_code": row.last_error_code,
        "last_error": row.last_error,
        "explanation": row.explanation or explain_outcome(
            row.state, row.last_error_code, row.last_error, row.attempt_count or 0, row.max_attempts or 0,
        ),
        "cancelled_at": _iso(row.cancelled_at),
        "cancelled_by": row.cancelled_by,
        "approved_by": row.approved_by,
        "approved_at": _iso(row.approved_at),
        "submitted_at": _iso(row.submitted_at),
        "accepted_at": _iso(row.accepted_at),
        "delivered_at": _iso(row.delivered_at),
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
        "transitions": list((row.metadata_json or {}).get("transitions") or []),
    }


# Database-backed per-conversation lock shared by outbox dispatch, Manual mode switches,
# manual sends and scheduled follow-ups. It works across processes, not only in one event
# loop. A dispatch already in flight finishes first; a switch that commits first cancels
# queued automated rows so dispatch cannot claim them.
def conversation_dispatch_lock(conversation_id: Any):
    return db_lease.conversation_lock("outbox", conversation_id)


def is_automated_row(row: OutboxMessage) -> bool:
    """True for automated agent replies; False for operator manual messages."""
    meta = row.metadata_json or {}
    if "automated" in meta:
        return bool(meta.get("automated"))
    if str(meta.get("source") or "") == "operator_manual" or meta.get("manual"):
        return False
    return meta.get("reply_type") in ("model", "fallback", "trusted") or row.inbound_message_id is not None


def _notify_delivery_problem(db: Session, row: OutboxMessage, state: Optional[str] = None) -> None:
    """Record a private delivery-failure/unknown alert. Never includes message content."""
    final_state = state or row.state
    if final_state not in (FAILED, UNKNOWN):
        return
    try:
        from ..notifications import push as notifications_push
        notifications_push.record_event(
            db, "delivery_failure",
            conversation_id=row.conversation_id, project_id=row.project_id,
            dedupe_key=f"outbox:{row.id}:{final_state}", source="outbox",
        )
    except Exception:
        pass


def _sync_outbound_message(db: Session, row: OutboxMessage) -> None:
    """Keep the conversation-history message's delivery outcome in step with the outbox row."""
    meta = dict(row.metadata_json or {})
    message_id = meta.get("outbound_message_id")
    if not message_id:
        return
    message = db.query(ConversationMessage).filter_by(id=message_id).first()
    if message is None:
        return
    m = dict(message.meta or {})
    m["outbox_state"] = row.state
    m["delivery_outcome"] = row.state
    m["delivery_updated_at"] = _iso(_utcnow())
    m["sent"] = row.state in SENT_STATES
    if row.provider_message_id:
        m["provider_message_id"] = row.provider_message_id
        message.external_id = row.provider_message_id
    message.meta = m
    try:
        from ..memory import conversation_memory
        conversation_memory.update_delivery_status_for_message(db, message.id, row.state)
    except Exception:
        pass
    try:
        from . import scheduler
        scheduler.sync_from_outbox(db, row)
    except Exception:
        pass


def _backoff_seconds(attempt: int) -> float:
    base = max(0.0, float(getattr(settings, "OUTBOX_BASE_BACKOFF_SECONDS", 5)))
    cap = max(base, float(getattr(settings, "OUTBOX_MAX_BACKOFF_SECONDS", 300)))
    delay = base * (2 ** max(0, int(attempt) - 1))
    return round(min(cap, delay), 3)


def enqueue_message(
    db: Session,
    *,
    project_id: str,
    channel: str,
    idempotency_key: str,
    conversation_id: Optional[int] = None,
    contact_id: Optional[int] = None,
    inbound_message_id: Optional[int] = None,
    content_type: str = "text",
    payload: Optional[dict] = None,
    provider: str = "photon",
    requires_approval: Optional[bool] = None,
    max_attempts: Optional[int] = None,
    metadata: Optional[dict] = None,
) -> tuple[OutboxMessage, bool]:
    """Insert an outbox row in the caller's transaction. Duplicate keys return the existing row."""
    key = str(idempotency_key or "").strip()[:255]
    if not key:
        raise ValueError("idempotency_key is required")
    scope = str(project_id or "")
    existing = db.query(OutboxMessage).filter_by(project_id=scope, idempotency_key=key).first()
    if existing is not None:
        return existing, False
    now = _utcnow()
    approval = bool(getattr(settings, "OUTBOX_REQUIRE_APPROVAL", False)) if requires_approval is None else bool(requires_approval)
    state = PENDING_APPROVAL if approval else QUEUED
    meta = dict(metadata or {})
    meta["transitions"] = [{
        "from": None, "to": state, "at": _iso(now),
        "reason": "enqueued (awaiting approval)" if approval else "enqueued",
        "actor": "agent",
    }]
    row = OutboxMessage(
        project_id=scope,
        provider=str(provider or "photon"),
        channel=str(channel or "imessage"),
        conversation_id=conversation_id,
        contact_id=contact_id,
        inbound_message_id=inbound_message_id,
        idempotency_key=key,
        content_type=str(content_type or "text"),
        payload_json=dict(payload or {}),
        state=state,
        attempt_count=0,
        max_attempts=max(1, int(max_attempts or getattr(settings, "OUTBOX_MAX_ATTEMPTS", 5) or 1)),
        next_attempt_at=now if state == QUEUED else None,
        explanation=None,
        created_at=now,
        updated_at=now,
        metadata_json=meta,
    )
    row.explanation = explain_outcome(state)
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        existing = db.query(OutboxMessage).filter_by(project_id=scope, idempotency_key=key).first()
        if existing is not None:
            return existing, False
        raise
    return row, True


def _claim(db: Session, outbox_id: int) -> Optional[OutboxMessage]:
    """Atomically lease one queued row. Returns the claimed row or None."""
    now = _utcnow()
    lease = now + timedelta(seconds=max(1, int(getattr(settings, "OUTBOX_LEASE_SECONDS", 60) or 60)))
    updated = (
        db.query(OutboxMessage)
        .filter(
            OutboxMessage.id == outbox_id,
            OutboxMessage.state == QUEUED,
            OutboxMessage.attempt_count < OutboxMessage.max_attempts,
            or_(OutboxMessage.next_attempt_at.is_(None), OutboxMessage.next_attempt_at <= now),
            or_(OutboxMessage.lease_until.is_(None), OutboxMessage.lease_until < now),
        )
        .update(
            {
                "lease_until": lease,
                "attempt_count": OutboxMessage.attempt_count + 1,
                "updated_at": now,
            },
            synchronize_session=False,
        )
    )
    db.commit()
    if not updated:
        return None
    row = db.query(OutboxMessage).filter_by(id=outbox_id).first()
    if row is not None:
        db.refresh(row)
    return row


def _mark_error(row: OutboxMessage, exc: Exception, client_configured: bool = True) -> None:
    """Update a claimed row after a provider error. Never retries an uncertain outcome."""
    if not client_configured:
        code, message = "PROVIDER_NOT_CONFIGURED", "Photon is not configured"
        outcome_unknown, safe_retry = False, False
    else:
        from .photon import PhotonError

        if isinstance(exc, PhotonError):
            code = exc.code or (f"HTTP_{exc.status_code}" if exc.status_code else "TRANSPORT_ERROR")
            message = (exc.detail or str(exc))[:1000]
            outcome_unknown, safe_retry = exc.outcome_unknown, exc.safe_retryable
        else:
            # A mock/transport exception after submission is treated as uncertain.
            code, message = "SEND_EXCEPTION", f"{type(exc).__name__}: {str(exc)[:300]}"
            outcome_unknown, safe_retry = True, False
    now = _utcnow()
    row.last_error_code = code
    row.last_error = message
    row.lease_until = None
    if outcome_unknown:
        row.next_attempt_at = None
        row.explanation = explain_outcome(UNKNOWN, code, message)
        _record_transition(row, UNKNOWN, f"uncertain outcome ({code}); not retried automatically")
    elif safe_retry and (row.attempt_count or 0) < (row.max_attempts or 0):
        delay = _backoff_seconds(row.attempt_count or 1)
        row.next_attempt_at = now + timedelta(seconds=delay)
        row.explanation = (
            f"Provider rate limited the request ({code}). Retry {row.attempt_count} of {row.max_attempts} "
            f"scheduled in {int(delay)}s with the same idempotency key."
        )
        _record_transition(row, QUEUED, f"safe retry scheduled after {code} ({int(delay)}s)")
    elif safe_retry:
        row.next_attempt_at = None
        row.explanation = explain_outcome(FAILED, code, message)
        _record_transition(row, FAILED, f"rate limited and retry limit reached ({code})")
    else:
        row.next_attempt_at = None
        row.explanation = explain_outcome(FAILED, code, message)
        _record_transition(row, FAILED, f"provider rejected the request ({code})")


async def dispatch_message(outbox_id: int, client: Any = None) -> Optional[dict]:
    """Claim and send one queued outbox message. Safe to call repeatedly."""
    db = SessionLocal()
    conversation_id = None
    try:
        probe = db.query(OutboxMessage).filter_by(id=outbox_id).first()
        conversation_id = probe.conversation_id if probe is not None else None
    finally:
        db.close()
    async with conversation_dispatch_lock(conversation_id):
        return await _dispatch_message_locked(outbox_id, client=client)


async def _renew_claimed_lease(outbox_id: int, attempt_count: int) -> None:
    """Keep a claim lease alive while a provider call is in flight."""
    interval = max(2.0, float(getattr(settings, "OUTBOX_LEASE_SECONDS", 60) or 60) / 3.0)
    while True:
        await asyncio.sleep(interval)
        db = SessionLocal()
        try:
            now = _utcnow()
            lease = now + timedelta(seconds=max(1, int(getattr(settings, "OUTBOX_LEASE_SECONDS", 60) or 60)))
            db.query(OutboxMessage).filter(
                OutboxMessage.id == outbox_id,
                OutboxMessage.state == QUEUED,
                OutboxMessage.attempt_count == attempt_count,
            ).update({OutboxMessage.lease_until: lease, OutboxMessage.updated_at: now}, synchronize_session=False)
            db.commit()
        except Exception:
            try:
                db.rollback()
            except Exception:
                pass
        finally:
            db.close()


async def _dispatch_message_locked(outbox_id: int, client: Any = None) -> Optional[dict]:
    """Claim and send one queued row. Caller must hold conversation_dispatch_lock."""
    db = SessionLocal()
    heartbeat = None
    try:
        row = _claim(db, outbox_id)
        if row is None:
            current = db.query(OutboxMessage).filter_by(id=outbox_id).first()
            return serialize(current) if current is not None else None
        claimed_attempt = int(row.attempt_count or 0)
        heartbeat = asyncio.create_task(_renew_claimed_lease(outbox_id, claimed_attempt))
        # Race guard: never dispatch an automated reply after the conversation switched to Manual.
        # The mode switch holds the same lock, so any switch that has completed is visible here.
        if is_automated_row(row) and row.conversation_id:
            from .inbox_control import MANUAL, reply_mode

            conversation = db.query(Conversation).filter_by(id=row.conversation_id).first()
            if conversation is not None and reply_mode(conversation) == MANUAL:
                now = _utcnow()
                row.cancelled_at = now
                row.cancelled_by = "reply_mode_manual"
                row.lease_until = None
                row.next_attempt_at = None
                # No provider call was made, so this lease must not count as a provider attempt.
                row.attempt_count = max(0, int(row.attempt_count or 0) - 1)
                row.last_error_code = "REPLY_MODE_MANUAL"
                row.last_error = "Conversation switched to Manual mode before dispatch"
                row.explanation = (
                    "Cancelled before sending: the conversation is in Manual mode. The automated reply was not sent."
                )
                _record_transition(
                    row, CANCELLED, "conversation is in Manual mode; automated reply not sent", actor="system",
                )
                _sync_outbound_message(db, row)
                db.commit()
                db.refresh(row)
                logger.info("[OUTBOX] id=%s cancelled: conversation %s is in Manual mode", row.id, row.conversation_id)
                return serialize(row)
        # Provider messaging rules: never attempt WhatsApp Business free-form text outside
        # the 24-hour customer service window, even after a retry/restart or direct dispatch.
        if str(row.channel or "").strip().lower() == "whatsapp_business" and row.conversation_id:
            from .inbox_control import whatsapp_window_status

            conversation = db.query(Conversation).filter_by(id=row.conversation_id).first()
            window = whatsapp_window_status(db, conversation) if conversation is not None else {"open": False}
            if not window.get("open"):
                now = _utcnow()
                row.cancelled_at = now
                row.cancelled_by = "provider_window"
                row.lease_until = None
                row.next_attempt_at = None
                row.attempt_count = max(0, int(row.attempt_count or 0) - 1)
                row.last_error_code = "WHATSAPP_WINDOW_CLOSED"
                row.last_error = "WhatsApp Business 24-hour customer service window is closed"
                row.explanation = (
                    "Cancelled before sending: WhatsApp Business only allows free-form text within "
                    "24 hours of the contact's last inbound message. Wait for the contact to message again."
                )
                _record_transition(
                    row, CANCELLED, "WhatsApp Business window closed; message not attempted", actor="system",
                )
                _sync_outbound_message(db, row)
                db.commit()
                db.refresh(row)
                logger.info("[OUTBOX] id=%s cancelled: WhatsApp Business window closed", row.id)
                return serialize(row)
        if client is None:
            from . import agent as agent_module  # lazy: agent imports outbox at runtime
            client = getattr(agent_module, "photon_client", None)
        configured = bool(client is not None and getattr(client, "configured", False))
        payload = dict(row.payload_json or {})
        provider_called = False
        try:
            if not configured:
                raise RuntimeError("Photon is not configured")
            provider_called = True
            if row.content_type == "attachment":
                result = await client.send_attachment(
                    space_id=payload.get("space_id") or "",
                    sender_id=payload.get("sender_id") or "",
                    attachment_id=payload.get("attachment_id") or "",
                    idempotency_key=row.idempotency_key,
                )
            else:
                result = await client.send_text(
                    space_id=payload.get("space_id") or "",
                    sender_id=payload.get("sender_id") or "",
                    text=payload.get("text") or "",
                    idempotency_key=row.idempotency_key,
                )
        except Exception as exc:
            db.expire_all()
            current = db.query(OutboxMessage).filter_by(id=outbox_id).first()
            if current is None:
                return None
            if int(current.attempt_count or 0) != claimed_attempt or current.state != QUEUED:
                # This attempt lost its claim (operator cancel, Manual switch, or another
                # worker took over after lease expiry). Never overwrite newer state.
                if provider_called and current.state == CANCELLED:
                    current.last_error_code = "CANCELLED_DURING_DISPATCH"
                    current.last_error = "Cancellation raced with an in-flight provider request. Delivery may still occur."
                    current.explanation = (
                        "Cancellation was requested while a provider request was in flight. "
                        "The message may still arrive."
                    )
                    _record_transition(current, UNKNOWN, "cancelled during in-flight provider request; may still arrive", actor="system")
                    _sync_outbound_message(db, current)
                    db.commit()
                    db.refresh(current)
                return serialize(current)
            row = current
            _mark_error(row, exc, client_configured=configured)
            _sync_outbound_message(db, row)
            _notify_delivery_problem(db, row)
            db.commit()
            db.refresh(row)
            logger.info(
                "[OUTBOX] id=%s state=%s code=%s attempts=%s",
                row.id, row.state, row.last_error_code, row.attempt_count,
            )
            return serialize(row)

        # Fencing: apply the result only if this attempt still owns the claim.
        db.expire_all()
        current = db.query(OutboxMessage).filter_by(id=outbox_id).first()
        if current is None:
            return None
        if int(current.attempt_count or 0) != claimed_attempt or current.state != QUEUED:
            if current.state == CANCELLED:
                now = _utcnow()
                current.provider_message_id = str(result.get("id") or result.get("messageId") or "")[:200] or current.provider_message_id
                current.last_error_code = "CANCELLED_DURING_DISPATCH"
                current.last_error = "The provider accepted the request while cancellation was in flight. The message may still arrive."
                current.explanation = (
                    "Cancellation was requested while the provider request was in flight. The provider "
                    "accepted the message, so it may still arrive. It will not be retried automatically."
                )
                _record_transition(current, UNKNOWN, "provider accepted during cancel race; may still arrive", actor="system")
                _sync_outbound_message(db, current)
                db.commit()
                db.refresh(current)
            else:
                logger.warning("[OUTBOX] id=%s result discarded: claim ownership changed", outbox_id)
            return serialize(current)
        row = current
        now = _utcnow()
        result_dict = result if isinstance(result, dict) else {"raw": str(result)[:500]}
        status = str(result_dict.get("status") or "").lower()
        provider_id = result_dict.get("id") or result_dict.get("messageId")
        row.provider_message_id = str(provider_id)[:200] if provider_id else row.provider_message_id
        row.response_json = {
            key: result_dict.get(key)
            for key in ("id", "status", "platform", "createdAt", "updatedAt")
            if key in result_dict
        }
        row.last_error_code = None
        row.last_error = None
        row.next_attempt_at = None
        row.lease_until = None
        row.submitted_at = now
        if status == "delivered":
            row.delivered_at = now
            row.explanation = explain_outcome(DELIVERED)
            _record_transition(row, DELIVERED, "provider response reported delivered")
        elif status == "failed":
            row.last_error_code = "RESPONSE_FAILED"
            row.last_error = "Provider response status: failed"
            row.explanation = explain_outcome(FAILED, "RESPONSE_FAILED", row.last_error)
            _record_transition(row, FAILED, "provider response status failed")
            _notify_delivery_problem(db, row)
        else:
            row.explanation = explain_outcome(SUBMITTED)
            _record_transition(row, SUBMITTED, f"provider accepted send request (status={status or 'unknown'})")
        _sync_outbound_message(db, row)
        db.commit()
        db.refresh(row)
        logger.info("[OUTBOX] id=%s state=%s provider_id=%s", row.id, row.state, row.provider_message_id)
        return serialize(row)
    finally:
        if heartbeat is not None:
            heartbeat.cancel()
            try:
                await heartbeat
            except (asyncio.CancelledError, Exception):
                pass
        db.close()


async def dispatch_due_outbox(limit: Optional[int] = None, client: Any = None) -> list[dict]:
    """Dispatch queued rows that are due and not leased. Never touches unknown/pending rows."""
    batch = max(1, int(limit or getattr(settings, "OUTBOX_BATCH_SIZE", 25) or 25))
    db = SessionLocal()
    try:
        now = _utcnow()
        ids = [
            r[0]
            for r in (
                db.query(OutboxMessage.id)
                .filter(
                    OutboxMessage.state == QUEUED,
                    OutboxMessage.attempt_count < OutboxMessage.max_attempts,
                    or_(OutboxMessage.next_attempt_at.is_(None), OutboxMessage.next_attempt_at <= now),
                    or_(OutboxMessage.lease_until.is_(None), OutboxMessage.lease_until < now),
                )
                .order_by(OutboxMessage.id.asc())
                .limit(batch)
                .all()
            )
        ]
    finally:
        db.close()
    results = []
    for outbox_id in ids:
        result = await dispatch_message(outbox_id, client=client)
        if result is not None:
            results.append(result)
    return results


def recover_outbox(clear_leases: bool = False) -> dict:
    """Startup/periodic recovery. Clears only EXPIRED leases and flags submitted
    messages without a receipt as unknown (never auto-retried).

    A live lease held by another worker is never cleared, even when ``clear_leases=True``
    is passed by old callers. ``clear_leases`` is kept for API compatibility only.
    """
    db = SessionLocal()
    try:
        now = _utcnow()
        live_leases = (
            db.query(OutboxMessage)
            .filter(
                OutboxMessage.state == QUEUED,
                OutboxMessage.lease_until.isnot(None),
                OutboxMessage.lease_until >= now,
            )
            .count()
        )
        queued_lease_cleared = (
            db.query(OutboxMessage)
            .filter(
                OutboxMessage.state == QUEUED,
                OutboxMessage.lease_until.isnot(None),
                OutboxMessage.lease_until < now,
            )
            .update({OutboxMessage.lease_until: None, OutboxMessage.updated_at: now}, synchronize_session=False)
        )
        stale_unknown = 0
        stale_after = int(getattr(settings, "OUTBOX_STALE_SUBMITTED_SECONDS", 3600) or 0)
        if stale_after > 0:
            cutoff = now - timedelta(seconds=stale_after)
            stale_rows = (
                db.query(OutboxMessage)
                .filter(
                    OutboxMessage.state.in_((SUBMITTED, ACCEPTED)),
                    OutboxMessage.submitted_at.isnot(None),
                    OutboxMessage.submitted_at < cutoff,
                )
                .all()
            )
            for row in stale_rows:
                row.lease_until = None
                row.next_attempt_at = None
                row.last_error_code = row.last_error_code or "NO_DELIVERY_RECEIPT"
                row.last_error = row.last_error or f"No delivery receipt received within {stale_after} seconds"
                row.explanation = explain_outcome(UNKNOWN, row.last_error_code, row.last_error)
                _record_transition(row, UNKNOWN, f"no receipt within {stale_after}s; not retried automatically")
                stale_unknown += 1
        db.commit()
        counts = {state: db.query(OutboxMessage).filter_by(state=state).count() for state in ALL_STATES}
        summary = {
            "queued_leases_cleared": int(queued_lease_cleared or 0),
            "live_leases_preserved": int(live_leases or 0),
            "stale_submitted_marked_unknown": stale_unknown,
            "counts": counts,
        }
        return summary
    finally:
        db.close()


def apply_status_event(db: Session, event: dict) -> Optional[dict]:
    """Apply a Photon message.accepted/delivered/failed event to the matching outbox row."""
    if not isinstance(event, dict):
        return None
    event_type = str(event.get("type") or "")
    if event_type not in ("message.accepted", "message.delivered", "message.failed"):
        return None
    data = event.get("data") or {}
    obj = data.get("object") or {}
    provider_message_id = obj.get("id")
    event_project = str(data.get("projectId") or obj.get("projectId") or "").strip()
    row = None
    if provider_message_id:
        query = (
            db.query(OutboxMessage)
            .filter_by(provider_message_id=str(provider_message_id))
            .order_by(OutboxMessage.id.desc())
        )
        if event_project:
            row = query.filter(OutboxMessage.project_id == event_project).first()
        if row is None:
            row = query.first()
    if row is None:
        request = event.get("request") or {}
        key = request.get("idempotencyKey") if isinstance(request, dict) else None
        if key:
            query = db.query(OutboxMessage).filter_by(idempotency_key=str(key))
            if event_project:
                row = query.filter(OutboxMessage.project_id == event_project).first()
            if row is None:
                row = query.first()
    if row is None:
        return None
    now = _utcnow()
    current_rank = DELIVERY_RANK.get(row.state, 0)
    if event_type == "message.delivered":
        if row.state in (SUBMITTED, ACCEPTED, UNKNOWN):
            row.delivered_at = now
            row.accepted_at = row.accepted_at or now
            row.last_error_code = None
            row.last_error = None
            row.explanation = explain_outcome(DELIVERED)
            _record_transition(row, DELIVERED, "provider event message.delivered", actor="provider_event")
    elif event_type == "message.accepted":
        if row.state in (SUBMITTED, UNKNOWN):
            acceptance = obj.get("acceptance")
            reason = "provider event message.accepted"
            if isinstance(acceptance, dict) and acceptance.get("reason"):
                reason += f" ({str(acceptance.get('reason'))[:80]})"
            row.accepted_at = row.accepted_at or now
            row.explanation = explain_outcome(ACCEPTED)
            _record_transition(row, ACCEPTED, reason, actor="provider_event")
    elif event_type == "message.failed":
        if row.state == DELIVERED:
            # Out-of-order or contradictory receipt: keep the confirmed delivery.
            pass
        elif row.state == CANCELLED:
            pass
        else:
            failure = obj.get("failure") if isinstance(obj.get("failure"), dict) else {}
            code = failure.get("code") or obj.get("errorCode") or "MESSAGE_FAILED"
            detail = failure.get("detail") or failure.get("message") or failure.get("title") or "Provider reported that the message failed"
            row.last_error_code = str(code)[:80]
            row.last_error = str(detail)[:1000]
            row.explanation = explain_outcome(FAILED, row.last_error_code, row.last_error)
            _record_transition(row, FAILED, f"provider event message.failed ({row.last_error_code})", actor="provider_event")
            _notify_delivery_problem(db, row)
    _sync_outbound_message(db, row)
    db.commit()
    db.refresh(row)
    return serialize(row)


def _audit(kind: str, row: OutboxMessage, actor: str, reason: str, db: Session) -> None:
    try:
        log_event(
            kind, "info", actor=actor,
            detail=f"outbox_id={row.id} state={row.state} reason={str(reason or '')[:180]}",
            db=db,
        )
    except Exception:
        pass


def cancel_message(db: Session, outbox_id: int, actor: str = "operator", reason: str = "") -> tuple[Optional[OutboxMessage], Optional[str]]:
    row = db.query(OutboxMessage).filter_by(id=outbox_id).first()
    if row is None:
        return None, "not_found"
    if row.state == CANCELLED:
        return row, None
    if row.state in (SUBMITTED, ACCEPTED, DELIVERED, FAILED):
        return row, {
            SUBMITTED: "already_submitted",
            ACCEPTED: "already_submitted",
            DELIVERED: "already_delivered",
            FAILED: "already_failed",
        }[row.state]
    now = _utcnow()
    row.cancelled_at = now
    row.cancelled_by = str(actor or "operator")[:120]
    row.lease_until = None
    row.next_attempt_at = None
    row.explanation = explain_outcome(CANCELLED)
    _record_transition(row, CANCELLED, f"cancelled by operator: {reason}" if reason else "cancelled by operator", actor=actor)
    _sync_outbound_message(db, row)
    db.commit()
    db.refresh(row)
    _audit("outbox_message_cancelled", row, actor, reason, db)
    return row, None


def approve_message(db: Session, outbox_id: int, actor: str = "operator") -> tuple[Optional[OutboxMessage], Optional[str]]:
    row = db.query(OutboxMessage).filter_by(id=outbox_id).first()
    if row is None:
        return None, "not_found"
    if row.state != PENDING_APPROVAL:
        return row, "not_pending_approval"
    now = _utcnow()
    row.approved_by = str(actor or "operator")[:120]
    row.approved_at = now
    row.next_attempt_at = now
    row.explanation = explain_outcome(QUEUED)
    _record_transition(row, QUEUED, "approved by operator", actor=actor)
    _sync_outbound_message(db, row)
    db.commit()
    db.refresh(row)
    _audit("outbox_message_approved", row, actor, "approved", db)
    return row, None


def retry_message(db: Session, outbox_id: int, actor: str = "operator", reason: str = "") -> tuple[Optional[OutboxMessage], Optional[str]]:
    """Explicit operator retry for failed/unknown outcomes. Reuses the same idempotency key."""
    row = db.query(OutboxMessage).filter_by(id=outbox_id).first()
    if row is None:
        return None, "not_found"
    if row.state not in (FAILED, UNKNOWN):
        return row, "not_retryable"
    now = _utcnow()
    previous_state = row.state
    previous_code = row.last_error_code or previous_state
    row.attempt_count = 0
    row.next_attempt_at = now
    row.lease_until = None
    row.last_error_code = None
    row.last_error = None
    row.explanation = "Re-queued by operator with the same idempotency key."
    _record_transition(
        row, QUEUED,
        f"operator retry from {previous_state} ({previous_code})" if not reason else f"operator retry: {reason}",
        actor=actor,
    )
    _sync_outbound_message(db, row)
    db.commit()
    db.refresh(row)
    _audit("outbox_message_retried", row, actor, reason, db)
    return row, None


def outbox_health(db: Session) -> dict:
    counts = {state: db.query(OutboxMessage).filter_by(state=state).count() for state in ALL_STATES}
    last_delivered = (
        db.query(OutboxMessage).filter(OutboxMessage.delivered_at.isnot(None))
        .order_by(OutboxMessage.delivered_at.desc()).first()
    )
    last_failed = (
        db.query(OutboxMessage).filter_by(state=FAILED)
        .order_by(OutboxMessage.updated_at.desc()).first()
    )
    last_unknown = (
        db.query(OutboxMessage).filter_by(state=UNKNOWN)
        .order_by(OutboxMessage.updated_at.desc()).first()
    )
    return {
        "provider": "photon",
        "provider_configured": bool(settings.PHOTON_API_KEY and settings.PHOTON_PROJECT_ID),
        "webhook_secret_configured": bool(settings.PHOTON_WEBHOOK_SECRET),
        "outbox_enabled": bool(getattr(settings, "OUTBOX_ENABLED", True)),
        "worker_enabled": bool(getattr(settings, "OUTBOX_WORKER_ENABLED", True)),
        "require_approval": bool(getattr(settings, "OUTBOX_REQUIRE_APPROVAL", False)),
        "counts": counts,
        "total": sum(counts.values()),
        "needs_attention": counts.get(UNKNOWN, 0) + counts.get(FAILED, 0) + counts.get(PENDING_APPROVAL, 0),
        "last_delivered_at": _iso(last_delivered.delivered_at) if last_delivered else None,
        "last_failed_at": _iso(last_failed.updated_at) if last_failed else None,
        "last_unknown_at": _iso(last_unknown.updated_at) if last_unknown else None,
        "note": "Provider health comes from stored outbox records and delivery receipts. No live probe is run.",
    }


async def outbox_worker_loop(interval: Optional[float] = None) -> None:
    """Background worker: recover expired leases, flag stale submissions, dispatch due rows."""
    if str(getattr(settings, "ENV", "")).lower() in ("testing", "test"):
        return
    poll = max(1.0, float(interval or getattr(settings, "OUTBOX_POLL_SECONDS", 5) or 5))
    while True:
        try:
            if not db_lease.is_worker_leader():
                await asyncio.sleep(poll)
                continue
            recover_outbox()
            await dispatch_due_outbox()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[OUTBOX] Worker iteration failed: %s", type(exc).__name__)
        await asyncio.sleep(poll)
