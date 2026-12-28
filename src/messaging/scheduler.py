"""Persistent reply pacing and scheduled follow-ups using the existing outbox (RC4).

The scheduler never sends directly. A due follow-up is rechecked, then inserted into the
existing transactional outbox with a stable idempotency key, and dispatched under the
same per-conversation outbox lock used by Manual mode and automated replies.
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import uuid
from datetime import datetime, time, timedelta, timezone
from typing import Any, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.orm import Session

from ..config import settings
from ..core import db_lease
from ..core.database import SessionLocal
from ..core.models import (
    Contact,
    Conversation,
    ConversationMessage,
    ConversationScheduledAction,
    OutboxMessage,
)
from ..core.security import log_event
from ..memory import conversation_memory
from ..memory.contact_memory import recorded_project
from . import outbox

logger = logging.getLogger("scambot.scheduler")

SCHEDULED = "scheduled"
QUEUED = "queued"
SUBMITTED = "submitted"
ACCEPTED = "accepted"
DELIVERED = "delivered"
FAILED = "failed"
UNKNOWN = "unknown"
CANCELLED = "cancelled"
STALE = "stale"
EXPIRED = "expired"

TERMINAL_STATUSES = frozenset({DELIVERED, FAILED, UNKNOWN, CANCELLED, STALE, EXPIRED})
STATUS_LABELS = {
    SCHEDULED: "Scheduled follow-up - not sent yet",
    QUEUED: "Queued after scheduling - not sent yet",
    SUBMITTED: "Submitted - provider accepted, not delivered yet",
    ACCEPTED: "Accepted - awaiting delivery receipt",
    DELIVERED: "Delivered",
    FAILED: "Failed - not sent",
    UNKNOWN: "Unknown outcome - do not assume delivered",
    CANCELLED: "Cancelled - not sent",
    STALE: "Cancelled as stale - conversation changed",
    EXPIRED: "Expired - provider messaging window closed",
}
OUTBOX_TO_ACTION = {
    outbox.QUEUED: QUEUED,
    outbox.PENDING_APPROVAL: QUEUED,
    outbox.SUBMITTED: SUBMITTED,
    outbox.ACCEPTED: ACCEPTED,
    outbox.DELIVERED: DELIVERED,
    outbox.FAILED: FAILED,
    outbox.UNKNOWN: UNKNOWN,
    outbox.CANCELLED: CANCELLED,
}

_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]


class SchedulerError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = int(status_code)
        self.detail = str(detail)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _iso(dt: Optional[datetime]) -> Optional[str]:
    value = _aware(dt)
    return value.astimezone(timezone.utc).isoformat() if value else None


def conversation_project(conversation: Conversation) -> str:
    return recorded_project(conversation.metadata_json)


def _parse_time(value: Any, field: str) -> str:
    text = str(value or "").strip()
    match = _TIME_RE.fullmatch(text)
    if not match:
        raise SchedulerError(422, f"{field} must use HH:MM (24-hour) format.")
    return f"{int(match.group(1)):02d}:{match.group(2)}"


def _parse_days(value: Any) -> list[int]:
    if value is None:
        return list(ALL_DAYS)
    if isinstance(value, str):
        parts = [p.strip() for p in value.split(",") if p.strip()]
    elif isinstance(value, (list, tuple, set)):
        parts = list(value)
    else:
        raise SchedulerError(422, "available_days must be a list of weekday numbers (Monday=0).")
    days: list[int] = []
    for part in parts:
        try:
            day = int(part)
        except (TypeError, ValueError):
            raise SchedulerError(422, "available_days must contain integers 0-6 (Monday=0).")
        if day < 0 or day > 6:
            raise SchedulerError(422, "available_days must contain integers 0-6 (Monday=0).")
        if day not in days:
            days.append(day)
    if not days:
        raise SchedulerError(422, "available_days cannot be empty.")
    return sorted(days)


def _zone(name: Any) -> ZoneInfo:
    zone_name = str(name or "UTC").strip() or "UTC"
    try:
        return ZoneInfo(zone_name)
    except (ZoneInfoNotFoundError, ValueError):
        raise SchedulerError(422, "timezone must be a valid IANA time zone name, for example UTC or America/New_York.")


def default_pacing() -> dict:
    return {
        "reply_delay_min": max(0.0, float(getattr(settings, "REPLY_DELAY_MIN", 3) or 0)),
        "reply_delay_max": max(0.0, float(getattr(settings, "REPLY_DELAY_MAX", 20) or 0)),
        "typing_cps": max(1.0, float(getattr(settings, "REPLY_TYPING_CPS", 14) or 14)),
        "long_break_chance": min(1.0, max(0.0, float(getattr(settings, "REPLY_LONG_BREAK_CHANCE", 0) or 0))),
        "long_break_min": max(0.0, float(getattr(settings, "REPLY_LONG_BREAK_MIN", 240) or 0)),
        "long_break_max": max(0.0, float(getattr(settings, "REPLY_LONG_BREAK_MAX", 600) or 0)),
        "availability_enabled": bool(getattr(settings, "REPLY_AVAILABILITY_ENABLED", False)),
        "availability_start": _parse_time(getattr(settings, "REPLY_AVAILABILITY_START", "08:00"), "availability_start"),
        "availability_end": _parse_time(getattr(settings, "REPLY_AVAILABILITY_END", "22:00"), "availability_end"),
        "timezone": str(getattr(settings, "REPLY_AVAILABILITY_TIMEZONE", "UTC") or "UTC"),
        "available_days": _parse_days(getattr(settings, "REPLY_AVAILABILITY_DAYS", "0,1,2,3,4,5,6")),
    }


def _merge_pacing(overrides: Optional[dict]) -> dict:
    policy = default_pacing()
    if not isinstance(overrides, dict):
        return policy
    for key in (
        "reply_delay_min", "reply_delay_max", "typing_cps", "long_break_chance",
        "long_break_min", "long_break_max", "availability_enabled",
        "availability_start", "availability_end", "timezone", "available_days",
    ):
        if key in overrides and overrides[key] is not None:
            policy[key] = overrides[key]
    return policy


def get_pacing(conversation: Optional[Conversation]) -> dict:
    if conversation is None:
        return default_pacing()
    meta = conversation.metadata_json or {}
    policy = _merge_pacing(meta.get("pacing") if isinstance(meta.get("pacing"), dict) else None)
    policy["timezone"] = str(policy.get("timezone") or "UTC")
    policy["available_days"] = _parse_days(policy.get("available_days"))
    policy["availability_start"] = _parse_time(policy.get("availability_start"), "availability_start")
    policy["availability_end"] = _parse_time(policy.get("availability_end"), "availability_end")
    policy["reply_delay_min"] = max(0.0, float(policy.get("reply_delay_min") or 0))
    policy["reply_delay_max"] = max(policy["reply_delay_min"], float(policy.get("reply_delay_max") or 0))
    policy["typing_cps"] = max(1.0, float(policy.get("typing_cps") or 14))
    policy["long_break_chance"] = min(1.0, max(0.0, float(policy.get("long_break_chance") or 0)))
    policy["long_break_min"] = max(0.0, float(policy.get("long_break_min") or 0))
    policy["long_break_max"] = max(policy["long_break_min"], float(policy.get("long_break_max") or 0))
    policy["availability_enabled"] = bool(policy.get("availability_enabled"))
    return policy


def update_pacing(db: Session, conversation: Conversation, payload: Optional[dict], actor: str = "dashboard-operator") -> dict:
    payload = dict(payload or {})
    meta = dict(conversation.metadata_json or {})
    if payload.get("reset"):
        meta.pop("pacing", None)
    elif "pacing" in payload and isinstance(payload["pacing"], dict):
        payload = dict(payload["pacing"])
    if not payload.get("reset"):
        current = dict(meta.get("pacing") or {})
        updates: dict[str, Any] = {}
        numeric = ("reply_delay_min", "reply_delay_max", "typing_cps", "long_break_chance", "long_break_min", "long_break_max")
        for key in numeric:
            if key in payload and payload[key] is not None:
                try:
                    value = float(payload[key])
                except (TypeError, ValueError):
                    raise SchedulerError(422, f"{key} must be a number.")
                if value < 0:
                    raise SchedulerError(422, f"{key} must be zero or more.")
                updates[key] = value
        if "long_break_chance" in updates and updates["long_break_chance"] > 1.0:
            raise SchedulerError(422, "long_break_chance must be between 0 and 1.")
        for low, high in (("reply_delay_min", "reply_delay_max"), ("long_break_min", "long_break_max")):
            lo = updates.get(low, current.get(low, default_pacing()[low]))
            hi = updates.get(high, current.get(high, default_pacing()[high]))
            try:
                if float(lo) > float(hi):
                    raise SchedulerError(422, f"{low} cannot be greater than {high}.")
            except (TypeError, ValueError):
                raise SchedulerError(422, f"{low} and {high} must be numbers.")
        if "availability_enabled" in payload and payload["availability_enabled"] is not None:
            updates["availability_enabled"] = bool(payload["availability_enabled"])
        if "availability_start" in payload and payload["availability_start"] is not None:
            updates["availability_start"] = _parse_time(payload["availability_start"], "availability_start")
        if "availability_end" in payload and payload["availability_end"] is not None:
            updates["availability_end"] = _parse_time(payload["availability_end"], "availability_end")
        if "timezone" in payload and payload["timezone"] is not None:
            zone_name = str(payload["timezone"]).strip()
            _zone(zone_name)  # validate
            updates["timezone"] = zone_name
        if "available_days" in payload and payload["available_days"] is not None:
            updates["available_days"] = _parse_days(payload["available_days"])
        current.update(updates)
        if current:
            current["updated_by"] = " ".join(str(actor or "dashboard-operator").split())[:120]
            current["updated_at"] = _utcnow().isoformat()
            meta["pacing"] = current
    conversation.metadata_json = meta
    db.add(conversation)
    db.commit()
    db.refresh(conversation)
    return pacing_info(conversation)


def pacing_info(conversation: Optional[Conversation]) -> dict:
    policy = get_pacing(conversation)
    meta = (conversation.metadata_json or {}) if conversation is not None else {}
    stored = meta.get("pacing") if isinstance(meta.get("pacing"), dict) else {}
    return {
        **policy,
        "updated_by": stored.get("updated_by"),
        "updated_at": stored.get("updated_at"),
        "note": "Pacing changes delay and availability only. Scheduled follow-ups still recheck conversation state before send.",
    }


def _hhmm_to_time(value: str) -> time:
    hour, minute = value.split(":")
    return time(int(hour), int(minute))


def in_available_window(dt: datetime, policy: Optional[dict] = None) -> bool:
    policy = policy or default_pacing()
    if not policy.get("availability_enabled"):
        return True
    current = _aware(dt) or _utcnow()
    local = current.astimezone(_zone(policy.get("timezone") or "UTC"))
    days = _parse_days(policy.get("available_days"))
    if local.weekday() not in days:
        return False
    start = _hhmm_to_time(_parse_time(policy.get("availability_start"), "availability_start"))
    end = _hhmm_to_time(_parse_time(policy.get("availability_end"), "availability_end"))
    now_t = local.timetz().replace(tzinfo=None)
    if start == end:
        return True
    if start < end:
        return start <= now_t < end
    # Overnight window, for example 22:00 to 06:00.
    return now_t >= start or now_t < end


def next_available_time(dt: datetime, policy: Optional[dict] = None) -> datetime:
    """Return the earliest UTC time at or after dt inside the configured availability window."""
    policy = policy or default_pacing()
    current = _aware(dt) or _utcnow()
    if in_available_window(current, policy):
        return current.astimezone(timezone.utc)
    tz = _zone(policy.get("timezone") or "UTC")
    days = _parse_days(policy.get("available_days"))
    start = _hhmm_to_time(_parse_time(policy.get("availability_start"), "availability_start"))
    start_text = _parse_time(policy.get("availability_start"), "availability_start")
    end = _hhmm_to_time(_parse_time(policy.get("availability_end"), "availability_end"))
    local_now = current.astimezone(tz)
    for offset in range(0, 9):
        day = (local_now + timedelta(days=offset)).date()
        if day.weekday() not in days:
            continue
        candidate = datetime.combine(day, start, tzinfo=tz)
        if start > end:
            # Overnight window that starts today: candidate at start is valid if after now.
            pass
        if candidate.astimezone(timezone.utc) <= local_now.astimezone(timezone.utc):
            # If today's normal window has already started and the current time is before its
            # end, in_available_window would have returned True already.
            if start < end:
                continue
        if start_text == _parse_time(policy.get("availability_end"), "availability_end"):
            return current.astimezone(timezone.utc)
        return candidate.astimezone(timezone.utc)
    return current.astimezone(timezone.utc)


def compute_delay(
    reply_text: str,
    rng=None,
    *,
    conversation: Optional[Conversation] = None,
    force: bool = False,
    policy: Optional[dict] = None,
) -> float:
    """Compute a reply typing delay from the effective pacing policy.

    In testing ENV the delay is zero unless force=True, so tests do not sleep. The
    long-break chance is only drawn when it is greater than zero, preserving the old
    random sequence for existing tests.
    """
    if not force and str(getattr(settings, "ENV", "")).lower() in ("testing", "test"):
        return 0.0
    effective = policy or get_pacing(conversation)
    lo = max(0.0, float(effective.get("reply_delay_min") or 0))
    hi = max(lo, float(effective.get("reply_delay_max") or 0))
    if hi <= 0:
        return 0.0
    rng = rng or random
    chance = min(1.0, max(0.0, float(effective.get("long_break_chance") or 0)))
    if chance > 0 and rng.random() < chance:
        long_lo = max(0.0, float(effective.get("long_break_min") or lo))
        long_hi = max(long_lo, float(effective.get("long_break_max") or long_lo))
        return round(rng.uniform(long_lo, long_hi), 2)
    cps = max(1.0, float(effective.get("typing_cps") or 14))
    delay = len(reply_text or "") / cps + rng.uniform(1.5, 4.5)
    return round(max(lo, min(hi, delay)), 2)


def followups_enabled(conversation: Optional[Conversation]) -> bool:
    if not bool(getattr(settings, "FOLLOWUPS_ENABLED", True)):
        return False
    if conversation is None:
        return False
    meta = conversation.metadata_json or {}
    if "followups_enabled" in meta:
        return bool(meta.get("followups_enabled"))
    return True


def _latest_message_ids(db: Session, conversation_id: int) -> tuple[Optional[int], Optional[int]]:
    latest = (
        db.query(ConversationMessage.id)
        .filter_by(conversation_id=conversation_id)
        .order_by(ConversationMessage.id.desc()).first()
    )
    latest_inbound = (
        db.query(ConversationMessage.id)
        .filter_by(conversation_id=conversation_id, direction="inbound")
        .order_by(ConversationMessage.id.desc()).first()
    )
    return (latest_inbound[0] if latest_inbound else None, latest[0] if latest else None)


def _contact_id(db: Session, conversation: Conversation) -> Optional[int]:
    meta = conversation.metadata_json or {}
    if meta.get("contact_id"):
        return meta.get("contact_id")
    contact = (
        db.query(Contact)
        .filter_by(normalized_phone=str(conversation.peer_handle or "").strip().lower())
        .order_by(Contact.id.asc()).first()
    )
    return contact.id if contact is not None and recorded_project(contact.metadata_json) == conversation_project(conversation) else None


def _audit(db: Session, action: ConversationScheduledAction, entry: dict) -> None:
    meta = dict(action.metadata_json or {})
    history = list(meta.get("transitions") or [])
    history.append({"from": entry.get("from"), **entry, "at": _iso(_utcnow())})
    meta["transitions"] = history[-50:]
    action.metadata_json = meta
    action.updated_at = _naive_utc(_utcnow())


def _set_status(db: Session, action: ConversationScheduledAction, status: str, reason: Optional[str] = None, actor: str = "system") -> None:
    if action.status == status:
        return
    previous = action.status
    action.status = status
    if status in (CANCELLED, STALE, EXPIRED):
        action.cancelled_at = _naive_utc(_utcnow())
        if reason:
            action.cancelled_reason = str(reason)[:120]
    _audit(db, action, {"from": previous, "to": status, "reason": reason, "actor": actor})


def serialize_action(action: ConversationScheduledAction, outbox_row: Optional[OutboxMessage] = None) -> dict:
    effective = action.status
    if outbox_row is not None:
        mapped = OUTBOX_TO_ACTION.get(outbox_row.state)
        if mapped and action.status not in (STALE, EXPIRED):
            # A terminal operator cancellation wins over an older outbox state.
            if action.status == CANCELLED and outbox_row.state not in (outbox.CANCELLED,):
                mapped = CANCELLED
            effective = mapped
    meta = action.metadata_json or {}
    return {
        "id": action.id,
        "action_id": action.action_id,
        "conversation_id": action.conversation_id,
        "project_id": action.project_id,
        "contact_id": action.contact_id,
        "action_type": action.action_type,
        "reason": action.reason,
        "text": action.message_text,
        "due_at": _iso(action.due_at),
        "source_conversation_version": action.source_conversation_version,
        "source_inbound_message_id": action.source_inbound_message_id,
        "source_latest_message_id": action.source_latest_message_id,
        "status": effective,
        "stored_status": action.status,
        "status_label": STATUS_LABELS.get(effective, effective),
        "outbox_id": action.outbox_id,
        "outbox_state": outbox_row.state if outbox_row is not None else None,
        "outbox_state_label": outbox.STATE_LABELS.get(outbox_row.state) if outbox_row is not None else None,
        "outbox_error": outbox_row.last_error if outbox_row is not None else None,
        "outbox_error_code": outbox_row.last_error_code if outbox_row is not None else None,
        "provider_message_id": outbox_row.provider_message_id if outbox_row is not None else None,
        "cancelled_reason": action.cancelled_reason,
        "cancelled_at": _iso(action.cancelled_at),
        "created_by": action.created_by,
        "created_at": _iso(action.created_at),
        "updated_at": _iso(action.updated_at),
        "transitions": list(meta.get("transitions") or []),
        "original_due_at": meta.get("original_due_at"),
        "was_availability_adjusted": bool(meta.get("availability_adjusted")),
    }


def _outbox_for_action(db: Session, action: ConversationScheduledAction) -> Optional[OutboxMessage]:
    if action.outbox_id:
        row = db.query(OutboxMessage).filter_by(id=action.outbox_id).first()
        if row is not None and row.conversation_id == action.conversation_id:
            return row
    row = (
        db.query(OutboxMessage)
        .filter(
            OutboxMessage.project_id == action.project_id,
            OutboxMessage.conversation_id == action.conversation_id,
            OutboxMessage.idempotency_key == f"followup:{action.conversation_id}:{action.action_id}",
        )
        .first()
    )
    return row


def sync_from_outbox(db: Session, row: OutboxMessage) -> Optional[ConversationScheduledAction]:
    """Keep an action row in step with its outbox row. Does not commit."""
    meta = row.metadata_json or {}
    action_id = meta.get("scheduled_action_id") or meta.get("action_id")
    if not action_id:
        return None
    action = db.query(ConversationScheduledAction).filter_by(action_id=str(action_id)).first()
    if action is None:
        return None
    if action.outbox_id != row.id:
        action.outbox_id = row.id
    if action.status not in (STALE, EXPIRED, CANCELLED):
        mapped = OUTBOX_TO_ACTION.get(row.state)
        if mapped and mapped != action.status:
            _set_status(db, action, mapped, reason=f"outbox state {row.state}", actor="outbox_sync")
    if row.state == outbox.CANCELLED and row.cancelled_by and action.status == CANCELLED:
        action.cancelled_reason = str(row.cancelled_by)[:120]
    outbound_id = meta.get("outbound_message_id")
    if outbound_id:
        conversation_memory.update_delivery_status_for_message(db, outbound_id, row.state)
    return action


def _cancel_linked_outbox(db: Session, row: OutboxMessage, reason: str, actor: str) -> None:
    if row.state not in (outbox.QUEUED, outbox.PENDING_APPROVAL):
        return
    now = _naive_utc(_utcnow())
    row.cancelled_at = now
    row.cancelled_by = actor[:120]
    row.lease_until = None
    row.next_attempt_at = None
    row.last_error_code = "SCHEDULED_ACTION_CANCELLED"
    row.last_error = str(reason or "scheduled action cancelled")[:300]
    row.explanation = outbox.explain_outcome(outbox.CANCELLED) + f" Reason: {str(reason or 'cancelled')[:160]}"
    outbox._record_transition(row, outbox.CANCELLED, f"scheduled action cancelled: {reason}", actor=actor)
    outbox._sync_outbound_message(db, row)


def cancel_pending_actions(
    db: Session,
    conversation: Conversation,
    *,
    reason: str,
    actor: str = "system",
    project_id: Optional[str] = None,
) -> list[dict]:
    """Cancel every not-yet-submitted follow-up for this conversation/project."""
    project = conversation_project(conversation)
    if project_id is not None and str(project_id).strip() and str(project_id).strip() != project:
        return []
    rows = (
        db.query(ConversationScheduledAction)
        .filter_by(conversation_id=conversation.id, project_id=project)
        .filter(ConversationScheduledAction.status.in_((SCHEDULED, QUEUED)))
        .order_by(ConversationScheduledAction.id.asc()).all()
    )
    cancelled = []
    status = STALE if reason in ("new_inbound", "conversation_changed") else CANCELLED
    if reason == "provider_window_closed":
        status = EXPIRED
    for action in rows:
        ob = _outbox_for_action(db, action)
        if ob is not None and ob.state in (outbox.SUBMITTED, outbox.ACCEPTED, outbox.DELIVERED, outbox.UNKNOWN):
            # Already handed to the provider: never pretend it was cancelled.
            sync_from_outbox(db, ob)
            continue
        _set_status(db, action, status, reason=reason, actor=actor)
        if ob is not None:
            _cancel_linked_outbox(db, ob, reason, actor)
        cancelled.append(action.action_id)
    return cancelled


def set_followups_enabled(
    db: Session,
    conversation: Conversation,
    enabled: bool,
    actor: str = "dashboard-operator",
) -> dict:
    meta = dict(conversation.metadata_json or {})
    meta["followups_enabled"] = bool(enabled)
    meta["followups_enabled_changed_at"] = _utcnow().isoformat()
    meta["followups_enabled_changed_by"] = " ".join(str(actor or "dashboard-operator").split())[:120]
    conversation.metadata_json = meta
    db.add(conversation)
    cancelled: list[str] = []
    if not enabled:
        cancelled = cancel_pending_actions(db, conversation, reason="followups_disabled", actor=actor)
    db.commit()
    db.refresh(conversation)
    return {
        "conversation_id": conversation.id,
        "followups_enabled": followups_enabled(conversation),
        "global_followups_enabled": bool(getattr(settings, "FOLLOWUPS_ENABLED", True)),
        "cancelled_action_ids": cancelled,
    }


def _parse_due_at(value: Any) -> datetime:
    if isinstance(value, datetime):
        parsed = _aware(value)
    else:
        text = str(value or "").strip()
        if not text:
            raise SchedulerError(422, "due_at is required (ISO 8601 date and time).")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            raise SchedulerError(422, "due_at must be an ISO 8601 date and time.")
        parsed = _aware(parsed)
    if parsed is None:
        raise SchedulerError(422, "due_at is required.")
    return parsed


def create_followup(
    db: Session,
    conversation: Conversation,
    *,
    text: str,
    reason: str,
    due_at: Any,
    actor: str = "dashboard-operator",
    idempotency_key: Optional[str] = None,
    now: Optional[datetime] = None,
    contact_id: Optional[int] = None,
) -> tuple[dict, bool]:
    """Create one persistent scheduled follow-up. Returns (serialized action, created)."""
    from . import inbox_control  # lazy to avoid an import cycle

    if not followups_enabled(conversation):
        raise SchedulerError(409, "Proactive follow-ups are disabled for this conversation or deployment.")
    if str(conversation.status or "active") == "closed":
        raise SchedulerError(409, "Conversation is closed. Reopen it before scheduling a follow-up.")
    channel = str(conversation.channel or "").strip().lower()
    if channel not in inbox_control.SUPPORTED_MANUAL_CHANNELS:
        raise SchedulerError(422, f"Scheduled follow-ups are not supported on the {conversation.channel or 'unknown'} channel.")
    if not conversation.space_id or not (conversation.agent_id or ""):
        raise SchedulerError(409, "Conversation is missing the provider space or sender id.")
    cleaned = str(text or "").strip()
    if not cleaned:
        raise SchedulerError(422, "Follow-up message text is required.")
    max_len = max(1, int(getattr(settings, "INBOX_MANUAL_MAX_LENGTH", 4000) or 4000))
    if len(cleaned) > max_len:
        raise SchedulerError(422, f"Follow-up text is too long ({len(cleaned)} characters). The maximum is {max_len} characters.")
    if "\x00" in cleaned:
        raise SchedulerError(422, "Follow-up text contains characters that cannot be sent.")
    clean_reason = " ".join(str(reason or "").split())[:500]
    if not clean_reason:
        raise SchedulerError(422, "A reason is required for a scheduled follow-up.")
    project = conversation_project(conversation)
    current = _aware(now) or _utcnow()
    due = _parse_due_at(due_at)
    key_raw = str(idempotency_key or "").strip()
    if key_raw:
        if not _IDEMPOTENCY_RE.fullmatch(key_raw):
            raise SchedulerError(422, "idempotency_key must be 1-80 characters using letters, numbers, dot, colon, dash or underscore.")
        key = f"followup:{conversation.id}:{key_raw}"[:255]
        existing = db.query(ConversationScheduledAction).filter_by(project_id=project, idempotency_key=key).first()
        if existing is not None:
            if existing.conversation_id != conversation.id:
                raise SchedulerError(409, "idempotency_key is already used by another conversation in this project.")
            return serialize_action(existing, _outbox_for_action(db, existing)), False
    else:
        key = f"followup:{conversation.id}:{uuid.uuid4().hex}"[:255]
    policy = get_pacing(conversation)
    original_due = due
    adjusted = due
    if policy.get("availability_enabled"):
        adjusted = next_available_time(due, policy)
    action_id = "fu_" + uuid.uuid4().hex
    latest_inbound, latest_message = _latest_message_ids(db, conversation.id)
    meta: dict[str, Any] = {
        "transitions": [{
            "from": None, "to": SCHEDULED, "at": _iso(_utcnow()), "reason": "scheduled", "actor": actor,
        }],
    }
    if adjusted != due:
        meta["original_due_at"] = _iso(original_due)
        meta["availability_adjusted"] = True
    action = ConversationScheduledAction(
        action_id=action_id,
        project_id=project,
        conversation_id=conversation.id,
        contact_id=contact_id if contact_id is not None else _contact_id(db, conversation),
        action_type="follow_up",
        reason=clean_reason,
        message_text=cleaned,
        due_at=_naive_utc(adjusted),
        source_conversation_version=int(conversation.message_count or 0),
        source_inbound_message_id=latest_inbound,
        source_latest_message_id=latest_message,
        status=SCHEDULED,
        idempotency_key=key,
        created_by=" ".join(str(actor or "dashboard-operator").split())[:120],
        created_at=_naive_utc(current),
        updated_at=_naive_utc(current),
        metadata_json=meta,
    )
    db.add(action)
    try:
        db.commit()
    except Exception:
        db.rollback()
        existing = db.query(ConversationScheduledAction).filter_by(project_id=project, idempotency_key=key).first()
        if existing is not None:
            return serialize_action(existing, _outbox_for_action(db, existing)), False
        raise
    db.refresh(action)
    logger.info(
        "[SCHEDULER] action=%s conversation=%s due=%s adjusted=%s",
        action.action_id, action.conversation_id, _iso(action.due_at), adjusted != due,
    )
    return serialize_action(action), True


def sync_action_row(db: Session, action: ConversationScheduledAction) -> Optional[OutboxMessage]:
    row = _outbox_for_action(db, action)
    if row is not None:
        sync_from_outbox(db, row)
    return row


def list_actions(db: Session, conversation: Conversation, *, include_terminal: bool = True) -> list[dict]:
    project = conversation_project(conversation)
    rows = (
        db.query(ConversationScheduledAction)
        .filter_by(conversation_id=conversation.id, project_id=project)
        .order_by(ConversationScheduledAction.due_at.asc(), ConversationScheduledAction.id.asc()).all()
    )
    out = []
    for action in rows:
        ob = _outbox_for_action(db, action)
        if ob is not None:
            sync_from_outbox(db, ob)
        item = serialize_action(action, ob)
        if include_terminal or item["status"] not in TERMINAL_STATUSES:
            out.append(item)
    if any(_outbox_for_action(db, a) is not None for a in rows):
        try:
            db.commit()
        except Exception:
            db.rollback()
    return out


def next_scheduled_action(db: Session, conversation: Conversation) -> Optional[dict]:
    for item in list_actions(db, conversation):
        if item["status"] == SCHEDULED:
            return item
    return None


def active_actions_summary(db: Session, conversation: Conversation) -> list[dict]:
    return [
        item for item in list_actions(db, conversation)
        if item["status"] in (SCHEDULED, QUEUED)
    ]


def cancel_action(
    db: Session,
    conversation: Conversation,
    action_id: str,
    *,
    actor: str = "dashboard-operator",
    reason: str = "operator_cancelled",
) -> dict:
    project = conversation_project(conversation)
    action = db.query(ConversationScheduledAction).filter_by(
        action_id=str(action_id or ""), conversation_id=conversation.id, project_id=project,
    ).first()
    if action is None:
        raise SchedulerError(404, "Scheduled action not found for this conversation.")
    ob = _outbox_for_action(db, action)
    if ob is not None:
        sync_from_outbox(db, ob)
    if action.status in (DELIVERED, SUBMITTED, ACCEPTED, UNKNOWN, FAILED):
        raise SchedulerError(409, f"This scheduled message is already {STATUS_LABELS.get(action.status, action.status)} and cannot be cancelled safely.")
    if action.status in TERMINAL_STATUSES:
        return serialize_action(action, ob)
    _set_status(db, action, CANCELLED, reason=reason, actor=actor)
    if ob is not None:
        _cancel_linked_outbox(db, ob, reason, actor)
    action.cancelled_at = _naive_utc(_utcnow())
    db.commit()
    db.refresh(action)
    ob = _outbox_for_action(db, action)
    try:
        log_event(
            "scheduled_action_cancelled", "info", actor=actor,
            detail=f"action={action.action_id} conversation={conversation.id} reason={reason}",
            db=db,
        )
        db.commit()
    except Exception:
        db.rollback()
    return serialize_action(action, ob)


def _followup_history_message(
    db: Session, conversation: Conversation, action: ConversationScheduledAction, row: OutboxMessage,
) -> ConversationMessage:
    now = _aware(_utcnow())
    msg = ConversationMessage(
        conversation_id=conversation.id,
        direction="outbound",
        sender_handle=None,
        text=action.message_text or "",
        content_type="text",
        external_id=None,
        meta={
            "source": "scheduled_followup",
            "automated": True,
            "reply_type": "follow_up",
            "operator": action.created_by,
            "scheduled_action_id": action.action_id,
            "action_reason": action.reason,
            "outbox_id": row.id,
            "outbox_state": row.state,
            "delivery_outcome": row.state,
            "sent": False,
            "provider_message_id": None,
            "message_timestamp": now.isoformat(),
        },
        created_at=now,
    )
    db.add(msg)
    conversation.message_count = (conversation.message_count or 0) + 1
    conversation.last_message_at = now
    db.flush()
    meta = dict(row.metadata_json or {})
    meta["outbound_message_id"] = msg.id
    row.metadata_json = meta
    return msg


async def _dispatch_linked(db: Session, action: ConversationScheduledAction, row_id: int, client: Any) -> None:
    """Commit is already done. Dispatch the existing outbox row under the held lock."""
    result = await outbox._dispatch_message_locked(row_id, client=client)
    try:
        db.expire_all()
    except Exception:
        pass
    action_now = db.query(ConversationScheduledAction).filter_by(id=action.id).first()
    row_now = db.query(OutboxMessage).filter_by(id=row_id).first()
    if action_now is not None and row_now is not None:
        sync_from_outbox(db, row_now)
        try:
            db.commit()
        except Exception:
            db.rollback()
    if result is not None:
        logger.info("[SCHEDULER] action=%s outbox=%s state=%s", action.action_id, row_id, result.get("state"))


def _pre_send_block(db: Session, action: ConversationScheduledAction, conversation: Conversation, current: datetime) -> tuple[Optional[str], Optional[str]]:
    """Return (status, reason) when a follow-up must not be sent, else (None, None)."""
    from . import inbox_control

    if not followups_enabled(conversation):
        return CANCELLED, "followups_disabled"
    if str(conversation.status or "active") == "closed":
        return CANCELLED, "conversation_closed"
    if inbox_control.reply_mode(conversation) == inbox_control.MANUAL:
        return CANCELLED, "manual_mode"
    latest_inbound, _latest = _latest_message_ids(db, conversation.id)
    if latest_inbound is not None and (
        action.source_inbound_message_id is None or latest_inbound > action.source_inbound_message_id
    ):
        return STALE, "new_inbound"
    capability = inbox_control.manual_send_capability(db, conversation, now=current)
    if not capability.get("can_send"):
        window = capability.get("whatsapp_window") or {}
        if str(conversation.channel or "").lower() == inbox_control.WHATSAPP_BUSINESS and window and not window.get("open"):
            return EXPIRED, "provider_window_closed"
        return CANCELLED, "provider_capability_unavailable"
    return None, None


async def process_action(action_id: str, *, now: Optional[datetime] = None, client: Any = None) -> Optional[dict]:
    """Recheck and execute (or cancel) one scheduled action. Safe to call after restart."""
    from . import inbox_control

    db_probe = SessionLocal()
    try:
        probe = db_probe.query(ConversationScheduledAction).filter_by(action_id=action_id).first()
        if probe is None:
            return None
        conversation_id = probe.conversation_id
    finally:
        db_probe.close()
    async with outbox.conversation_dispatch_lock(conversation_id):
        db = SessionLocal()
        try:
            action = db.query(ConversationScheduledAction).filter_by(action_id=action_id).first()
            if action is None:
                return None
            conversation = db.query(Conversation).filter_by(id=action.conversation_id).first()
            current = _aware(now) or _utcnow()
            if conversation is None:
                _set_status(db, action, CANCELLED, reason="conversation_missing", actor="scheduler")
                db.commit()
                return serialize_action(action)
            project = conversation_project(conversation)
            if action.project_id != project:
                _set_status(db, action, STALE, reason="project_changed", actor="scheduler")
                db.commit()
                return serialize_action(action, _outbox_for_action(db, action))

            existing_row = _outbox_for_action(db, action)
            if action.status not in (SCHEDULED, QUEUED):
                if existing_row is not None:
                    sync_from_outbox(db, existing_row)
                    db.commit()
                return serialize_action(action, existing_row)

            # A queued action already has a committed outbox row. Resume only that row,
            # but recheck every pre-send rule first (crash/restart can change state).
            if action.status == QUEUED and existing_row is not None:
                sync_from_outbox(db, existing_row)
                db.commit()
                if existing_row.state in (outbox.QUEUED, outbox.PENDING_APPROVAL):
                    cancel_status, cancel_reason = _pre_send_block(db, action, conversation, current)
                    if cancel_status is None:
                        policy = get_pacing(conversation)
                        if policy.get("availability_enabled") and not in_available_window(current, policy):
                            cancel_status, cancel_reason = CANCELLED, "availability_window_closed"
                    if cancel_status is not None:
                        _set_status(db, action, cancel_status, reason=cancel_reason, actor="scheduler")
                        _cancel_linked_outbox(db, existing_row, cancel_reason, "scheduler")
                        db.commit()
                    else:
                        due = _aware(existing_row.next_attempt_at)
                        if due is None or due <= current:
                            await _dispatch_linked(db, action, existing_row.id, client)
                action = db.query(ConversationScheduledAction).filter_by(action_id=action_id).first()
                row = db.query(OutboxMessage).filter_by(id=existing_row.id).first()
                return serialize_action(action, row)

            due = _aware(action.due_at)
            if due is not None and due > current:
                return serialize_action(action, existing_row)

            # --- Rechecks before any send or outbox enqueue ---
            cancel_status, cancel_reason = _pre_send_block(db, action, conversation, current)
            if cancel_status is not None:
                _set_status(db, action, cancel_status, reason=cancel_reason, actor="scheduler")
                db.commit()
                return serialize_action(action)

            policy = get_pacing(conversation)
            if policy.get("availability_enabled") and not in_available_window(current, policy):
                next_due = next_available_time(current, policy)
                if next_due > current:
                    action.due_at = _naive_utc(next_due)
                    _audit(db, action, {
                        "from": action.status, "to": action.status,
                        "reason": "outside_availability_window", "actor": "scheduler",
                        "new_due_at": _iso(next_due),
                    })
                    if isinstance(action.metadata_json, dict):
                        meta = dict(action.metadata_json or {})
                        meta["availability_adjusted"] = True
                        meta["original_due_at"] = meta.get("original_due_at") or _iso(due)
                        action.metadata_json = meta
                    action.updated_at = _naive_utc(_utcnow())
                    db.commit()
                    return serialize_action(action)

            # --- Existing outbox row from an interrupted earlier attempt: never enqueue twice ---
            if action.outbox_id:
                if existing_row is None:
                    _set_status(db, action, CANCELLED, reason="outbox_row_missing", actor="scheduler")
                    db.commit()
                    return serialize_action(action)
                sync_from_outbox(db, existing_row)
                db.commit()
                if existing_row.state == outbox.QUEUED:
                    await _dispatch_linked(db, action, existing_row.id, client)
                action = db.query(ConversationScheduledAction).filter_by(action_id=action_id).first()
                row = db.query(OutboxMessage).filter_by(id=existing_row.id).first()
                return serialize_action(action, row)

            # --- Commit outbox + history + action link together before dispatch ---
            row, created = outbox.enqueue_message(
                db,
                project_id=project,
                channel=conversation.channel,
                provider="photon",
                conversation_id=conversation.id,
                contact_id=action.contact_id,
                inbound_message_id=action.source_inbound_message_id,
                idempotency_key=f"followup:{conversation.id}:{action.action_id}"[:255],
                content_type="text",
                payload={
                    "space_id": conversation.space_id,
                    "sender_id": conversation.agent_id or "",
                    "text": action.message_text or "",
                },
                requires_approval=False,
                metadata={
                    "automated": True,
                    "source": "scheduled_followup",
                    "reply_type": "follow_up",
                    "scheduled_action_id": action.action_id,
                    "action_id": action.action_id,
                    "action_reason": action.reason,
                    "operator": action.created_by,
                    "conversation_id": conversation.id,
                    "project_id": project,
                },
            )
            if not created and row.conversation_id != conversation.id:
                _set_status(db, action, CANCELLED, reason="idempotency_conflict", actor="scheduler")
                db.commit()
                return serialize_action(action)
            action.outbox_id = row.id
            if row.metadata_json.get("outbound_message_id"):
                msg = db.query(ConversationMessage).filter_by(id=row.metadata_json.get("outbound_message_id")).first()
            else:
                msg = _followup_history_message(db, conversation, action, row)
            if msg is not None:
                conversation_memory.record_message(
                    db, conversation, msg, contact_id=action.contact_id, commit=False,
                )
            _set_status(db, action, QUEUED, reason="enqueued in outbox", actor="scheduler")
            db.commit()
            row_id = row.id
            db.refresh(action)
            if row.state == outbox.QUEUED:
                await _dispatch_linked(db, action, row_id, client)
            action = db.query(ConversationScheduledAction).filter_by(action_id=action_id).first()
            final_row = db.query(OutboxMessage).filter_by(id=row_id).first()
            if final_row is not None:
                sync_from_outbox(db, final_row)
                db.commit()
            return serialize_action(action, final_row)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            db.rollback()
            logger.warning("[SCHEDULER] action=%s failed: %s", action_id, type(exc).__name__)
            raise
        finally:
            db.close()


async def run_due_actions(
    *,
    now: Optional[datetime] = None,
    limit: Optional[int] = None,
    client: Any = None,
) -> list[dict]:
    """Process due scheduled actions and resume queued linked actions. Never duplicates sends."""
    current = _aware(now) or _utcnow()
    batch = max(1, int(limit or getattr(settings, "FOLLOWUP_BATCH_SIZE", 25) or 25))
    db = SessionLocal()
    try:
        rows = (
            db.query(ConversationScheduledAction.action_id)
            .filter(
                ConversationScheduledAction.status.in_((SCHEDULED, QUEUED)),
            )
            .order_by(ConversationScheduledAction.due_at.asc(), ConversationScheduledAction.id.asc())
            .limit(max(batch * 2, 50))
            .all()
        )
        action_ids = []
        for (action_id,) in rows:
            action = db.query(ConversationScheduledAction).filter_by(action_id=action_id).first()
            if action is None:
                continue
            if action.status == QUEUED:
                ob = _outbox_for_action(db, action)
                if ob is not None and ob.state == outbox.QUEUED:
                    action_ids.append(action_id)
            elif _aware(action.due_at) is not None and _aware(action.due_at) <= current:
                action_ids.append(action_id)
            if len(action_ids) >= batch:
                break
    finally:
        db.close()
    results = []
    for action_id in action_ids:
        try:
            result = await process_action(action_id, now=current, client=client)
            if result is not None:
                results.append(result)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[SCHEDULER] due action %s error: %s", action_id, type(exc).__name__)
    return results


def recover_scheduled_actions() -> dict:
    """Startup recovery: sync linked action statuses. Never retries an unknown send."""
    db = SessionLocal()
    try:
        rows = db.query(ConversationScheduledAction).all()
        counts: dict[str, int] = {}
        for action in rows:
            ob = _outbox_for_action(db, action)
            if ob is not None:
                sync_from_outbox(db, ob)
            counts[action.status] = counts.get(action.status, 0) + 1
        db.commit()
        return {"total": len(rows), "statuses": counts}
    except Exception as exc:
        db.rollback()
        logger.warning("[SCHEDULER] Recovery failed: %s", type(exc).__name__)
        return {"total": 0, "statuses": {}, "error": type(exc).__name__}
    finally:
        db.close()


async def scheduler_worker_loop(interval: Optional[float] = None) -> None:
    if str(getattr(settings, "ENV", "")).lower() in ("testing", "test"):
        return
    poll = max(1.0, float(interval or getattr(settings, "FOLLOWUP_POLL_SECONDS", 10) or 10))
    while True:
        try:
            if not db_lease.is_worker_leader():
                await asyncio.sleep(poll)
                continue
            recover_scheduled_actions()
            await run_due_actions()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[SCHEDULER] Worker iteration failed: %s", type(exc).__name__)
        await asyncio.sleep(poll)
