"""Human intervention controls for the PackieAI Inbox.

Each conversation has a persistent reply mode stored in Conversation.metadata_json:
    ai     -> the existing automated reply workflow runs for inbound messages
    manual -> inbound messages are still received and recorded, but no automated
              reply is generated or dispatched.

Manual messages from an operator go through the same persistent transactional outbox
as automated replies. They are committed with a durable history record before any
provider call. Failed and unknown outcomes are never retried automatically.
"""

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import Contact, Conversation, ConversationMessage, OutboxMessage
from ..core.security import log_event
from ..memory import conversation_memory
from . import outbox, scheduler

logger = logging.getLogger("scambot.inbox")

AI = "ai"
MANUAL = "manual"
MODES = (AI, MANUAL)

# Channels where a plain text reply can be sent through the existing conversation binding.
SUPPORTED_MANUAL_CHANNELS = frozenset({"imessage", "whatsapp", "whatsapp_business", "sms", "telegram"})
WHATSAPP_BUSINESS = "whatsapp_business"

_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")


class InboxControlError(Exception):
    """Expected operator error with an HTTP status and a clear message."""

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


def _iso(dt: Optional[datetime]) -> Optional[str]:
    value = _aware(dt)
    return value.astimezone(timezone.utc).isoformat() if value else None


def _clean_actor(actor: Optional[str]) -> str:
    return " ".join(str(actor or "dashboard-operator").split())[:120] or "dashboard-operator"


def _audit(kind: str, actor: str, detail: str, db: Session) -> None:
    try:
        log_event(kind, "info", actor=actor, detail=str(detail)[:500], db=db)
    except Exception:
        pass


def reply_mode(conversation: Conversation) -> str:
    meta = conversation.metadata_json or {}
    value = str(meta.get("reply_mode") or AI).strip().lower()
    return value if value in MODES else AI


def mode_info(conversation: Conversation) -> dict:
    meta = conversation.metadata_json or {}
    return {
        "reply_mode": reply_mode(conversation),
        "reply_mode_changed_at": meta.get("reply_mode_changed_at"),
        "reply_mode_changed_by": meta.get("reply_mode_changed_by"),
    }


def conversation_project(conversation: Conversation) -> str:
    return str((conversation.metadata_json or {}).get("project_id") or "").strip()


def _ensure_project(conversation: Conversation, project_id: Optional[str]) -> None:
    """Reject a request that names a different project than the conversation's project."""
    if project_id is None or str(project_id).strip() == "":
        return
    if str(project_id).strip() != conversation_project(conversation):
        raise InboxControlError(403, "Conversation does not belong to this project.")


def channel_can_send(channel: Optional[str]) -> bool:
    return str(channel or "").strip().lower() in SUPPORTED_MANUAL_CHANNELS


def whatsapp_window_status(db: Session, conversation: Conversation, now: Optional[datetime] = None) -> dict:
    """WhatsApp Business free-form text is allowed only inside the 24h customer service window."""
    current = _aware(now) or _utcnow()
    last_inbound = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conversation.id, direction="inbound")
        .order_by(ConversationMessage.id.desc())
        .first()
    )
    seconds = max(1, int(getattr(settings, "INBOX_WHATSAPP_WINDOW_SECONDS", 86400) or 86400))
    last_dt = _aware(last_inbound.created_at) if last_inbound is not None else None
    expires = last_dt + timedelta(seconds=seconds) if last_dt is not None else None
    return {
        "open": bool(expires is not None and current <= expires),
        "last_inbound_at": _iso(last_dt),
        "expires_at": _iso(expires),
        "window_seconds": seconds,
    }


def manual_send_capability(db: Session, conversation: Conversation, now: Optional[datetime] = None) -> dict:
    channel = str(conversation.channel or "").strip().lower()
    if channel not in SUPPORTED_MANUAL_CHANNELS:
        return {
            "can_send": False,
            "reason": f"Manual messages are not supported on the {conversation.channel or 'unknown'} channel.",
            "channel": channel,
            "whatsapp_window": None,
        }
    if str(conversation.status or "active") == "closed":
        return {
            "can_send": False,
            "reason": "Conversation is closed. Reopen it before sending a manual message.",
            "channel": channel,
            "whatsapp_window": None,
        }
    if not conversation.space_id or not (conversation.agent_id or ""):
        return {
            "can_send": False,
            "reason": "Conversation is missing the provider space or sender id.",
            "channel": channel,
            "whatsapp_window": None,
        }
    if channel == WHATSAPP_BUSINESS:
        window = whatsapp_window_status(db, conversation, now=now)
        if not window["open"]:
            reason = (
                "WhatsApp Business only allows free-form text within 24 hours of the contact's "
                "last inbound message. Wait for the contact to message again."
            )
            if not window["last_inbound_at"]:
                reason += " No inbound message is recorded for this conversation."
            return {"can_send": False, "reason": reason, "channel": channel, "whatsapp_window": window}
        return {"can_send": True, "reason": None, "channel": channel, "whatsapp_window": window}
    return {"can_send": True, "reason": None, "channel": channel, "whatsapp_window": None}


def validate_manual_send(
    db: Session,
    conversation: Conversation,
    text: str,
    *,
    content_type: str = "text",
    attachment_id: Optional[str] = None,
    project_id: Optional[str] = None,
    now: Optional[datetime] = None,
) -> str:
    _ensure_project(conversation, project_id)
    channel = str(conversation.channel or "").strip().lower()
    if channel not in SUPPORTED_MANUAL_CHANNELS:
        raise InboxControlError(
            422, f"Manual messages are not supported on the {conversation.channel or 'unknown'} channel."
        )
    if str(content_type or "text").strip().lower() != "text" or str(attachment_id or "").strip():
        raise InboxControlError(
            422, "Manual attachments are not supported in the Inbox composer. Send a text message only."
        )
    if str(conversation.status or "active") == "closed":
        raise InboxControlError(409, "Conversation is closed. Reopen it before sending a manual message.")
    cleaned = str(text or "").strip()
    if not cleaned:
        raise InboxControlError(422, "Message text is required.")
    max_len = max(1, int(getattr(settings, "INBOX_MANUAL_MAX_LENGTH", 4000) or 4000))
    if len(cleaned) > max_len:
        raise InboxControlError(
            422, f"Message is too long ({len(cleaned)} characters). The maximum is {max_len} characters."
        )
    if "\x00" in cleaned:
        raise InboxControlError(422, "Message text contains characters that cannot be sent.")
    if not conversation.space_id or not (conversation.agent_id or ""):
        raise InboxControlError(409, "Conversation is missing the provider space or sender id.")
    if channel == WHATSAPP_BUSINESS:
        capability = manual_send_capability(db, conversation, now=now)
        if not capability["can_send"]:
            raise InboxControlError(409, capability["reason"])
    return cleaned


def _manual_key(conversation_id: int, client_key: Optional[str]) -> str:
    raw = str(client_key or "").strip()
    if not raw:
        return f"manual:{conversation_id}:{uuid.uuid4().hex}"
    if not _IDEMPOTENCY_RE.fullmatch(raw):
        raise InboxControlError(
            422,
            "idempotency_key must be 1-80 characters using letters, numbers, dot, colon, dash or underscore.",
        )
    return f"manual:{conversation_id}:{raw}"[:255]


def _find_contact(db: Session, conversation: Conversation, channel: str, project: str) -> Optional[Contact]:
    try:
        from ..memory import contact_memory

        handle = contact_memory.normalize_handle(conversation.peer_handle)
        if not handle:
            return None
        rows = db.query(Contact).filter_by(normalized_phone=handle, platform=channel).order_by(Contact.id.asc()).all()
        for row in rows:
            if contact_memory.recorded_project(row.metadata_json) == project:
                return row
    except Exception:
        return None
    return None


def is_automated_outbox_row(row: OutboxMessage) -> bool:
    meta = row.metadata_json or {}
    if "automated" in meta:
        return bool(meta.get("automated"))
    if str(meta.get("source") or "") == "operator_manual" or meta.get("manual"):
        return False
    return meta.get("reply_type") in ("model", "fallback", "trusted") or row.inbound_message_id is not None


def _cancel_unsent_ai_replies(db: Session, conversation: Conversation, actor: str) -> dict:
    """Cancel queued/pending automated replies for this conversation only.

    Already-submitted rows cannot be recalled; they are reported so the operator knows
    the message may still be delivered. Unknown outcomes are also reported and never retried.
    """
    project = conversation_project(conversation)
    now = _utcnow()
    cancelled: list[int] = []
    already_submitted: list[dict] = []
    unknown: list[int] = []
    rows = (
        db.query(OutboxMessage)
        .filter_by(conversation_id=conversation.id)
        .order_by(OutboxMessage.id.asc())
        .all()
    )
    for row in rows:
        if project and row.project_id and row.project_id != project:
            continue  # never touch another project's rows
        if not is_automated_outbox_row(row):
            continue
        if row.state == outbox.QUEUED and row.lease_until is not None and _aware(row.lease_until) > now:
            # A live dispatch lease exists (another worker may be sending now). Do not
            # cancel underneath it; report that the message may still arrive.
            already_submitted.append({
                "id": row.id, "state": "in_flight_lease", "may_still_be_delivered": True,
            })
            continue
        if row.state in (outbox.QUEUED, outbox.PENDING_APPROVAL):
            row.cancelled_at = now
            row.cancelled_by = actor
            row.lease_until = None
            row.next_attempt_at = None
            row.explanation = (
                outbox.explain_outcome(outbox.CANCELLED) + " The conversation switched to Manual mode before send."
            )
            outbox._record_transition(row, outbox.CANCELLED, "conversation switched to Manual mode", actor=actor)
            cancelled.append(row.id)
        elif row.state in (outbox.SUBMITTED, outbox.ACCEPTED):
            already_submitted.append({"id": row.id, "state": row.state, "may_still_be_delivered": True})
        elif row.state == outbox.UNKNOWN:
            unknown.append({"id": row.id, "state": row.state, "may_still_be_delivered": True})
    # Keep the conversation history's delivery state in step with cancelled replies.
    for row in rows:
        if row.id in cancelled:
            try:
                outbox._sync_outbound_message(db, row)
            except Exception:
                pass
    return {"cancelled_outbox_ids": cancelled, "already_submitted": already_submitted, "unknown_outbox_ids": unknown}


async def switch_reply_mode(
    db: Session,
    conversation: Conversation,
    mode: str,
    actor: Optional[str] = "dashboard-operator",
    *,
    project_id: Optional[str] = None,
) -> dict:
    """Persist AI/Manual mode for one conversation and perform a safe handoff.

    The conversation control lock is shared with outbox dispatch. Once this call returns
    with Manual mode active, no automated reply for the conversation can be dispatched.
    A dispatch already in flight finishes first and is reported through the handoff summary.
    Switching mode never generates or sends a reply by itself.
    """
    target = str(mode or "").strip().lower()
    if target not in MODES:
        raise InboxControlError(422, "mode must be 'ai' or 'manual'.")
    actor = _clean_actor(actor)
    _ensure_project(conversation, project_id)
    conversation_id = conversation.id
    try:
        db.commit()
    except Exception:
        db.rollback()
    async with outbox.conversation_dispatch_lock(conversation_id):
        try:
            db.expire_all()
        except Exception:
            pass
        conv = db.query(Conversation).filter_by(id=conversation_id).first()
        if conv is None:
            raise InboxControlError(404, "Conversation not found")
        previous = reply_mode(conv)
        changed = previous != target
        now = _utcnow()
        meta = dict(conv.metadata_json or {})
        if changed:
            meta["reply_mode"] = target
            meta["reply_mode_changed_at"] = now.isoformat()
            meta["reply_mode_changed_by"] = actor
            conv.metadata_json = meta
            db.add(conv)
        summary = {"cancelled_outbox_ids": [], "already_submitted": [], "unknown_outbox_ids": [], "notes": []}
        cancelled_scheduled = []
        if target == MANUAL:
            # Cancel scheduled first so queued follow-up rows keep the manual_mode reason.
            cancelled_scheduled = scheduler.cancel_pending_actions(db, conv, reason="manual_mode", actor=actor)
            summary["cancelled_scheduled_action_ids"] = cancelled_scheduled
            canceled = _cancel_unsent_ai_replies(db, conv, actor)
            summary.update(canceled)
            if canceled["cancelled_outbox_ids"]:
                summary["notes"].append(
                    f"{len(canceled['cancelled_outbox_ids'])} queued automated reply message(s) were cancelled before sending."
                )
            if canceled["already_submitted"]:
                summary["notes"].append(
                    f"{len(canceled['already_submitted'])} automated message(s) were already submitted to the provider "
                    "before Manual mode. They may still be delivered."
                )
            if canceled["unknown_outbox_ids"]:
                summary["notes"].append(
                    f"{len(canceled['unknown_outbox_ids'])} automated message(s) have an unknown delivery outcome "
                    "and may still be delivered. They are not retried automatically."
                )
            if cancelled_scheduled:
                summary["notes"].append(
                    f"{len(cancelled_scheduled)} scheduled follow-up(s) were cancelled before sending."
                )
            if not summary["notes"]:
                summary["notes"].append(
                    "Automated replies are paused for this conversation. Inbound messages are still recorded."
                )
        else:
            summary["cancelled_scheduled_action_ids"] = cancelled_scheduled
            summary["notes"].append(
                "No automatic reply was sent. The next inbound message will receive an AI reply."
            )
        info = {
            "reply_mode": target,
            "reply_mode_changed_at": meta.get("reply_mode_changed_at"),
            "reply_mode_changed_by": meta.get("reply_mode_changed_by"),
        }
        if changed or summary["cancelled_outbox_ids"]:
            _audit(
                "conversation_mode_changed", actor,
                f"conversation={conversation_id} from={previous} to={target} "
                f"cancelled={len(summary['cancelled_outbox_ids'])} submitted={len(summary['already_submitted'])} "
                f"unknown={len(summary['unknown_outbox_ids'])} project={conversation_project(conv)}",
                db,
            )
        db.commit()
        may_still = bool(summary["already_submitted"] or summary["unknown_outbox_ids"])
        return {
            "conversation_id": conversation_id,
            "previous_mode": previous,
            "reply_mode": target,
            "changed": changed,
            "mode": info,
            "handoff": summary,
            "may_still_be_delivered": may_still,
            "auto_reply_triggered": False,
        }


def _manual_result(
    db: Session, conversation: Conversation, row: OutboxMessage, *, duplicate: bool = False,
    message_id: Optional[int] = None,
) -> dict:
    meta = dict(row.metadata_json or {})
    message_id = message_id or meta.get("outbound_message_id")
    state = row.state
    explanation = row.explanation or outbox.explain_outcome(
        state, row.last_error_code, row.last_error, row.attempt_count or 0, row.max_attempts or 0,
    )
    return {
        "conversation_id": conversation.id,
        "message_id": message_id,
        "duplicate_request": bool(duplicate),
        "reply_mode": reply_mode(conversation),
        "state": state,
        "state_label": outbox.STATE_LABELS.get(state, state),
        # A provider-accepted request is never labelled delivered.
        "delivered": state == outbox.DELIVERED,
        "accepted_not_delivered": state in (outbox.SUBMITTED, outbox.ACCEPTED),
        "may_still_be_delivered": state in (outbox.SUBMITTED, outbox.ACCEPTED, outbox.UNKNOWN),
        "sent": state in outbox.SENT_STATES,
        "provider_message_id": row.provider_message_id,
        "explanation": explanation,
        "outbox": outbox.serialize(row),
    }


async def send_manual_message(
    db: Session,
    conversation: Conversation,
    text: str,
    actor: Optional[str] = "dashboard-operator",
    *,
    idempotency_key: Optional[str] = None,
    content_type: str = "text",
    attachment_id: Optional[str] = None,
    project_id: Optional[str] = None,
    client=None,
) -> dict:
    """Send an operator-authored message through the conversation's provider binding.

    The outbox row and the conversation history message are committed together before the
    provider call. A provider-accepted request becomes 'submitted' (not 'delivered').
    Failed/unknown sends are not resent automatically. A retry with the same client
    idempotency key returns the existing record without sending again.
    """
    actor = _clean_actor(actor)
    _ensure_project(conversation, project_id)
    conversation_id = conversation.id
    try:
        db.commit()
    except Exception:
        db.rollback()
    async with outbox.conversation_dispatch_lock(conversation_id):
        try:
            db.expire_all()
        except Exception:
            pass
        conv = db.query(Conversation).filter_by(id=conversation_id).first()
        if conv is None:
            raise InboxControlError(404, "Conversation not found")
        cleaned = validate_manual_send(
            db, conv, text, content_type=content_type, attachment_id=attachment_id, project_id=project_id,
        )
        project = conversation_project(conv)
        channel = str(conv.channel or "").strip().lower()
        key = _manual_key(conversation_id, idempotency_key)
        existing = db.query(OutboxMessage).filter_by(project_id=project, idempotency_key=key).first()
        if existing is not None:
            return _manual_result(db, conv, existing, duplicate=True)
        contact = _find_contact(db, conv, channel, project)
        now = _utcnow()
        row, created = outbox.enqueue_message(
            db,
            project_id=project,
            channel=channel,
            provider="photon",
            conversation_id=conv.id,
            contact_id=contact.id if contact is not None else None,
            idempotency_key=key,
            content_type="text",
            payload={"space_id": conv.space_id, "sender_id": conv.agent_id or "", "text": cleaned},
            requires_approval=False,  # the operator pressing Send is the approval
            metadata={
                "automated": False,
                "source": "operator_manual",
                "reply_type": "operator_manual",
                "operator": actor,
                "conversation_id": conv.id,
                "project_id": project,
            },
        )
        if not created:
            return _manual_result(db, conv, row, duplicate=True)
        row_id = row.id
        message = ConversationMessage(
            conversation_id=conv.id,
            direction="outbound",
            sender_handle=None,
            text=cleaned,
            content_type="text",
            external_id=None,
            meta={
                "source": "operator_manual",
                "automated": False,
                "reply_type": "operator_manual",
                "operator": actor,
                "manual": True,
                "outbox_id": row_id,
                "outbox_state": row.state,
                "delivery_outcome": row.state,
                "provider_message_id": None,
                "sent": False,
                "idempotency_key": key,
                "message_timestamp": now.isoformat(),
                "reply_mode": reply_mode(conv),
            },
            created_at=now,
        )
        db.add(message)
        conv.message_count = (conv.message_count or 0) + 1
        conv.last_message_at = now
        db.flush()
        meta = dict(row.metadata_json or {})
        meta["outbound_message_id"] = message.id
        row.metadata_json = meta
        try:
            from ..evidence.vault import record_message_evidence
            record_message_evidence(db, conv, message)
        except Exception as exc:
            logger.warning("[INBOX] Could not preserve manual outbound message: %s", type(exc).__name__)
        # Durable commit: outbox row and history message exist before any provider call.
        db.commit()

        if client is None:
            from . import agent as agent_module
            client = getattr(agent_module, "photon_client", None)
        try:
            # Same lock is held; use the internal unlocked dispatcher to avoid a self-deadlock.
            await outbox._dispatch_message_locked(row_id, client=client)
        except Exception as exc:
            logger.warning("[INBOX] Manual dispatch failed: %s", type(exc).__name__)
        try:
            db.expire_all()
        except Exception:
            pass
        fresh = db.query(OutboxMessage).filter_by(id=row_id).first()
        if fresh is None:
            raise InboxControlError(500, "Outbox record is missing after send.")
        # Include the operator message in conversation-scoped memory with its real delivery state.
        try:
            fresh_message = db.query(ConversationMessage).filter_by(id=message.id).first()
            if fresh_message is not None:
                current_meta = dict(fresh_message.meta or {})
                current_meta["outbox_state"] = fresh.state
                current_meta["delivery_outcome"] = fresh.state
                current_meta["sent"] = fresh.state in outbox.SENT_STATES
                if fresh.provider_message_id:
                    current_meta["provider_message_id"] = fresh.provider_message_id
                fresh_message.meta = current_meta
                conversation_memory.record_message(
                    db, conv, fresh_message,
                    contact_id=contact.id if contact is not None else None,
                    attribution=conversation_memory.OPERATOR_STATED, commit=False,
                )
                db.flush()
        except Exception as exc:
            logger.warning("[INBOX] Could not store operator message in conversation memory: %s", type(exc).__name__)
        result = _manual_result(db, conv, fresh, duplicate=False, message_id=message.id)
        _audit(
            "manual_message_sent", actor,
            f"conversation={conv.id} channel={channel} outbox_id={row_id} state={fresh.state} "
            f"attempts={fresh.attempt_count or 0} project={project}",
            db,
        )
        db.commit()
        return result
