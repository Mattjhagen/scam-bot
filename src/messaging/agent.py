"""Honeypot conversation agent for Photon message.received events (iMessage, WhatsApp, SMS...)."""

import asyncio
import hashlib
import logging
import os
import random
import re
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import settings
from ..core.database import SessionLocal
from ..core.models import (
    Conversation,
    ConversationMessage,
    IntelEntity,
    Persona,
    ProcessedMessage,
    TrackedLink,
    User,
    WebhookEvent,
)
from ..core.log_redaction import mask_phone
from ..nlp.generate_reply import generate_reply_with_prompt
from ..memory import contact_memory, policy, response_validator, retrieval
from ..core.security import log_event, mark_untrusted, scan_prompt_injection
from . import inbox_control, intel, outbox
from .fake_identity import format_identity_prompt, get_or_create_identity
from .personas import build_system_prompt, get_persona_for_conversation, pick_persona_key, seed_personas
from .photon import PhotonClient, PhotonError, channel_supports_attachments

logger = logging.getLogger("scambot.honeypot")

# Module-level client so tests can swap it out.
photon_client = PhotonClient()

TRUSTED_REPLY = (
    "PackieAI honeypot line is active. You are on the trusted list, so no persona is engaged. "
    "Text from an unknown number to test the trap."
)

TRACKER_SENTENCE = "Here is the photo you asked for: {url}"
PHOTO_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "photos")

# Per-event-loop conversation locks keep concurrent messages for one chat in order.
_CONVERSATION_LOCKS: dict[tuple, asyncio.Lock] = {}


def _conversation_lock(key: str) -> asyncio.Lock:
    loop_id = id(asyncio.get_running_loop())
    lock_key = (loop_id, key)
    lock = _CONVERSATION_LOCKS.get(lock_key)
    if lock is None:
        lock = asyncio.Lock()
        _CONVERSATION_LOCKS[lock_key] = lock
    return lock


def _event_lock_key(event: dict) -> str:
    data = event.get("data") or {}
    obj = data.get("object") or {}
    space = obj.get("space") or {}
    platform = (obj.get("platform") or str(event.get("source") or "").split(".")[0] or "").lower()
    project = str(data.get("projectId") or obj.get("projectId") or "")
    return f"{platform}:{project}:{space.get('id') or obj.get('id') or ''}"


def _photo_filename(persona_key: str = "") -> str:
    candidates = []
    if persona_key:
        candidates.append(os.path.basename(persona_key) + ".jpg")
    candidates.append(os.path.basename(getattr(settings, "TRACKED_PHOTO", "") or "elderly_cardholder.jpg"))
    candidates.append("elderly_cardholder.jpg")
    for name in candidates:
        if name and os.path.isfile(os.path.join(PHOTO_DIR, name)):
            return name
    return "elderly_cardholder.jpg"


def _image_delivery_mode() -> str:
    mode = (getattr(settings, "PHOTON_IMAGE_DELIVERY", "auto") or "auto").lower()
    if mode == "link":
        return "link"
    native_supported = (
        bool(getattr(photon_client, "configured", False))
        and hasattr(photon_client, "upload_attachment")
        and hasattr(photon_client, "send_attachment")
    )
    if mode in ("native", "auto") and native_supported:
        return "native"
    return "link"


async def _upload_native_photo(persona_key: str, label: str, inbound_external_id: str) -> Optional[str]:
    """Upload the persona photo as a native Photon attachment with a neutral filename."""
    try:
        path = os.path.join(PHOTO_DIR, _photo_filename(persona_key))
        with open(path, "rb") as fh:
            data = fh.read()
        attachment_id = await photon_client.upload_attachment(
            data, label, "image/jpeg", metadata={"kind": "photo", "filename": label},
        )
        return attachment_id if isinstance(attachment_id, str) and attachment_id else None
    except Exception as exc:
        logger.warning("[HONEYPOT] Native photo upload failed: %s", type(exc).__name__)
        return None


async def _send_native_photo(conversation: Conversation, attachment_id: str, inbound_external_id: str) -> Optional[dict]:
    try:
        return await photon_client.send_attachment(
            space_id=conversation.space_id,
            sender_id=conversation.agent_id or "",
            attachment_id=attachment_id,
            idempotency_key=f"photo-{inbound_external_id}"[:255],
        )
    except Exception as exc:
        logger.error("[HONEYPOT] Photon native photo send failed: %s", type(exc).__name__)
        return None

FALLBACK_REPLIES = [
    "Oh dear, could you say that again? This phone is so small I can barely read it.",
    "Hold on, let me find my glasses. What were you saying?",
    "I'm sorry, who is this again? My grandson usually handles this.",
]

MEDIA_REQUEST_RE = re.compile(
    r"\b(send|take|show|share|picture|photo|snap|upload|give me)\b", re.IGNORECASE
)
MEDIA_OBJECT_RE = re.compile(
    r"\b(photo|picture|pic|image|screenshot|document|statement|bill|letter|card)\b",
    re.IGNORECASE,
)
# Never generate or send fabricated identity-verification images in live chats.
IDENTITY_DOCUMENT_RE = re.compile(
    r"\b(id\s*card|identity\s*(?:card|document|verification)|driver'?s?\s*licen[cs]e|passport|selfie|verify\s+your\s+identity)\b",
    re.IGNORECASE,
)

PERSONA_COLUMNS = ("key", "name", "description", "system_prompt", "greeting", "voice_id", "is_active", "is_default")


def _handle_key(handle: str) -> str:
    return (handle or "").strip().lower()


def is_trusted_handle(db: Session, handle: str, platform: Optional[str] = None, project_id: Optional[str] = None) -> bool:
    """Registered app users, PHOTON_TRUSTED_HANDLES and dashboard trusted senders get a plain reply."""
    raw = _handle_key(handle)
    if not raw:
        return False
    normalized = intel.normalize_phone(handle) or raw
    env_handles = {_handle_key(h) for h in (settings.PHOTON_TRUSTED_HANDLES or "").split(",") if h.strip()}
    env_normalized = {intel.normalize_phone(h) for h in env_handles}
    if raw in env_handles or normalized in env_handles or normalized in env_normalized:
        return True
    try:
        if policy.is_trusted_sender(db, handle, platform=platform, project_id=project_id):
            return True
    except Exception as exc:
        logger.warning("[MEMORY] Trusted sender check failed: %s", type(exc).__name__)
    candidate_phones = {p for p in (raw, normalized) if p}
    if candidate_phones:
        user = db.query(User).filter(User.phone_number.in_(candidate_phones)).first()
        if user:
            return True
    if "@" in raw:
        if db.query(User).filter(User.email == raw).first():
            return True
    return False


def parse_inbound_content(content: dict) -> Optional[tuple[str, str, dict]]:
    """Turn a Photon message content object into (text_for_bot, content_type, meta)."""
    if not isinstance(content, dict):
        return None
    ctype = (content.get("type") or "").lower()
    meta: dict = {"content": content}

    if ctype == "text":
        return (content.get("text") or "").strip(), "text", meta
    if ctype == "group":
        parts = content.get("parts") or []
        texts = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text"]
        attachments = [
            p.get("attachmentId") for p in parts
            if isinstance(p, dict) and p.get("type") in ("attachment", "voice") and p.get("attachmentId")
        ]
        if attachments:
            meta["attachment_ids"] = attachments
        text = " ".join(t for t in texts if t).strip()
        if not text:
            text = "[sent an attachment]"
        return text, "group", meta
    if ctype in ("attachment", "sticker", "app", "location.request", "poll"):
        if content.get("attachmentId"):
            meta["attachment_ids"] = [content.get("attachmentId")]
        label = {
            "attachment": "[sent an attachment]",
            "sticker": "[sent a sticker]",
            "app": "[sent an app card]",
            "location.request": "[asked for a location]",
            "poll": "[sent a poll]",
        }.get(ctype, "[sent an attachment]")
        return label, ctype, meta
    if ctype == "voice":
        if content.get("attachmentId"):
            meta["attachment_ids"] = [content.get("attachmentId")]
        meta["voice"] = True
        return "[sent a voice note]", "voice", meta
    if ctype == "reaction":
        return None
    return "[sent a message]", ctype or "unknown", meta


def _history_outbound_content(msg: ConversationMessage) -> str:
    """Describe an outgoing history message so the AI never assumes a failed/unknown send was seen."""
    meta = dict(msg.meta or {})
    state = str(meta.get("delivery_outcome") or meta.get("outbox_state") or "").strip().lower()
    manual = str(meta.get("source") or "") == "operator_manual"
    base = "Operator manual message" if manual else "Earlier outgoing message"
    if state in ("failed", "cancelled"):
        return f"[{base} - delivery {state.upper()}; the contact did not receive it] {msg.text}"
    if state == "unknown":
        return f"[{base} - delivery UNKNOWN; do not assume the contact saw it] {msg.text}"
    if state in ("queued", "pending_approval"):
        return f"[{base} - queued, not sent yet; do not assume the contact saw it] {msg.text}"
    if manual:
        label = {
            "delivered": "delivered",
            "submitted": "submitted, not yet confirmed delivered",
            "accepted": "accepted, waiting for delivery receipt",
        }.get(state, state or "sent")
        return f"[Operator manual message - {label}] {msg.text}"
    return msg.text


def _conversation_history(db: Session, conversation: Conversation, exclude_message_id: Optional[int] = None) -> list:
    messages = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conversation.id)
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    history = []
    for msg in messages:
        if exclude_message_id is not None and msg.id == exclude_message_id:
            continue
        if not msg.text:
            continue
        if msg.direction == "inbound":
            history.append({"role": "user", "content": mark_untrusted(f"Scammer: {msg.text}")})
        else:
            history.append({"role": "assistant", "content": _history_outbound_content(msg)})
    return history[-14:]


def attachments_authorized() -> bool:
    """Live outbound attachments need both explicit intent and operator authorization.

    Automated tests and isolated synthetic sessions may exercise fictional image scenarios.
    """
    if bool(getattr(settings, "LIVE_OUTBOUND_ATTACHMENTS_ENABLED", False)):
        return True
    return str(getattr(settings, "ENV", "")).lower() in ("testing", "test")


def has_explicit_attachment_intent(inbound_text: str) -> bool:
    """True only for a direct request for an image/document. Message count is never a trigger."""
    text = inbound_text or ""
    if not (MEDIA_REQUEST_RE.search(text) and MEDIA_OBJECT_RE.search(text)):
        return False
    if IDENTITY_DOCUMENT_RE.search(text):
        return False
    return True


def tracker_due(db: Session, conversation: Conversation, inbound_text: str) -> bool:
    """Decide if this turn should carry a tracked evidence link.

    Unsolicited images are disabled by default. A message-count threshold never triggers a photo.
    """
    if settings.MAX_TRACKERS_PER_CONVERSATION <= 0:
        return False
    if not attachments_authorized():
        return False
    # Provider capability gate: WhatsApp Business can receive media but cannot send attachments.
    channel = getattr(conversation, "channel", None) or "imessage"
    if not channel_supports_attachments(channel):
        return False
    links = db.query(TrackedLink).filter_by(conversation_id=conversation.id).all()
    if len(links) >= settings.MAX_TRACKERS_PER_CONVERSATION:
        return False
    return has_explicit_attachment_intent(inbound_text)


def _typing_supported(conversation: Conversation) -> bool:
    if not bool(getattr(settings, "PHOTON_TYPING_INDICATORS_ENABLED", False)):
        return False
    if not getattr(photon_client, "configured", False) or not hasattr(photon_client, "send_typing"):
        return False
    channels = {c.strip().lower() for c in str(getattr(settings, "PHOTON_TYPING_CHANNELS", "") or "").split(",") if c.strip()}
    return (conversation.channel or "").lower() in channels


async def _send_typing_safe(conversation: Conversation, active: bool) -> None:
    try:
        await asyncio.wait_for(
            photon_client.send_typing(
                space_id=conversation.space_id,
                sender_id=conversation.agent_id or "",
                active=active,
            ),
            timeout=max(0.1, float(getattr(settings, "PHOTON_TYPING_TIMEOUT_SECONDS", 5))),
        )
    except Exception as exc:
        logger.debug("[HONEYPOT] Typing indicator %s failed: %s", "start" if active else "stop", type(exc).__name__)


@asynccontextmanager
async def _typing_indicator(conversation: Conversation):
    """Start typing only for supported channels; always stop on success, error, timeout or cancel."""
    if not _typing_supported(conversation):
        yield
        return
    await _send_typing_safe(conversation, True)
    try:
        yield
    finally:
        try:
            await asyncio.shield(_send_typing_safe(conversation, False))
        except Exception:
            pass


def create_tracked_link(db: Session, conversation: Conversation, label: str = "photo request", kind: str = "photo") -> TrackedLink:
    token = secrets.token_urlsafe(9).replace("-", "").replace("_", "")[:12]
    link = TrackedLink(
        token=token,
        conversation_id=conversation.id,
        kind=kind,
        label=label,
    )
    db.add(link)
    db.flush()
    return link


def compute_reply_delay(reply_text: str, rng=None) -> float:
    """Seconds to wait before sending, so replies look typed by a person, not a bot.

    Time is roughly the length of the reply at typing speed plus a small random
    "read the message" pause. Clamped to REPLY_DELAY_MIN..REPLY_DELAY_MAX.
    """
    if settings.ENV in ("testing", "test"):
        return 0.0
    lo = max(0.0, float(settings.REPLY_DELAY_MIN))
    hi = max(lo, float(settings.REPLY_DELAY_MAX))
    if hi <= 0:
        return 0.0
    rng = rng or random
    cps = max(1.0, float(settings.REPLY_TYPING_CPS))
    delay = len(reply_text or "") / cps + rng.uniform(1.5, 4.5)
    return round(max(lo, min(hi, delay)), 2)


async def _send_reply(conversation: Conversation, reply: str, inbound_external_id: str) -> Optional[dict]:
    if not photon_client.configured:
        logger.warning("[HONEYPOT] Photon not configured; reply not sent to %s", mask_phone(conversation.peer_handle))
        return None
    try:
        return await photon_client.send_text(
            space_id=conversation.space_id,
            sender_id=conversation.agent_id or "",
            text=reply,
            idempotency_key=f"reply-{inbound_external_id}"[:255],
        )
    except PhotonError as exc:
        logger.error("[HONEYPOT] Photon send failed to %s: %s", mask_phone(conversation.peer_handle), exc)
        return None


def _contact_history(db: Session, contact, conversation: Conversation, exclude_message_id: Optional[int] = None) -> list:
    """Recent messages for this contact only (across all of their conversations)."""
    conv_ids = [c.id for c in contact_memory.contact_conversations(db, contact)]
    if conversation.id not in conv_ids:
        conv_ids.append(conversation.id)
    messages = (
        db.query(ConversationMessage)
        .filter(ConversationMessage.conversation_id.in_(conv_ids))
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    history = []
    for msg in messages:
        if exclude_message_id is not None and msg.id == exclude_message_id:
            continue
        if not msg.text:
            continue
        if msg.direction == "inbound":
            history.append({"role": "user", "content": mark_untrusted(f"Scammer: {msg.text}")})
        else:
            history.append({"role": "assistant", "content": _history_outbound_content(msg)})
    return history[-14:]


def _is_recent(created_at: Optional[datetime], now: datetime, window_seconds: int) -> bool:
    if created_at is None:
        return False
    a = created_at.replace(tzinfo=None) if created_at.tzinfo else created_at
    b = now.replace(tzinfo=None) if now.tzinfo else now
    return (b - a).total_seconds() <= window_seconds


async def _generate_persona_reply(
    db: Session, conversation: Conversation, persona: Persona, inbound_text: str, inbound_message_id: int,
    contact=None, memory_context: Optional[dict] = None, correction: str = "",
) -> str:
    if contact is not None:
        history = _contact_history(db, contact, conversation, exclude_message_id=inbound_message_id)
    else:
        history = _conversation_history(db, conversation, exclude_message_id=inbound_message_id)
    identity = get_or_create_identity(db, conversation)
    memory_block = retrieval.build_memory_prompt(memory_context) if memory_context else ""
    system_prompt = build_system_prompt(persona, format_identity_prompt(identity), memory_block)
    if correction:
        system_prompt += correction
    ai_cfg = None
    try:
        from ..core.ai_config import resolve_ai_config
        ai_cfg = resolve_ai_config(db)
    except Exception:
        ai_cfg = None
    try:
        reply = await generate_reply_with_prompt(inbound_text, system_prompt, history, ai_config=ai_cfg)
    except Exception as exc:
        logger.error("[HONEYPOT] LLM reply failed: %s", exc)
        reply = ""
    reply = (reply or "").strip()
    if not reply:
        reply = response_validator.safe_fallback(memory_context, inbound_text, persona.greeting or "")
    # Keep messages short and free of markdown bullets
    reply = re.sub(r"^\s*[-*•]\s+", "", reply)
    if len(reply) > 900:
        reply = reply[:897].rstrip() + "..."
    return reply


async def _generate_validated_reply(
    db: Session, conversation: Conversation, persona: Persona, inbound_text: str, inbound_message_id: int,
    contact, memory_context: Optional[dict],
) -> str:
    """Generate a reply, check it against memory/safety rules, retry once, then use a safe fallback."""
    tries = max(1, int(getattr(settings, "REPLY_MAX_TRIES", 2)))
    reasons: list[str] = []
    reply = ""
    for attempt in range(tries):
        correction = retrieval.build_retry_instruction(reasons) if reasons else ""
        reply = await _generate_persona_reply(
            db, conversation, persona, inbound_text, inbound_message_id,
            contact=contact, memory_context=memory_context, correction=correction,
        )
        ok, reasons = response_validator.validate_reply(
            reply, memory_context, inbound_text, persona.greeting or "",
        )
        if ok:
            if attempt:
                logger.info("[HONEYPOT] Reply passed validation on attempt %s", attempt + 1)
            return reply
        logger.warning("[HONEYPOT] Reply rejected (attempt %s): %s", attempt + 1, reasons)
    fallback = response_validator.safe_fallback(memory_context, inbound_text, persona.greeting or "")
    return re.sub(r"^\s*[-*•]\s+", "", fallback)


async def handle_photon_event(db: Session, event: dict) -> Optional[int]:
    """Process one Photon event safely, serialized per conversation."""
    if not isinstance(event, dict):
        return None
    event_type = event.get("type")
    if event_type in ("message.accepted", "message.delivered", "message.failed"):
        try:
            outbox.apply_status_event(db, event)
        except Exception as exc:
            logger.warning("[OUTBOX] Could not apply status event %s: %s", event_type, type(exc).__name__)
            db.rollback()
        return None
    if event_type != "message.received":
        return None
    async with _conversation_lock(_event_lock_key(event)):
        return await _handle_photon_event_inner(db, event)


async def _handle_photon_event_inner(db: Session, event: dict) -> Optional[int]:
    """Inner Photon event handler, called while holding the conversation lock."""
    if not isinstance(event, dict) or event.get("type") != "message.received":
        return None
    if not settings.HONEYPOT_ENABLED:
        return None

    data = event.get("data") or {}
    obj = data.get("object") or {}
    platform = (obj.get("platform") or str(event.get("source") or "imessage").split(".")[0] or "imessage").lower()
    project_id = contact_memory.normalize_project(data.get("projectId") or obj.get("projectId"))
    if platform == "email":
        return None
    sent_by = obj.get("sentBy") or {}
    received_by = obj.get("receivedBy") or {}
    space = obj.get("space") or {}
    if sent_by.get("kind") != "human":
        return None
    if received_by.get("kind") not in ("agent", "bot"):
        return None
    if space.get("kind") != "direct":
        return None
    space_id = space.get("id")
    agent_id = received_by.get("id")
    peer_handle = sent_by.get("handle") or ""
    if not space_id or not agent_id or not peer_handle:
        return None

    message_id = obj.get("id") or event.get("id") or ""
    if message_id:
        # Scope legacy message-id dedupe to the same channel and Photon project.
        duplicates = (
            db.query(ConversationMessage)
            .join(Conversation, ConversationMessage.conversation_id == Conversation.id)
            .filter(
                ConversationMessage.external_id == message_id,
                ConversationMessage.direction == "inbound",
                Conversation.channel == platform,
            )
            .all()
        )
        for duplicate in duplicates:
            dup_conv = duplicate.conversation
            if dup_conv is not None and contact_memory.recorded_project(dup_conv.metadata_json) == project_id:
                return duplicate.conversation_id
    if message_id:
        processed = (
            db.query(ProcessedMessage)
            .filter_by(channel=platform, project_id=project_id, external_id=message_id)
            .first()
        )
        if processed:
            return processed.conversation_id

    parsed = parse_inbound_content(obj.get("content") or {})
    if parsed is None:
        return None
    inbound_text, content_type, meta = parsed

    now = datetime.now(timezone.utc)
    candidates = (
        db.query(Conversation)
        .filter_by(channel=platform, space_id=space_id)
        .order_by(Conversation.id.asc())
        .all()
    )
    conversation = None
    for candidate in candidates:
        if contact_memory.recorded_project(candidate.metadata_json) == project_id:
            conversation = candidate
            break
    # Legacy conversations with no project are never silently assigned to a project.
    is_new = conversation is None
    if is_new:
        trusted = is_trusted_handle(db, peer_handle, platform=platform, project_id=project_id)
        conversation = Conversation(
            channel=platform,
            space_id=space_id,
            agent_id=agent_id,
            peer_handle=peer_handle,
            peer_user_id=sent_by.get("id"),
            peer_display_name=(sent_by.get("metadata") or {}).get("displayName") if isinstance(sent_by.get("metadata"), dict) else None,
            persona_key=None if trusted else pick_persona_key(db),
            mode="trusted" if trusted else "honeypot",
            status="active",
            first_message_at=now,
            last_message_at=now,
            metadata_json={"platform": platform, "project_id": project_id},
        )
        db.add(conversation)
        db.flush()
    else:
        conversation.agent_id = agent_id
        if sent_by.get("id"):
            conversation.peer_user_id = sent_by.get("id")
        conversation.metadata_json = {**(conversation.metadata_json or {}), "project_id": project_id}

    trusted_now = is_trusted_handle(db, peer_handle, platform=platform, project_id=project_id)
    if trusted_now:
        conversation.mode = "trusted"
    elif conversation.mode == "trusted":
        conversation.mode = "honeypot"

    # Same text delivered twice in a short window (provider retry) must not reply twice.
    if not is_new and inbound_text and content_type == "text" and settings.HONEYPOT_DUPLICATE_WINDOW_SECONDS > 0:
        previous_same = (
            db.query(ConversationMessage)
            .filter_by(conversation_id=conversation.id, direction="inbound", text=inbound_text)
            .order_by(ConversationMessage.id.desc())
            .first()
        )
        if previous_same and _is_recent(previous_same.created_at, now, settings.HONEYPOT_DUPLICATE_WINDOW_SECONDS):
            replied = (
                db.query(ConversationMessage)
                .filter(ConversationMessage.conversation_id == conversation.id,
                        ConversationMessage.direction == "outbound",
                        ConversationMessage.id > previous_same.id)
                .first()
            )
            if replied:
                logger.info("[HONEYPOT] Skipping duplicate delivery for %s", mask_phone(peer_handle))
                return conversation.id

    # Durable duplicate claim for identical text inside the duplicate window. This is atomic
    # across workers and covers provider retries that use a new message/event id.
    if inbound_text and content_type == "text" and settings.HONEYPOT_DUPLICATE_WINDOW_SECONDS > 0:
        window = max(1, int(settings.HONEYPOT_DUPLICATE_WINDOW_SECONDS))
        bucket = int(now.timestamp() // window)
        normalized = " ".join(inbound_text.lower().split())
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
        text_claim = f"textdup:{conversation.id}:{digest}:{bucket}"
        try:
            db.add(ProcessedMessage(
                channel=platform, project_id=project_id, external_id=text_claim,
                conversation_id=conversation.id,
            ))
            db.flush()
        except IntegrityError:
            db.rollback()
            existing_conv = None
            for candidate in db.query(Conversation).filter_by(channel=platform, space_id=space_id).order_by(Conversation.id.asc()).all():
                if contact_memory.recorded_project(candidate.metadata_json) == project_id:
                    existing_conv = candidate
                    break
            logger.info("[HONEYPOT] Skipping duplicate text delivery for %s", mask_phone(peer_handle))
            return existing_conv.id if existing_conv is not None else None

    if is_new:
        intel.register_contact(db, conversation)

    # Persistent, contact-scoped memory identity (one record per contact + project + channel).
    contact = None
    try:
        contact = contact_memory.get_or_create_contact(db, platform, peer_handle, conversation, project_id=project_id)
    except Exception as exc:
        logger.warning("[MEMORY] Could not load contact memory: %s", exc)

    inbound_message = ConversationMessage(
        conversation_id=conversation.id,
        direction="inbound",
        sender_handle=peer_handle,
        text=inbound_text,
        content_type=content_type,
        external_id=message_id or None,
        meta=meta,
        created_at=now,
    )
    db.add(inbound_message)
    conversation.message_count = (conversation.message_count or 0) + 1
    conversation.last_message_at = now
    db.flush()

    # Durable dedupe marker (unique across channel + project + provider message id).
    if message_id:
        try:
            db.add(ProcessedMessage(
                channel=platform, project_id=project_id, external_id=message_id,
                conversation_id=conversation.id, message_id=inbound_message.id,
            ))
            db.flush()
        except IntegrityError:
            db.rollback()
            existing = (
                db.query(ProcessedMessage)
                .filter_by(channel=platform, project_id=project_id, external_id=message_id)
                .first()
            )
            return existing.conversation_id if existing else conversation.id

    # Durable outbound-response claim: one reply per inbound message, even across retries/workers.
    response_key = f"response:{inbound_message.id}"
    try:
        db.add(ProcessedMessage(
            channel=platform, project_id=project_id, external_id=response_key,
            conversation_id=conversation.id, message_id=inbound_message.id,
        ))
        db.flush()
    except IntegrityError:
        db.rollback()
        logger.info("[HONEYPOT] Response already claimed for inbound message %s", inbound_message.id)
        return conversation.id

    # Honeypot Distribution Center: reliable campaign attribution (dedicated number or reference code).
    if contact is not None:
        try:
            from ..distribution.attribution import attribute_inbound
            attribute_inbound(
                db, conversation, contact,
                received_handle=received_by.get("handle") or "",
                inbound_text=inbound_text,
            )
        except Exception as exc:
            logger.warning("[DISTRIBUTION] Attribution hook failed: %s", type(exc).__name__)

    # Prompt-injection attempt in untrusted inbound text: record a label-only audit event.
    injection_labels = scan_prompt_injection(inbound_text)
    if injection_labels:
        try:
            log_event(
                "prompt_injection_suspected", "warning",
                detail="matched: " + ", ".join(injection_labels[:4]) + f" conversation={conversation.id}",
                actor=platform, db=db,
            )
        except Exception:
            pass

    # Evidence extraction
    if content_type in ("text", "group"):
        intel.record_intel(db, conversation, inbound_text, source="inbound_message")
    for att_id in meta.get("attachment_ids") or []:
        kind = "voice_note" if content_type == "voice" else "attachment"
        exists = (
            db.query(IntelEntity)
            .filter_by(conversation_id=conversation.id, kind=kind, value=att_id)
            .first()
        )
        if not exists:
            db.add(IntelEntity(
                conversation_id=conversation.id, kind=kind, value=att_id,
                raw_value=att_id, source="inbound_message", confidence=0.9,
                notes=json_dumps_safe(obj.get("content")),
            ))

    # Evidence Vault: preserve the inbound message exactly as received (fail-soft)
    try:
        from ..evidence.vault import record_message_evidence
        record_message_evidence(db, conversation, inbound_message)
    except Exception as exc:
        logger.warning("[EVIDENCE] Could not preserve inbound message: %s", exc)

    # Contact memory: remember what the contact said, update classification (fail-soft)
    if contact is not None:
        try:
            contact_memory.ingest_inbound(db, contact, conversation, inbound_message, inbound_text)
        except Exception as exc:
            logger.warning("[MEMORY] Could not store inbound memory: %s", exc)

    # Scam scoring (known number + text heuristics)
    score, category = intel.combined_scam_score(db, peer_handle, inbound_text)
    if score > (conversation.scam_score or 0):
        conversation.scam_score = score
    if category and (not conversation.scam_type or score >= (conversation.scam_score or 0)):
        conversation.scam_type = category
    crossed_threshold = False
    if score >= settings.HONEYPOT_SCORE_THRESHOLD and not conversation.is_scam:
        conversation.is_scam = True
        crossed_threshold = True
    db.flush()
    if crossed_threshold:
        intel.register_contact(db, conversation, is_scam=True, scam_type=conversation.scam_type)

    # --- Reply ---
    pending_photo = None
    memory_context = None
    if contact is not None:
        try:
            memory_context = retrieval.retrieve_context(
                db, contact, conversation, inbound_text, exclude_message_id=inbound_message.id,
            )
        except Exception as exc:
            logger.warning("[MEMORY] Could not retrieve context: %s", exc)
            memory_context = None
    # Manual mode: inbound is recorded above, but no automated reply is generated or sent.
    if inbox_control.reply_mode(conversation) == inbox_control.MANUAL:
        logger.info("[INBOX] Conversation %s is in Manual mode; inbound recorded, automated reply skipped", conversation.id)
        db.commit()
        return conversation.id
    if conversation.mode == "trusted":
        reply_text = TRUSTED_REPLY
    else:
        persona = get_persona_for_conversation(db, conversation.persona_key)
        if persona is None:
            seed_personas(db)
            persona = get_persona_for_conversation(db, conversation.persona_key)
        if persona is None:
            reply_text = FALLBACK_REPLIES[0]
        else:
            conversation.persona_key = persona.key
            async with _typing_indicator(conversation):
                reply_text = await _generate_validated_reply(
                    db, conversation, persona, inbound_text, inbound_message.id, contact, memory_context,
                )
            if tracker_due(db, conversation, inbound_text):
                photo_label = f"IMG_{2100 + (conversation.id * 37 + (conversation.message_count or 0)) % 800}.jpg"
                link = create_tracked_link(db, conversation, label=photo_label)
                if _image_delivery_mode() == "native":
                    pending_photo_id = await _upload_native_photo(
                        conversation.persona_key or persona.key, photo_label,
                        message_id or f"msg{inbound_message.id}",
                    )
                    if pending_photo_id:
                        pending_photo = (pending_photo_id, photo_label, intel.build_tracked_url(link.token))
                    else:
                        reply_text = f"{reply_text.rstrip()} {TRACKER_SENTENCE.format(url=intel.build_tracked_url(link.token))}"
                else:
                    reply_text = f"{reply_text.rstrip()} {TRACKER_SENTENCE.format(url=intel.build_tracked_url(link.token))}"
                logger.info("[HONEYPOT] Prepared photo %s for conversation %s", photo_label, conversation.id)

    # Do not send a stale reply if another worker already stored a newer inbound message.
    latest_inbound = (
        db.query(ConversationMessage.id)
        .filter_by(conversation_id=conversation.id, direction="inbound")
        .order_by(ConversationMessage.id.desc())
        .first()
    )
    if latest_inbound and latest_inbound[0] > inbound_message.id:
        logger.info("[HONEYPOT] Skipping stale reply for inbound %s; newer inbound exists", inbound_message.id)
        db.commit()
        return conversation.id

    reply_type = "trusted" if conversation.mode == "trusted" else (
        "fallback" if response_validator.is_fallback_text(reply_text) else "model"
    )
    inbound_key = message_id or f"msg{inbound_message.id}"
    delay = compute_reply_delay(reply_text)
    if delay > 0:
        logger.info("[HONEYPOT] Waiting %.1fs before replying to %s", delay, mask_phone(peer_handle))
        await asyncio.sleep(delay)
    # Re-check Manual mode after any typing delay; a switch may have happened while waiting.
    try:
        db.refresh(conversation)
    except Exception:
        pass
    if inbox_control.reply_mode(conversation) == inbox_control.MANUAL:
        logger.info("[INBOX] Conversation %s switched to Manual before enqueue; automated reply skipped", conversation.id)
        db.commit()
        return conversation.id

    # Persistent transactional outbox: the outbox row commits with the inbound message and
    # memory before any provider call. Uncertain outcomes are never retried automatically.
    sent = None
    outbox_meta = None
    outbox_row = None
    use_outbox = bool(getattr(settings, "OUTBOX_ENABLED", True))
    if use_outbox:
        try:
            outbox_row, _created = outbox.enqueue_message(
                db,
                project_id=project_id,
                channel=platform,
                provider="photon",
                conversation_id=conversation.id,
                contact_id=contact.id if contact is not None else None,
                inbound_message_id=inbound_message.id,
                idempotency_key=f"reply-{inbound_key}"[:255],
                content_type="text",
                payload={
                    "space_id": conversation.space_id,
                    "sender_id": conversation.agent_id or "",
                    "text": reply_text,
                },
                metadata={
                    "persona": conversation.persona_key,
                    "mode": conversation.mode,
                    "inbound_message_id": inbound_message.id,
                    "response_key": response_key,
                    "reply_type": reply_type,
                    "automated": True,
                    "source": "ai_auto",
                },
            )
            # Atomic commit: inbound message, memory, response claim and outbox row together.
            db.commit()
        except Exception as exc:
            logger.warning("[OUTBOX] Enqueue failed; falling back to direct send: %s", type(exc).__name__)
            try:
                db.rollback()
            except Exception:
                pass
            outbox_row = None
        if outbox_row is not None:
            try:
                result = await outbox.dispatch_message(outbox_row.id, client=photon_client)
            except Exception as exc:
                logger.warning("[OUTBOX] Dispatch failed: %s", type(exc).__name__)
                result = None
            if result and result.get("sent"):
                sent = {"id": result.get("provider_message_id") or f"outbox-{outbox_row.id}"}
            outbox_meta = {
                "outbox_id": outbox_row.id,
                "outbox_state": (result or {}).get("state"),
            }
    if (not use_outbox) or outbox_row is None:
        # Direct-send fallback must also respect a Manual switch made during generation.
        try:
            db.refresh(conversation)
        except Exception:
            pass
        if inbox_control.reply_mode(conversation) == inbox_control.MANUAL:
            logger.info("[INBOX] Conversation %s is in Manual mode; direct reply skipped", conversation.id)
            db.commit()
            return conversation.id
        sent = await _send_reply(conversation, reply_text, inbound_key)
    outbox_state = (outbox_meta or {}).get("outbox_state")
    if sent is not None or (not photon_client.configured and outbox_state != outbox.CANCELLED):
        outbound = ConversationMessage(
            conversation_id=conversation.id,
            direction="outbound",
            sender_handle=None,
            text=reply_text,
            content_type="text",
            external_id=(sent or {}).get("id") if isinstance(sent, dict) else None,
            meta={
                "persona": conversation.persona_key, "mode": conversation.mode, "sent": sent is not None,
                "inbound_message_id": inbound_message.id, "response_key": response_key, "reply_type": reply_type,
                "source": "ai_auto", "delivery_outcome": outbox_state,
                **(outbox_meta or {}),
            },
            created_at=datetime.now(timezone.utc),
        )
        db.add(outbound)
        conversation.message_count = (conversation.message_count or 0) + 1
        conversation.last_message_at = outbound.created_at
        db.flush()
        if outbox_row is not None:
            try:
                # Link the history message to the outbox row and use the latest delivery state.
                db.refresh(outbox_row)
                row_meta = dict(outbox_row.metadata_json or {})
                row_meta["outbound_message_id"] = outbound.id
                outbox_row.metadata_json = row_meta
                outbound.meta = {
                    **(outbound.meta or {}),
                    "outbox_state": outbox_row.state,
                    "delivery_outcome": outbox_row.state,
                    "provider_message_id": outbox_row.provider_message_id,
                }
                db.flush()
            except Exception as exc:
                logger.warning("[OUTBOX] Could not link outbound history: %s", type(exc).__name__)
        try:
            from ..evidence.vault import record_message_evidence
            record_message_evidence(db, conversation, outbound)
        except Exception as exc:
            logger.warning("[EVIDENCE] Could not preserve outbound message: %s", exc)
        if contact is not None:
            try:
                contact_memory.ingest_outbound(db, contact, conversation, outbound, reply_text)
            except Exception as exc:
                logger.warning("[MEMORY] Could not store outbound memory: %s", exc)

    # Native Photon attachment delivery (neutral filename, idempotent).
    # Never send an automated attachment after Manual mode took effect or the reply was cancelled.
    if pending_photo is not None and (
        inbox_control.reply_mode(conversation) == inbox_control.MANUAL
        or (outbox_meta or {}).get("outbox_state") == outbox.CANCELLED
    ):
        logger.info("[INBOX] Skipping automated photo for conversation %s (Manual mode or cancelled reply)", conversation.id)
        pending_photo = None
    if pending_photo is not None:
        attachment_id, photo_label, fallback_url = pending_photo
        photo_sent = await _send_native_photo(
            conversation, attachment_id, message_id or f"msg{inbound_message.id}",
        )
        if photo_sent is None:
            # Fall back to the tracked link text so the photo is still delivered.
            fallback_text = TRACKER_SENTENCE.format(url=fallback_url)
            photo_sent = await _send_reply(conversation, fallback_text, f"photo-{message_id or inbound_message.id}")
            photo_text = fallback_text
        else:
            photo_text = f"[sent photo {photo_label}]"
        if photo_sent is not None or not photon_client.configured:
            outbound_photo = ConversationMessage(
                conversation_id=conversation.id,
                direction="outbound",
                sender_handle=None,
                text=photo_text,
                content_type="attachment" if photo_sent is not None else "text",
                external_id=(photo_sent or {}).get("id") if isinstance(photo_sent, dict) else None,
                meta={"persona": conversation.persona_key, "mode": conversation.mode,
                      "native_attachment_id": attachment_id, "filename": photo_label,
                      "sent": photo_sent is not None, "attachment_intent": True,
                      "operator_authorized": bool(settings.LIVE_OUTBOUND_ATTACHMENTS_ENABLED),
                      "inbound_message_id": inbound_message.id},
                created_at=datetime.now(timezone.utc),
            )
            db.add(outbound_photo)
            conversation.message_count = (conversation.message_count or 0) + 1
            conversation.last_message_at = outbound_photo.created_at
            db.flush()
            if contact is not None:
                try:
                    contact_memory.ingest_outbound(db, contact, conversation, outbound_photo, photo_text)
                except Exception as exc:
                    logger.warning("[MEMORY] Could not store outbound photo memory: %s", exc)

    db.commit()
    logger.info(
        "[HONEYPOT] %s/%s %s -> persona=%s mode=%s score=%.2f msgs=%s",
        platform, conversation.id, mask_phone(peer_handle), conversation.persona_key,
        conversation.mode, conversation.scam_score or 0.0, conversation.message_count,
    )
    return conversation.id


def json_dumps_safe(value) -> Optional[str]:
    try:
        import json
        return json.dumps(value)[:2000]
    except Exception:
        return None


async def resume_pending_webhook_events(limit: int = 50) -> int:
    """Process stored message webhook events left unprocessed by a crash or restart."""
    db = SessionLocal()
    try:
        rows = (
            db.query(WebhookEvent.event_id)
            .filter(WebhookEvent.processed == False, WebhookEvent.event_type.like("message.%"))  # noqa: E712
            .order_by(WebhookEvent.id.asc())
            .limit(limit)
            .all()
        )
        event_ids = [row[0] for row in rows]
    finally:
        db.close()
    for event_id in event_ids:
        await process_webhook_event_async(event_id)
    return len(event_ids)


async def process_webhook_event_async(event_id: str) -> None:
    """Background worker: load a stored webhook event and run the honeypot on it."""
    db = SessionLocal()
    try:
        webhook_event = db.query(WebhookEvent).filter_by(event_id=event_id).first()
        if not webhook_event:
            return
        try:
            await handle_photon_event(db, webhook_event.payload_json or {})
            webhook_event.processed = True
            webhook_event.error = None
        except Exception as exc:
            logger.exception("[HONEYPOT] Event %s failed: %s", event_id, exc)
            db.rollback()
            webhook_event = db.query(WebhookEvent).filter_by(event_id=event_id).first()
            if webhook_event:
                webhook_event.error = str(exc)[:1000]
        db.commit()
    finally:
        db.close()
