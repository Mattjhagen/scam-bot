"""Approval, redaction and serialization for the public conversation live feed."""

import re
import secrets
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    Conversation,
    ConversationMessage,
    IntelEntity,
    Persona,
    PublicShowcase,
    ScamClassification,
)
from ..intelligence.scam_classifier import CATEGORIES, LABELS

MAX_MESSAGES = 40
MAX_MESSAGE_CHARS = 700
MAX_TITLE_CHARS = 140
MAX_SUMMARY_CHARS = 500
PHONE_PLACEHOLDER = "[phone number hidden]"

CHANNEL_LABELS = {
    "imessage": "iMessage",
    "whatsapp": "WhatsApp",
    "sms": "SMS",
    "rcs": "RCS",
}

# Any digit run with common phone separators, with or without a country code.
_PHONE_CANDIDATE_RE = re.compile(
    r"(?<![\w])(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{2,4}\)?[\s.\-]?){2,4}\d{2,4}(?![\w])"
)
_DATE_LIKE_RE = re.compile(r"^\d{1,2}[./-]\d{1,2}[./-]\d{2,4}$")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value else None


def scrub_phone_numbers(text: Optional[str]) -> str:
    """Replace phone-number-like digit groups with a placeholder.

    Errs on the safe side: 10-15 digit sequences with phone separators are hidden.
    Short numbers, dates and normal prose stay unchanged.
    """
    if not text:
        return ""

    def replace(match: re.Match) -> str:
        raw = match.group(0)
        digits = re.sub(r"\D", "", raw)
        if len(digits) < 10 or len(digits) > 15:
            return raw
        if _DATE_LIKE_RE.match(raw.strip()):
            return raw
        return PHONE_PLACEHOLDER

    cleaned = _PHONE_CANDIDATE_RE.sub(replace, str(text))
    # Also hide any configured research number even if it has an unusual shape.
    configured = re.sub(r"\D", "", settings.HONEYPOT_CONTACT_NUMBER or "")
    if len(configured) >= 7:
        cleaned = re.sub(
            r"(?<!\w)\+?\d[\d\s().\-]{5,}\d(?!\w)",
            lambda m: PHONE_PLACEHOLDER if configured.endswith(re.sub(r"\D", "", m.group(0))) or re.sub(r"\D", "", m.group(0)).endswith(configured) else m.group(0),
            cleaned,
        )
    # Collapse adjacent placeholders from a double pass.
    while PHONE_PLACEHOLDER + " " + PHONE_PLACEHOLDER in cleaned:
        cleaned = cleaned.replace(PHONE_PLACEHOLDER + " " + PHONE_PLACEHOLDER, PHONE_PLACEHOLDER)
    return cleaned


def _clean_text(value: Optional[str], limit: int) -> str:
    text = str(value or "")
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    text = scrub_phone_numbers(text.strip())
    try:
        from ..messaging.verification import redact_free_text
        text = redact_free_text(text)
    except Exception:
        pass
    return text[:limit].strip()


def _mask_wallet(value: str) -> str:
    value = scrub_phone_numbers((value or "").strip())
    if len(value) <= 10:
        return value
    return f"{value[:6]}...{value[-4:]}"


def _mask_email(value: str) -> str:
    value = scrub_phone_numbers((value or "").strip())
    if "@" not in value:
        return value[:4] + "..." if len(value) > 4 else value
    local, _, domain = value.partition("@")
    first = local[:1] if local else ""
    return scrub_phone_numbers(f"{first}***@{domain}")


def _public_url_value(value: str) -> str:
    raw = (value or "").strip()
    candidate = raw if "://" in raw else f"https://{raw}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
    except Exception:
        host = ""
    if not host:
        return "[link hidden]"
    return scrub_phone_numbers(host[:120])


def sanitize_indicator(kind: str, value: str) -> Optional[dict]:
    """Return a safe public indicator or None when it should not be shown."""
    k = (kind or "").strip().lower()
    raw = (value or "").strip()
    if not raw:
        return None
    if k in ("phone", "phone_number", "tel"):
        # Hard rule: never show a phone number. Show only that one was found.
        return {"kind": "phone", "label": "Phone number", "value": "hidden"}
    if k in ("bank_account", "routing", "routing_number", "bank"):
        return {"kind": "bank", "label": "Bank details", "value": "hidden"}
    if k in ("url", "domain", "link"):
        return {"kind": "link", "label": "Link", "value": _public_url_value(raw)}
    if k in ("wallet", "crypto", "btc", "eth", "trx"):
        return {"kind": "wallet", "label": "Crypto wallet", "value": _mask_wallet(raw)}
    if k in ("email",):
        return {"kind": "email", "label": "Email", "value": _mask_email(raw)}
    if k in ("payment", "cashapp", "payment_method", "gift_card"):
        masked = scrub_phone_numbers(raw[:40])
        return {"kind": "payment", "label": "Payment method", "value": masked}
    if k in ("template", "script"):
        return None  # raw scam scripts are not needed publicly
    clean = scrub_phone_numbers(raw[:80])
    if clean:
        return {"kind": k[:30], "label": k.replace("_", " ")[:40].title(), "value": clean}
    return None


def _find_contact_id(conv: Conversation) -> Optional[int]:
    raw = (conv.metadata_json or {}).get("contact_id")
    try:
        return int(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None


def _persona_name(db: Session, conv: Conversation) -> str:
    persona = db.query(Persona).filter_by(key=conv.persona_key).first() if conv.persona_key else None
    if persona and persona.name:
        return scrub_phone_numbers(persona.name)[:80]
    default = db.query(Persona).filter_by(is_default=True).first()
    if default and default.name:
        return scrub_phone_numbers(default.name)[:80]
    return "PackieAI persona"


def _classification(db: Session, conv: Conversation) -> tuple[Optional[str], Optional[str], str]:
    contact_id = _find_contact_id(conv)
    label = None
    category = None
    if contact_id is not None:
        rows = db.query(ScamClassification).filter_by(contact_id=contact_id, is_current=True).all()
        primary = next((r for r in rows if r.is_primary), None) or (rows[0] if rows else None)
        if primary is not None:
            label = LABELS.get(primary.label, primary.label.replace("_", " ").title())
            category = CATEGORIES.get(primary.category, primary.category.replace("_", " ").title())
    if not category and conv.scam_type:
        category = CATEGORIES.get(conv.scam_type, str(conv.scam_type).replace("_", " ").title())
    if not label:
        label = "Suspicious" if conv.is_scam else "Unclassified"
    return label, category, "scam" if (conv.is_scam or (label and label != "Unclassified")) else "general"


def build_snapshot(db: Session, conv: Conversation, include_indicators: bool = True) -> dict:
    """Build the sanitized public snapshot for one conversation."""
    messages = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conv.id)
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    public_messages = []
    for m in messages:
        if (m.content_type or "text") not in ("text", None):
            continue
        text = _clean_text(m.text, MAX_MESSAGE_CHARS)
        if not text:
            continue
        role = "scammer" if m.direction == "inbound" else "persona"
        public_messages.append({"role": role, "text": text})
        if len(public_messages) >= MAX_MESSAGES:
            break
    if len(public_messages) < 2:
        raise HTTPException(status_code=422, detail="Conversation needs at least two text messages before it can go in the public feed.")

    indicators = []
    if include_indicators:
        seen = set()
        for entity in db.query(IntelEntity).filter_by(conversation_id=conv.id).order_by(IntelEntity.id.asc()).all():
            safe = sanitize_indicator(entity.kind, entity.value)
            if not safe:
                continue
            key = (safe["kind"], safe["value"])
            if key in seen:
                continue
            seen.add(key)
            indicators.append(safe)
            if len(indicators) >= 12:
                break

    label, category, kind = _classification(db, conv)
    return {
        "messages": public_messages,
        "indicators": indicators,
        "message_count": len(public_messages),
        "channel": CHANNEL_LABELS.get((conv.channel or "").lower(), (conv.channel or "chat").title()),
        "persona_name": _persona_name(db, conv),
        "classification_label": scrub_phone_numbers(label or "Unclassified")[:60],
        "scam_category": scrub_phone_numbers(category or "")[:80] or None,
        "conversation_kind": kind,
    }


def _default_title(db: Session, conv: Conversation) -> str:
    _label, category, _kind = _classification(db, conv)
    persona = _persona_name(db, conv)
    subject = category or ("Suspicious call" if conv.is_scam else "Honeypot conversation")
    return scrub_phone_numbers(f"{persona} vs {subject}")[:MAX_TITLE_CHARS]


def _public_redact(value: str) -> str:
    cleaned = scrub_phone_numbers(value)
    try:
        from ..messaging.verification import redact_free_text
        return redact_free_text(cleaned)
    except Exception:
        return cleaned


def serialize_public(row: PublicShowcase) -> dict:
    """Strict public payload. No IDs, handles, IPs, tokens, or phone numbers."""
    published = row.published_at or row.created_at
    data = {
        "uid": row.showcase_uid,
        "title": scrub_phone_numbers(row.title or "")[:MAX_TITLE_CHARS],
        "summary": scrub_phone_numbers(row.summary or "")[:MAX_SUMMARY_CHARS],
        "channel": row.channel or "Chat",
        "persona": scrub_phone_numbers(row.persona_name or "PackieAI persona")[:80],
        "classification": scrub_phone_numbers(row.classification_label or "Unclassified")[:60],
        "category": scrub_phone_numbers(row.scam_category or "")[:80] or None,
        "messages": [
            {"role": "scammer" if m.get("role") == "scammer" else "persona", "text": _public_redact(str(m.get("text") or ""))[:MAX_MESSAGE_CHARS]}
            for m in (row.messages_json or [])
        ],
        "indicators": [
            {"kind": str(i.get("kind") or "")[:30], "label": str(i.get("label") or "")[:40], "value": scrub_phone_numbers(str(i.get("value") or ""))[:120]}
            for i in (row.indicators_json or [])
        ],
        "published_at": published.strftime("%Y-%m-%d") if published else None,
    }
    return data


def serialize_admin(db: Session, row: PublicShowcase) -> dict:
    data = serialize_public(row)
    data.update({
        "id": row.id,
        "conversation_id": row.conversation_id,
        "status": row.status,
        "message_count": row.message_count,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
        "published_at_full": _iso(row.published_at),
        "removed_at": _iso(row.removed_at),
        "public_path": f"/api/public/showcase#{row.showcase_uid}",
        "site_anchor": "https://packieai.help/#live-feed",
    })
    return data


def _new_uid(db: Session) -> str:
    for _ in range(20):
        uid = "SC-" + secrets.token_hex(4).upper()
        if not db.query(PublicShowcase).filter_by(showcase_uid=uid).first():
            return uid
    raise HTTPException(status_code=500, detail="Could not allocate showcase ID")


def approve_conversation(db: Session, payload: dict) -> PublicShowcase:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    try:
        conversation_id = int(payload.get("conversation_id"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="conversation_id is required")
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    existing = db.query(PublicShowcase).filter_by(conversation_id=conv.id).first()
    if existing and existing.status == "published":
        raise HTTPException(status_code=409, detail="This conversation is already in the public feed. Edit it or remove it first.")

    include_indicators = payload.get("include_indicators", True)
    if not isinstance(include_indicators, bool):
        include_indicators = True
    snapshot = build_snapshot(db, conv, include_indicators=include_indicators)
    title = _clean_text(payload.get("title") or "", MAX_TITLE_CHARS) or _default_title(db, conv)
    summary = _clean_text(payload.get("summary") or "", MAX_SUMMARY_CHARS)
    now = _utcnow()
    if existing:
        row = existing
        row.showcase_uid = row.showcase_uid or _new_uid(db)
        row.status = "published"
        row.removed_at = None
        row.published_at = now
        row.title = title
        row.summary = summary or None
    else:
        row = PublicShowcase(
            showcase_uid=_new_uid(db),
            conversation_id=conv.id,
            status="published",
            title=title,
            summary=summary or None,
            published_at=now,
        )
        db.add(row)
    for key in ("messages_json", "indicators_json", "message_count", "channel", "persona_name", "classification_label", "scam_category"):
        setattr(row, key, snapshot[key.replace("_json", "")] if key.endswith("_json") else snapshot[key])
    row.updated_at = now
    db.commit()
    db.refresh(row)
    return row


def refresh_showcase(db: Session, row: PublicShowcase, payload: Optional[dict] = None) -> PublicShowcase:
    payload = payload or {}
    conv = db.query(Conversation).filter_by(id=row.conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Source conversation no longer exists")
    include_indicators = payload.get("include_indicators", True)
    if not isinstance(include_indicators, bool):
        include_indicators = True
    snapshot = build_snapshot(db, conv, include_indicators=include_indicators)
    if "title" in payload:
        row.title = _clean_text(payload.get("title"), MAX_TITLE_CHARS) or row.title
    if "summary" in payload:
        row.summary = _clean_text(payload.get("summary"), MAX_SUMMARY_CHARS) or None
    for key in ("messages_json", "indicators_json", "message_count", "channel", "persona_name", "classification_label", "scam_category"):
        setattr(row, key, snapshot[key.replace("_json", "")] if key.endswith("_json") else snapshot[key])
    if payload.get("republish") or row.status == "removed":
        row.status = "published"
        row.removed_at = None
        row.published_at = _utcnow()
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


def update_showcase(db: Session, row: PublicShowcase, payload: dict) -> PublicShowcase:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    if "title" in payload:
        row.title = _clean_text(payload.get("title"), MAX_TITLE_CHARS) or row.title
    if "summary" in payload:
        row.summary = _clean_text(payload.get("summary"), MAX_SUMMARY_CHARS) or None
    if "status" in payload:
        status = str(payload.get("status") or "").lower()
        if status not in ("published", "removed"):
            raise HTTPException(status_code=422, detail="status must be 'published' or 'removed'")
        if status == "removed":
            row.status = "removed"
            row.removed_at = _utcnow()
        else:
            row.status = "published"
            row.removed_at = None
            row.published_at = row.published_at or _utcnow()
    if payload.get("refresh") is True:
        return refresh_showcase(db, row, payload)
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


def public_feed(db: Session, limit: int = 12) -> dict:
    rows = (
        db.query(PublicShowcase)
        .filter(PublicShowcase.status == "published")
        .order_by(PublicShowcase.published_at.desc(), PublicShowcase.id.desc())
        .limit(limit)
        .all()
    )
    items = [serialize_public(r) for r in rows]
    latest = rows[0].updated_at if rows else None
    return {
        "items": items,
        "count": len(items),
        "updated_at": _iso(latest),
        "note": "Only conversations approved by an administrator appear here. Phone numbers are removed automatically.",
    }
