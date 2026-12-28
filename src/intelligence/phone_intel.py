"""Phone intelligence: E.164 normalization, numbering-plan hints and stats.

Numbering-plan region is only a hint about the number range. It is not the
person's physical location, and a phone number never proves identity.
"""

from datetime import datetime, timezone
from typing import Optional

import phonenumbers
from phonenumbers import NumberParseException
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.models import (
    Conversation,
    ConversationMessage,
    IntelligenceLookup,
    IntelEntity,
    PhoneIntel,
    ScamNumber,
)
from ..integrations.phone_lookup import lookup_phone


def normalize_phone(raw: str, default_region: str = "US") -> dict:
    """Parse a phone number. Returns e164 plus numbering-plan details when possible."""
    text = (raw or "").strip()
    if not text:
        return {"valid": False, "e164": None, "raw": raw}
    try:
        parsed = phonenumbers.parse(text, default_region if not text.startswith("+") else None)
    except NumberParseException:
        return {"valid": False, "e164": None, "raw": raw}
    if not phonenumbers.is_possible_number(parsed):
        return {"valid": False, "e164": None, "raw": raw}
    region = phonenumbers.region_code_for_number(parsed) if phonenumbers.is_valid_number(parsed) else None
    return {
        "valid": phonenumbers.is_valid_number(parsed),
        "possible": True,
        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        "country_code": str(parsed.country_code),
        "region_hint": region,
        "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
        "raw": raw,
    }


def _number_variants(raw: str, e164: Optional[str]) -> list[str]:
    values = {raw, raw.strip(), (raw or "").replace(" ", "").replace("-", "")}
    if e164:
        values.add(e164)
        values.add(e164.lstrip("+"))
    return [v for v in values if v]


def _get_or_create_phone_row(db: Session, key: str) -> PhoneIntel:
    """Return the row for key, or insert it without breaking concurrent writers."""
    row = db.query(PhoneIntel).filter_by(phone_number=key).first()
    if row is not None:
        return row
    try:
        # The savepoint keeps a duplicate-key collision from rolling back the
        # caller's outer transaction (for example other rows in a sync batch).
        with db.begin_nested():
            row = PhoneIntel(phone_number=key)
            db.add(row)
            db.flush()
        return row
    except IntegrityError:
        # Another writer inserted the same phone first. Locking read sees that
        # committed row on engines with snapshot reads; SQLite ignores FOR UPDATE.
        existing = (
            db.query(PhoneIntel)
            .filter_by(phone_number=key)
            .with_for_update()
            .first()
        )
        if existing is None:
            raise
        return existing


def sync_phone(db: Session, raw: str) -> PhoneIntel:
    """Create/update the phone-intel row from observed conversations and reports."""
    info = normalize_phone(raw)
    key = (info.get("e164") or raw or "").strip()
    row = _get_or_create_phone_row(db, key)
    row.e164 = info.get("e164")
    row.country_code = info.get("country_code")
    row.region_hint = info.get("region_hint")
    variants = _number_variants(raw, info.get("e164"))

    handles = db.query(Conversation.peer_handle).filter(Conversation.peer_handle.in_(variants)).all()
    handles = {h[0] for h in handles if h[0]}
    conv_ids = [c.id for c in db.query(Conversation).filter(Conversation.peer_handle.in_(variants)).all()] if handles else []
    row.conversation_count = len(conv_ids)
    if conv_ids:
        row.message_count = db.query(func.count(ConversationMessage.id)).filter(
            ConversationMessage.conversation_id.in_(conv_ids)
        ).scalar() or 0
        times = db.query(func.min(Conversation.first_message_at), func.max(Conversation.last_message_at)).filter(
            Conversation.id.in_(conv_ids)
        ).one()
        row.first_seen = times[0] or row.first_seen
        row.last_seen = times[1] or row.last_seen
    reports = 0
    for value in variants:
        found = db.query(ScamNumber).filter(ScamNumber.phone_number == value).first()
        if found:
            reports = max(reports, found.report_count or 0)
            if found.first_seen:
                row.first_seen = min(filter(None, [row.first_seen, found.first_seen]))
            if found.last_seen:
                row.last_seen = max(filter(None, [row.last_seen, found.last_seen]))
    row.report_count = reports
    if row.first_seen is None and row.last_seen is None:
        now = datetime.now(timezone.utc)
        first_entity = db.query(func.min(IntelEntity.created_at)).filter(IntelEntity.value.in_(variants)).scalar()
        row.first_seen = first_entity or now
        row.last_seen = now
    row.meta_json = {**(row.meta_json or {}), "region_note": "Numbering-plan hint only, not physical location."}
    db.flush()
    return row


def serialize_phone(row: PhoneIntel) -> dict:
    return {
        "id": row.id,
        "phone_number": row.phone_number,
        "e164": row.e164,
        "country_code": row.country_code,
        "region_hint": row.region_hint,
        "carrier": row.carrier,
        "number_type": row.number_type,
        "provider": row.provider,
        "looked_up_at": row.looked_up_at.isoformat() if row.looked_up_at else None,
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        "conversation_count": row.conversation_count or 0,
        "message_count": row.message_count or 0,
        "report_count": row.report_count or 0,
        "meta": row.meta_json or {},
        "notes": [
            "Region is a numbering-plan hint, not the person's location.",
            "A phone number does not establish who uses it.",
        ],
    }


def enrich_phone(db: Session, raw: str) -> dict:
    row = sync_phone(db, raw)
    result = lookup_phone(row.e164 or row.phone_number)
    provider = result.get("provider", "unknown")
    lookup = IntelligenceLookup(
        kind="phone", value=row.e164 or row.phone_number, provider=provider,
        status="ok" if result.get("available") else "unavailable",
        result_json=result,
    )
    db.add(lookup)
    if result.get("available"):
        row.carrier = result.get("carrier")
        row.number_type = result.get("number_type") or "unknown"
        row.provider = provider
        row.looked_up_at = datetime.now(timezone.utc)
    db.commit()
    data = serialize_phone(row)
    data["lookup"] = result
    return data


def list_phones(db: Session, q: Optional[str] = None, limit: int = 100, offset: int = 0) -> list[dict]:
    # Make sure every known phone indicator has a row
    for (value,) in db.query(IntelEntity.value).filter(IntelEntity.kind == "phone").distinct().all():
        sync_phone(db, value)
    for (value,) in db.query(Conversation.peer_handle).filter(Conversation.peer_handle.like("+%")).distinct().all():
        sync_phone(db, value)
    db.commit()
    query = db.query(PhoneIntel)
    if q:
        like = f"%{q}%"
        query = query.filter(or_(PhoneIntel.phone_number.ilike(like), PhoneIntel.e164.ilike(like)))
    rows = query.order_by(PhoneIntel.last_seen.desc().nullslast(), PhoneIntel.id.desc()).offset(offset).limit(limit).all()
    return [serialize_phone(r) for r in rows]
