"""Verification-message handling for delivered inbound messages.

This path runs before AI/persona generation. It classifies likely 2FA/OTP
messages, stores only redacted message text, keeps any extracted code in a
separate encrypted record with a short retention window, sends a generic
operator alert, and never creates or sends a reply and never submits a code.

Photon's filtered-verification-code API is separate from message delivery. It
returns only line/platform/time metadata and never the code. Dedicated iMessage
and personal WhatsApp lines filter codes before delivery; SMS numbers generally
do not filter codes, but short codes are unsupported and WhatsApp Business
registration codes are reserved and hidden. Therefore this module only handles
codes that actually arrive in a delivered message.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    Conversation,
    ConversationMessage,
    VerificationAccessLog,
    VerificationMessage,
    VerificationMessageOwner,
)

logger = logging.getLogger("scambot.verification")

CODE_PLACEHOLDER = "[verification code hidden]"
VERIFICATION_TEXT_PLACEHOLDER = "[verification message hidden]"
CODE_KEY_CONTEXT = "packieai-verification-codes:"
DEV_FALLBACK_SECRET = "packieai-local-verification-dev-only"
VERIFICATION_CLASSES = ("confirmed", "suspected", "ambiguous")
DEFAULT_RETENTION_SECONDS = 300
MIN_RETENTION_SECONDS = 30
MAX_RETENTION_SECONDS = 3600

# Explicit verification-code wording.
_VERIFICATION_KEYWORD_RE = re.compile(
    r"(?i)\b(?:verification|verify|security|authentication|confirmation|login|log-in|"
    r"sign-in|signin|one[- ]time|2fa|two[- ]factor|account recovery|recovery|password reset|"
    r"reset|login|sign[- ]in)\s+"
    r"(?:code|pin|passcode|password|otp)\b"
    r"|\b(?:temporary\s+password|password\s+reset\s+code|single[- ]use\s+code|auth\s+code|"
    r"one[- ]time\s+password)\b"
    r"|\b(?:otp|passcode)\b"
    r"|\b(?:verification|security|authentication)\s+pin\b"
)
# A code paired with an entry/approval action and a security phrase, such as
# "Use 482913 to sign in" or "Approve login by entering 482913".
_SECURITY_ACTION_RE = re.compile(
    r"(?i)\b(?:sign\s*in|log\s*in|login|log-in|sign-in|authenticate|authentication|"
    r"verify|confirm|approve|unlock|reset|continue|access|2fa|two[- ]factor|"
    r"temporary\s+password|password)\b"
)
_ENTRY_VERB_RE = re.compile(
    r"(?i)\b(?:enter|entering|type|typing|use|using|submit|submitting|approve|"
    r"approving|provide|providing|input|inputting|enter\s+the\s+code|use\s+the\s+code)\b"
)
# Weaker wording that often accompanies a code or a code-phishing attempt.
_VERIFICATION_ACTION_RE = re.compile(
    r"(?i)\b(?:verify|confirm)\s+your\s+(?:account|identity|email|phone|number|login)\b"
    r"|\baccount\s+(?:verification|recovery)\b"
    r"|\b(?:login|sign[- ]in|authentication)\s+attempt\b"
)
_STRONG_CONTEXT_RE = re.compile(
    r"(?i)\b(?:do not share|don't share|never share|expires?\s+in|valid\s+for|"
    r"one[- ]time|two[- ]factor|2fa)\b"
)
_GENERIC_CODE_WORD_RE = re.compile(r"(?i)\b(?:code|pin|passcode)\b")

_URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.I)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_LIKE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().\-]{8,}\d)(?!\w)")
# Digits, 3-3 split, a short letter prefix such as G-482913, or an
# alphanumeric code such as AB12CD.
_CODE_RE = re.compile(r"(?<![\w+])(?:[A-Za-z]-)?(?:\d{3}[ -]\d{3}|\d{3,8})(?![\w])")
_ALNUM_CODE_RE = re.compile(
    r"(?<![\w+])(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,10}(?![\w])"
)
_DIRECT_CODE_PATTERNS = (
    re.compile(
        r"(?i)\b(?:code|pin|otp|passcode|temporary password)\b(?:\s+(?:is|was))?\s*[:#=\-]?\s*"
        r"([A-Za-z0-9][A-Za-z0-9-]{2,11}|\d{3}[ -]\d{3})\b"
    ),
    re.compile(
        r"(?i)\b(?:your|the)\s+(?:[\w-]+\s+){0,2}(?:code|pin|otp|passcode)\s*"
        r"(?:is|was|:|=|-)?\s*([A-Za-z0-9][A-Za-z0-9-]{2,11}|\d{3}[ -]\d{3})\b"
    ),
    re.compile(
        r"(?i)\b([A-Za-z]?-?\d{3,8})\b"
        r"\s+(?:is|as)\s+(?:your|the)\s+(?:[\w-]+\s+){0,2}(?:code|pin|otp|passcode)\b"
    ),
    re.compile(
        r"(?i)\b([A-Za-z0-9][A-Za-z0-9-]{2,11})\b"
        r"\s+(?:is|as)\s+(?:your|the)\s+(?:[\w-]+\s+){0,2}(?:code|pin|otp|passcode)\b"
    ),
)
_BARE_CODE_RE = re.compile(
    r"^[\s\"'`(]*(?:(?:[A-Za-z]-)?\d{3}[ -]?\d{3,5}|\d{3,8}|"
    r"(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,10})[\s\"'`).,!]*$"
)


class VerificationCodeUnavailable(Exception):
    """A stored code could not be encrypted, decrypted or read safely."""


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _aware(value: Optional[datetime]) -> Optional[datetime]:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    aware = _aware(value)
    return aware.isoformat() if aware else None


def retention_seconds() -> int:
    try:
        value = int(getattr(settings, "VERIFICATION_CODE_RETENTION_SECONDS", DEFAULT_RETENTION_SECONDS))
    except (TypeError, ValueError):
        value = DEFAULT_RETENTION_SECONDS
    return max(MIN_RETENTION_SECONDS, min(MAX_RETENTION_SECONDS, value))


# --- Encryption at rest ---------------------------------------------------------------------


def _secret_material() -> Optional[str]:
    secret = str(getattr(settings, "SETTINGS_SECRET_KEY", "") or "").strip()
    env = str(getattr(settings, "ENV", "") or "").strip().lower()
    if env in ("production", "prod"):
        if len(secret) < 32:
            return None
        return secret
    return secret or DEV_FALLBACK_SECRET


def encryption_available() -> bool:
    return _secret_material() is not None


def _fernet() -> Fernet:
    material = _secret_material()
    if not material:
        raise VerificationCodeUnavailable("encryption_key_unavailable")
    key = base64.urlsafe_b64encode(
        hashlib.sha256((CODE_KEY_CONTEXT + material).encode("utf-8")).digest()
    )
    return Fernet(key)


def encrypt_code(code: str) -> str:
    if not code:
        raise VerificationCodeUnavailable("empty_code")
    try:
        return _fernet().encrypt(code.encode("utf-8")).decode("ascii")
    except VerificationCodeUnavailable:
        raise
    except Exception as exc:
        raise VerificationCodeUnavailable("encryption_failed") from exc


def decrypt_code(token: Optional[str]) -> str:
    if not token:
        raise VerificationCodeUnavailable("code_missing")
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except VerificationCodeUnavailable:
        raise
    except (InvalidToken, ValueError, TypeError) as exc:
        raise VerificationCodeUnavailable("code_decryption_failed") from exc


# --- Classification and redaction ---------------------------------------------------------


def _clean_for_codes(text: str) -> str:
    cleaned = _URL_RE.sub(" ", text or "")
    cleaned = _EMAIL_RE.sub(" ", cleaned)
    return _PHONE_LIKE_RE.sub(" ", cleaned)


def _normalize_candidate(raw: str) -> str:
    return re.sub(r"\s+", " ", (raw or "").strip())


def _is_plausible_candidate(raw: str) -> bool:
    token = _normalize_candidate(raw)
    if not token:
        return False
    if re.fullmatch(r"[A-Za-z]-\d{3,8}", token):
        return True
    if re.fullmatch(r"\d{3}[ -]\d{3}", token):
        return True
    if re.fullmatch(r"\d{3,8}", token):
        return True
    if re.fullmatch(r"[A-Za-z0-9]{4,10}", token):
        return sum(ch.isalpha() for ch in token) >= 2 and sum(ch.isdigit() for ch in token) >= 2
    return False


def _code_matches(text: str) -> list[dict[str, Any]]:
    cleaned = _clean_for_codes(text)
    found: list[tuple[int, int, str]] = []
    for regex in (_CODE_RE, _ALNUM_CODE_RE):
        for match in regex.finditer(cleaned):
            raw = _normalize_candidate(match.group(0))
            if _is_plausible_candidate(raw):
                found.append((match.start(), match.end(), raw))
    found.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    matches: list[dict[str, Any]] = []
    last_end = -1
    for start, end, raw in found:
        if start < last_end:
            continue
        last_end = end
        matches.append({
            "raw": raw,
            "compact": re.sub(r"[\s-]", "", raw),
            "digits": re.sub(r"\D", "", raw),
            "start": start,
            "end": end,
        })
    return matches


def _direct_code_matches(text: str) -> list[dict[str, Any]]:
    cleaned = _clean_for_codes(text)
    direct: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pattern in _DIRECT_CODE_PATTERNS:
        for match in pattern.finditer(cleaned):
            raw = _normalize_candidate(match.group(1))
            if not _is_plausible_candidate(raw):
                continue
            key = raw.lower()
            if key in seen:
                continue
            seen.add(key)
            direct.append({"raw": raw, "start": match.start(1), "end": match.end(1)})
    return direct


def _pick_primary_code(text: str, candidates: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not candidates:
        return None
    direct = _direct_code_matches(text)
    if direct:
        return direct[0]
    # Prefer 6-8 digit or split codes over a lone 4-digit token. Do not treat a
    # 19xx/20xx four-digit year as the primary code when a better token exists.
    multi = [c for c in candidates if len(c["digits"]) >= 6 or " " in c["raw"] or "-" in c["raw"]]
    if multi:
        return multi[0]
    non_year = [c for c in candidates if not (c["digits"].isdigit() and 1900 <= int(c["digits"]) <= 2099)]
    if non_year:
        return non_year[0]
    return candidates[0]


def _credential_action_context(text: str, primary: Optional[dict[str, Any]]) -> bool:
    """Detect unfamiliar sign-in/entry wording around an extracted code."""
    if primary is None:
        return False
    start, end = primary["start"], primary["end"]
    before = text[max(0, start - 80):start]
    after = text[end:end + 80]
    near = before + " " + after
    if not _SECURITY_ACTION_RE.search(near):
        return False
    if _ENTRY_VERB_RE.search(before):
        return True
    if re.search(
        r"(?i)\b(?:is|as)\s+(?:your|the)\s+(?:new\s+|temporary\s+|login\s+|sign[- ]in\s+)?"
        r"(?:password|code|pin|otp|passcode)\b\s*[:=-]?\s*$",
        before,
    ):
        return True
    if re.search(r"(?i)^\s*(?:is|as)\s+(?:your|the)\b", after):
        return True
    if _SECURITY_ACTION_RE.search(before) and re.search(
        r"(?i)\b(?:with|using|code|enter|use)\s*$", before[-35:]
    ):
        return True
    return False


def classify_text(text: str) -> dict[str, Any]:
    """Classify a message as confirmed, suspected, ambiguous or none.

    confirmed / suspected / ambiguous all block AI/persona replies. ``none`` is
    the only path that may continue to normal conversation handling.
    """
    raw_text = str(text or "")
    stripped = raw_text.strip()
    if not stripped:
        return {"classification": "none", "reason_codes": [], "codes": [], "primary_code": None}

    cleaned = _clean_for_codes(raw_text)
    candidates = _code_matches(raw_text)
    primary = _pick_primary_code(raw_text, candidates)
    strong_keyword = bool(_VERIFICATION_KEYWORD_RE.search(stripped))
    weak_keyword = bool(_VERIFICATION_ACTION_RE.search(stripped))
    strong_context = bool(_STRONG_CONTEXT_RE.search(stripped))
    code_word = bool(_GENERIC_CODE_WORD_RE.search(stripped))
    credential_context = _credential_action_context(cleaned, primary)

    reasons: list[str] = []
    classification = "none"
    if strong_keyword and primary is not None:
        classification = "confirmed"
        reasons.append("verification_keyword_with_code")
    elif strong_keyword:
        classification = "suspected"
        reasons.append("verification_keyword_without_code")
    elif weak_keyword and primary is not None:
        classification = "suspected"
        reasons.append("verification_action_with_code")
    elif strong_context and primary is not None:
        classification = "suspected"
        reasons.append("one_time_context_with_code")
    elif credential_context:
        classification = "suspected"
        reasons.append("credential_action_with_code")
    elif code_word and primary is not None and re.fullmatch(r"\d{3}[ -]?\d{3,5}|\d{3,8}", primary["raw"]):
        # Keep generic alphanumeric "membership/order code" messages on the normal
        # path unless verification wording or a credential action is present.
        classification = "ambiguous"
        reasons.append("generic_code_phrase")
    elif _BARE_CODE_RE.match(stripped) and primary is not None:
        classification = "ambiguous"
        reasons.append("bare_code_only")

    return {
        "classification": classification,
        "reason_codes": reasons,
        "codes": [c["raw"] for c in candidates] if classification != "none" else [],
        "primary_code": primary["raw"] if (classification != "none" and primary is not None) else None,
    }


def _redact_strings(value: Any, codes: list[str]) -> Any:
    if isinstance(value, str):
        text = value
        replacements: list[str] = []
        for code in sorted({c for c in codes if c}, key=len, reverse=True):
            raw = _normalize_candidate(code)
            replacements.append(raw)
            compact = re.sub(r"[\s-]", "", raw)
            if compact != raw and len(compact) >= 4:
                replacements.append(compact)
        for term in sorted(set(replacements), key=len, reverse=True):
            if not term:
                continue
            # Token boundaries keep ordinary words and long IDs intact.
            pattern = r"(?<![\w])" + re.escape(term) + r"(?![\w])"
            text = re.sub(pattern, CODE_PLACEHOLDER, text, flags=re.IGNORECASE)
        return text
    if isinstance(value, list):
        return [_redact_strings(item, codes) for item in value]
    if isinstance(value, dict):
        return {key: _redact_strings(item, codes) for key, item in value.items()}
    return value


def redact_content(content: Any, codes: list[str]) -> Any:
    """Return a deep copy of Photon content with all detected code strings hidden."""
    return _redact_strings(copy.deepcopy(content), codes)


def redact_free_text(text: str) -> str:
    """Defense-in-depth redaction for logs, public feeds and exports."""
    info = classify_text(text)
    if info["classification"] == "none":
        return text
    if not info["codes"]:
        return VERIFICATION_TEXT_PLACEHOLDER
    return str(_redact_strings(text, info["codes"]))


def _hide_unrecognized_content(content: Any) -> Any:
    """Hide all message text when verification wording has no extractable code.

    Structure keys such as ``type`` and ``format`` stay intact so the message is
    still parsed as a placeholder, not as an empty or ordinary message.
    """
    def hide(value: Any, key: Optional[str] = None) -> Any:
        if isinstance(value, str):
            return VERIFICATION_TEXT_PLACEHOLDER if value.strip() else value
        if isinstance(value, list):
            return [hide(item) for item in value]
        if isinstance(value, dict):
            return {
                k: (v if k in ("type", "format") and isinstance(v, str) else hide(v, k))
                for k, v in value.items()
            }
        return value

    return hide(copy.deepcopy(content))


def extract_content_text(content: Any) -> str:
    """Match the agent's inbound content parser for classification before storage."""
    if not isinstance(content, dict):
        return ""
    ctype = str(content.get("type") or "").lower()
    if ctype == "text":
        return str(content.get("text") or "").strip()
    if ctype == "group":
        parts = content.get("parts") or []
        texts = [
            str(p.get("text") or "")
            for p in parts
            if isinstance(p, dict) and p.get("type") == "text"
        ]
        return " ".join(t for t in texts if t).strip()
    if ctype == "reaction":
        return ""
    return ""


def _sanitized_without_marker(event: dict) -> dict:
    clean = copy.deepcopy(event)
    if isinstance(clean, dict):
        clean.pop("_packieai_verification", None)
    return clean


def prepare_event_for_storage(event: dict) -> dict:
    """Classify and redact an inbound event before WebhookEvent storage.

    The raw code is never written to WebhookEvent. When a code exists and
    encryption is available, an encrypted envelope is attached in the internal
    marker for the background handler. Any client-supplied marker is discarded.
    """
    clean = _sanitized_without_marker(event if isinstance(event, dict) else {})
    data = clean.get("data") or {}
    obj = data.get("object") or {}
    if not isinstance(obj, dict):
        return clean
    content = obj.get("content")
    if not isinstance(content, dict):
        return clean
    info = classify_text(extract_content_text(content))
    if info["classification"] == "none":
        return clean
    redacted_content = (
        redact_content(content, info["codes"])
        if info["codes"] else _hide_unrecognized_content(content)
    )
    obj["content"] = redacted_content
    marker: dict[str, Any] = {
        "version": 1,
        "classification": info["classification"],
        "reason_codes": list(info["reason_codes"]),
        "has_code": bool(info["primary_code"]),
        "code_encrypted": None,
    }
    if info["primary_code"]:
        try:
            marker["code_encrypted"] = encrypt_code(info["primary_code"])
        except VerificationCodeUnavailable:
            marker["code_error"] = "encryption_key_unavailable"
    clean["_packieai_verification"] = marker
    return clean


def inspect_event(event: dict) -> Optional[dict[str, Any]]:
    """Read server marker or classify a raw event passed directly to the agent."""
    if not isinstance(event, dict):
        return None
    data = event.get("data") or {}
    obj = data.get("object") or {}
    content = obj.get("content") if isinstance(obj, dict) else None
    marker = event.get("_packieai_verification")
    if isinstance(marker, dict) and marker.get("version") == 1:
        classification = str(marker.get("classification") or "")
        if classification in VERIFICATION_CLASSES:
            code = None
            marker_had_code = bool(marker.get("has_code") or marker.get("code_encrypted"))
            code_error = marker.get("code_error")
            token = marker.get("code_encrypted")
            if token:
                try:
                    code = decrypt_code(token)
                except VerificationCodeUnavailable as exc:
                    code_error = str(exc)
            if isinstance(content, dict):
                safe_content = (
                    redact_content(content, [code]) if code else _hide_unrecognized_content(content)
                )
            else:
                safe_content = copy.deepcopy(content)
            return {
                "classification": classification,
                "reason_codes": list(marker.get("reason_codes") or []),
                "primary_code": code,
                "codes": [code] if code else [],
                "has_code": code is not None or marker_had_code,
                "code_error": code_error,
                "content": safe_content,
            }
    if not isinstance(content, dict):
        return None
    info = classify_text(extract_content_text(content))
    if info["classification"] == "none":
        return None
    safe_content = (
        redact_content(content, info["codes"])
        if info["codes"] else _hide_unrecognized_content(content)
    )
    return {
        "classification": info["classification"],
        "reason_codes": list(info["reason_codes"]),
        "primary_code": info["primary_code"],
        "codes": list(info["codes"]),
        "has_code": info["primary_code"] is not None,
        "code_error": None if info["primary_code"] else "no_code_in_message",
        "content": safe_content,
    }


def strip_event_marker(event: Any) -> Any:
    """Remove the internal encrypted marker from an event payload."""
    if not isinstance(event, dict):
        return event
    clean = copy.deepcopy(event)
    clean.pop("_packieai_verification", None)
    return clean


# --- Persistence, owner/project access, auditing and retention ----------------------------


def _audit(
    db: Session,
    *,
    verification: Optional[VerificationMessage] = None,
    verification_uid: str = "",
    project_id: str = "",
    owner: str = "system",
    action: str,
    detail: str = "",
    now: Optional[datetime] = None,
) -> VerificationAccessLog:
    row = VerificationAccessLog(
        verification_id=verification.id if verification is not None else None,
        verification_uid=(verification.verification_uid if verification is not None else verification_uid)[:80],
        project_id=str(project_id or "")[:120],
        owner=str(owner or "system")[:200],
        actor=str(owner or "system")[:200],
        action=str(action or "")[:40],
        detail=str(detail or "")[:300] or None,
        created_at=now or _now(),
    )
    db.add(row)
    return row


def _known_owners(db: Session) -> list[str]:
    """Snapshot owners allowed to see this verification code at capture time."""
    from ..notifications import push

    owners: list[str] = []
    for value in push.target_owners(db):
        normalized = push.normalize_owner(value)
        if normalized not in owners:
            owners.append(normalized)
    return owners or [push.DEFAULT_OWNER]


def record_verification(
    db: Session,
    conversation: Conversation,
    inbound_message: ConversationMessage,
    *,
    project_id: str,
    channel: str,
    info: dict[str, Any],
    source_message_id: Optional[str] = None,
    now: Optional[datetime] = None,
) -> VerificationMessage:
    """Persist one verification record, owner access rows and generic alerts.

    No message text or code is accepted into alerts, audit details or logs.
    """
    from ..notifications import push

    created = _aware(now or datetime.now(timezone.utc)).replace(tzinfo=None)
    classification = str(info.get("classification") or "suspected")
    if classification not in VERIFICATION_CLASSES:
        classification = "suspected"
    review_required = classification == "ambiguous"
    code_status = "no_code"
    code_encrypted = None
    code_error = info.get("code_error")
    if info.get("primary_code"):
        try:
            code_encrypted = encrypt_code(str(info["primary_code"]))
            code_status = "available"
        except VerificationCodeUnavailable as exc:
            code_status = "encryption_unavailable"
            code_error = str(exc)
    elif info.get("has_code"):
        # The ingress saw a code, but this process could not keep it encrypted.
        code_status = "encryption_unavailable"
        code_error = code_error or "code_unavailable"

    row = VerificationMessage(
        verification_uid="vr_" + secrets.token_urlsafe(14),
        project_id=str(project_id or "")[:120],
        conversation_id=conversation.id,
        inbound_message_id=inbound_message.id,
        source_message_id=(str(source_message_id)[:200] if source_message_id else None),
        channel=str(channel or "")[:30],
        classification=classification,
        reason_codes_json=list(info.get("reason_codes") or [])[:12],
        review_required=review_required,
        review_status="pending" if review_required else "not_required",
        code_encrypted=code_encrypted,
        code_status=code_status,
        code_error=(str(code_error)[:80] if code_error else None),
        code_purged_at=None,
        expires_at=created + timedelta(seconds=retention_seconds()),
        created_at=created,
        updated_at=created,
    )
    db.add(row)
    db.flush()

    owners = _known_owners(db)
    for owner in owners:
        db.add(VerificationMessageOwner(
            verification_id=row.id,
            owner=owner[:200],
            project_id=row.project_id,
            created_at=created,
        ))
    _audit(
        db, verification=row, project_id=row.project_id, owner="system",
        action="captured", detail=f"classification={classification};code_status={code_status}",
        now=created,
    )

    for owner in owners:
        push.record_event(
            db,
            "verification_message",
            conversation_id=conversation.id,
            project_id=row.project_id,
            dedupe_key=f"verification:{row.verification_uid}",
            source=row.channel,
            owner=owner,
            metadata={
                "verification_uid": row.verification_uid,
                "classification": classification,
                "review_required": review_required,
                "conversation_id": conversation.id,
                "project_id": row.project_id,
            },
        )
    return row


def serialize_verification(
    row: VerificationMessage,
    *,
    now: Optional[datetime] = None,
    authorized: bool = True,
) -> dict[str, Any]:
    """Safe dashboard payload. Never includes the code or code-derived hints."""
    current = _aware(now or datetime.now(timezone.utc))
    expires = _aware(row.expires_at)
    expired = bool(row.code_encrypted and expires and expires <= current)
    decryptable = False
    if row.code_encrypted and not expired:
        try:
            decrypt_code(row.code_encrypted)
            decryptable = True
        except VerificationCodeUnavailable:
            decryptable = False
    code_available = bool(authorized and decryptable)
    status = row.code_status or "no_code"
    if expired:
        status = "expired"
    elif row.code_encrypted and not decryptable:
        status = "encryption_unavailable"
    return {
        "verification_uid": row.verification_uid,
        "project_id": row.project_id,
        "conversation_id": row.conversation_id,
        "inbound_message_id": row.inbound_message_id,
        "channel": row.channel,
        "classification": row.classification,
        "reason_codes": list(row.reason_codes_json or []),
        "review_required": bool(row.review_required),
        "review_status": row.review_status or ("pending" if row.review_required else "not_required"),
        "reviewed_by": row.reviewed_by,
        "reviewed_at": _iso(row.reviewed_at),
        "code_available": code_available,
        "code_status": status,
        "expires_at": _iso(row.expires_at),
        "created_at": _iso(row.created_at),
        "retention_seconds": retention_seconds(),
        "note": (
            "Codes are never sent to AI, memory, public feeds, analytics or notifications. "
            "PackieAI never uses or submits a code automatically. Reveal or copy only on operator action."
        ),
    }


def purge_expired_codes(
    db: Session,
    *,
    now: Optional[datetime] = None,
    commit: bool = True,
) -> int:
    """Erase encrypted codes after their retention window and audit each purge."""
    current = _aware(now or datetime.now(timezone.utc))
    current_naive = current.replace(tzinfo=None)
    rows = (
        db.query(VerificationMessage)
        .filter(VerificationMessage.code_encrypted.isnot(None), VerificationMessage.expires_at <= current_naive)
        .all()
    )
    for row in rows:
        row.code_encrypted = None
        row.code_status = "expired"
        row.code_purged_at = current_naive
        row.updated_at = current_naive
        _audit(
            db, verification=row, project_id=row.project_id, owner="system",
            action="expired", detail="retention_window_elapsed", now=current_naive,
        )
    if rows and commit:
        db.commit()
    return len(rows)


def _authorized_owners(db: Session, row: VerificationMessage) -> set[str]:
    return {
        owner
        for (owner,) in db.query(VerificationMessageOwner.owner)
        .filter(VerificationMessageOwner.verification_id == row.id)
        .all()
    }


def list_verifications(
    db: Session,
    *,
    project_id: str,
    owner: str,
    conversation_id: Optional[int] = None,
    limit: int = 100,
    now: Optional[datetime] = None,
) -> list[dict[str, Any]]:
    from ..notifications import push

    normalized_owner = push.normalize_owner(owner)
    project = str(project_id or "").strip()
    if not project:
        return []
    purge_expired_codes(db, now=now, commit=True)
    query = (
        db.query(VerificationMessage)
        .join(VerificationMessageOwner, VerificationMessageOwner.verification_id == VerificationMessage.id)
        .filter(
            VerificationMessage.project_id == project,
            VerificationMessageOwner.owner == normalized_owner,
        )
    )
    if conversation_id is not None:
        query = query.filter(VerificationMessage.conversation_id == conversation_id)
    rows = query.order_by(VerificationMessage.id.desc()).limit(max(1, min(int(limit), 200))).all()
    return [serialize_verification(row, now=now, authorized=True) for row in rows]


class VerificationAccessError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _load_authorized(
    db: Session,
    *,
    verification_uid: str,
    project_id: str,
    owner: str,
    now: Optional[datetime],
) -> VerificationMessage:
    from ..notifications import push

    normalized_owner = push.normalize_owner(owner)
    project = str(project_id or "").strip()
    row = db.query(VerificationMessage).filter_by(verification_uid=verification_uid).first()
    if row is None:
        raise VerificationAccessError(404, "Verification message not found")
    authorized = normalized_owner in _authorized_owners(db, row)
    if project != row.project_id:
        _audit(
            db, verification=row, project_id=row.project_id, owner=normalized_owner,
            action="access_denied", detail="project_mismatch", now=now,
        )
        db.commit()
        raise VerificationAccessError(404, "Verification message not found")
    if not authorized:
        _audit(
            db, verification=row, project_id=row.project_id, owner=normalized_owner,
            action="access_denied", detail="owner_not_authorized", now=now,
        )
        db.commit()
        raise VerificationAccessError(404, "Verification message not found")
    # Erase an expired code before deciding availability. The helper commits only when
    # called with commit=True, so handle this one row explicitly here.
    current = _aware(now or datetime.now(timezone.utc))
    expires = _aware(row.expires_at)
    if row.code_encrypted is not None and expires and expires <= current:
        row.code_encrypted = None
        row.code_status = "expired"
        row.code_purged_at = current.replace(tzinfo=None)
        row.updated_at = current.replace(tzinfo=None)
        _audit(
            db, verification=row, project_id=row.project_id, owner="system",
            action="expired", detail="retention_window_elapsed", now=current.replace(tzinfo=None),
        )
        db.commit()
    return row


def reveal_code(
    db: Session,
    *,
    verification_uid: str,
    project_id: str,
    owner: str,
    action: str = "reveal",
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Return an available code after authorization and write an audit row.

    This is the only code-revealing path. It does not send or submit the code.
    """
    from ..notifications import push

    normalized_owner = push.normalize_owner(owner)
    clean_action = "copy" if str(action or "").lower() == "copy" else "reveal"
    current = _aware(now or datetime.now(timezone.utc))
    row = _load_authorized(
        db, verification_uid=verification_uid, project_id=project_id,
        owner=normalized_owner, now=current.replace(tzinfo=None),
    )
    if row.expires_at is not None and _aware(row.expires_at) <= current and row.code_encrypted is None:
        _audit(
            db, verification=row, project_id=row.project_id, owner=normalized_owner,
            action="reveal_expired", detail="retention_window_elapsed", now=current.replace(tzinfo=None),
        )
        db.commit()
        raise VerificationAccessError(410, "Verification code is no longer available")
    if not row.code_encrypted:
        _audit(
            db, verification=row, project_id=row.project_id, owner=normalized_owner,
            action="code_unavailable", detail=str(row.code_status or "no_code"),
            now=current.replace(tzinfo=None),
        )
        db.commit()
        raise VerificationAccessError(409, "No verification code is available for this message")
    try:
        code = decrypt_code(row.code_encrypted)
    except VerificationCodeUnavailable:
        _audit(
            db, verification=row, project_id=row.project_id, owner=normalized_owner,
            action="decrypt_failed", detail="code_key_unavailable_or_mismatch",
            now=current.replace(tzinfo=None),
        )
        db.commit()
        raise VerificationAccessError(503, "Verification code cannot be decrypted on this server")
    _audit(
        db, verification=row, project_id=row.project_id, owner=normalized_owner,
        action="copied" if clean_action == "copy" else "revealed",
        detail=f"operator_{clean_action}", now=current.replace(tzinfo=None),
    )
    db.commit()
    return {
        "verification_uid": row.verification_uid,
        "project_id": row.project_id,
        "conversation_id": row.conversation_id,
        "classification": row.classification,
        "code": code,
        "action": clean_action,
        "expires_at": _iso(row.expires_at),
        "audit_logged": True,
        "notice": (
            "Manual operator access only. PackieAI never uses or submits this code. "
            "Do not share it. It is erased after the retention window."
        ),
    }


def mark_reviewed(
    db: Session,
    *,
    verification_uid: str,
    project_id: str,
    owner: str,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    from ..notifications import push

    normalized_owner = push.normalize_owner(owner)
    current = _aware(now or datetime.now(timezone.utc))
    row = _load_authorized(
        db, verification_uid=verification_uid, project_id=project_id,
        owner=normalized_owner, now=current.replace(tzinfo=None),
    )
    row.review_status = "reviewed"
    row.reviewed_by = normalized_owner
    row.reviewed_at = current.replace(tzinfo=None)
    row.updated_at = current.replace(tzinfo=None)
    _audit(
        db, verification=row, project_id=row.project_id, owner=normalized_owner,
        action="reviewed", detail="operator_marked_reviewed", now=current.replace(tzinfo=None),
    )
    db.commit()
    return serialize_verification(row, now=current, authorized=True)
