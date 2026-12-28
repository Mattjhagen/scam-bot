"""Private Web Push notifications, alert history and operator silence controls.

Design:
- Alerts are always written to the authenticated dashboard alert history. Silencing or
  turning push off never stops message processing, scheduled jobs or alert creation.
- Push payloads are generic and contain no message text, phone number, verification code
  or case detail. The notification click opens a same-origin dashboard view.
- Browser push endpoints and encryption keys are encrypted at rest with the existing
  settings key. They are never returned by the API.
- Only known push-service hosts are accepted. A subscription is checked by its opaque
  server-issued id and owner before removal.
- VAPID private keys and push credentials stay in server environment variables. The public
  VAPID key is served at runtime to an authenticated dashboard.
- Web Push is best effort. Device settings, browser support and connectivity can prevent
  display. Delivery is never guaranteed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import settings
from ..core import ai_config, cf_access
from ..core.database import SessionLocal
from ..core.models import NotificationSettings, OperatorAlert, PushSubscription

logger = logging.getLogger("scambot.notifications")

# --- Event definitions (private, generic copy; no message content) -------------------------

EVENT_TYPES: dict[str, dict[str, str]] = {
    "incoming_message": {
        "label": "New incoming messages",
        "description": "A new inbound message arrived in any conversation.",
        "title": "New incoming message",
        "body": "A conversation has a new inbound message. Open PackieAI to review.",
        "url": "/dashboard/#inbox",
    },
    "needs_human_review": {
        "label": "Conversation needs human review",
        "description": "AI generation needs operator review, or a conversation needs a human decision.",
        "title": "Conversation needs review",
        "body": "A conversation needs human review. Open PackieAI to review.",
        "url": "/dashboard/#inbox",
    },
    "delivery_failure": {
        "label": "Delivery failed or unknown",
        "description": "A message failed to send or has an unknown delivery outcome.",
        "title": "Message delivery problem",
        "body": "A message failed or has an unknown outcome. Open PackieAI to check delivery status.",
        "url": "/dashboard/#inbox",
    },
    "verification_message": {
        "label": "Verification message alert",
        "description": "A verification-style message arrived. The code is never included in a notification.",
        "title": "Verification message alert",
        "body": "A verification-style message arrived. Open PackieAI to review. The code is not included.",
        "url": "/dashboard/#inbox",
    },
    "provider_outage": {
        "label": "Provider outage",
        "description": "The AI provider circuit breaker opened after repeated failures.",
        "title": "Provider outage",
        "body": "An AI provider needs attention. Open PackieAI to review provider health.",
        "url": "/dashboard/#setup",
    },
    "budget_alert": {
        "label": "Budget alert",
        "description": "The AI provider soft spending threshold was reached.",
        "title": "AI budget alert",
        "body": "An AI spending threshold needs attention. Open PackieAI to review the budget.",
        "url": "/dashboard/#setup",
    },
    "test_notification": {
        "label": "Test notification",
        "description": "A test push requested by an operator. It uses the same private format.",
        "title": "Test notification",
        "body": "Push notifications are configured for PackieAI. Open the dashboard to review.",
        "url": "/dashboard/#settings",
    },
}
CONFIGURABLE_EVENTS = tuple(k for k in EVENT_TYPES if k != "test_notification")
DEFAULT_EVENT_PREFERENCES = {key: True for key in EVENT_TYPES}

PRIVATE_PUSH_NOTE = (
    "Push notifications are opt-in and best effort. Device settings, browser support, "
    "connectivity, permission and the push service can prevent display. Notifications "
    "never include message text, phone numbers, verification codes or case details."
)

# --- Small helpers -------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _naive_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    value = _aware(dt)
    return value.isoformat() if value else None


def _cfg(name: str, default: Any = "") -> Any:
    return getattr(settings, name, default)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    text = str(value or "").strip()
    if not text or len(text) > 2048 or not re.fullmatch(r"[A-Za-z0-9_-]+=*", text):
        raise ValueError("invalid base64url value")
    text += "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def _valid_time(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", text):
        return None
    return text


def _valid_timezone(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    if not text or len(text) > 80:
        return None
    try:
        ZoneInfo(text)
    except (ZoneInfoNotFoundError, ValueError, KeyError):
        return None
    return text


# --- VAPID and Web Push wire format ---------------------------------------------------------


def generate_vapid_keys() -> tuple[str, str]:
    """Return (private_key_pem, public_key_base64url). Run once and keep the private key secret."""
    key = ec.generate_private_key(ec.SECP256R1())
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public = key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return private_pem, _b64url_encode(public)


def _load_vapid_private_key(value: Optional[str] = None):
    raw = (value if value is not None else str(_cfg("PUSH_VAPID_PRIVATE_KEY", "") or "")).strip()
    if not raw:
        raise ValueError("VAPID private key is not configured")
    if "BEGIN" in raw:
        key = serialization.load_pem_private_key(raw.encode("utf-8"), password=None)
    else:
        scalar = int.from_bytes(_b64url_decode(raw), "big")
        key = ec.derive_private_key(scalar, ec.SECP256R1())
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("VAPID private key must be an EC P-256 key")
    return key


def vapid_public_key() -> str:
    configured = str(_cfg("PUSH_VAPID_PUBLIC_KEY", "") or "").strip()
    if configured:
        return configured
    try:
        key = _load_vapid_private_key()
    except Exception:
        return ""
    public = key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return _b64url_encode(public)


def push_configured() -> bool:
    if not _cfg("PUSH_NOTIFICATIONS_ENABLED", True):
        return False
    try:
        _load_vapid_private_key()
    except Exception:
        return False
    return bool(vapid_public_key() and str(_cfg("PUSH_VAPID_SUBJECT", "") or "").strip())


def _vapid_authorization(endpoint: str, private_key, public_b64: str) -> str:
    parsed = urlsplit(endpoint)
    audience = f"{parsed.scheme}://{parsed.netloc}"
    now = int(time.time())
    subject = str(_cfg("PUSH_VAPID_SUBJECT", "") or "mailto:admin@packieai.local").strip()
    token = jwt.encode(
        {"aud": audience, "exp": now + 12 * 3600, "sub": subject},
        private_key,
        algorithm="ES256",
    )
    return f"vapid t={token}, k={public_b64}"


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def encrypt_web_push_payload(payload: bytes, p256dh: str, auth: str, record_size: int = 4096) -> bytes:
    """Encrypt one RFC 8291 aes128gcm record. Returns the request body."""
    ua_public = _b64url_decode(p256dh)
    auth_secret = _b64url_decode(auth)
    if len(ua_public) != 65 or ua_public[0] != 0x04:
        raise ValueError("p256dh must be an uncompressed P-256 public key")
    if len(auth_secret) != 16:
        raise ValueError("auth secret must be 16 bytes")
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    ephemeral = ec.generate_private_key(ec.SECP256R1())
    as_public = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    )
    shared = ephemeral.exchange(ec.ECDH(), ua_key)
    ikm = _hkdf_extract(auth_secret, shared)
    key_material = _hkdf_expand(ikm, b"WebPush: info\x00" + ua_public + as_public, 32)
    salt = os.urandom(16)
    prk = _hkdf_extract(salt, key_material)
    cek = _hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12)
    plaintext = bytes(payload) + b"\x02"
    if len(plaintext) + 16 > record_size:
        raise ValueError("push payload is too large")
    ciphertext = AESGCM(cek).encrypt(nonce, plaintext, b"")
    header = salt + struct.pack("!I", int(record_size)) + bytes([len(as_public)]) + as_public
    return header + ciphertext


class PushSendError(RuntimeError):
    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


def send_web_push(
    endpoint: str,
    p256dh: str,
    auth: str,
    payload: dict,
    *,
    timeout: float = 10.0,
) -> int:
    """Send one encrypted Web Push. Network failures raise PushSendError."""
    if not _valid_push_endpoint(endpoint):
        raise PushSendError("Endpoint is not an allowed push service", 400)
    private_key = _load_vapid_private_key()
    public_b64 = vapid_public_key()
    if not public_b64:
        raise PushSendError("VAPID public key is missing", 500)
    body = encrypt_web_push_payload(
        json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8"),
        p256dh, auth,
    )
    headers = {
        "Authorization": _vapid_authorization(endpoint, private_key, public_b64),
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
        "TTL": "300",
        "Urgency": "normal",
    }
    try:
        response = httpx.post(endpoint, content=body, headers=headers, timeout=timeout, follow_redirects=False)
    except httpx.HTTPError as exc:
        raise PushSendError(f"Push transport failed ({type(exc).__name__})") from exc
    if response.status_code not in (200, 201, 202, 204):
        raise PushSendError(f"Push service returned HTTP {response.status_code}", response.status_code)
    return int(response.status_code)


def _valid_push_endpoint(endpoint: Any) -> bool:
    text = str(endpoint or "").strip()
    if not text or len(text) > 2048:
        return False
    try:
        parsed = urlsplit(text)
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host == "fcm.googleapis.com":
        return bool(parsed.path and parsed.path != "/")
    allowed_suffixes = (
        ".push.apple.com",
        ".notify.windows.com",
        ".push.services.mozilla.com",
    )
    return any(host.endswith(suffix) and host != suffix[1:] for suffix in allowed_suffixes) and bool(parsed.path and parsed.path != "/")


# --- Subscription storage ------------------------------------------------------------------


def _endpoint_hash(endpoint: str) -> str:
    return hashlib.sha256(endpoint.encode("utf-8")).hexdigest()


def owner_from_request(request=None) -> str:
    """Return the operator identity used to scope device removal. Never trusts bare headers."""
    if request is not None:
        email = getattr(getattr(request, "state", None), "cf_access_email", None)
        if email:
            return str(email)[:200]
    if cf_access.has_verified_access():
        claims = cf_access.current_access_context().get("claims") or {}
        identity = claims.get("email") or claims.get("sub") or claims.get("common_name")
        if identity:
            return str(identity)[:200]
    return "api-key-operator"


def serialize_subscription(row: PushSubscription) -> dict:
    return {
        "subscription_id": row.subscription_id,
        "label": row.label,
        "created_at": _iso(row.created_at),
        "last_seen_at": _iso(row.last_seen_at),
        "last_success_at": _iso(row.last_success_at),
        "last_failure_at": _iso(row.last_failure_at),
        "failure_count": int(row.failure_count or 0),
        "active": row.disabled_at is None,
        "disabled_reason": row.disabled_reason,
        "delivery_guaranteed": False,
    }


def list_subscriptions(db: Session, owner: str) -> list[dict]:
    rows = (
        db.query(PushSubscription)
        .filter_by(owner=owner)
        .order_by(PushSubscription.id.desc())
        .all()
    )
    return [serialize_subscription(row) for row in rows]


def _validate_subscription_payload(payload: dict) -> tuple[str, str, str]:
    if not isinstance(payload, dict):
        raise ValueError("A push subscription object is required")
    sub = payload.get("subscription") if isinstance(payload.get("subscription"), dict) else payload
    endpoint = str(sub.get("endpoint") or "").strip()
    keys = sub.get("keys") if isinstance(sub.get("keys"), dict) else {}
    p256dh = str(keys.get("p256dh") or sub.get("p256dh") or "").strip()
    auth = str(keys.get("auth") or sub.get("auth") or "").strip()
    if not _valid_push_endpoint(endpoint):
        raise ValueError("Subscription endpoint must be a supported HTTPS push service")
    try:
        ua_public = _b64url_decode(p256dh)
        auth_secret = _b64url_decode(auth)
        if len(ua_public) != 65 or ua_public[0] != 0x04:
            raise ValueError("bad public key")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
        if len(auth_secret) != 16:
            raise ValueError("bad auth secret")
    except Exception as exc:
        raise ValueError("Subscription encryption keys are invalid") from exc
    return endpoint, p256dh, auth


def register_subscription(
    db: Session,
    payload: dict,
    owner: str,
    *,
    user_agent: Optional[str] = None,
) -> tuple[Optional[dict], Optional[str]]:
    """Register or refresh a device. Returns (serialized, error_code)."""
    try:
        endpoint, p256dh, auth = _validate_subscription_payload(payload)
    except ValueError as exc:
        raise ValueError(str(exc))
    owner = str(owner or "api-key-operator")[:200]
    endpoint_hash = _endpoint_hash(endpoint)
    label = str((payload or {}).get("label") or "Browser device").strip()[:80] or "Browser device"
    label = re.sub(r"[\x00-\x1f\x7f]", "", label)
    existing = db.query(PushSubscription).filter_by(endpoint_hash=endpoint_hash).first()
    if existing is not None and existing.disabled_at is None and existing.owner != owner:
        return None, "device_owned_by_other_operator"
    active_count = (
        db.query(PushSubscription)
        .filter(PushSubscription.owner == owner, PushSubscription.disabled_at.is_(None))
        .count()
    )
    if existing is None and active_count >= 10:
        return None, "too_many_registered_devices"
    now = _utcnow()
    row = existing or PushSubscription(
        subscription_id="push_" + secrets.token_urlsafe(18),
        owner=owner,
        endpoint_hash=endpoint_hash,
        created_at=now,
    )
    row.owner = owner
    row.endpoint_encrypted = ai_config.encrypt_key(endpoint)
    row.p256dh_encrypted = ai_config.encrypt_key(p256dh)
    row.auth_encrypted = ai_config.encrypt_key(auth)
    row.label = label
    row.user_agent = str(user_agent or "")[:300] or None
    row.updated_at = now
    row.last_seen_at = now
    row.disabled_at = None
    row.disabled_reason = None
    row.failure_count = 0
    if existing is None:
        db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return None, "device_registration_conflict"
    db.refresh(row)
    return serialize_subscription(row), None


def remove_subscription(db: Session, subscription_id: str, owner: str) -> Optional[dict]:
    """Revoke a device and erase its encrypted endpoint and keys. Owner-scoped."""
    row = (
        db.query(PushSubscription)
        .filter_by(subscription_id=str(subscription_id or "").strip(), owner=str(owner or "")[:200])
        .filter(PushSubscription.disabled_at.is_(None))
        .first()
    )
    if row is None:
        return None
    row.disabled_at = _utcnow()
    row.disabled_reason = "operator_removed"
    row.endpoint_encrypted = None
    row.p256dh_encrypted = None
    row.auth_encrypted = None
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return serialize_subscription(row)


# --- Settings, silence and quiet hours ------------------------------------------------------


def get_settings_row(db: Session) -> NotificationSettings:
    row = db.query(NotificationSettings).filter_by(id=1).first()
    if row is None:
        row = NotificationSettings(id=1, master_enabled=True, event_preferences={})
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            row = db.query(NotificationSettings).filter_by(id=1).first()
    return row


def event_preferences(row: Optional[NotificationSettings]) -> dict:
    prefs = dict(DEFAULT_EVENT_PREFERENCES)
    stored = (row.event_preferences if row is not None else None) or {}
    if isinstance(stored, dict):
        for key in prefs:
            if key in stored:
                prefs[key] = bool(stored[key])
    return prefs


def silence_status(row: Optional[NotificationSettings], now: Optional[datetime] = None) -> dict:
    now = _aware(now or _utcnow())
    if row is None:
        return {"active": False, "indefinite": False, "ends_at": None, "started_at": None, "reason": None}
    if row.silenced_indefinitely:
        return {
            "active": True, "indefinite": True, "ends_at": None,
            "started_at": _iso(row.silence_started_at), "reason": row.silence_reason,
        }
    ends = _aware(row.silenced_until)
    if ends is not None and ends > now:
        return {
            "active": True, "indefinite": False, "ends_at": ends.isoformat(),
            "started_at": _iso(row.silence_started_at), "reason": row.silence_reason,
        }
    return {"active": False, "indefinite": False, "ends_at": None, "started_at": _iso(row.silence_started_at), "reason": None}


def is_quiet_now(row: Optional[NotificationSettings], now: Optional[datetime] = None) -> bool:
    if row is None or not row.quiet_hours_enabled:
        return False
    start = _valid_time(row.quiet_start) or "22:00"
    end = _valid_time(row.quiet_end) or "07:00"
    if start == end:
        return False
    tz_name = _valid_timezone(row.timezone) or "UTC"
    local = _aware(now or _utcnow()).astimezone(ZoneInfo(tz_name))
    minutes = local.hour * 60 + local.minute
    start_m = int(start[:2]) * 60 + int(start[3:])
    end_m = int(end[:2]) * 60 + int(end[3:])
    if start_m < end_m:
        return start_m <= minutes < end_m
    return minutes >= start_m or minutes < end_m


def evaluate_suppression(
    row: Optional[NotificationSettings], event_type: str, now: Optional[datetime] = None,
) -> tuple[bool, str, Optional[str]]:
    """Return (suppressed, push_status, reason)."""
    now = _aware(now or _utcnow())
    if not _cfg("PUSH_NOTIFICATIONS_ENABLED", True):
        return True, "suppressed", "push_disabled_by_server"
    if row is None or not bool(row.master_enabled):
        return True, "suppressed", "master_off"
    if silence_status(row, now)["active"]:
        return True, "suppressed", "silenced"
    if is_quiet_now(row, now):
        return True, "suppressed", "quiet_hours"
    if not bool(event_preferences(row).get(event_type, True)):
        return True, "suppressed", "event_disabled"
    return False, "pending", None


def serialize_settings(db: Session, now: Optional[datetime] = None) -> dict:
    now = _aware(now or _utcnow())
    row = get_settings_row(db)
    silence = silence_status(row, now)
    quiet = is_quiet_now(row, now)
    return {
        "master_enabled": bool(row.master_enabled),
        "event_preferences": event_preferences(row),
        "events": [
            {
                "key": key, "label": meta["label"], "description": meta["description"],
                "enabled": bool(event_preferences(row).get(key, True)),
            }
            for key, meta in EVENT_TYPES.items() if key in CONFIGURABLE_EVENTS
        ],
        "silence": {**silence, "effective": silence["active"]},
        "silence_active": silence["active"],
        "quiet_hours_enabled": bool(row.quiet_hours_enabled),
        "quiet_hours": {
            "enabled": bool(row.quiet_hours_enabled),
            "start": row.quiet_start or "22:00",
            "end": row.quiet_end or "07:00",
            "timezone": row.timezone or "UTC",
            "active_now": quiet,
        },
        "quiet_active_now": quiet,
        "push_server_configured": push_configured(),
        "server_time": now.isoformat(),
        "delivery_guaranteed": False,
        "privacy_note": PRIVATE_PUSH_NOTE,
        "updated_at": _iso(row.updated_at),
        "updated_by": row.updated_by,
    }


def update_settings(db: Session, payload: dict, actor: str = "operator", now: Optional[datetime] = None) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Settings payload must be an object")
    row = get_settings_row(db)
    if "master_enabled" in payload:
        row.master_enabled = bool(payload["master_enabled"])
    if "event_preferences" in payload:
        prefs = payload.get("event_preferences")
        if not isinstance(prefs, dict):
            raise ValueError("event_preferences must be an object")
        unknown = [key for key in prefs if key not in EVENT_TYPES]
        if unknown:
            raise ValueError(f"Unknown event preference: {unknown[0]}")
        merged = event_preferences(row)
        for key, value in prefs.items():
            merged[key] = bool(value)
        row.event_preferences = merged
    if "quiet_hours_enabled" in payload:
        row.quiet_hours_enabled = bool(payload["quiet_hours_enabled"])
    if "quiet_start" in payload:
        value = _valid_time(payload["quiet_start"])
        if value is None:
            raise ValueError("quiet_start must be HH:MM (24-hour)")
        row.quiet_start = value
    if "quiet_end" in payload:
        value = _valid_time(payload["quiet_end"])
        if value is None:
            raise ValueError("quiet_end must be HH:MM (24-hour)")
        row.quiet_end = value
    if "timezone" in payload:
        value = _valid_timezone(payload["timezone"])
        if value is None:
            raise ValueError("timezone must be a valid IANA time zone, for example UTC or America/New_York")
        row.timezone = value
    row.updated_at = _aware(now or _utcnow())
    row.updated_by = str(actor or "operator")[:120]
    db.commit()
    return serialize_settings(db, now=now)


def set_silence(
    db: Session, payload: dict, actor: str = "operator", now: Optional[datetime] = None,
) -> dict:
    """Set or clear notification silence. Does not affect processing, jobs or alerts."""
    if not isinstance(payload, dict):
        raise ValueError("Silence payload must be an object")
    row = get_settings_row(db)
    now_utc = _aware(now or _utcnow())
    clear = bool(payload.get("clear")) or str(payload.get("action") or "").lower() in ("off", "clear", "unsilence")
    if clear:
        row.silenced_until = None
        row.silenced_indefinitely = False
        row.silence_started_at = None
        row.silence_reason = None
    elif bool(payload.get("indefinite")) or str(payload.get("action") or "").lower() in ("indefinite", "until_reenabled", "until-reenabled"):
        row.silenced_indefinitely = True
        row.silenced_until = None
        row.silence_started_at = now_utc
        row.silence_reason = "until_manually_reenabled"
    elif payload.get("minutes") is not None:
        try:
            minutes = int(payload.get("minutes"))
        except (TypeError, ValueError) as exc:
            raise ValueError("minutes must be a whole number") from exc
        if minutes < 1 or minutes > 43200:
            raise ValueError("minutes must be between 1 and 43200 (30 days)")
        row.silenced_indefinitely = False
        row.silenced_until = now_utc + timedelta(minutes=minutes)
        row.silence_started_at = now_utc
        row.silence_reason = f"quick_{minutes}m" if minutes in (60, 480, 1440) else "custom_duration"
    elif payload.get("until") is not None:
        raw = str(payload.get("until") or "").strip()
        try:
            until = _aware(datetime.fromisoformat(raw.replace("Z", "+00:00")))
        except ValueError as exc:
            raise ValueError("until must be an ISO-8601 date and time with a time zone") from exc
        if until <= now_utc:
            raise ValueError("until must be in the future")
        if until > now_utc + timedelta(days=30):
            raise ValueError("until cannot be more than 30 days away")
        row.silenced_indefinitely = False
        row.silenced_until = until
        row.silence_started_at = now_utc
        row.silence_reason = "custom_until"
    else:
        raise ValueError("Provide minutes, until, indefinite or clear")
    row.updated_at = now_utc
    row.updated_by = str(actor or "operator")[:120]
    db.commit()
    return serialize_settings(db, now=now_utc)


# --- Alert history and delivery -------------------------------------------------------------


def record_event(
    db: Session,
    event_type: str,
    *,
    conversation_id: Optional[int] = None,
    project_id: Optional[str] = None,
    dedupe_key: Optional[str] = None,
    source: Optional[str] = None,
    now: Optional[datetime] = None,
) -> Optional[OperatorAlert]:
    """Always record a private dashboard alert. Push dispatch is decided separately.

    This function intentionally accepts no message text, phone number or code, so those
    values cannot leak into an alert or a lock-screen notification.
    """
    meta = EVENT_TYPES.get(str(event_type or ""))
    if meta is None:
        return None
    key = str(dedupe_key).strip()[:200] if dedupe_key else None
    if key:
        existing = db.query(OperatorAlert).filter_by(dedupe_key=key).first()
        if existing is not None:
            return existing
    now_utc = _aware(now or _utcnow())
    settings_row = get_settings_row(db)
    suppressed, status, reason = evaluate_suppression(settings_row, event_type, now_utc)
    alert = OperatorAlert(
        alert_id="al_" + secrets.token_urlsafe(18),
        event_type=event_type,
        title=meta["title"],
        body=meta["body"],
        url=meta["url"],
        conversation_id=conversation_id,
        project_id=str(project_id or "")[:120],
        dedupe_key=key,
        push_status=status,
        push_reason=reason,
        created_at=now_utc,
        metadata_json={"source": str(source or "system")[:80]},
    )
    try:
        with db.begin_nested():
            db.add(alert)
            db.flush()
    except IntegrityError:
        if key:
            return db.query(OperatorAlert).filter_by(dedupe_key=key).first()
        raise
    return alert


def serialize_alert(row: OperatorAlert) -> dict:
    return {
        "alert_id": row.alert_id,
        "event_type": row.event_type,
        "title": row.title,
        "body": row.body,
        "url": row.url,
        "conversation_id": row.conversation_id,
        "project_id": row.project_id,
        "created_at": _iso(row.created_at),
        "read_at": _iso(row.read_at),
        "read": row.read_at is not None,
        "push_status": row.push_status,
        "push_reason": row.push_reason,
        "push_success_count": int(row.push_success_count or 0),
        "push_failure_count": int(row.push_failure_count or 0),
        "delivery_guaranteed": False,
    }


def list_alerts(
    db: Session, *, limit: int = 50, unread_only: bool = False, event_type: Optional[str] = None,
) -> dict:
    query = db.query(OperatorAlert)
    if unread_only:
        query = query.filter(OperatorAlert.read_at.is_(None))
    if event_type:
        query = query.filter(OperatorAlert.event_type == event_type)
    total = query.count()
    unread = db.query(OperatorAlert).filter(OperatorAlert.read_at.is_(None)).count()
    rows = query.order_by(OperatorAlert.id.desc()).limit(max(1, min(int(limit), 200))).all()
    return {
        "items": [serialize_alert(row) for row in rows],
        "total": total,
        "unread": unread,
        "delivery_guaranteed": False,
    }


def mark_alerts_read(db: Session, alert_ids: Optional[list[str]] = None, *, all_alerts: bool = False, now: Optional[datetime] = None) -> int:
    now_utc = _aware(now or _utcnow())
    query = db.query(OperatorAlert).filter(OperatorAlert.read_at.is_(None))
    if not all_alerts:
        ids = [str(item) for item in (alert_ids or []) if str(item).strip()]
        if not ids:
            return 0
        query = query.filter(OperatorAlert.alert_id.in_(ids[:200]))
    count = query.update({OperatorAlert.read_at: now_utc}, synchronize_session=False)
    db.commit()
    return int(count or 0)


def _disable_subscription(db: Session, row: PushSubscription, reason: str, now: datetime) -> None:
    row.disabled_at = now
    row.disabled_reason = reason
    row.endpoint_encrypted = None
    row.p256dh_encrypted = None
    row.auth_encrypted = None
    row.updated_at = now


def dispatch_pending_alerts(
    db: Optional[Session] = None,
    *,
    now: Optional[datetime] = None,
    sender: Optional[Callable[[str, str, str, dict], Any]] = None,
    limit: int = 25,
) -> dict:
    """Deliver pending alerts as private Web Push. Safe to call repeatedly.

    Suppression is checked at send time as well as alert creation, so an alert created
    while enabled can still be suppressed by silence or quiet hours. Alerts created while
    suppressed stay in dashboard history and are never sent later.
    """
    owns_session = db is None
    session = db or SessionLocal()
    now_utc = _aware(now or _utcnow())
    send = sender or send_web_push
    summary = {"processed": 0, "sent": 0, "suppressed": 0, "no_device": 0, "not_configured": 0, "failed": 0}
    try:
        rows = (
            session.query(OperatorAlert)
            .filter(OperatorAlert.push_status == "pending")
            .order_by(OperatorAlert.id.asc())
            .limit(max(1, int(limit)))
            .all()
        )
        if not rows:
            return summary
        settings_row = get_settings_row(session)
        subscriptions = (
            session.query(PushSubscription)
            .filter(PushSubscription.disabled_at.is_(None))
            .order_by(PushSubscription.id.asc())
            .all()
        )
        for alert in rows:
            summary["processed"] += 1
            suppressed, status, reason = evaluate_suppression(settings_row, alert.event_type, now_utc)
            if suppressed:
                alert.push_status = "suppressed"
                alert.push_reason = reason
                summary["suppressed"] += 1
                continue
            if not subscriptions:
                alert.push_status = "no_device"
                alert.push_reason = "no_registered_device"
                summary["no_device"] += 1
                continue
            if not push_configured():
                alert.push_status = "not_configured"
                alert.push_reason = "push_server_not_configured"
                summary["not_configured"] += 1
                continue
            payload = {
                "title": alert.title,
                "body": alert.body,
                "url": alert.url,
                "tag": alert.alert_id,
                "event_type": alert.event_type,
            }
            successes = 0
            failures = 0
            had_permanent_failure = False
            for sub in list(subscriptions):
                endpoint = ai_config.decrypt_key(sub.endpoint_encrypted)
                p256dh = ai_config.decrypt_key(sub.p256dh_encrypted)
                auth = ai_config.decrypt_key(sub.auth_encrypted)
                if not endpoint or not p256dh or not auth:
                    _disable_subscription(session, sub, "missing_credentials", now_utc)
                    failures += 1
                    continue
                try:
                    send(endpoint, p256dh, auth, payload)
                    sub.last_success_at = now_utc
                    sub.last_seen_at = now_utc
                    sub.failure_count = 0
                    sub.updated_at = now_utc
                    successes += 1
                except Exception as exc:
                    status_code = getattr(exc, "status_code", None)
                    sub.last_failure_at = now_utc
                    sub.failure_count = int(sub.failure_count or 0) + 1
                    sub.updated_at = now_utc
                    failures += 1
                    if status_code in (404, 410) or (status_code is None and "HTTP 404" in str(exc)) or (status_code is None and "HTTP 410" in str(exc)):
                        _disable_subscription(session, sub, "expired_or_unsubscribed", now_utc)
                        had_permanent_failure = True
                    logger.info("[PUSH] alert=%s delivery failed (%s)", alert.id, type(exc).__name__)
            alert.push_attempted_at = now_utc
            alert.push_success_count = successes
            alert.push_failure_count = failures
            if successes > 0:
                alert.push_status = "sent"
                alert.push_reason = "partial_failure" if failures else None
                summary["sent"] += 1
            else:
                alert.push_status = "failed"
                if failures and any(sub.disabled_at is not None for sub in subscriptions):
                    alert.push_reason = "expired_or_unsubscribed" if had_permanent_failure else "subscription_missing_credentials"
                else:
                    alert.push_reason = "push_service_unavailable"
                summary["failed"] += 1
            session.commit()
        session.commit()
        return summary
    finally:
        if owns_session:
            session.close()


async def notification_worker_loop() -> None:
    """Background worker: flush pending private pushes. Disabled in testing."""
    import asyncio

    if str(_cfg("ENV", "")).lower() in ("testing", "test"):
        return
    if not bool(_cfg("PUSH_WORKER_ENABLED", True)):
        return
    poll = max(2.0, float(_cfg("PUSH_POLL_SECONDS", 10) or 10))
    while True:
        try:
            dispatch_pending_alerts(limit=max(1, int(_cfg("PUSH_BATCH_SIZE", 25) or 25)))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[PUSH] Worker iteration failed: %s", type(exc).__name__)
        await asyncio.sleep(poll)


def _print_vapid_keys() -> None:
    private_pem, public_b64 = generate_vapid_keys()
    print("PUSH_VAPID_PUBLIC_KEY=" + public_b64)
    print("PUSH_VAPID_PRIVATE_KEY='" + private_pem.strip() + "'")


def create_test_alert(db: Session, actor: str = "operator") -> OperatorAlert:
    """Create a private test alert and dispatch it immediately when allowed."""
    alert = record_event(db, "test_notification", source=f"operator:{str(actor or 'operator')[:60]}")
    db.commit()
    if alert is not None:
        dispatch_pending_alerts(db)
        db.refresh(alert)
    return alert


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "keys":
        _print_vapid_keys()
    else:
        print("Usage: python -m src.notifications.push keys")
