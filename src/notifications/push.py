"""Private Web Push notifications, owner-scoped alerts, silence and delivery.

Design:
- Alerts are always written to the authenticated dashboard alert history for the
  verified owner. Silencing or turning push off never stops message processing,
  scheduled jobs or alert creation.
- Settings, silence, quiet hours, event preferences, alerts, read state, subscriptions
  and push dispatch are scoped to the server-derived owner. Client-supplied owner
  fields are never read.
- API-key-only access maps to one shared owner (``api-key-operator``). It is not
  per-user isolation and is documented that way.
- Subscription endpoint and keys are encrypted at rest with a dedicated key derived
  from SETTINGS_SECRET_KEY. Production refuses to fall back to a hardcoded value and
  never deletes subscriptions it cannot decrypt.
- Push payloads are generic and contain no message text, phone number, verification
  code or case detail.
- Web Push is best effort. A 2xx from a push service is acceptance by that service,
  not proof that the device displayed the notification.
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
from concurrent.futures import ThreadPoolExecutor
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
from ..core import cf_access, db_lease
from ..core.database import SessionLocal
from ..core.models import NotificationSettings, OperatorAlert, PushSubscription

logger = logging.getLogger("scambot.notifications")

DEFAULT_OWNER = "api-key-operator"
DEV_FALLBACK_SECRET = "packieai-local-push-dev-only"
PUSH_KEY_CONTEXT = "packieai-push-subscriptions:"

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

DELIVERY_ACK_NOTE = (
    "A 2xx response from a push service means the service accepted the request. It does "
    "not confirm that the device displayed the notification."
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


def normalize_owner(owner: Any) -> str:
    value = " ".join(str(owner or "").split())[:200]
    return value or DEFAULT_OWNER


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


def _derived_vapid_public(private_key) -> str:
    public = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return _b64url_encode(public)


def _valid_vapid_subject(subject: Any) -> bool:
    text = str(subject or "").strip()
    if not text or len(text) > 300:
        return False
    if text.lower().startswith("mailto:"):
        address = text[7:].strip()
        if "@" not in address:
            return False
        domain = address.rsplit("@", 1)[1].lower().rstrip(".")
        return bool(domain) and "." in domain and not domain.endswith(".local") and domain != "localhost"
    if text.lower().startswith("https://"):
        try:
            parsed = urlsplit(text)
        except ValueError:
            return False
        return bool(parsed.hostname and parsed.scheme == "https")
    return False


def validate_vapid_configuration() -> dict:
    """Validate VAPID key pair and contact subject. Returns codes only, never key material."""
    result = {
        "enabled": bool(_cfg("PUSH_NOTIFICATIONS_ENABLED", True)),
        "private_key_loaded": False,
        "pair_match": False,
        "public_key_configured": bool(str(_cfg("PUSH_VAPID_PUBLIC_KEY", "") or "").strip()),
        "subject_valid": False,
        "errors": [],
        "warnings": [],
    }
    if not result["enabled"]:
        result["warnings"].append("push_disabled")
        return result
    private_warning = None
    try:
        private_key = _load_vapid_private_key()
        result["private_key_loaded"] = True
    except Exception:
        private_key = None
        result["errors"].append("vapid_private_key_missing_or_invalid")
        private_warning = "vapid_private_key_missing_or_invalid"
    configured_public = str(_cfg("PUSH_VAPID_PUBLIC_KEY", "") or "").strip()
    if private_key is not None:
        derived = _derived_vapid_public(private_key)
        if configured_public:
            try:
                decoded = _b64url_decode(configured_public)
                if len(decoded) != 65 or decoded[0] != 0x04:
                    result["errors"].append("vapid_public_key_invalid")
                elif not hmac.compare_digest(configured_public.rstrip("="), derived.rstrip("=")):
                    result["errors"].append("vapid_pair_mismatch")
                else:
                    result["pair_match"] = True
            except Exception:
                result["errors"].append("vapid_public_key_invalid")
        else:
            # The public key can be derived from the private key; this is still a valid pair.
            result["pair_match"] = True
            result["warnings"].append("vapid_public_key_derived_from_private")
    subject = str(_cfg("PUSH_VAPID_SUBJECT", "") or "").strip()
    result["subject_valid"] = _valid_vapid_subject(subject)
    if not result["subject_valid"]:
        result["errors"].append("vapid_subject_invalid")
    if private_warning and not result["errors"]:
        result["errors"].append(private_warning)
    return result


def vapid_public_key() -> str:
    """Return the public key that matches the private key. Never returns private material."""
    try:
        private_key = _load_vapid_private_key()
    except Exception:
        return ""
    return _derived_vapid_public(private_key)


def push_configured() -> bool:
    if not _cfg("PUSH_NOTIFICATIONS_ENABLED", True):
        return False
    if not push_secret_status()["configured"]:
        return False
    validation = validate_vapid_configuration()
    return bool(
        validation["private_key_loaded"]
        and validation["pair_match"]
        and validation["subject_valid"]
        and not validation["errors"]
    )


def _vapid_authorization(endpoint: str, private_key, public_b64: str) -> str:
    parsed = urlsplit(endpoint)
    audience = f"{parsed.scheme}://{parsed.netloc}"
    now = int(time.time())
    subject = str(_cfg("PUSH_VAPID_SUBJECT", "") or "").strip()
    if not subject:
        subject = "mailto:admin@packieai.local"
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
    timeout: Optional[float] = None,
) -> int:
    """Send one encrypted Web Push. Network failures raise PushSendError."""
    if not _valid_push_endpoint(endpoint):
        raise PushSendError("Endpoint is not an allowed push service", 400)
    private_key = _load_vapid_private_key()
    public_b64 = _derived_vapid_public(private_key)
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
    effective_timeout = float(
        timeout if timeout is not None else (_cfg("PUSH_SEND_TIMEOUT_SECONDS", 10) or 10)
    )
    effective_timeout = max(1.0, min(30.0, effective_timeout))
    connect_timeout = min(effective_timeout, max(1.0, float(_cfg("PUSH_CONNECT_TIMEOUT_SECONDS", 5) or 5)))
    try:
        response = httpx.post(
            endpoint, content=body, headers=headers,
            timeout=httpx.Timeout(effective_timeout, connect=connect_timeout),
            follow_redirects=False,
        )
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


# --- Subscription secret encryption ---------------------------------------------------------


class PushKeyError(RuntimeError):
    """Raised when push subscription encryption is unavailable or decrypt fails."""


def push_secret_status() -> dict:
    """Describe the key source without exposing the key value."""
    env = str(_cfg("ENV", "") or "").lower()
    production = env == "production"
    min_len = max(8, int(_cfg("PUSH_SECRET_MIN_LENGTH", 32) or 32))
    configured = str(_cfg("SETTINGS_SECRET_KEY", "") or "").strip()
    if configured:
        if len(configured) < min_len:
            if production:
                return {
                    "configured": False, "source": "settings_secret_key_too_short",
                    "insecure_fallback": False, "required_min_length": min_len,
                }
            return {
                "configured": True, "source": "settings_secret_key_short_dev",
                "insecure_fallback": True, "required_min_length": min_len,
            }
        return {
            "configured": True, "source": "settings_secret_key",
            "insecure_fallback": False, "required_min_length": min_len,
        }
    if production:
        return {
            "configured": False, "source": "missing_settings_secret_key",
            "insecure_fallback": False, "required_min_length": min_len,
        }
    if str(_cfg("API_KEY", "") or "").strip():
        return {
            "configured": True, "source": "api_key_dev_fallback",
            "insecure_fallback": True, "required_min_length": min_len,
        }
    return {
        "configured": True, "source": "development_fallback",
        "insecure_fallback": True, "required_min_length": min_len,
    }


def _push_secret_material() -> Optional[str]:
    status = push_secret_status()
    if not status["configured"]:
        return None
    configured = str(_cfg("SETTINGS_SECRET_KEY", "") or "").strip()
    if configured:
        return configured
    if str(_cfg("API_KEY", "") or "").strip():
        return str(_cfg("API_KEY", "")).strip()
    return DEV_FALLBACK_SECRET


def _push_fernet():
    from cryptography.fernet import Fernet

    material = _push_secret_material()
    if not material:
        raise PushKeyError("push encryption key is not configured")
    digest = hashlib.sha256((PUSH_KEY_CONTEXT + material).encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_subscription_secret(value: Optional[str]) -> Optional[str]:
    if value is None or value == "":
        return None
    try:
        return _push_fernet().encrypt(str(value).encode("utf-8")).decode("utf-8")
    except PushKeyError as exc:
        raise ValueError("Push subscription encryption is not configured on the server.") from exc


def decrypt_subscription_secret(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return _push_fernet().decrypt(str(value).encode("utf-8")).decode("utf-8")
    except PushKeyError as exc:
        raise PushKeyError("push_encryption_key_unavailable") from exc
    except Exception as exc:
        raise PushKeyError("subscription_decryption_failed") from exc


def validate_startup_configuration(require_database: bool = False) -> list[str]:
    """Return safe error codes for startup. Never includes secret values."""
    errors: list[str] = []
    enabled = bool(_cfg("PUSH_NOTIFICATIONS_ENABLED", True))
    production = str(_cfg("ENV", "") or "").lower() == "production"
    secret = push_secret_status()
    has_stored = False
    stored_unreadable = 0
    db = None
    if require_database:
        try:
            db = SessionLocal()
            rows = (
                db.query(PushSubscription)
                .filter(PushSubscription.endpoint_encrypted.isnot(None))
                .all()
            )
            has_stored = bool(rows)
            if secret["configured"]:
                for row in rows:
                    try:
                        if not decrypt_subscription_secret(row.endpoint_encrypted):
                            stored_unreadable += 1
                    except PushKeyError:
                        stored_unreadable += 1
        except Exception:
            db = None
        finally:
            if db is not None:
                db.close()
    vapid = validate_vapid_configuration()
    push_keys_present = bool(
        str(_cfg("PUSH_VAPID_PRIVATE_KEY", "") or "").strip()
        or str(_cfg("PUSH_VAPID_PUBLIC_KEY", "") or "").strip()
    )
    # A deployment with no VAPID keys and no stored subscriptions has push off. Do not
    # block an otherwise valid production startup for an unused optional feature.
    if enabled and (push_keys_present or has_stored):
        if not secret["configured"]:
            errors.append(secret["source"])
        elif production and secret.get("insecure_fallback"):
            errors.append("dedicated_settings_secret_key_required")
        if production:
            for code in vapid["errors"]:
                if code not in errors:
                    errors.append(code)
            if vapid["private_key_loaded"] and not vapid["pair_match"] and "vapid_pair_mismatch" not in errors:
                errors.append("vapid_pair_mismatch")
        elif vapid["private_key_loaded"] and not vapid["pair_match"]:
            errors.append("vapid_pair_mismatch")
    if has_stored:
        if not secret["configured"]:
            errors.append("existing_subscriptions_need_secret_key")
        elif stored_unreadable:
            errors.append("existing_subscription_key_mismatch")
    return errors


# --- Subscription storage ------------------------------------------------------------------


def _endpoint_hash(endpoint: str) -> str:
    return hashlib.sha256(endpoint.encode("utf-8")).hexdigest()


def owner_from_request(request=None) -> str:
    """Return the server-derived operator identity. Never trusts client-supplied owner fields."""
    if request is not None:
        email = getattr(getattr(request, "state", None), "cf_access_email", None)
        if email:
            return normalize_owner(email)
    if cf_access.has_verified_access():
        claims = cf_access.current_access_context().get("claims") or {}
        identity = claims.get("email") or claims.get("sub") or claims.get("common_name")
        if identity:
            return normalize_owner(identity)
    return DEFAULT_OWNER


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
        .filter_by(owner=normalize_owner(owner))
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
    """Register or refresh a device. Returns (serialized, error_code). Owner is server-derived."""
    try:
        endpoint, p256dh, auth = _validate_subscription_payload(payload)
    except ValueError as exc:
        raise ValueError(str(exc))
    owner = normalize_owner(owner)
    secret_status = push_secret_status()
    if not secret_status["configured"]:
        return None, "encryption_key_unavailable"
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
    try:
        row.endpoint_encrypted = encrypt_subscription_secret(endpoint)
        row.p256dh_encrypted = encrypt_subscription_secret(p256dh)
        row.auth_encrypted = encrypt_subscription_secret(auth)
    except ValueError:
        return None, "encryption_key_unavailable"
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
        .filter_by(subscription_id=str(subscription_id or "").strip(), owner=normalize_owner(owner))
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


# --- Per-owner settings, silence and quiet hours --------------------------------------------


def get_settings_row(db: Session, owner: str = DEFAULT_OWNER) -> NotificationSettings:
    owner = normalize_owner(owner)
    row = db.query(NotificationSettings).filter_by(owner=owner).first()
    if row is None:
        row = NotificationSettings(owner=owner, master_enabled=True, event_preferences={})
        try:
            with db.begin_nested():
                db.add(row)
                db.flush()
        except IntegrityError:
            row = db.query(NotificationSettings).filter_by(owner=owner).first()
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


def serialize_settings(db: Session, now: Optional[datetime] = None, *, owner: str = DEFAULT_OWNER) -> dict:
    now = _aware(now or _utcnow())
    owner = normalize_owner(owner)
    row = get_settings_row(db, owner)
    silence = silence_status(row, now)
    quiet = is_quiet_now(row, now)
    vapid = validate_vapid_configuration()
    return {
        "owner_scope": "verified_owner" if owner != DEFAULT_OWNER else "shared_api_key_owner",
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
        "push_encryption_key": push_secret_status(),
        "vapid_validation": {
            "ok": push_configured(),
            "pair_match": vapid["pair_match"],
            "subject_valid": vapid["subject_valid"],
            "errors": vapid["errors"],
        },
        "server_time": now.isoformat(),
        "delivery_guaranteed": False,
        "privacy_note": PRIVATE_PUSH_NOTE,
        "updated_at": _iso(row.updated_at),
        "updated_by": row.updated_by,
    }


def update_settings(
    db: Session, payload: dict, actor: str = "operator", now: Optional[datetime] = None,
    *, owner: str = DEFAULT_OWNER,
) -> dict:
    if not isinstance(payload, dict):
        raise ValueError("Settings payload must be an object")
    owner = normalize_owner(owner)
    row = get_settings_row(db, owner)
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
    return serialize_settings(db, now=now, owner=owner)


def set_silence(
    db: Session, payload: dict, actor: str = "operator", now: Optional[datetime] = None,
    *, owner: str = DEFAULT_OWNER,
) -> dict:
    """Set or clear silence for one owner. Applies to that owner's devices only."""
    if not isinstance(payload, dict):
        raise ValueError("Silence payload must be an object")
    owner = normalize_owner(owner)
    row = get_settings_row(db, owner)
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
    return serialize_settings(db, now=now_utc, owner=owner)


# --- Owner-scoped alert history and delivery -----------------------------------------------


def _scoped_dedupe_key(owner: str, key: Optional[str]) -> Optional[str]:
    raw = str(key or "").strip()
    if not raw:
        return None
    prefix = hashlib.sha256(normalize_owner(owner).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}:{raw}"[:200]


def target_owners(db: Session, owner: Optional[str] = None) -> list[str]:
    """Owners that receive a system event. Explicit owner wins; otherwise known owners."""
    if owner is not None:
        return [normalize_owner(owner)]
    owners = set()
    try:
        owners |= {normalize_owner(r[0]) for r in db.query(NotificationSettings.owner).all() if r[0]}
        owners |= {
            normalize_owner(r[0])
            for r in db.query(PushSubscription.owner)
            .filter(PushSubscription.disabled_at.is_(None)).all()
            if r[0]
        }
    except Exception:
        pass
    return sorted(owners) if owners else [DEFAULT_OWNER]


def record_event(
    db: Session,
    event_type: str,
    *,
    conversation_id: Optional[int] = None,
    project_id: Optional[str] = None,
    dedupe_key: Optional[str] = None,
    source: Optional[str] = None,
    owner: Optional[str] = None,
    metadata: Optional[dict] = None,
    now: Optional[datetime] = None,
) -> Optional[OperatorAlert]:
    """Record a private alert for each target owner. No message content is accepted.

    System events fan out one owner-scoped alert row per known owner (settings row or
    active device owner). ``owner`` can be supplied only by server code, never by a client
    request body. Returns the first alert for backward compatibility.
    """
    meta = EVENT_TYPES.get(str(event_type or ""))
    if meta is None:
        return None
    now_utc = _aware(now or _utcnow())
    first: Optional[OperatorAlert] = None
    for target in target_owners(db, owner):
        key = _scoped_dedupe_key(target, dedupe_key)
        if key:
            existing = db.query(OperatorAlert).filter_by(dedupe_key=key).first()
            if existing is not None:
                if first is None:
                    first = existing
                continue
        settings_row = get_settings_row(db, target)
        suppressed, status, reason = evaluate_suppression(settings_row, event_type, now_utc)
        alert = OperatorAlert(
            alert_id="al_" + secrets.token_urlsafe(18),
            owner=target,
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
            metadata_json={
                "source": str(source or "system")[:80],
                **{str(k)[:60]: v for k, v in (metadata or {}).items() if isinstance(k, str)},
            },
        )
        try:
            with db.begin_nested():
                db.add(alert)
                db.flush()
        except IntegrityError:
            if key:
                alert = db.query(OperatorAlert).filter_by(dedupe_key=key).first()
            else:
                raise
        if first is None:
            first = alert
    return first


def serialize_alert(row: OperatorAlert) -> dict:
    return {
        "alert_id": row.alert_id,
        "event_type": row.event_type,
        "title": row.title,
        "body": row.body,
        "url": row.url,
        "conversation_id": row.conversation_id,
        "project_id": row.project_id,
        "metadata": dict(row.metadata_json or {}),
        "created_at": _iso(row.created_at),
        "read_at": _iso(row.read_at),
        "read": row.read_at is not None,
        "push_status": row.push_status,
        "push_reason": row.push_reason,
        "push_attempted_at": _iso(row.push_attempted_at),
        "push_success_count": int(row.push_success_count or 0),
        "push_failure_count": int(row.push_failure_count or 0),
        "push_service_accepted": row.push_status == "sent",
        "delivery_confirmed": False,
        "delivery_guaranteed": False,
        "delivery_note": DELIVERY_ACK_NOTE,
    }


def list_alerts(
    db: Session, *, limit: int = 50, unread_only: bool = False, event_type: Optional[str] = None,
    owner: str = DEFAULT_OWNER,
) -> dict:
    owner = normalize_owner(owner)
    query = db.query(OperatorAlert).filter(OperatorAlert.owner == owner)
    if unread_only:
        query = query.filter(OperatorAlert.read_at.is_(None))
    if event_type:
        query = query.filter(OperatorAlert.event_type == event_type)
    total = query.count()
    unread = (
        db.query(OperatorAlert)
        .filter(OperatorAlert.owner == owner, OperatorAlert.read_at.is_(None))
        .count()
    )
    rows = query.order_by(OperatorAlert.id.desc()).limit(max(1, min(int(limit), 200))).all()
    return {
        "items": [serialize_alert(row) for row in rows],
        "total": total,
        "unread": unread,
        "owner_scope": "verified_owner" if owner != DEFAULT_OWNER else "shared_api_key_owner",
        "delivery_guaranteed": False,
    }


def mark_alerts_read(
    db: Session, alert_ids: Optional[list[str]] = None, *, all_alerts: bool = False,
    now: Optional[datetime] = None, owner: str = DEFAULT_OWNER,
) -> int:
    owner = normalize_owner(owner)
    now_utc = _aware(now or _utcnow())
    query = db.query(OperatorAlert).filter(
        OperatorAlert.owner == owner, OperatorAlert.read_at.is_(None)
    )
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


def _send_one(
    send: Callable[..., Any],
    endpoint: str,
    p256dh: str,
    auth: str,
    payload: dict,
) -> bool:
    send(endpoint, p256dh, auth, payload)
    return True


def _claim_alert(session: Session, alert_id: int, token: str, now_utc: datetime) -> bool:
    claim_until = _naive_utc(now_utc + timedelta(seconds=max(5, int(_cfg("PUSH_CLAIM_SECONDS", 120) or 120))))
    now_naive = _naive_utc(now_utc)
    updated = (
        session.query(OperatorAlert)
        .filter(OperatorAlert.id == alert_id, OperatorAlert.push_status == "pending")
        .update(
            {
                OperatorAlert.push_status: "dispatching",
                OperatorAlert.push_claim_token: token,
                OperatorAlert.push_claim_until: claim_until,
                OperatorAlert.push_attempted_at: now_naive,
            },
            synchronize_session=False,
        )
    )
    session.commit()
    return bool(updated)


def dispatch_pending_alerts(
    db: Optional[Session] = None,
    *,
    now: Optional[datetime] = None,
    sender: Optional[Callable[[str, str, str, dict], Any]] = None,
    limit: int = 25,
) -> dict:
    """Deliver pending owner-scoped alerts. Safe to call repeatedly and from workers.

    Each alert is claimed atomically in the database before any push send, so two
    workers cannot both send the same alert. A claim left by a crashed worker is marked
    failed (unknown) rather than re-sent, because Web Push has no idempotency key.
    """
    owns_session = db is None
    session = db or SessionLocal()
    now_utc = _aware(now or _utcnow())
    now_naive = _naive_utc(now_utc)
    send = sender or send_web_push
    summary = {
        "processed": 0, "sent": 0, "suppressed": 0, "no_device": 0,
        "not_configured": 0, "failed": 0, "key_unavailable": 0,
        "interrupted_claims": 0, "subscription_key_errors": 0,
    }
    concurrency = max(1, min(8, int(_cfg("PUSH_MAX_CONCURRENCY", 4) or 4)))
    try:
        # Expired dispatch claims are uncertain; never auto-resend (prevents duplicates).
        expired = (
            session.query(OperatorAlert)
            .filter(
                OperatorAlert.push_status == "dispatching",
                OperatorAlert.push_claim_until.isnot(None),
                OperatorAlert.push_claim_until < now_naive,
            )
            .all()
        )
        for alert in expired:
            alert.push_status = "failed"
            alert.push_reason = "dispatch_interrupted_unknown"
            alert.push_claim_token = None
            alert.push_claim_until = None
            summary["interrupted_claims"] += 1
        if expired:
            session.commit()

        processed = 0
        while processed < max(1, int(limit)):
            candidate = (
                session.query(OperatorAlert.id)
                .filter(OperatorAlert.push_status == "pending")
                .order_by(OperatorAlert.id.asc())
                .first()
            )
            if candidate is None:
                break
            alert_id = candidate[0]
            token = secrets.token_urlsafe(12)
            if not _claim_alert(session, alert_id, token, now_utc):
                continue
            alert = session.query(OperatorAlert).filter_by(id=alert_id).first()
            if alert is None:
                continue
            processed += 1
            summary["processed"] += 1
            owner = normalize_owner(alert.owner)
            settings_row = get_settings_row(session, owner)
            suppressed, status, reason = evaluate_suppression(settings_row, alert.event_type, now_utc)
            if suppressed:
                alert.push_status = "suppressed"
                alert.push_reason = reason
                alert.push_claim_token = None
                alert.push_claim_until = None
                summary["suppressed"] += 1
                session.commit()
                continue
            subscriptions = (
                session.query(PushSubscription)
                .filter(PushSubscription.owner == owner, PushSubscription.disabled_at.is_(None))
                .order_by(PushSubscription.id.asc())
                .all()
            )
            if not subscriptions:
                alert.push_status = "no_device"
                alert.push_reason = "no_registered_device"
                alert.push_claim_token = None
                alert.push_claim_until = None
                summary["no_device"] += 1
                session.commit()
                continue
            if not push_configured():
                alert.push_status = "not_configured"
                alert.push_reason = "push_server_not_configured"
                alert.push_claim_token = None
                alert.push_claim_until = None
                summary["not_configured"] += 1
                session.commit()
                continue
            if not push_secret_status()["configured"]:
                alert.push_status = "failed"
                alert.push_reason = "encryption_key_unavailable"
                alert.push_claim_token = None
                alert.push_claim_until = None
                summary["key_unavailable"] += 1
                summary["failed"] += 1
                session.commit()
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
            key_errors = 0
            had_permanent_failure = False
            # Decrypt and send devices in bounded worker threads. Each send has a bounded
            # timeout. One bad device never blocks or disables other devices.
            send_jobs = []
            for sub in list(subscriptions):
                if not sub.endpoint_encrypted or not sub.p256dh_encrypted or not sub.auth_encrypted:
                    _disable_subscription(session, sub, "missing_credentials", now_utc)
                    failures += 1
                    continue
                try:
                    endpoint = decrypt_subscription_secret(sub.endpoint_encrypted)
                    p256dh = decrypt_subscription_secret(sub.p256dh_encrypted)
                    auth = decrypt_subscription_secret(sub.auth_encrypted)
                except PushKeyError:
                    # Never silently replace or discard a subscription on a key problem.
                    failures += 1
                    key_errors += 1
                    summary["subscription_key_errors"] += 1
                    continue
                if not endpoint or not p256dh or not auth:
                    _disable_subscription(session, sub, "missing_credentials", now_utc)
                    failures += 1
                    continue
                send_jobs.append((sub, endpoint, p256dh, auth))
            if send_jobs:
                with ThreadPoolExecutor(max_workers=min(concurrency, len(send_jobs))) as pool:
                    futures = [
                        (sub, pool.submit(_send_one, send, endpoint, p256dh, auth, payload))
                        for sub, endpoint, p256dh, auth in send_jobs
                    ]
                    for sub, future in futures:
                        try:
                            future.result()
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
                            if status_code in (404, 410):
                                _disable_subscription(session, sub, "expired_or_unsubscribed", now_utc)
                                had_permanent_failure = True
                            logger.info("[PUSH] alert=%s delivery failed (%s)", alert.id, type(exc).__name__)
            alert.push_attempted_at = now_naive
            alert.push_claim_token = None
            alert.push_claim_until = None
            alert.push_success_count = successes
            alert.push_failure_count = failures
            if successes > 0:
                alert.push_status = "sent"
                alert.push_reason = "partial_failure" if failures else None
                summary["sent"] += 1
            else:
                alert.push_status = "failed"
                if key_errors and failures == key_errors:
                    alert.push_reason = "subscription_key_error"
                elif failures and any(sub.disabled_at is not None for sub in subscriptions):
                    alert.push_reason = "expired_or_unsubscribed" if had_permanent_failure else "subscription_missing_credentials"
                else:
                    alert.push_reason = "push_service_unavailable"
                summary["failed"] += 1
            session.commit()
        return summary
    finally:
        if owns_session:
            session.close()


async def dispatch_pending_alerts_async(**kwargs) -> dict:
    """Run blocking push delivery in a worker thread, off the application event loop."""
    import asyncio
    from functools import partial

    return await asyncio.to_thread(partial(dispatch_pending_alerts, **kwargs))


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
            if not db_lease.is_worker_leader():
                await asyncio.sleep(poll)
                continue
            await dispatch_pending_alerts_async(limit=max(1, int(_cfg("PUSH_BATCH_SIZE", 25) or 25)))
            # Retention cleanup runs on the single worker leader: erase expired code ciphertext.
            try:
                from ..core.database import SessionLocal
                from ..messaging import verification
                cleanup_db = SessionLocal()
                try:
                    verification.purge_expired_codes(cleanup_db)
                finally:
                    cleanup_db.close()
            except Exception as exc:
                logger.warning("[VERIFICATION] Retention cleanup failed: %s", type(exc).__name__)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[PUSH] Worker iteration failed: %s", type(exc).__name__)
        await asyncio.sleep(poll)


def _print_vapid_keys() -> None:
    private_pem, public_b64 = generate_vapid_keys()
    print("PUSH_VAPID_PUBLIC_KEY=" + public_b64)
    print("PUSH_VAPID_PRIVATE_KEY='" + private_pem.strip() + "'")


def create_test_alert(db: Session, actor: str = "operator", *, owner: str = DEFAULT_OWNER) -> Optional[OperatorAlert]:
    """Create a private test alert for the requesting owner and dispatch it immediately."""
    alert = record_event(
        db, "test_notification", source=f"operator:{str(actor or 'operator')[:60]}",
        owner=normalize_owner(owner),
    )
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
