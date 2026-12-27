"""Twilio request and Media Streams WebSocket authentication helpers.

HTTP callbacks use Twilio's RequestValidator with the public URL Twilio signed,
including query parameters. Media Streams WebSocket handshakes are signed against
the exact wss:// URL used in TwiML (with the documented optional trailing slash).
"""

import json
import logging
from typing import Mapping, Optional
from urllib.parse import urlsplit

from twilio.request_validator import RequestValidator

from ..config import settings

logger = logging.getLogger("scambot.telephony_security")


def _first_header(headers: Mapping[str, str], name: str) -> str:
    value = ""
    try:
        value = headers.get(name, "") or ""
    except Exception:
        for key, candidate in dict(headers).items():
            if str(key).lower() == name.lower():
                value = candidate or ""
                break
    return str(value).split(",")[0].strip()


def clean_public_host() -> str:
    """Return a hostname/netloc from PUBLIC_HOST, accepting a full URL defensively."""
    raw = (getattr(settings, "PUBLIC_HOST", "") or "").strip().rstrip("/")
    if not raw:
        return ""
    if "://" in raw:
        raw = urlsplit(raw).netloc
    else:
        raw = raw.split("/", 1)[0]
    raw = raw.strip()
    # Default HTTPS/WSS ports are not part of Twilio's public URL signature.
    if raw.endswith(":443"):
        raw = raw[:-4]
    return raw


def _cloudflare_scheme(headers: Mapping[str, str], default: str) -> str:
    forwarded = _first_header(headers, "x-forwarded-proto").lower()
    if forwarded in ("http", "https"):
        return forwarded
    visitor = _first_header(headers, "cf-visitor")
    if visitor:
        try:
            parsed = json.loads(visitor)
            scheme = str(parsed.get("scheme") or "").lower() if isinstance(parsed, dict) else ""
            if scheme in ("http", "https"):
                return scheme
        except (ValueError, TypeError):
            pass
    return default


def _public_host_from_request(headers: Mapping[str, str], fallback_netloc: str) -> str:
    configured = clean_public_host()
    if configured:
        return configured
    forwarded_host = _first_header(headers, "x-forwarded-host")
    if forwarded_host:
        return forwarded_host.rstrip("/")
    host = _first_header(headers, "host")
    if host:
        return host.rstrip("/")
    return (fallback_netloc or "").rstrip("/")


def public_http_url(request) -> str:
    """Reconstruct the public URL Twilio signed for an HTTP telephony callback."""
    path = request.url.path
    query = getattr(request.url, "query", "") or ""
    configured = clean_public_host()
    if configured:
        url = f"https://{configured}{path}"
    else:
        headers = request.headers
        scheme = _cloudflare_scheme(headers, request.url.scheme or "http")
        host = _public_host_from_request(headers, request.url.netloc)
        url = f"{scheme}://{host}{path}"
    if query:
        url += f"?{query}"
    return url


def public_wss_url(websocket, path: Optional[str] = None) -> str:
    """Reconstruct the exact wss:// stream URL used in TwiML for this handshake."""
    configured = clean_public_host()
    if configured:
        host = configured
    else:
        headers = websocket.headers
        host = _public_host_from_request(headers, websocket.url.netloc)
    stream_path = path if path is not None else websocket.url.path
    return f"wss://{host}{stream_path}"


def _signature_header(headers: Mapping[str, str]) -> str:
    return _first_header(headers, "x-twilio-signature")


def twilio_validation_configured() -> bool:
    return bool((getattr(settings, "TWILIO_AUTH_TOKEN", "") or "").strip())


def validate_twilio_http_request(request, form_data: dict) -> bool:
    """Verify an HTTP Twilio webhook signature. Production fails closed without a token."""
    token = (getattr(settings, "TWILIO_AUTH_TOKEN", "") or "").strip()
    if not token:
        # Development/testing may run without Twilio credentials; production never does.
        return getattr(settings, "ENV", "") != "production"
    signature = _signature_header(request.headers)
    if not signature:
        return False
    form = {k: v for k, v in (form_data or {}).items() if isinstance(v, str)}
    try:
        return bool(RequestValidator(token).validate(public_http_url(request), form, signature))
    except Exception as exc:
        logger.info("Twilio HTTP signature validation error: %s", type(exc).__name__)
        return False


def validate_twilio_websocket_handshake(websocket) -> bool:
    """Validate X-Twilio-Signature on a Media Streams WebSocket handshake.

    Official Twilio documents the X-Twilio-Signature header and the optional trailing
    slash variant for Voice WSS handshakes. <Stream> URLs do not support query strings.
    Missing credentials always fail closed for WebSocket streams.
    """
    token = (getattr(settings, "TWILIO_AUTH_TOKEN", "") or "").strip()
    if not token:
        return False
    signature = _signature_header(websocket.headers)
    if not signature:
        return False
    if getattr(websocket.url, "query", ""):
        # Twilio <Stream url> does not support query strings; do not accept a URL that
        # could be signed with ambiguous query handling.
        return False
    base = public_wss_url(websocket)
    candidates = [base]
    trailing = base.rstrip("/") + "/"
    if trailing != base:
        candidates.append(trailing)
    validator = RequestValidator(token)
    for candidate in candidates:
        try:
            if validator.validate(candidate, {}, signature):
                return True
        except Exception:
            continue
    return False
