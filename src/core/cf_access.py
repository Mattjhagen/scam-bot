"""Cloudflare Access (email one-time code) verification for the dashboard and API.

Enable by setting CF_ACCESS_TEAM_DOMAIN (for example myteam.cloudflareaccess.com)
and CF_ACCESS_AUD (the Application Audience tag of the Access application).
Cloudflare adds the signed Cf-Access-Jwt-Assertion header (or CF_Authorization
cookie) after the user signs in with the email code. We verify that JWT against
the team's public keys.

Webhooks and tracked links stay public because external providers call them and
they do not have a Cloudflare Access session.
"""

import contextvars
import hmac
import logging
import secrets
from functools import lru_cache
from typing import Optional
from urllib.parse import urlsplit

import jwt
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse

from ..config import settings

logger = logging.getLogger("scambot.cf_access")

# Only exact public telephony webhook paths bypass Cloudflare Access. Do not add a broad
# "/telephony/" prefix: unknown or future telephony paths must require dashboard auth.
PUBLIC_PREFIXES = ("/webhooks/", "/t/", "/d/", "/api/public/")
PUBLIC_EXACT_PATHS = frozenset({
    "/health",
    "/telephony/voice",
    "/telephony/transfer",
    "/telephony/recording-status",
    "/telephony/call-status",
    "/telephony/stream-status",
    "/telephony/media-stream",
    "/telephony/operator-voice",
})
CSRF_COOKIE_NAME = "packieai_csrf"
CSRF_HEADER_NAME = "X-PackieAI-CSRF"
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_ACCESS_CONTEXT: contextvars.ContextVar[dict] = contextvars.ContextVar("packieai_cf_access_context", default={})


def gate_enabled() -> bool:
    return bool(settings.CF_ACCESS_TEAM_DOMAIN and settings.CF_ACCESS_AUD)


def _is_public_path(path: str) -> bool:
    return path in PUBLIC_EXACT_PATHS or any(path.startswith(p) for p in PUBLIC_PREFIXES)


def _is_dashboard_path(path: str) -> bool:
    return path == "/dashboard" or path.startswith("/dashboard/")


@lru_cache(maxsize=4)
def _jwks_client(team_domain: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"https://{team_domain}/cdn-cgi/access/certs", cache_keys=True, lifespan=300)


def verify_access_jwt(token: str, team_domain: Optional[str] = None, aud: Optional[str] = None) -> Optional[dict]:
    """Verify a Cloudflare Access JWT. Returns claims or None. Fail closed."""
    team = (team_domain or settings.CF_ACCESS_TEAM_DOMAIN or "").strip().rstrip("/")
    audience = (aud or settings.CF_ACCESS_AUD or "").strip()
    if not team or not audience or not token:
        return None
    if "://" in team or "/" in team or any(ch.isspace() for ch in team):
        return None
    try:
        signing_key = _jwks_client(team).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=audience,
            issuer=f"https://{team}",
            options={
                "require": ["exp", "iat", "aud", "iss"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": True,
                "verify_nbf": True,
            },
        )
        # Applicable identity claims: an Access app token must identify a user or service.
        if not (claims.get("email") or claims.get("sub") or claims.get("common_name")):
            return None
        return claims
    except Exception as exc:
        logger.info("Cloudflare Access token rejected: %s", exc)
        return None


def _extract_token(request: Request) -> Optional[str]:
    header = request.headers.get("cf-access-jwt-assertion")
    if header:
        return header.strip()
    cookie = request.cookies.get("CF_Authorization")
    return cookie.strip() if cookie else None


def _csrf_cookie_secure(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").lower()
    return request.url.scheme == "https" or proto == "https" or bool(settings.PUBLIC_HOST)


def _same_origin(value: str, host: str) -> bool:
    if not value or not host:
        return False
    parsed = urlsplit(value)
    return parsed.scheme in ("http", "https") and parsed.netloc.lower() == host.lower()


def current_access_context() -> dict:
    """Return authentication context set by the verified Cloudflare middleware only."""
    return _ACCESS_CONTEXT.get() or {}


def has_verified_access() -> bool:
    """True only when middleware verified a Cloudflare Access JWT for this request."""
    ctx = current_access_context()
    return bool(gate_enabled() and ctx.get("verified") and ctx.get("claims"))


def csrf_required_for_current_request() -> bool:
    ctx = current_access_context()
    return has_verified_access() and (ctx.get("method") or "GET").upper() in STATE_CHANGING_METHODS


def csrf_valid_for_current_request() -> bool:
    """Double-submit CSRF check plus same-origin checks for cookie-authenticated requests."""
    ctx = current_access_context()
    if not has_verified_access():
        return False
    cookie = ctx.get("csrf_cookie") or ""
    header = ctx.get("csrf_header") or ""
    if not cookie or not header or not hmac.compare_digest(str(cookie), str(header)):
        return False
    host = ctx.get("host") or ""
    origin = ctx.get("origin") or ""
    referer = ctx.get("referer") or ""
    if origin and not _same_origin(origin, host):
        return False
    if referer and not _same_origin(referer, host):
        return False
    fetch_site = (ctx.get("sec_fetch_site") or "").lower()
    if fetch_site and fetch_site not in ("same-origin", "none"):
        return False
    return True


async def cloudflare_access_middleware(request: Request, call_next):
    """FastAPI middleware. Blocks the dashboard if no access gate is configured in production."""
    path = request.url.path
    if not gate_enabled():
        if settings.ENV == "production" and _is_dashboard_path(path):
            return HTMLResponse(
                status_code=403,
                content=(
                    "<!doctype html><html><head><meta charset='utf-8'><title>Dashboard access disabled</title></head>"
                    "<body style='font-family:system-ui;background:#070b14;color:#e5e7eb;padding:48px;'>"
                    "<h1>Dashboard access disabled</h1>"
                    "<p>The dashboard is gated. Set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD on the server to turn on Cloudflare Access sign-in.</p>"
                    "</body></html>"
                ),
            )
        return await call_next(request)
    if _is_public_path(path):
        return await call_next(request)
    token = _extract_token(request)
    claims = verify_access_jwt(token) if token else None
    if not claims:
        if path.startswith("/api"):
            return JSONResponse(
                status_code=403,
                content={"detail": "Cloudflare Access email verification required. Open the dashboard in a browser and sign in with your email code."},
            )
        return HTMLResponse(
            status_code=403,
            content=(
                "<!doctype html><html><head><meta charset='utf-8'><title>Email verification required</title></head>"
                "<body style='font-family:system-ui;background:#070b14;color:#e5e7eb;padding:48px;'>"
                "<h1>Email verification required</h1>"
                "<p>This dashboard is protected by Cloudflare Access. Open this address in your browser and sign in with the email code.</p>"
                "<p style='color:#8b97ab'>If you are already signed in, reload the page. API calls need the Cloudflare Access cookie or header.</p>"
                "</body></html>"
            ),
        )
    request.state.cf_access_email = claims.get("email")
    request.state.cf_access_claims = claims
    context_token = _ACCESS_CONTEXT.set({
        "verified": True,
        "claims": claims,
        "method": request.method,
        "host": request.headers.get("host") or request.url.netloc,
        "origin": request.headers.get("origin") or "",
        "referer": request.headers.get("referer") or "",
        "sec_fetch_site": request.headers.get("sec-fetch-site") or "",
        "csrf_cookie": request.cookies.get(CSRF_COOKIE_NAME) or "",
        "csrf_header": request.headers.get(CSRF_HEADER_NAME) or "",
    })
    try:
        response = await call_next(request)
    finally:
        _ACCESS_CONTEXT.reset(context_token)
    if not request.cookies.get(CSRF_COOKIE_NAME) and hasattr(response, "set_cookie"):
        response.set_cookie(
            CSRF_COOKIE_NAME,
            secrets.token_urlsafe(32),
            max_age=28800,
            path="/",
            secure=_csrf_cookie_secure(request),
            httponly=False,
            samesite="strict",
        )
    return response


def access_identity(request: Request) -> dict:
    if not gate_enabled():
        return {"gate_enabled": False, "email": None, "team_domain": None, "method": "disabled"}
    claims = getattr(request.state, "cf_access_claims", None) or {}
    return {
        "gate_enabled": True,
        "email": getattr(request.state, "cf_access_email", None) or claims.get("email"),
        "team_domain": settings.CF_ACCESS_TEAM_DOMAIN,
        "method": "cloudflare_access_email_code",
    }
