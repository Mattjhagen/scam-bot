"""Cloudflare Access (email one-time code) verification for the dashboard and API.

Enable by setting CF_ACCESS_TEAM_DOMAIN (for example myteam.cloudflareaccess.com)
and CF_ACCESS_AUD (the Application Audience tag of the Access application).
Cloudflare adds the signed Cf-Access-Jwt-Assertion header (or CF_Authorization
cookie) after the user signs in with the email code. We verify that JWT against
the team's public keys.

Webhooks and tracked links stay public because external providers call them and
they do not have a Cloudflare Access session.
"""

import logging
from functools import lru_cache
from typing import Optional

import jwt
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse

from ..config import settings

logger = logging.getLogger("scambot.cf_access")

PUBLIC_PREFIXES = ("/health", "/webhooks/", "/t/", "/telephony/", "/d/", "/api/public/")


def gate_enabled() -> bool:
    return bool(settings.CF_ACCESS_TEAM_DOMAIN and settings.CF_ACCESS_AUD)


def _is_public_path(path: str) -> bool:
    return any(path == p or path.startswith(p) for p in PUBLIC_PREFIXES)


def _is_dashboard_path(path: str) -> bool:
    return path == "/dashboard" or path.startswith("/dashboard/")


@lru_cache(maxsize=4)
def _jwks_client(team_domain: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"https://{team_domain}/cdn-cgi/access/certs", cache_keys=True, lifespan=300)


def verify_access_jwt(token: str, team_domain: Optional[str] = None, aud: Optional[str] = None) -> Optional[dict]:
    """Verify a Cloudflare Access JWT. Returns claims or None."""
    team = (team_domain or settings.CF_ACCESS_TEAM_DOMAIN or "").strip().rstrip("/")
    audience = (aud or settings.CF_ACCESS_AUD or "").strip()
    if not team or not audience or not token:
        return None
    try:
        signing_key = _jwks_client(team).get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=audience,
            issuer=f"https://{team}",
            options={"require": ["exp", "iat", "aud", "iss"]},
        )
    except Exception as exc:
        logger.info("Cloudflare Access token rejected: %s", exc)
        return None


def _extract_token(request: Request) -> Optional[str]:
    header = request.headers.get("cf-access-jwt-assertion")
    if header:
        return header.strip()
    cookie = request.cookies.get("CF_Authorization")
    return cookie.strip() if cookie else None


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
    return await call_next(request)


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
