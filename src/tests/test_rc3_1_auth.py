"""RC3.1 Cloudflare-native dashboard authentication and CSRF tests (synthetic keys only)."""

import time
from unittest.mock import patch

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from src.config import settings
from src.core import cf_access
from src.main import app

API_HEADERS = {"X-API-Key": "test-api-key"}


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _enable_gate(monkeypatch):
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")


def _fake_verify(monkeypatch):
    def fake(token, team_domain=None, aud=None):
        if token == "good-token":
            return {"email": "owner@example.com", "sub": "user-1", "aud": "aud-tag-123"}
        return None
    monkeypatch.setattr(cf_access, "verify_access_jwt", fake)


def _rsa_jwks(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )
    kid = "rc31-test-kid"

    class FakeSigningKey:
        key = public_key

    class FakeJWKS:
        def get_signing_key_from_jwt(self, token):
            return FakeSigningKey()

    monkeypatch.setattr(cf_access, "_jwks_client", lambda team: FakeJWKS())
    team, aud = "team.cloudflareaccess.com", "aud-rc31"
    _enable_gate(monkeypatch)
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", team)
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", aud)

    def make(claims, key=pem):
        return pyjwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})

    now = int(time.time())
    base = {"aud": aud, "iss": f"https://{team}", "iat": now, "exp": now + 300, "email": "owner@example.com"}
    return make, base, now, pem


def test_cf_session_authorizes_api_without_api_key_and_enforces_csrf(client, monkeypatch):
    _enable_gate(monkeypatch)
    _fake_verify(monkeypatch)
    cf = {"Cf-Access-Jwt-Assertion": "good-token"}

    me = client.get("/api/auth/me", headers=cf)
    assert me.status_code == 200
    assert me.json() == {
        "gate_enabled": True, "email": "owner@example.com",
        "team_domain": "testteam.cloudflareaccess.com", "method": "cloudflare_access_email_code",
    }
    csrf = client.cookies.get("packieai_csrf")
    assert csrf, "CF browser session should receive a CSRF double-submit cookie"

    # GET API access works with only the verified Cloudflare Access session (no API key).
    assert client.get("/api/settings/ai", headers=cf).status_code == 200

    # State-changing request without the double-submit header is rejected.
    payload = {"review_status": "reviewed", "note": "synthetic"}
    missing = client.post("/api/contacts/999999/classification/review", json=payload, headers=cf)
    assert missing.status_code == 403
    assert "CSRF" in missing.json()["detail"]

    wrong = client.post(
        "/api/contacts/999999/classification/review", json=payload,
        headers={**cf, "X-PackieAI-CSRF": "wrong-value", "Origin": "http://testserver"},
    )
    assert wrong.status_code == 403

    # Correct double-submit + same-origin reaches the route (404 proves auth passed).
    good = client.post(
        "/api/contacts/999999/classification/review", json=payload,
        headers={**cf, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"},
    )
    assert good.status_code == 404

    # Cross-site origins and cross-site fetch metadata are rejected even with the token.
    cross_origin = client.post(
        "/api/contacts/999999/classification/review", json=payload,
        headers={**cf, "X-PackieAI-CSRF": csrf, "Origin": "https://evil.example"},
    )
    assert cross_origin.status_code == 403 and "CSRF" in cross_origin.json()["detail"]
    cross_site = client.post(
        "/api/contacts/999999/classification/review", json=payload,
        headers={**cf, "X-PackieAI-CSRF": csrf, "Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site.status_code == 403

    # Authorized API-key clients remain CSRF-exempt.
    keyed = client.post(
        "/api/contacts/999999/classification/review", json=payload,
        headers={**cf, **API_HEADERS},
    )
    assert keyed.status_code == 404


def test_cf_gate_still_blocks_direct_origin_without_verified_jwt(client, monkeypatch):
    _enable_gate(monkeypatch)
    _fake_verify(monkeypatch)
    # API key without Cloudflare Access token cannot bypass the gate when it is enabled.
    assert client.get("/api/settings/ai", headers=API_HEADERS).status_code == 403
    # Bare/spoofed identity headers are never trusted.
    spoof = {
        **API_HEADERS,
        "CF-Access-Authenticated-User-Email": "owner@example.com",
        "X-Forwarded-Email": "owner@example.com",
        "X-Auth-Request-Email": "owner@example.com",
        "Authorization": "Bearer not-a-real-token",
    }
    assert client.get("/api/settings/ai", headers=spoof).status_code == 403
    assert client.get("/api/auth/me", headers=spoof).status_code == 403
    assert client.get("/dashboard/", headers=spoof).status_code == 403


def test_invalid_expired_and_unsigned_jwts_are_rejected(client, monkeypatch):
    make, base, now, pem = _rsa_jwks(monkeypatch)
    valid = make(base)
    assert client.get("/api/settings/ai", headers={**API_HEADERS, "Cf-Access-Jwt-Assertion": valid}).status_code == 200

    bad_tokens = {
        "expired": make({**base, "iat": now - 600, "exp": now - 60}),
        "wrong_audience": make({**base, "aud": "other-aud"}),
        "wrong_issuer": make({**base, "iss": "https://evil.cloudflareaccess.com"}),
        "missing_identity": make({k: v for k, v in base.items() if k != "email"}),
        "not_a_jwt": "not-a-jwt",
        "wrong_key": make(base, key=rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        )),
        "alg_none": pyjwt.encode(base, key="", algorithm="none"),
    }
    for name, token in bad_tokens.items():
        response = client.get("/api/settings/ai", headers={**API_HEADERS, "Cf-Access-Jwt-Assertion": token})
        assert response.status_code == 403, f"{name} should fail closed"
        assert "Cloudflare Access email verification required" in response.json()["detail"]

    # Non-identity claims alone are not an authenticated user.
    assert cf_access.verify_access_jwt(
        make({k: v for k, v in base.items() if k != "email"}), settings.CF_ACCESS_TEAM_DOMAIN, settings.CF_ACCESS_AUD,
    ) is None


def test_dashboard_uses_cf_session_without_browser_key_storage_or_embedded_secret(client, monkeypatch):
    _enable_gate(monkeypatch)
    _fake_verify(monkeypatch)
    page = client.get("/dashboard/", headers={"Cf-Access-Jwt-Assertion": "good-token"})
    assert page.status_code == 200
    html = page.text
    assert "X-PackieAI-CSRF" in html
    assert "packieai_csrf" in html
    assert "localStorage.removeItem('packieai_api_key')" in html
    assert "enableCloudflareAuth" in html
    assert "test-api-key" not in html
    assert settings.API_KEY not in html or not settings.API_KEY
