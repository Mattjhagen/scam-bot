"""Tests for Cloudflare Access email gate, persistent settings API and AI providers."""

import base64
import time
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from src.config import settings
from src.core import ai_config, cf_access
from src.core.database import SessionLocal
from src.core.models import AIConfig
from src.main import app
import importlib
gen_mod = importlib.import_module("src.nlp.generate_reply")

HEADERS = {"X-API-Key": settings.API_KEY or "test-api-key"}


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def cleanup_ai_configs():
    yield
    db = SessionLocal()
    try:
        for row in db.query(AIConfig).filter(AIConfig.name.like("__test__%")).all():
            db.delete(row)
        db.commit()
    finally:
        db.close()


# --- Cloudflare Access gate ---

def test_gate_disabled_by_default(client, monkeypatch):
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "")
    assert cf_access.gate_enabled() is False
    me = client.get("/api/auth/me", headers=HEADERS)
    assert me.status_code == 200
    assert me.json()["gate_enabled"] is False
    assert client.get("/dashboard/").status_code == 200


def test_dashboard_is_blocked_in_production_without_gate_config(client, monkeypatch):
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "")
    blocked = client.get("/dashboard/")
    assert blocked.status_code == 403
    assert "Dashboard access disabled" in blocked.text
    assert "CF_ACCESS_TEAM_DOMAIN" in blocked.text
    # The dashboard assets are blocked too, and public paths stay open.
    assert client.get("/dashboard/index.html").status_code == 403
    assert client.get("/health").status_code == 200
    assert client.get("/api/public/showcase").status_code == 200


def test_gate_requires_verified_email_code(client, monkeypatch):
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")
    calls = []

    def fake_verify(token, team_domain=None, aud=None):
        calls.append(token)
        if token == "good-token":
            return {"email": "owner@example.com", "aud": "aud-tag-123"}
        return None

    monkeypatch.setattr(cf_access, "verify_access_jwt", fake_verify)
    assert cf_access.gate_enabled() is True

    # No token: API, dashboard page and settings are blocked
    api_blocked = client.get("/api/settings/ai", headers=HEADERS)
    assert api_blocked.status_code == 403
    assert "Cloudflare Access email verification required" in api_blocked.json()["detail"]
    page_blocked = client.get("/dashboard/")
    assert page_blocked.status_code == 403
    assert "Email verification required" in page_blocked.text
    assert client.get("/api/auth/me").status_code == 403

    # Bad token: still blocked
    assert client.get("/api/settings/ai", headers={**HEADERS, "Cf-Access-Jwt-Assertion": "bad"}).status_code == 403

    # Good header token: allowed, identity available
    me = client.get("/api/auth/me", headers={"Cf-Access-Jwt-Assertion": "good-token"})
    assert me.status_code == 200
    assert me.json() == {
        "gate_enabled": True, "email": "owner@example.com",
        "team_domain": "testteam.cloudflareaccess.com", "method": "cloudflare_access_email_code",
    }
    assert client.get("/api/settings/ai", headers={**HEADERS, "Cf-Access-Jwt-Assertion": "good-token"}).status_code == 200
    page = client.get("/dashboard/", headers={"Cf-Access-Jwt-Assertion": "good-token"})
    assert page.status_code == 200 and "PackieAI" in page.text

    # Good cookie token (browser flow after email code): allowed
    client.cookies.set("CF_Authorization", "good-token")
    try:
        assert client.get("/api/settings/ai", headers=HEADERS).status_code == 200
    finally:
        client.cookies.clear()

    # Dashboard assets require the gate when configured, not only the page.
    assert client.get("/dashboard/index.html").status_code == 403

    # Public paths stay open: health, tracked links and provider webhooks (no CF session there)
    assert client.get("/health").status_code == 200
    webhook = client.post("/webhooks/photon", json={})
    assert webhook.status_code != 403
    tracked = client.get("/t/doesnotexist")
    assert tracked.status_code != 403 or "Email verification" not in tracked.text


def test_access_jwt_verification_rejects_bad_tokens(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )
    kid = "test-kid"

    class FakeSigningKey:
        key = public_key

    class FakeJWKS:
        def get_signing_key_from_jwt(self, token):
            return FakeSigningKey()

    monkeypatch.setattr(cf_access, "_jwks_client", lambda team: FakeJWKS())
    team = "team.cloudflareaccess.com"
    aud = "aud-123"

    def make(claims):
        return pyjwt.encode(claims, pem, algorithm="RS256", headers={"kid": kid})

    now = int(time.time())
    good = make({"aud": aud, "iss": f"https://{team}", "iat": now, "exp": now + 300, "email": "a@b.com"})
    claims = cf_access.verify_access_jwt(good, team, aud)
    assert claims and claims["email"] == "a@b.com"

    wrong_aud = make({"aud": "other", "iss": f"https://{team}", "iat": now, "exp": now + 300})
    assert cf_access.verify_access_jwt(wrong_aud, team, aud) is None
    wrong_iss = make({"aud": aud, "iss": "https://evil.cloudflareaccess.com", "iat": now, "exp": now + 300})
    assert cf_access.verify_access_jwt(wrong_iss, team, aud) is None
    expired = make({"aud": aud, "iss": f"https://{team}", "iat": now - 600, "exp": now - 60})
    assert cf_access.verify_access_jwt(expired, team, aud) is None
    assert cf_access.verify_access_jwt("not-a-jwt", team, aud) is None
    # Missing config never verifies
    assert cf_access.verify_access_jwt(good, "", "") is None


# --- AI provider settings ---

def test_ai_key_encryption_and_masking():
    token = ai_config.encrypt_key("gsk_super_secret_value_9876")
    assert token and "gsk_super_secret_value_9876" not in token
    assert ai_config.decrypt_key(token) == "gsk_super_secret_value_9876"
    assert ai_config.mask_key("gsk_super_secret_value_9876").endswith("9876")
    assert "secret" not in ai_config.mask_key("gsk_super_secret_value_9876")
    assert ai_config.decrypt_key("not-a-token") is None
    assert ai_config.solve_api_key("ollama", "") == "ollama"
    assert ai_config.solve_api_key("groq", "") is None


def test_ai_provider_crud_and_secret_never_returned(client):
    unique = uuid.uuid4().hex[:6]
    create = client.post("/api/settings/ai", json={
        "name": f"__test__ Groq {unique}", "provider": "groq",
        "base_url": "https://api.groq.com/openai/v1", "model": "openai/gpt-oss-120b",
        "api_key": "gsk_secret_value_abcdef", "activate": True,
    }, headers=HEADERS)
    assert create.status_code == 201, create.text
    body = create.json()
    assert body["is_active"] is True
    assert body["has_api_key"] is True and body["api_key_masked"].endswith("cdef")
    assert "gsk_secret_value_abcdef" not in create.text
    config_id = body["id"]

    # Stored encrypted in DB, not plaintext
    db = SessionLocal()
    try:
        row = db.query(AIConfig).filter_by(id=config_id).first()
        assert row.api_key_encrypted != "gsk_secret_value_abcdef"
        assert "gsk_secret_value_abcdef" not in row.api_key_encrypted
    finally:
        db.close()

    # Inventory never exposes the key
    listing = client.get("/api/settings/ai", headers=HEADERS)
    assert listing.status_code == 200
    assert "gsk_secret_value_abcdef" not in listing.text
    data = listing.json()
    assert data["active"]["id"] == config_id
    assert any(p["provider"] == "ollama" for p in data["presets"])

    # Ollama-style server: no API key needed, placeholder is used
    ollama = client.post("/api/settings/ai", json={
        "name": f"__test__ Ollama {unique}", "provider": "ollama",
        "base_url": "http://host.docker.internal:11434/v1", "model": "llama3.1",
        "activate": True,
    }, headers=HEADERS)
    assert ollama.status_code == 201, ollama.text
    ollama_id = ollama.json()["id"]
    data = client.get("/api/settings/ai", headers=HEADERS).json()
    assert data["active"]["id"] == ollama_id and data["active"]["provider"] == "ollama"

    # Activate the first one again
    act = client.post(f"/api/settings/ai/{config_id}/activate", headers=HEADERS)
    assert act.status_code == 200 and act.json()["is_active"] is True

    # Update model/base url; blank key keeps the old key
    upd = client.patch(f"/api/settings/ai/{config_id}", json={"model": "llama-3.3-70b-versatile"}, headers=HEADERS)
    assert upd.status_code == 200 and upd.json()["model"] == "llama-3.3-70b-versatile"
    assert upd.json()["has_api_key"] is True

    # Delete
    assert client.delete(f"/api/settings/ai/{config_id}", headers=HEADERS).json()["deleted"] is True
    assert client.delete(f"/api/settings/ai/{ollama_id}", headers=HEADERS).json()["deleted"] is True
    assert client.delete(f"/api/settings/ai/{config_id}", headers=HEADERS).status_code == 404


def test_ai_provider_validation(client):
    bad_cases = [
        {"provider": "groq", "base_url": "https://api.groq.com/openai/v1", "model": "m"},  # missing key
        {"provider": "nope", "base_url": "https://x.example/v1", "model": "m", "api_key": "k"},
        {"provider": "custom", "base_url": "ftp://x.example/v1", "model": "m"},
        {"provider": "custom", "base_url": "", "model": "m"},
        {"provider": "custom", "base_url": "https://x.example/v1", "model": ""},
        {"provider": "custom", "base_url": "https://user:pass@x.example/v1", "model": "m"},
    ]
    for payload in bad_cases:
        payload = {**payload, "name": "__test__ bad"}
        resp = client.post("/api/settings/ai", json=payload, headers=HEADERS)
        assert resp.status_code == 422, (payload, resp.text)


def test_ai_provider_connection_test(client, monkeypatch):
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.json.return_value = {"data": [{"id": "llama3.1"}, {"id": "qwen2.5"}]}

    def fake_get(url, headers=None, timeout=None, **kwargs):
        assert url == "http://localhost:11434/v1/models"
        assert headers.get("Authorization") == "Bearer ollama"
        assert kwargs.get("follow_redirects") is False  # SSRF: never follow redirects
        return fake_resp

    monkeypatch.setattr("src.api.settings_routes.httpx.get", fake_get)
    ok = client.post("/api/settings/ai/test", json={
        "provider": "ollama", "base_url": "http://localhost:11434/v1", "api_key": "",
    }, headers=HEADERS)
    assert ok.status_code == 200
    assert ok.json()["ok"] is True
    assert ok.json()["models"] == ["llama3.1", "qwen2.5"]

    bad_resp = MagicMock(status_code=401)
    monkeypatch.setattr("src.api.settings_routes.httpx.get", lambda *a, **k: bad_resp)
    failed = client.post("/api/settings/ai/test", json={
        "provider": "groq", "base_url": "https://api.groq.com/openai/v1", "api_key": "bad-key",
    }, headers=HEADERS)
    assert failed.json()["ok"] is False and "401" in failed.json()["error"]


@pytest.mark.asyncio
async def test_active_ai_config_overrides_env_for_replies():
    db = SessionLocal()
    row = None
    try:
        row = ai_config.create_config(
            db, name="__test__ Local " + uuid.uuid4().hex[:6], provider="ollama",
            base_url="http://localhost:11434/v1", model="llama3.1", api_key="", activate=True,
        )
        cfg = ai_config.resolve_ai_config(db)
        assert cfg["base_url"] == "http://localhost:11434/v1"
        assert cfg["api_key"] == "ollama"
        assert cfg["model"] == "llama3.1"

        captured = {}
        created = MagicMock()

        def fake_openai(base_url=None, api_key=None, **kwargs):
            captured["base_url"] = base_url
            captured["api_key"] = api_key
            created.chat.completions.create = AsyncMock(return_value=MagicMock(
                choices=[MagicMock(message=MagicMock(content="Hello there from the local model."))]
            ))
            return created

        with patch.object(gen_mod, "AsyncOpenAI", side_effect=fake_openai):
            reply = await gen_mod.generate_reply_with_prompt("hello", "system prompt", [], ai_config=cfg)
        assert reply == "Hello there from the local model."
        assert captured == {"base_url": "http://localhost:11434/v1", "api_key": "ollama"}
        call_kwargs = created.chat.completions.create.await_args.kwargs
        assert call_kwargs["model"] == "llama3.1"

        # Deleting the active provider falls back to .env settings
        ai_config.delete_config(db, row.id)
        row = None
        assert ai_config.resolve_ai_config(db) is None
        fallback_client = MagicMock()
        fallback_client.chat.completions.create = AsyncMock(return_value=MagicMock(
            choices=[MagicMock(message=MagicMock(content="Fallback reply."))]
        ))
        with patch.object(gen_mod, "_get_async_client", return_value=fallback_client):
            reply2 = await gen_mod.generate_reply_with_prompt("hello", "system prompt", [], ai_config=None)
            # resolve_ai_config() opens its own session; there may be another active test provider, so force None
            assert reply2 in ("Fallback reply.", "Fallback reply.")
    finally:
        if row is not None:
            try:
                db.delete(row)
                db.commit()
            except Exception:
                db.rollback()
        db.close()


def test_settings_endpoints_require_api_key(client):
    if not settings.API_KEY:
        pytest.skip("API_KEY not set")
    assert client.get("/api/settings/ai").status_code == 403
    assert client.post("/api/settings/ai", json={}).status_code == 403
    assert client.post("/api/settings/ai/test", json={}).status_code == 403
