"""Tests for the synthetic persona manager and FakeAddressGenerator.com adapter."""

import uuid
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    Case,
    Contact,
    Conversation,
    ConversationMessage,
    EvidenceItem,
    IntelEntity,
    SyntheticPersona,
    SyntheticTestSession,
)
from src.integrations import fakeaddressgenerator as fag
from src.main import app
from src.synthetic import persona_manager

HEADERS = {"X-API-Key": settings.API_KEY or "test-api-key"}


@pytest.fixture(autouse=True)
def clear_provider_cache():
    fag.clear_cache()
    yield
    fag.clear_cache()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _resp(status=200, json_data=None, text=None, content_type="application/json", headers=None):
    hdrs = {"content-type": content_type}
    if headers:
        hdrs.update(headers)
    if json_data is not None:
        return httpx.Response(status, json=json_data, headers=hdrs, request=httpx.Request("GET", "https://www.fakeaddressgenerator.com/api/testing/address"))
    return httpx.Response(status, text=text or "", headers=hdrs, request=httpx.Request("GET", "https://www.fakeaddressgenerator.com/api/testing/address"))


def _unique_country():
    return "Testland " + uuid.uuid4().hex[:6]


# --- Provider adapter ---

def test_provider_status_is_honest_about_unverified_schema():
    status = fag.provider_status()
    assert status["provider"] == "fakeaddressgenerator.com"
    assert status["endpoint"].endswith("/api/testing/address")
    assert status["method"] == "GET"
    assert status["auth"] == "none documented"
    assert status["response_schema_verified"] is False
    assert status["verification"]["checked_on"] == "2026-12-21"
    assert "403" in status["verification"]["live_result"]
    assert status["request_payload"] == {"type": "synthetic_testing_data", "country": "United States", "usage": "testing_only"}


def test_provider_success_parses_present_fields_and_caches():
    country = _unique_country()
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        assert method == "GET"
        assert url == "https://www.fakeaddressgenerator.com/api/testing/address"
        assert kwargs["json"] == {"type": "synthetic_testing_data", "country": country, "usage": "testing_only"}
        assert "Authorization" not in (kwargs.get("headers") or {})  # no undocumented auth sent
        return _resp(200, {
            "name": "Doris Example", "address": {"street": "100 Test Lane", "city": "Sampleton", "state": "OH", "zip": "43001"},
            "country": "United States", "unknown_extra": {"kept": "in raw only"},
        })

    with patch.object(fag.httpx, "request", side_effect=fake_request):
        result = fag.generate_synthetic_address(country)
        assert result["ok"] is True and result["status"] == "ok"
        assert result["synthetic"] is True and result["label"] == "SYNTHETIC - NOT REAL DATA"
        assert result["fields"]["display_name"] == "Doris Example"
        assert result["fields"]["street"] == "100 Test Lane"
        assert result["fields"]["city"] == "Sampleton" and result["fields"]["zip"] == "43001"
        assert result["missing_fields"] == []
        assert result["raw"]["unknown_extra"] == {"kept": "in raw only"}
        # Second call served from cache: no new HTTP request
        cached = fag.generate_synthetic_address(country)
        assert cached["ok"] is True and cached["cached"] is True
        assert len(calls) == 1


def test_provider_missing_fields_do_not_break_or_invent():
    with patch.object(fag.httpx, "request", return_value=_resp(200, {"name": "Test User"})):
        result = fag.generate_synthetic_address(_unique_country())
    assert result["ok"] is True
    assert result["fields"] == {"display_name": "Test User"}
    assert "street" in result["missing_fields"] and "zip" in result["missing_fields"]
    assert "street" not in result["fields"] and "city" not in result["fields"]


def test_provider_unrecognized_schema_preserves_raw_without_guessing():
    country = _unique_country()
    with patch.object(fag.httpx, "request", return_value=_resp(200, {"odd_key": "odd value", "count": 2})):
        result = fag.generate_synthetic_address(country)
    assert result["ok"] is True
    assert result["status"] == "ok_schema_unrecognized"
    assert result["fields"] == {}
    assert result["raw"] == {"odd_key": "odd value", "count": 2}
    assert "no fields were guessed" in result["note"]


def test_provider_downtime_and_challenge_handled_gracefully():
    # Timeout
    with patch.object(fag.httpx, "request", side_effect=httpx.TimeoutException("timed out")):
        result = fag.generate_synthetic_address(_unique_country())
    assert result["ok"] is False and result["status"] == "unavailable"
    assert result["fields"] == {} and result["raw"] is None

    # Cloudflare challenge (the real live behavior observed on 2026-12-21)
    html = "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>Enable JavaScript</body></html>"
    with patch.object(fag.httpx, "request", return_value=_resp(403, text=html, content_type="text/html", headers={"cf-mitigated": "challenge"})):
        result = fag.generate_synthetic_address(_unique_country())
    assert result["ok"] is False and result["status"] == "blocked_by_cloudflare_challenge"
    assert result["http_status"] == 403 and result["fields"] == {}
    assert "No data returned" in result["note"]

    # HTTP 500
    with patch.object(fag.httpx, "request", return_value=_resp(500, text="oops", content_type="text/plain")):
        result = fag.generate_synthetic_address(_unique_country())
    assert result["ok"] is False and result["status"] == "error"

    # Non-JSON 200
    with patch.object(fag.httpx, "request", return_value=_resp(200, text="<html>not json</html>", content_type="text/html")):
        result = fag.generate_synthetic_address(_unique_country())
    assert result["ok"] is False and result["status"] == "invalid_response" and result["fields"] == {}

    # Disabled
    with patch.object(settings, "FAKEADDRESSGENERATOR_ENABLED", False):
        result = fag.generate_synthetic_address(_unique_country())
    assert result["ok"] is False and result["status"] == "disabled"


def test_provider_url_cannot_be_changed_by_country_input():
    # Country is only sent in the JSON body; the URL is fixed from configuration.
    seen = {}

    def fake_request(method, url, **kwargs):
        seen["url"] = url
        return _resp(503, text="down", content_type="text/plain")

    with patch.object(fag.httpx, "request", side_effect=fake_request):
        fag.generate_synthetic_address("http://169.254.169.254/latest/meta-data")
    assert seen["url"].startswith("https://www.fakeaddressgenerator.com/api/testing/address")


# --- Persona manager + API ---

def _fake_provider_success(country="United States"):
    return {
        "ok": True, "status": "ok", "http_status": 200, "provider": fag.PROVIDER_NAME,
        "endpoint": "https://www.fakeaddressgenerator.com/api/testing/address", "country": country,
        "fields": {"display_name": "Margaret Sampleton", "street": "42 Mockingbird Way", "city": "Faketown", "state": "OH", "zip": "43002", "country": "United States"},
        "missing_fields": [], "raw": {"name": "Margaret Sampleton", "address": "42 Mockingbird Way"},
        "note": "test fixture", "fetched_at": "2026-12-21T00:00:00Z", "cached": False,
        "synthetic": True, "label": "SYNTHETIC - NOT REAL DATA",
    }


def _fake_provider_down():
    return {
        "ok": False, "status": "blocked_by_cloudflare_challenge", "http_status": 403, "provider": fag.PROVIDER_NAME,
        "endpoint": "https://www.fakeaddressgenerator.com/api/testing/address", "country": "United States",
        "fields": {}, "missing_fields": list(fag.CORE_FIELDS), "raw": None,
        "note": "Provider returned a Cloudflare challenge (HTTP 403). No data returned.",
        "fetched_at": "2026-12-21T00:00:00Z", "cached": False, "synthetic": True, "label": "SYNTHETIC - NOT REAL DATA",
    }


def test_create_persona_with_provider_address_and_cleanup(client, monkeypatch):
    monkeypatch.setattr(persona_manager.fag, "generate_synthetic_address", lambda country="United States", **k: _fake_provider_success(country))
    resp = client.post("/api/synthetic/personas", json={"country": "United States", "seed": 7}, headers=HEADERS)
    assert resp.status_code == 201, resp.text
    p = resp.json()
    assert p["is_synthetic"] is True and p["synthetic"] is True
    assert p["label"] == "SYNTHETIC - NOT REAL DATA"
    assert p["provider"] == "fakeaddressgenerator.com" and p["provider_status"] == "ok"
    assert p["display_name"] == "Margaret Sampleton"
    assert p["address"]["street"] == "42 Mockingbird Way"
    assert p["address"]["city"] == "Faketown" and p["address"]["zip"] == "43002"
    assert p["address"]["is_synthetic"] is True and p["address"]["label"] == "SYNTHETIC - NOT REAL DATA"
    assert "Not a verified residential address" in p["address"]["note"]
    assert p["config"]["address_is_verified_residential"] is False
    assert "kyc" in p["config"]["forbidden_uses"]
    assert p["background"] and p["interests"] and p["conversation_style"]
    assert p["provider_raw"] == {"name": "Margaret Sampleton", "address": "42 Mockingbird Way"}

    # List contains it and keeps the label
    listing = client.get("/api/synthetic/personas", headers=HEADERS).json()
    assert any(x["id"] == p["id"] and x["label"] == "SYNTHETIC - NOT REAL DATA" for x in listing["items"])

    # Assign to a test conversation
    assigned = client.post(f"/api/synthetic/personas/{p['id']}/assign", json={"title": "QA run"}, headers=HEADERS)
    assert assigned.status_code == 201, assigned.text
    session = assigned.json()
    assert session["persona_id"] == p["id"] and session["is_synthetic"] is True
    assert "SYNTHETIC" in session["label"]
    assert client.get("/api/synthetic/sessions", headers=HEADERS).json()["items"]

    # Reassign an existing test session
    second = client.post(f"/api/synthetic/personas/{p['id']}/assign", json={"session_id": session["id"]}, headers=HEADERS)
    assert second.status_code == 201 and second.json()["id"] == session["id"]

    # Delete persona removes its test sessions
    assert client.delete(f"/api/synthetic/personas/{p['id']}", headers=HEADERS).json()["deleted"] is True
    db = SessionLocal()
    try:
        assert db.query(SyntheticPersona).filter_by(id=p["id"]).first() is None
        assert db.query(SyntheticTestSession).filter_by(id=session["id"]).first() is None
    finally:
        db.close()


def test_persona_created_when_provider_is_down(client, monkeypatch):
    monkeypatch.setattr(persona_manager.fag, "generate_synthetic_address", lambda country="United States", **k: _fake_provider_down())
    resp = client.post("/api/synthetic/personas", json={"country": "United States", "seed": 3}, headers=HEADERS)
    assert resp.status_code == 201, resp.text
    p = resp.json()
    assert p["provider_status"] == "blocked_by_cloudflare_challenge"
    assert p["address"] is None  # never invented
    assert p["provider_raw"] is None
    assert p["display_name"] and p["background"] and p["interests"]
    assert p["label"] == "SYNTHETIC - NOT REAL DATA"
    assert "Cloudflare challenge" in p["config"]["provider_note"]
    client.delete(f"/api/synthetic/personas/{p['id']}", headers=HEADERS)


def test_reset_keeps_persona_id_and_changes_fictional_details(client, monkeypatch):
    calls = {"n": 0}

    def fake_gen(country="United States", **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return _fake_provider_down()
        return _fake_provider_success(country)

    monkeypatch.setattr(persona_manager.fag, "generate_synthetic_address", fake_gen)
    p = client.post("/api/synthetic/personas", json={"country": "United States", "seed": 1}, headers=HEADERS).json()
    session = client.post(f"/api/synthetic/personas/{p['id']}/assign", json={}, headers=HEADERS).json()
    db = SessionLocal()
    try:
        s = db.query(SyntheticTestSession).filter_by(id=session["id"]).first()
        s.messages_json = [{"role": "contact", "text": "synthetic test message"}]
        db.commit()
    finally:
        db.close()
    reset = client.post(f"/api/synthetic/personas/{p['id']}/reset", json={"seed": 9}, headers=HEADERS)
    assert reset.status_code == 200, reset.text
    r = reset.json()
    assert r["persona_uid"] == p["persona_uid"]  # same identity
    assert r["display_name"] == "Margaret Sampleton"  # now from provider
    assert r["provider_status"] == "ok" and r["address"]["street"] == "42 Mockingbird Way"
    assert r["sessions"][0]["messages"] == []  # test thread reset
    assert r["label"] == "SYNTHETIC - NOT REAL DATA"
    client.delete(f"/api/synthetic/personas/{p['id']}", headers=HEADERS)


def test_synthetic_records_never_enter_real_contacts_cases_or_evidence(client, monkeypatch):
    monkeypatch.setattr(persona_manager.fag, "generate_synthetic_address", lambda country="United States", **k: _fake_provider_success(country))

    def snapshot():
        db = SessionLocal()
        try:
            return {
                "contacts": db.query(Contact).count(), "cases": db.query(Case).count(),
                "conversations": db.query(Conversation).count(), "evidence": db.query(EvidenceItem).count(),
                "messages": db.query(ConversationMessage).count(), "intel": db.query(IntelEntity).count(),
                "cases_ids": {c.id for c in db.query(Case).all()},
                "contact_ids": {c.id for c in db.query(Contact).all()},
            }
        finally:
            db.close()

    before = snapshot()
    p = client.post("/api/synthetic/personas", json={"seed": 4}, headers=HEADERS).json()
    s = client.post(f"/api/synthetic/personas/{p['id']}/assign", json={"title": "demo"}, headers=HEADERS).json()
    client.post(f"/api/synthetic/personas/{p['id']}/reset", json={"seed": 5}, headers=HEADERS)
    client.delete(f"/api/synthetic/personas/{p['id']}", headers=HEADERS)
    after = snapshot()
    assert before == after  # no contact, case, conversation, evidence, message or intel rows created or changed

    # Persona data is not reachable through real investigation endpoints
    assert client.get("/api/contacts", params={"q": p["persona_uid"]}, headers=HEADERS).json()["items"] == []
    all_cases = client.get("/api/cases", params={"limit": 500}, headers=HEADERS).text
    assert p["persona_uid"] not in all_cases and "42 Mockingbird Way" not in all_cases
    # Delete + snapshot check above proves no real case/contact/evidence rows were touched
    assert before["cases_ids"] == after["cases_ids"] and before["contact_ids"] == after["contact_ids"]


def test_persona_consistency_survives_restart(client, monkeypatch):
    monkeypatch.setattr(persona_manager.fag, "generate_synthetic_address", lambda country="United States", **k: _fake_provider_success(country))
    p = client.post("/api/synthetic/personas", json={"country": "United States", "seed": 11}, headers=HEADERS).json()
    session = client.post(f"/api/synthetic/personas/{p['id']}/assign", json={"title": "restart test"}, headers=HEADERS).json()

    # New app lifespan (init_db) + fresh HTTP client + new DB session
    with TestClient(app) as fresh:
        again = fresh.get(f"/api/synthetic/personas/{p['id']}", headers=HEADERS).json()
        for key in ("persona_uid", "display_name", "background", "interests", "conversation_style", "address", "config", "label"):
            assert again[key] == p[key], key
        assert again["sessions"][0]["id"] == session["id"]
        assert again["sessions"][0]["persona_id"] == p["id"]

    db = SessionLocal()
    try:
        row = db.query(SyntheticPersona).filter_by(persona_uid=p["persona_uid"]).first()
        assert row is not None and row.display_name == p["display_name"]
        assert row.address_json["street"] == "42 Mockingbird Way"
        assert row.is_synthetic is True
    finally:
        db.close()
    client.delete(f"/api/synthetic/personas/{p['id']}", headers=HEADERS)


def test_provider_status_endpoint_and_auth(client):
    status = client.get("/api/synthetic/provider", headers=HEADERS)
    assert status.status_code == 200
    assert status.json()["response_schema_verified"] is False
    if settings.API_KEY:
        assert client.get("/api/synthetic/personas").status_code == 403
        assert client.get("/api/synthetic/provider").status_code == 403
        assert client.post("/api/synthetic/personas", json={}).status_code == 403
    assert client.post("/api/synthetic/personas", json={"country": "x" * 81}, headers=HEADERS).status_code == 422
    assert client.post("/api/synthetic/personas", json={"seed": "abc"}, headers=HEADERS).status_code == 422
    assert client.post("/api/synthetic/personas/999999/reset", json={}, headers=HEADERS).status_code == 404
