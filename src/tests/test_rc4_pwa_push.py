"""Synthetic tests for the PackieAI mobile PWA and private push notifications.

No real device, push service, provider or production system is used. Browser push
subscriptions, VAPID keys and senders are synthetic/mocked.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from src.config import settings
from src.core import cf_access
from src.core.database import SessionLocal
from src.core.models import Conversation, NotificationSettings, OperatorAlert, PushSubscription
from src.main import app
from src.messaging import inbox_control, outbox
from src.notifications import push
from src.tests.test_rc4_conversation_continuity import _conv, _send_webhook
from src.tests.test_honeypot import WEBHOOK_SECRET

HEADERS = {"X-API-Key": "test-api-key"}
STATIC = Path(__file__).resolve().parents[1] / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
SW = (STATIC / "sw.js").read_text(encoding="utf-8")
MANIFEST = json.loads((STATIC / "manifest.webmanifest").read_text(encoding="utf-8"))


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _script():
    match = re.search(r"<script>\nconst state = \{([\s\S]*)\n</script>", HTML)
    assert match
    return "const state = {" + match.group(1)


def _browser_subscription():
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
    )
    auth = os.urandom(16)
    return {
        "endpoint": "https://fcm.googleapis.com/fcm/send/synthetic-" + uuid.uuid4().hex,
        "keys": {"p256dh": _b64(public), "auth": _b64(auth)},
    }


def _enable_push(monkeypatch):
    private_pem, public_b64 = push.generate_vapid_keys()
    monkeypatch.setattr(settings, "PUSH_NOTIFICATIONS_ENABLED", True)
    monkeypatch.setattr(settings, "PUSH_VAPID_PRIVATE_KEY", private_pem)
    monkeypatch.setattr(settings, "PUSH_VAPID_PUBLIC_KEY", public_b64)
    monkeypatch.setattr(settings, "PUSH_VAPID_SUBJECT", "mailto:test-operator@example.com")
    return private_pem, public_b64


@pytest.fixture(autouse=True)
def webhook_secret(monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


# --- Installable app and mobile static behaviour -------------------------------------------


def test_manifest_icons_shortcuts_and_launch_url_are_installable(client):
    assert MANIFEST["name"] == "PackieAI Console"
    assert MANIFEST["short_name"] == "PackieAI"
    assert MANIFEST["start_url"] == "/dashboard/"
    assert MANIFEST["scope"] == "/dashboard/"
    assert MANIFEST["display"] == "standalone"
    assert MANIFEST["theme_color"] == "#05070d"
    assert any(s["url"] == "/dashboard/#inbox" for s in MANIFEST["shortcuts"])
    purposes = {(i["src"], i["purpose"]) for i in MANIFEST["icons"]}
    assert ("/dashboard/icon-192.png", "any") in purposes
    assert ("/dashboard/icon-512.png", "any") in purposes
    assert ("/dashboard/icon-512.png", "maskable") in purposes
    for icon in ("icon-192.png", "icon-512.png", "apple-touch-icon.png"):
        response = client.get("/dashboard/" + icon)
        assert response.status_code == 200
    page = client.get("/dashboard/").text
    assert "viewport-fit=cover" in page
    assert "apple-mobile-web-app-capable" in page
    assert 'rel="manifest"' in page
    manifest_resp = client.get("/dashboard/manifest.webmanifest")
    assert manifest_resp.status_code == 200


def test_mobile_layout_touch_targets_and_safe_area_rules():
    assert "touch-action: manipulation" in HTML
    assert "min-height: 44px" in HTML
    assert "font-size: 16px" in HTML
    assert "safe-area-inset-top" in HTML
    assert "safe-area-inset-bottom" in HTML
    assert "env(safe-area-inset-left)" in HTML
    assert "@media (max-width: 760px)" in HTML
    assert "@media (max-width: 420px)" in HTML
    assert "overflow-x: auto" in HTML
    assert "max-width: calc(100vw - 16px)" in HTML
    for marker in ("id=\"inbox\"", "id=\"cases\"", "id=\"vault\"", "id=\"contacts\"", "id=\"notifications-card\""):
        assert marker in HTML, f"missing dashboard view {marker}"
    assert "Set reply mode" not in HTML  # no fabricated control text
    assert "setReplyMode(" in HTML and "sendManualMessage(" in HTML
    assert "send manual message" in HTML.lower()
    assert "Scheduled follow-up" in HTML or "scheduled" in HTML.lower()


def test_page_has_no_embedded_credentials_or_private_push_material():
    for text in (HTML, SW, json.dumps(MANIFEST)):
        assert "PUSH_VAPID_PRIVATE_KEY" not in text.replace("PUSH_VAPID_PRIVATE_KEY, PUSH_VAPID_PUBLIC_KEY", "")
        assert "BEGIN PRIVATE KEY" not in text
        assert "test-api-key" not in text
    # The public VAPID key is fetched at runtime after authentication, never hardcoded.
    assert "/api/notifications" in HTML
    assert "vapid_public_key" in HTML
    assert "localStorage.getItem('packieai_api_key')" in HTML  # existing optional fallback preserved


def test_service_worker_caches_only_shell_and_never_sensitive_requests():
    assert "packieai-shell-v3" in SW
    assert "/api" in SW and "url.pathname.startsWith('/api')" in SW
    assert "cache: 'no-store'" in SW
    assert "SHELL_PATHS" in SW
    assert "/dashboard/photos" not in SW
    assert "conversation" not in SW.lower() or "never cached" in SW.lower()
    # No fetch handler fallback that stores arbitrary authenticated responses.
    assert "cache.put(event.request" not in SW
    assert "cache.put(url.pathname, copy)" in SW
    assert "event.respondWith" in SW
    assert "SKIP_WAITING" in SW
    assert "updatefound" in HTML and "reg.update()" in HTML and "applyAppUpdate" in HTML
    assert "caches.delete(key)" in SW
    assert "clients.claim()" in SW


def test_service_worker_push_and_click_hide_sensitive_content_and_use_safe_urls():
    push_block = SW[SW.index("self.addEventListener('push'"):SW.index("self.addEventListener('pushsubscriptionchange'")]
    assert "showNotification" in push_block
    assert "notification.data" not in push_block
    assert "icon-192.png" in push_block
    assert "safeDashboardUrl" in push_block
    assert "renotify: false" in push_block
    assert "openWindow" in SW
    assert "focused.navigate" in SW
    assert "https://" not in push_block  # no external URL in push display
    assert "message text" in SW.lower()
    assert "verification codes" in SW.lower()


# --- Offline, session expiry and sign-out behaviour ------------------------------------------


def test_offline_online_ui_disables_actions_and_does_not_replay_sends():
    script = _script()
    assert "navigator.onLine === false" in script
    assert "You are offline. Nothing was sent." in script
    assert "Reply mode was not changed" in script
    assert "addEventListener('online'" in script
    assert "addEventListener('offline'" in script
    assert "no offline action was replayed" in script
    assert "id=\"offline-banner\"" in HTML
    assert "updateConnectivity()" in script
    assert "cache: 'no-store'" in script
    # No automatic resend queue on reconnect.
    assert "pendingSendQueue" not in script
    assert "window.addEventListener('online'" in script
    online_block = script[script.index("window.addEventListener('online'"):script.index("window.addEventListener('offline'")]
    assert "sendManualMessage" not in online_block
    assert "setReplyMode" not in online_block


def test_session_expiry_and_signout_clear_state_and_use_cloudflare_logout():
    script = _script()
    assert "showSessionExpired()" in script
    assert "Your session expired or is not authorized" in script
    assert "id=\"session-banner\"" in HTML
    assert "response.status === 401" in script
    assert "response.status === 403 && state.cfAuth" in script
    assert "async function signOutDashboard()" in script
    assert "localStorage.removeItem(key)" in script
    assert "sessionStorage.clear()" in script
    assert "/cdn-cgi/access/logout" in script
    assert "pushManager.getSubscription()" in script
    assert "sub.unsubscribe()" in script
    assert "id=\"signout-btn\"" in HTML
    assert "signOutDashboard()" in HTML


def test_notification_controls_exist_in_dashboard():
    for needle in (
        'id="notifications-card"', 'id="notif-master-toggle"', 'id="btn-enable-push"',
        'id="notif-silence-status"', 'id="notif-silence-custom-minutes"',
        'id="notif-quiet-enabled"', 'id="notif-quiet-start"', 'id="notif-quiet-end"',
        'id="notif-quiet-tz"', 'id="notif-events-list"', 'id="notif-device-list"',
        'id="notif-alert-list"', 'id="notification-silence-banner"',
        'silenceNotifications(60)', 'silenceNotifications(480)', 'silenceNotifications(1440)',
        'silenceNotificationsIndefinite()', 'silenceNotificationsCustom()',
        'clearNotificationSilence()', 'removePushDevice(', 'sendTestNotification()',
    ):
        assert needle in HTML, f"missing notification UI {needle}"
    script = _script()
    for text in (
        "Silence only pauses push. Message processing, scheduled jobs and dashboard alerts keep running.",
        "Delivery is best effort", "Permission granted does not guarantee delivery.",
        "iPhone/iPad: install to the Home Screen first (iOS 16.4+)",
        "Alerts are always recorded here",
    ):
        assert text in HTML or text in script
    assert "enablePushNotifications" in script
    assert "applicationServerKey" in script
    assert "urlBase64ToUint8Array" in script
    assert "data-notif-event" in script
    assert "markNotificationRead" in script


def test_notification_api_requires_authentication_and_cf_csrf(client, monkeypatch):
    for method, path in (
        ("get", "/api/notifications"),
        ("get", "/api/notifications/alerts"),
        ("patch", "/api/notifications/settings"),
        ("post", "/api/notifications/silence"),
        ("post", "/api/notifications/subscriptions"),
        ("delete", "/api/notifications/subscriptions/push_fake"),
        ("post", "/api/notifications/test"),
    ):
        kwargs = {"json": {}} if method in ("patch", "post") else {}
        assert getattr(client, method)(path, **kwargs).status_code == 403, path
        assert getattr(client, method)(path, headers={"X-API-Key": "wrong"}, **kwargs).status_code == 403, path

    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")
    monkeypatch.setattr(cf_access, "verify_access_jwt", lambda token, team_domain=None, aud=None: {"email": "owner@example.com", "sub": "u1"} if token == "good-token" else None)
    cf = {"Cf-Access-Jwt-Assertion": "good-token"}
    assert client.get("/api/notifications", headers=cf).status_code == 200
    csrf = client.cookies.get("packieai_csrf")
    assert csrf
    no_csrf = client.patch("/api/notifications/settings", headers=cf, json={"master_enabled": True})
    assert no_csrf.status_code == 403 and "CSRF" in no_csrf.json()["detail"]
    with_csrf = client.patch("/api/notifications/settings", headers={**cf, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}, json={"master_enabled": True})
    assert with_csrf.status_code == 200
    assert client.get("/api/notifications", headers=cf).status_code == 200


def test_cf_operator_owns_only_their_registered_devices(client, monkeypatch):
    _enable_push(monkeypatch)
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")

    def fake(token, team_domain=None, aud=None):
        if token == "owner-a":
            return {"email": "owner-a@example.com", "sub": "a"}
        if token == "owner-b":
            return {"email": "owner-b@example.com", "sub": "b"}
        return None

    monkeypatch.setattr(cf_access, "verify_access_jwt", fake)
    a_headers = {"Cf-Access-Jwt-Assertion": "owner-a"}
    b_headers = {"Cf-Access-Jwt-Assertion": "owner-b"}
    csrf = client.cookies.get("packieai_csrf") or ""
    if not csrf:
        assert client.get("/api/notifications", headers=a_headers).status_code == 200
        csrf = client.cookies.get("packieai_csrf")
    post_headers = {**a_headers, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}
    resp = client.post("/api/notifications/subscriptions", headers=post_headers, json={"subscription": _browser_subscription(), "label": "Owner A phone"})
    assert resp.status_code == 201
    sub_id = resp.json()["subscription_id"]
    assert any(d["subscription_id"] == sub_id for d in client.get("/api/notifications", headers=a_headers).json()["subscriptions"])
    b_list = client.get("/api/notifications", headers=b_headers).json()
    assert all(d["subscription_id"] != sub_id for d in b_list["subscriptions"])
    assert client.delete(f"/api/notifications/subscriptions/{sub_id}", headers={**b_headers, "X-PackieAI-CSRF": csrf, "Origin": "http://testserver"}).status_code == 404
    assert client.get("/api/notifications", headers=a_headers).headers.get("cache-control") == "no-store"
    assert client.get("/dashboard/", headers=a_headers).headers.get("cache-control") == "no-store"
    assert client.get("/api/notifications", headers={"Cf-Access-Jwt-Assertion": "expired"}).status_code == 403


# --- Settings, silence, quiet hours and event preferences ------------------------------------


def test_silence_quick_expiry_indefinite_clear_and_alerts_continue(client):
    db = SessionLocal()
    try:
        t0 = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
        push.update_settings(db, {"master_enabled": True, "quiet_hours_enabled": False}, now=t0)
        state = push.set_silence(db, {"minutes": 60}, now=t0)
        assert state["silence_active"] is True
        assert state["silence"]["ends_at"] == (t0 + timedelta(minutes=60)).isoformat()
        assert push.evaluate_suppression(push.get_settings_row(db), "incoming_message", t0 + timedelta(minutes=30))[:2] == (True, "suppressed")
        assert push.evaluate_suppression(push.get_settings_row(db), "incoming_message", t0 + timedelta(minutes=61))[0] is False

        # Alerts are still created while silenced and are not sent later after silence ends.
        alert = push.record_event(db, "verification_message", conversation_id=7, now=t0 + timedelta(minutes=5))
        db.commit()
        assert alert is not None and alert.push_status == "suppressed" and alert.push_reason == "silenced"
        assert alert.title == "Verification message alert"
        # Simulated expiry and dispatch does not send an alert created during silence.
        sent = []
        summary = push.dispatch_pending_alerts(db, now=t0 + timedelta(minutes=61), sender=lambda *args: sent.append(args))
        assert summary["processed"] == 0 and sent == []
        listed = push.list_alerts(db)
        assert listed["total"] >= 1 and listed["unread"] >= 1
        assert push.mark_alerts_read(db, [alert.alert_id]) == 1
        assert push.list_alerts(db)["unread"] == 0

        # Indefinite silence stays active until cleared.
        state = push.set_silence(db, {"indefinite": True}, now=t0)
        assert state["silence"]["indefinite"] is True and state["silence_active"] is True
        assert push.silence_status(push.get_settings_row(db), t0 + timedelta(days=365))["active"] is True
        state = push.set_silence(db, {"clear": True}, now=t0 + timedelta(minutes=1))
        assert state["silence_active"] is False
        assert push.evaluate_suppression(push.get_settings_row(db), "incoming_message", t0 + timedelta(minutes=2))[0] is False
    finally:
        db.close()

    for minutes in (60, 480, 1440):
        resp = client.post("/api/notifications/silence", headers=HEADERS, json={"minutes": minutes})
        assert resp.status_code == 200 and resp.json()["silence_active"] is True
    resp = client.post("/api/notifications/silence", headers=HEADERS, json={"indefinite": True})
    assert resp.status_code == 200 and resp.json()["silence"]["indefinite"] is True
    resp = client.post("/api/notifications/silence", headers=HEADERS, json={"clear": True})
    assert resp.status_code == 200 and resp.json()["silence_active"] is False
    assert client.post("/api/notifications/silence", headers=HEADERS, json={"minutes": 0}).status_code == 422
    assert client.post("/api/notifications/silence", headers=HEADERS, json={"until": "2020-01-01T00:00:00Z"}).status_code == 422


def test_quiet_hours_use_configured_timezone_and_cross_midnight(client):
    db = SessionLocal()
    try:
        push.update_settings(db, {
            "master_enabled": True, "quiet_hours_enabled": True,
            "quiet_start": "22:00", "quiet_end": "07:00", "timezone": "America/New_York",
        })
        row = push.get_settings_row(db)
        # 03:00 UTC in January is 22:00 EST (quiet starts), 12:00 UTC is 07:00 EST (quiet ends).
        assert push.is_quiet_now(row, datetime(2026, 1, 15, 3, 0, tzinfo=timezone.utc)) is True
        assert push.is_quiet_now(row, datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)) is False
        assert push.is_quiet_now(row, datetime(2026, 1, 15, 2, 59, tzinfo=timezone.utc)) is False
        # DST: 02:00 UTC in July is 22:00 EDT.
        assert push.is_quiet_now(row, datetime(2026, 7, 15, 2, 0, tzinfo=timezone.utc)) is True
        assert push.is_quiet_now(row, datetime(2026, 7, 15, 11, 0, tzinfo=timezone.utc)) is False  # 07:00 EDT
        assert push.evaluate_suppression(row, "incoming_message", datetime(2026, 7, 15, 2, 30, tzinfo=timezone.utc)) == (True, "suppressed", "quiet_hours")
    finally:
        db.close()
    bad = client.patch("/api/notifications/settings", headers=HEADERS, json={"timezone": "Not/AZone"})
    assert bad.status_code == 422
    bad = client.patch("/api/notifications/settings", headers=HEADERS, json={"quiet_start": "25:00"})
    assert bad.status_code == 422
    good = client.patch("/api/notifications/settings", headers=HEADERS, json={
        "quiet_hours_enabled": True, "quiet_start": "22:00", "quiet_end": "07:00", "timezone": "Europe/London",
    })
    assert good.status_code == 200
    assert good.json()["quiet_hours"]["timezone"] == "Europe/London"


def test_event_preferences_master_off_and_suppressed_alerts_are_recorded(client):
    required = {"incoming_message", "needs_human_review", "delivery_failure", "verification_message", "provider_outage", "budget_alert"}
    status = client.get("/api/notifications", headers=HEADERS).json()
    assert required.issubset({e["key"] for e in status["settings"]["events"]})
    assert status["delivery_guaranteed"] is False and status["server"]["delivery_guaranteed"] is False
    assert "never include message text" in status["settings"]["privacy_note"].lower()

    resp = client.patch("/api/notifications/settings", headers=HEADERS, json={"event_preferences": {"incoming_message": False}})
    assert resp.status_code == 200
    db = SessionLocal()
    try:
        a1 = push.record_event(db, "incoming_message", conversation_id=1)
        a2 = push.record_event(db, "needs_human_review", conversation_id=1)
        db.commit()
        assert a1.push_status == "suppressed" and a1.push_reason == "event_disabled"
        assert a2.push_status == "pending"
    finally:
        db.close()

    resp = client.patch("/api/notifications/settings", headers=HEADERS, json={"master_enabled": False, "event_preferences": {"incoming_message": True}})
    assert resp.status_code == 200
    db = SessionLocal()
    try:
        a3 = push.record_event(db, "incoming_message")
        db.commit()
        assert a3.push_status == "suppressed" and a3.push_reason == "master_off"
    finally:
        db.close()
    listed = client.get("/api/notifications/alerts", headers=HEADERS).json()
    assert listed["total"] >= 2
    assert client.get("/api/notifications/alerts?event_type=bogus", headers=HEADERS).status_code == 422


# --- Device subscription, removal, dispatch, privacy -----------------------------------------


def test_subscription_storage_removal_and_validation_are_secure(client, monkeypatch):
    _enable_push(monkeypatch)
    sub = _browser_subscription()
    resp = client.post("/api/notifications/subscriptions", headers=HEADERS, json={"subscription": sub, "label": "Synthetic phone"})
    assert resp.status_code == 201
    data = resp.json()
    sub_id = data["subscription_id"]
    assert data["active"] is True and data["delivery_guaranteed"] is False
    assert "endpoint" not in data and "p256dh" not in data and "auth" not in data and "keys" not in data

    db = SessionLocal()
    try:
        row = db.query(PushSubscription).filter_by(subscription_id=sub_id).one()
        assert row.endpoint_encrypted and row.endpoint_encrypted != sub["endpoint"]
        assert row.p256dh_encrypted and row.auth_encrypted
        assert row.owner == "api-key-operator"
        assert push.remove_subscription(db, sub_id, "other-operator") is None
        assert db.query(PushSubscription).filter_by(subscription_id=sub_id).one().disabled_at is None
    finally:
        db.close()

    # Invalid hosts and keys are rejected. Known push-service hosts only.
    assert client.post("/api/notifications/subscriptions", headers=HEADERS, json={"subscription": {**sub, "endpoint": "http://fcm.googleapis.com/x"}}).status_code == 422
    assert client.post("/api/notifications/subscriptions", headers=HEADERS, json={"subscription": {**sub, "endpoint": "https://evil.example.com/push"}}).status_code == 422
    assert client.post("/api/notifications/subscriptions", headers=HEADERS, json={"subscription": {**sub, "keys": {"p256dh": "bad", "auth": "bad"}}}).status_code == 422

    listed = client.get("/api/notifications", headers=HEADERS).json()
    assert any(d["subscription_id"] == sub_id for d in listed["subscriptions"])
    assert "endpoint" not in json.dumps(listed["subscriptions"])

    removed = client.delete(f"/api/notifications/subscriptions/{sub_id}", headers=HEADERS)
    assert removed.status_code == 200 and removed.json()["removed"] is True
    db = SessionLocal()
    try:
        row = db.query(PushSubscription).filter_by(subscription_id=sub_id).one()
        assert row.disabled_at is not None and row.disabled_reason == "operator_removed"
        assert row.endpoint_encrypted is None and row.p256dh_encrypted is None and row.auth_encrypted is None
    finally:
        db.close()
    assert client.delete(f"/api/notifications/subscriptions/{sub_id}", headers=HEADERS).status_code == 404
    # A second unsubscribe/removal is safe and reports not found.
    assert client.delete("/api/notifications/subscriptions/not-real", headers=HEADERS).status_code == 404


def test_push_registration_requires_server_configuration(client, monkeypatch):
    monkeypatch.setattr(settings, "PUSH_NOTIFICATIONS_ENABLED", False)
    resp = client.post("/api/notifications/subscriptions", headers=HEADERS, json={"subscription": _browser_subscription()})
    assert resp.status_code == 503


def test_web_push_encryption_vapid_and_mocked_sender(monkeypatch):
    private_pem, public_b64 = _enable_push(monkeypatch)
    sub = _browser_subscription()
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_bytes = private_key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    auth = os.urandom(16)
    payload = b'{"title":"New incoming message","body":"Open PackieAI to review."}'
    body = push.encrypt_web_push_payload(payload, _b64(public_bytes), _b64(auth))
    assert len(body) > 86
    salt = body[:16]
    record_size = int.from_bytes(body[16:20], "big")
    id_len = body[20]
    server_public = body[21:21 + id_len]
    ciphertext = body[21 + id_len:]
    assert record_size == 4096 and id_len == 65 and server_public[0] == 4
    shared = private_key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), server_public))
    ikm = push._hkdf_extract(auth, shared)
    key_material = push._hkdf_expand(ikm, b"WebPush: info\x00" + public_bytes + server_public, 32)
    prk = push._hkdf_extract(salt, key_material)
    cek = push._hkdf_expand(prk, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = push._hkdf_expand(prk, b"Content-Encoding: nonce\x00", 12)
    plaintext = AESGCM(cek).decrypt(nonce, ciphertext, None)
    assert plaintext == payload + b"\x02"

    # VAPID JWT is signed with ES256 and has the endpoint origin as audience.
    endpoint = sub["endpoint"]
    auth_header = push._vapid_authorization(endpoint, push._load_vapid_private_key(), public_b64)
    assert auth_header.startswith("vapid t=") and ", k=" in auth_header
    token = auth_header.split("t=")[1].split(",")[0]
    pub_key = serialization.load_pem_private_key(private_pem.encode(), password=None).public_key()
    claims = pyjwt.decode(token, pub_key, algorithms=["ES256"], audience="https://fcm.googleapis.com")
    assert claims["sub"] == "mailto:test-operator@example.com"
    assert claims["exp"] > claims["iat"] if "iat" in claims else claims["exp"] > 0

    captured = {}

    class FakeResponse:
        status_code = 201

    def fake_post(url, content=None, headers=None, timeout=None, follow_redirects=None):
        captured.update({"url": url, "content": content, "headers": headers})
        return FakeResponse()

    monkeypatch.setattr(push.httpx, "post", fake_post)
    assert push.send_web_push(endpoint, sub["keys"]["p256dh"], sub["keys"]["auth"], {"title": "Test", "body": "Open"}) == 201
    assert captured["headers"]["Content-Encoding"] == "aes128gcm"
    assert captured["headers"]["Authorization"].startswith("vapid t=")

    class GoneResponse:
        status_code = 410

    monkeypatch.setattr(push.httpx, "post", lambda *a, **k: GoneResponse())
    with pytest.raises(push.PushSendError) as err:
        push.send_web_push(endpoint, sub["keys"]["p256dh"], sub["keys"]["auth"], {"title": "Test"})
    assert err.value.status_code == 410


def test_pending_alert_dispatch_uses_private_payload_and_expires_gone_devices(client, monkeypatch):
    _enable_push(monkeypatch)
    sub = _browser_subscription()
    resp = client.post("/api/notifications/subscriptions", headers=HEADERS, json={"subscription": sub, "label": "Test phone"})
    assert resp.status_code == 201
    sub_id = resp.json()["subscription_id"]
    db = SessionLocal()
    try:
        secret_code = "482913"
        alert = push.record_event(db, "verification_message", conversation_id=42, project_id="proj-synthetic", dedupe_key="verification:test-1")
        assert alert is not None
        db.commit()
        sent = []

        def fake_sender(endpoint, p256dh, auth, payload):
            sent.append({"endpoint": endpoint, "p256dh": p256dh, "auth": auth, "payload": payload})
            return 201

        summary = push.dispatch_pending_alerts(db, sender=fake_sender)
        assert summary["sent"] == 1
        assert len(sent) == 1
        bogus = json.dumps(sent[0]["payload"])
        for forbidden in (secret_code, "+1415", "proj-synthetic", "conversation", "message text"):
            assert forbidden not in bogus
        assert sent[0]["payload"]["title"] == "Verification message alert"
        assert sent[0]["payload"]["url"] == "/dashboard/#inbox"
        assert "code is not included" in sent[0]["payload"]["body"]
        db.refresh(alert)
        assert alert.push_status == "sent" and alert.push_success_count == 1
        assert alert.push_reason is None
    finally:
        db.close()

    # A permanent push-service failure (410 Gone) disables the device and clears secrets.
    db = SessionLocal()
    try:
        alert2 = push.record_event(db, "delivery_failure", conversation_id=42, dedupe_key="delivery:test-1")
        db.commit()

        def gone_sender(*args):
            raise push.PushSendError("gone", 410)

        summary = push.dispatch_pending_alerts(db, sender=gone_sender)
        assert summary["failed"] == 1
        db.refresh(alert2)
        assert alert2.push_status == "failed"
        sub_row = db.query(PushSubscription).filter_by(subscription_id=sub_id).one()
        assert sub_row.disabled_at is not None and sub_row.disabled_reason == "expired_or_unsubscribed"
        assert sub_row.endpoint_encrypted is None and sub_row.p256dh_encrypted is None and sub_row.auth_encrypted is None
        # Next alert sees no active device and stays in the dashboard history.
        alert3 = push.record_event(db, "verification_message", dedupe_key="verification:test-2")
        db.commit()
        summary = push.dispatch_pending_alerts(db, sender=lambda *args: sent.append(args))
        assert summary["no_device"] == 1
        db.refresh(alert3)
        assert alert3.push_status == "no_device" and alert3.push_reason == "no_registered_device"
    finally:
        db.close()


# --- Event integration and privacy ----------------------------------------------------------


def test_webhook_incoming_and_verification_alerts_never_expose_content(client):
    handle = "+1415" + str(uuid.uuid4().int)[:6]
    secret_text = "Your bank verification code is 482913. Call me back at " + handle
    _send_webhook(client, handle, secret_text, reply="Oh dear, I cannot find my glasses.")
    db = SessionLocal()
    try:
        alerts = db.query(OperatorAlert).order_by(OperatorAlert.id.asc()).all()
        types = [a.event_type for a in alerts]
        # Verification-like messages use the dedicated verification alert only; they do
        # not also create a generic incoming-message alert or trigger an AI reply.
        assert "incoming_message" not in types
        assert "verification_message" in types
        for alert in alerts:
            blob = json.dumps(push.serialize_alert(alert))
            assert "482913" not in blob
            assert handle not in blob
            assert "verification code is" not in blob.lower()
            assert alert.title in {meta["title"] for meta in push.EVENT_TYPES.values()}
        verification = [a for a in alerts if a.event_type == "verification_message"][0]
        assert "code is not included" in verification.body.lower()
    finally:
        db.close()
    listed = client.get("/api/notifications/alerts", headers=HEADERS).json()
    assert listed["total"] >= 1
    assert "482913" not in json.dumps(listed)


def test_failed_manual_delivery_creates_private_alert(client):
    space, _, _, _ = _send_webhook(client, "+1415" + str(uuid.uuid4().int)[:6], "Hello there.", reply="Oh hello.")
    db = SessionLocal()
    try:
        conv = next(c for c in db.query(Conversation).filter_by(space_id=space).order_by(Conversation.id.asc()).all())
        fake = SimpleNamespace(configured=True, send_text=AsyncMock(side_effect=RuntimeError("synthetic delivery failure")))
        result = asyncio.run(inbox_control.send_manual_message(db, conv, "Synthetic operator message secret-xyz", actor="synthetic", client=fake))
        assert result["state"] in (outbox.FAILED, outbox.UNKNOWN)
        alerts = db.query(OperatorAlert).filter_by(event_type="delivery_failure").all()
        assert alerts
        for alert in alerts:
            blob = json.dumps(push.serialize_alert(alert))
            assert "secret-xyz" not in blob
            assert "Synthetic operator message" not in blob
            assert alert.conversation_id == conv.id
    finally:
        db.close()


def test_provider_outage_and_budget_alerts_are_recorded():
    from src.ai import provider_manager

    db = SessionLocal()
    try:
        old_threshold = settings.AI_MODAL_CIRCUIT_FAILURE_THRESHOLD if hasattr(settings, "AI_MODAL_CIRCUIT_FAILURE_THRESHOLD") else None
        settings.AI_MODAL_CIRCUIT_FAILURE_THRESHOLD = 1
        provider_manager.record_failure(db, provider_manager.MODAL, error_code="synthetic_timeout", nonretryable=True)
        outage = db.query(OperatorAlert).filter_by(event_type="provider_outage").all()
        assert outage and "provider" in outage[0].title.lower()
        # Budget alert path is exercised through the same private event helper.
        push.record_event(db, "budget_alert", dedupe_key="budget:synthetic:test")
        db.commit()
        budget = db.query(OperatorAlert).filter_by(event_type="budget_alert").all()
        assert budget and "budget" in budget[0].title.lower()
        # Repeat provider failure in the same hour deduplicates the alert.
        before = db.query(OperatorAlert).filter_by(event_type="provider_outage").count()
        provider_manager.record_failure(db, provider_manager.MODAL, error_code="synthetic_timeout", nonretryable=True)
        assert db.query(OperatorAlert).filter_by(event_type="provider_outage").count() == before
    finally:
        if old_threshold is not None:
            settings.AI_MODAL_CIRCUIT_FAILURE_THRESHOLD = old_threshold
        db.close()


def test_node_syntax_check_for_dashboard_script(tmp_path):
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    result = subprocess.run([node, "--check", "-"], input=_script(), text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    # Service worker syntax is checked separately because it is not inline.
    sw_result = subprocess.run([node, "--check", str(STATIC / "sw.js")], text=True, capture_output=True, timeout=30)
    assert sw_result.returncode == 0, sw_result.stderr
