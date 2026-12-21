"""Tests for the administrator-approved public live feed and phone-number privacy."""

import json
import re
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.cf_access import _is_public_path
from src.core.database import SessionLocal
from src.core.models import (
    Contact,
    Conversation,
    ConversationMessage,
    IntelEntity,
    PublicShowcase,
    ScamClassification,
)
from src.main import app
from src.showcase import manager

HEADERS = {"X-API-Key": "test-api-key"}
SECRET_PHONE = "+14025550123"
HONEYPOT_PHONE = "+19472254324"


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def clean_showcase(client, monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", HONEYPOT_PHONE)

    def wipe():
        db = SessionLocal()
        try:
            db.query(PublicShowcase).delete()
            db.query(ScamClassification).delete()
            db.query(Contact).delete()
            db.commit()
        finally:
            db.close()

    wipe()
    yield
    wipe()


def _make_conversation(channel="whatsapp", phone=SECRET_PHONE, persona_key=None, with_contact=True):
    db = SessionLocal()
    try:
        conv = Conversation(
            channel=channel,
            space_id="space-showcase",
            agent_id=HONEYPOT_PHONE,
            peer_handle=phone,
            peer_display_name="Scammer Display",
            persona_key=persona_key,
            is_scam=True,
            scam_type="financial",
            message_count=6,
            metadata_json={},
        )
        db.add(conv)
        db.flush()
        messages = [
            ("inbound", "Hello dear, this is your bank fraud team. Call us back at " + phone + " right now."),
            ("outbound", "Oh no, what happened? Is this number safe?"),
            ("inbound", "You must act fast. Send funds to wallet bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh or call +1 (402) 555-0123."),
            ("outbound", "Let me check with my family first."),
            ("inbound", "Do not tell anyone. Also call our research line " + HONEYPOT_PHONE + " and email help@evil-pay.example."),
            ("outbound", "I will think about it."),
        ]
        for direction, text in messages:
            db.add(ConversationMessage(
                conversation_id=conv.id,
                direction=direction,
                sender_handle=phone if direction == "inbound" else "our-agent",
                text=text,
                content_type="text",
            ))
        db.add_all([
            IntelEntity(conversation_id=conv.id, kind="phone", value=phone, raw_value=phone),
            IntelEntity(conversation_id=conv.id, kind="phone", value=HONEYPOT_PHONE, raw_value=HONEYPOT_PHONE),
            IntelEntity(conversation_id=conv.id, kind="url", value="https://evil-pay.example/claim?id=999", raw_value="https://evil-pay.example/claim?id=999"),
            IntelEntity(conversation_id=conv.id, kind="wallet", value="bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
            IntelEntity(conversation_id=conv.id, kind="email", value="help@evil-pay.example"),
            IntelEntity(conversation_id=conv.id, kind="bank_account", value="123456789012"),
        ])
        if with_contact:
            contact = Contact(
                contact_uid="CT-" + uuid.uuid4().hex[:10].upper(),
                phone_number=phone,
                normalized_phone=phone,
                platform="whatsapp",
                display_name="Scammer Display",
            )
            db.add(contact)
            db.flush()
            conv.metadata_json = {"contact_id": contact.id}
            db.add(ScamClassification(contact_id=contact.id, category="financial", label="probable_scam", is_primary=True, is_current=True))
        db.commit()
        return conv.id
    finally:
        db.close()


def _approve(client, conv_id, **extra):
    payload = {"conversation_id": conv_id, "title": "Fake bank fraud call", "summary": "A scammer asks for crypto and a callback."}
    payload.update(extra)
    return client.post("/api/showcase", json=payload, headers=HEADERS)


def _all_text(obj):
    return json.dumps(obj)


def _assert_no_phone_numbers(payload):
    text = _all_text(payload).lower()
    for raw in (
        "4025550123", "14025550123", "19472254324", "9472254324",
        "555-0123", "5550123", "tel:", "whatsapp:+", "peer_handle", "agent_id",
        "contact_id", "conversation_id", "case_id", "tracked_links", "space-showcase",
        "127.0.0.1", "scam.packieai.help/api/t/",
    ):
        assert raw not in text, f"leaked {raw!r}"
    # No phone-shaped 10-15 digit run remains in public values.
    for field in ("title", "summary"):
        assert not re.search(r"\d[\d\s().\-]{8,}\d", str(payload.get(field) or ""))


# --- Auth ---

def test_admin_showcase_endpoints_require_api_key(client):
    assert client.get("/api/showcase").status_code == 403
    assert client.post("/api/showcase", json={"conversation_id": 1}).status_code == 403
    assert client.patch("/api/showcase/1", json={"status": "removed"}).status_code == 403
    assert client.delete("/api/showcase/1").status_code == 403
    assert client.get("/api/showcase", headers=HEADERS).status_code == 200


def test_public_feed_needs_no_api_key_and_is_public_for_cf_access(client):
    assert _is_public_path("/api/public/showcase") is True
    assert _is_public_path("/api/showcase") is False
    resp = client.get("/api/public/showcase")
    assert resp.status_code == 200
    body = resp.json()
    assert body["items"] == []
    assert body["count"] == 0
    assert "noindex" in resp.headers.get("x-robots-tag", "")
    assert "no-store" in resp.headers.get("cache-control", "")


def test_cors_allows_public_site_origin(client):
    resp = client.get("/api/public/showcase", headers={"Origin": "https://packieai.help"})
    assert resp.headers.get("access-control-allow-origin") == "https://packieai.help"


# --- Approval & privacy ---

def test_approve_publishes_sanitized_snapshot_and_hides_phone_numbers(client):
    conv_id = _make_conversation()
    resp = _approve(client, conv_id, title="Scam call from +14025550123", summary="They asked me to call +1 (402) 555-0123.")
    assert resp.status_code == 201, resp.text
    admin_item = resp.json()
    assert admin_item["status"] == "published"
    assert admin_item["conversation_id"] == conv_id
    assert admin_item["classification"] == "Probable scam"

    public = client.get("/api/public/showcase").json()
    assert public["count"] == 1
    item = public["items"][0]
    _assert_no_phone_numbers(item)
    assert manager.PHONE_PLACEHOLDER in json.dumps(item)
    # Phone indicator is present only as hidden; other safe indicators are masked.
    phone_inds = [i for i in item["indicators"] if i["kind"] == "phone"]
    assert phone_inds and all(i["value"] == "hidden" for i in phone_inds)
    link = next(i for i in item["indicators"] if i["kind"] == "link")
    assert link["value"] == "evil-pay.example"
    wallet = next(i for i in item["indicators"] if i["kind"] == "wallet")
    assert "..." in wallet["value"] and wallet["value"] != "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
    email = next(i for i in item["indicators"] if i["kind"] == "email")
    assert email["value"].startswith("h***@")
    bank = next(i for i in item["indicators"] if i["kind"] == "bank")
    assert bank["value"] == "hidden"
    assert item["channel"] == "WhatsApp"
    assert item["messages"][0]["role"] == "scammer"
    assert item["messages"][1]["role"] == "persona"
    assert item["published_at"]
    # Admin snapshot copy is also sanitized. The admin payload may carry the private conversation ID.
    _assert_no_phone_numbers({k: v for k, v in admin_item.items() if k != "conversation_id"})


def test_nothing_is_public_before_approval_and_removed_items_disappear(client):
    approved_id = _make_conversation()
    hidden_id = _make_conversation(phone="+15557650199")
    _approve(client, approved_id, title="Approved story")
    public = client.get("/api/public/showcase").json()
    assert public["count"] == 1
    assert public["items"][0]["title"] == "Approved story"

    showcase_id = client.get(f"/api/showcase?conversation_id={approved_id}", headers=HEADERS).json()["items"][0]["id"]
    removed = client.patch(f"/api/showcase/{showcase_id}", json={"status": "removed"}, headers=HEADERS)
    assert removed.status_code == 200
    assert removed.json()["status"] == "removed"
    assert client.get("/api/public/showcase").json()["count"] == 0

    # The unapproved conversation was never visible.
    all_ids = [i["uid"] for i in client.get("/api/showcase", headers=HEADERS).json()["items"]]
    assert len(all_ids) == 1

    # Republishing brings it back, then delete removes it permanently.
    client.patch(f"/api/showcase/{showcase_id}", json={"status": "published"}, headers=HEADERS)
    assert client.get("/api/public/showcase").json()["count"] == 1
    assert client.delete(f"/api/showcase/{showcase_id}", headers=HEADERS).status_code == 200
    assert client.get("/api/public/showcase").json()["count"] == 0
    assert client.get("/api/showcase", headers=HEADERS).json()["total"] == 0


def test_duplicate_approval_and_short_conversation_validation(client):
    conv_id = _make_conversation()
    assert _approve(client, conv_id).status_code == 201
    dup = _approve(client, conv_id)
    assert dup.status_code == 409
    assert "already" in dup.json()["detail"].lower()

    assert _approve(client, 999999).status_code == 404
    assert client.post("/api/showcase", json={}, headers=HEADERS).status_code == 422

    # Conversation with fewer than two text messages cannot be approved.
    db = SessionLocal()
    try:
        short = Conversation(channel="sms", space_id="short", peer_handle="+15550001111", message_count=1)
        db.add(short)
        db.flush()
        db.add(ConversationMessage(conversation_id=short.id, direction="inbound", text="hi", content_type="text"))
        db.commit()
        short_id = short.id
    finally:
        db.close()
    resp = _approve(client, short_id)
    assert resp.status_code == 422
    assert "two text messages" in resp.json()["detail"].lower()


def test_edit_refresh_scrubs_phone_numbers_and_never_leaks_private_fields(client):
    conv_id = _make_conversation()
    approved = _approve(client, conv_id).json()
    showcase_id = approved["id"]

    edited = client.patch(
        f"/api/showcase/{showcase_id}",
        json={"title": "Call +15557650199 now", "summary": "Secret line: +1-402-555-0123"},
        headers=HEADERS,
    )
    assert edited.status_code == 200
    item = client.get("/api/public/showcase").json()["items"][0]
    _assert_no_phone_numbers(item)
    assert manager.PHONE_PLACEHOLDER in item["title"]
    assert manager.PHONE_PLACEHOLDER in item["summary"]

    # A new private message containing a phone number is only public after refresh, still sanitized.
    db = SessionLocal()
    try:
        db.add(ConversationMessage(
            conversation_id=conv_id, direction="inbound",
            text="New demand: wire money or call +1 555 765 0199", content_type="text",
        ))
        db.add(IntelEntity(conversation_id=conv_id, kind="phone", value="+15557650199"))
        db.commit()
    finally:
        db.close()
    before = client.get("/api/public/showcase").json()["items"][0]
    assert "+1 555 765 0199" not in json.dumps(before)
    assert "New demand" not in json.dumps(before)  # snapshot is stable until refresh

    refreshed = client.post(f"/api/showcase/{showcase_id}/refresh", json={}, headers=HEADERS)
    assert refreshed.status_code == 200
    item = client.get("/api/public/showcase").json()["items"][0]
    _assert_no_phone_numbers(item)
    assert manager.PHONE_PLACEHOLDER in json.dumps(item)
    assert "5557650199" not in json.dumps(item)

    # Private fields are absent from the public response.
    raw = json.dumps(item)
    for forbidden in ("peer_handle", "peer_display_name", "space_id", "contact_uid", "evidence", "tracked", "is_scam", "metadata"):
        assert forbidden not in raw


def test_public_site_has_no_phone_number_or_tel_link():
    root = Path(__file__).resolve().parents[2] / "site"
    html = (root / "index.html").read_text(encoding="utf-8")
    script = (root / "script.js").read_text(encoding="utf-8")
    readme = (root / "README.md").read_text(encoding="utf-8")
    combined = (html + script).lower()
    assert "tel:" not in combined
    assert "scam.packieai.help/dashboard" not in combined
    assert "open dashboard" not in combined
    assert "4025324053" not in combined.replace(" ", "").replace("-", "")
    assert "(402)" not in html
    assert "19472254324" not in combined
    assert "402" not in readme or "4053" not in readme
    # No phone-shaped text in any public site file.
    for name in ("index.html", "style.css", "script.js", "README.md"):
        text = (root / name).read_text(encoding="utf-8")
        assert not re.search(r"\+?\d?[\s.\-]?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b", text), name
    assert 'id="live-feed"' in html
    assert "api/public/showcase" in script
    assert "scrubPhones" in script
    assert "data-api-base" in html


def test_public_docs_have_no_phone_numbers_or_demo_line():
    repo = Path(__file__).resolve().parents[2]
    dist = (repo / "docs" / "DISTRIBUTION.md").read_text(encoding="utf-8")
    assert "HONEYPOT_CONTACT_NUMBER=+" not in dist
    assert "+15550000000" not in dist
    plan = (repo / "docs" / "BUSINESS_PLAN.md").read_text(encoding="utf-8").lower()
    assert "demo line" not in plan
    assert "demo number" not in plan
    assert not re.search(r"\+?\d?[\s.\-]?\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}\b", dist)
