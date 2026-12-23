"""Tests for the messaging honeypot (Photon webhook, personas, intel, tracked links, exports)."""

import base64
import io
import re
import time
import zipfile
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    Conversation,
    ConversationMessage,
    IntelEntity,
    Persona,
    TrackedHit,
    TrackedLink,
    User,
    WebhookEvent,
)
from src.main import app
from src.messaging import intel
from src.messaging.photon import (
    build_multipart_related,
    compute_webhook_signature,
    verify_photon_webhook,
)

API_HEADERS = {"X-API-Key": "test-api-key"}
WEBHOOK_SECRET = "whsec_" + base64.b64encode(b"unit-test-secret-key").decode()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _make_fake_photon():
    fake = SimpleNamespace(configured=True, send_text=AsyncMock(return_value={"id": "pho_msg_out_1"}))
    return fake


def _event(
    *,
    message_id="pho_msg_in_1",
    event_id="pho_evt_1",
    platform="imessage",
    handle="+15557650101",
    agent_handle="+15557650199",
    space_id="pho_spc_1",
    agent_id="pho_usr_agent_1",
    content=None,
    space_kind="direct",
    sent_kind="human",
):
    return {
        "id": event_id,
        "type": "message.received",
        "apiVersion": "2026-07-01",
        "source": f"{platform}.photon",
        "timestamp": "2026-07-01T12:00:00.000Z",
        "data": {
            "projectId": "pho_prj_test",
            "object": {
                "id": message_id,
                "projectId": "pho_prj_test",
                "platform": platform,
                "status": "received",
                "content": content or {"type": "text", "format": "plain", "text": "hi"},
                "metadata": {},
                "sentBy": {"id": f"pho_usr_{message_id}", "kind": sent_kind, "handle": handle},
                "receivedBy": {"id": agent_id, "kind": "agent", "handle": agent_handle},
                "space": {"id": space_id, "kind": space_kind},
                "createdAt": "2026-07-01T12:00:00.000Z",
            },
        },
    }


def _post_webhook(client, event, secret=WEBHOOK_SECRET, tamper_signature=False):
    import json

    raw = json.dumps(event).encode("utf-8")
    ts = str(int(time.time()))
    signature = compute_webhook_signature(secret, event["id"], ts, raw)
    if tamper_signature:
        signature = compute_webhook_signature(secret, event["id"], ts, raw + b"x")
    headers = {
        "content-type": "application/json",
        "webhook-id": event["id"],
        "webhook-timestamp": ts,
        "webhook-signature": f"v1,{signature}",
    }
    return client.post("/webhooks/photon", content=raw, headers=headers)


# --- Photon client helpers ---


def test_webhook_signature_verify_and_tamper():
    body = b'{"hello":"world"}'
    ts = str(int(time.time()))
    sig = compute_webhook_signature(WEBHOOK_SECRET, "evt_1", ts, body)
    headers = {"webhook-id": "evt_1", "webhook-timestamp": ts, "webhook-signature": f"v1,{sig}"}
    assert verify_photon_webhook(body, headers, WEBHOOK_SECRET) is True
    assert verify_photon_webhook(body + b"!", headers, WEBHOOK_SECRET) is False
    assert verify_photon_webhook(body, headers, "whsec_" + base64.b64encode(b"other").decode()) is False
    # Expired timestamp is rejected
    old_ts = str(int(time.time()) - 3600)
    old_sig = compute_webhook_signature(WEBHOOK_SECRET, "evt_1", old_ts, body)
    old_headers = {"webhook-id": "evt_1", "webhook-timestamp": old_ts, "webhook-signature": f"v1,{old_sig}"}
    assert verify_photon_webhook(body, old_headers, WEBHOOK_SECRET) is False
    # Multiple signatures (rotation) - one matches
    headers_multi = dict(headers)
    headers_multi["webhook-signature"] = f"v1,bogus v1,{sig}"
    assert verify_photon_webhook(body, headers_multi, WEBHOOK_SECRET) is True
    # Missing secret / headers
    assert verify_photon_webhook(body, headers, "") is False
    assert verify_photon_webhook(body, {}, WEBHOOK_SECRET) is False


def test_multipart_related_has_two_parts():
    body, content_type = build_multipart_related(b"fakepng", "photo.png", "image/png")
    assert content_type.startswith("multipart/related; boundary=")
    boundary = content_type.split("boundary=")[1].strip('"')
    assert body.count(f"--{boundary}".encode()) == 3  # 2 parts + closing marker
    assert b'"sizeBytes": 7' in body
    assert b"fakepng" in body


# --- Intel extraction + scoring ---


def test_extract_intel_all_kinds():
    text = (
        "Call me at (415) 555-0199 or visit https://scampay.example/claim?x=1. "
        "Send gift cards or Zelle. BTC: bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq. "
        "ETH: 0x52908400098527886E0F7030069857D2E4169EE7. Cash App: $ScamPay123. "
        "Routing 021000021 account number 1234567890. Email help@scampay.example"
    )
    found = {(i["kind"], i["value"]) for i in intel.extract_intel(text)}
    kinds = {k for k, _ in found}
    assert "phone" in kinds
    assert ("phone", "+14155550199") in found
    assert ("url", "https://scampay.example/claim?x=1") in found
    assert any(k == "wallet_btc" and v.startswith("bc1") for k, v in found)
    assert ("wallet_eth", "0x52908400098527886e0f7030069857d2e4169ee7") in found
    assert ("cashapp", "$scampay123") in found
    assert ("routing_number", "021000021") in found
    assert ("bank_account", "1234567890") in found
    assert ("email", "help@scampay.example") in found
    assert ("payment_method", "gift_card") in found
    assert ("payment_method", "zelle") in found


def test_score_scam_text():
    score, category = intel.score_scam_text("You have won a prize! Send a gift card to claim your prize")
    assert score >= 0.7
    assert category == "lottery"
    score, category = intel.score_scam_text("Hi, are we still meeting tomorrow at 3?")
    assert score == 0.0
    assert category is None
    score, category = intel.score_scam_text("This is the IRS, you have an arrest warrant and must pay now")
    assert score >= 0.7
    assert category == "government"


# --- Webhook + agent flow ---


def test_webhook_rejects_bad_signature(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    event = _event()
    response = _post_webhook(client, event, tamper_signature=True)
    assert response.status_code == 400
    db = SessionLocal()
    try:
        assert db.query(WebhookEvent).count() == 0
        assert db.query(Conversation).count() == 0
    finally:
        db.close()


def test_honeypot_imessage_flow(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Oh dear, a gift card? Which store should I buy it from?")
    scam_text = (
        "Hello dear, this is your bank. Your account has been suspended. "
        "Please verify your account with a gift card. Call me at (415) 555-0199."
    )
    event = _event(content={"type": "text", "format": "plain", "text": scam_text})

    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        response = _post_webhook(client, event)
        assert response.status_code == 200
        assert response.json()["ok"] is True
        assert fake.send_text.await_count == 1
        call = fake.send_text.await_args.kwargs
        assert call["space_id"] == "pho_spc_1"
        assert call["sender_id"] == "pho_usr_agent_1"
        assert "gift card" in call["text"].lower()
        assert call["idempotency_key"] == "reply-pho_msg_in_1"
        assert reply_mock.await_count == 1
        system_prompt = reply_mock.await_args.args[1]
        assert "HONEYPOT MISSION" in system_prompt
        assert "YOUR FAKE IDENTITY" in system_prompt
        assert "Social Security Number" in system_prompt and "routing number" in system_prompt

        # Duplicate delivery is acknowledged and does not reply twice
        dup = _post_webhook(client, event)
        assert dup.status_code == 200
        assert dup.json().get("duplicate") is True
        assert fake.send_text.await_count == 1

    db = SessionLocal()
    try:
        conv = db.query(Conversation).one()
        assert conv.channel == "imessage"
        assert conv.peer_handle == "+15557650101"
        assert conv.is_scam is True
        assert conv.scam_score >= 0.5
        assert conv.scam_type == "bank_fraud"
        assert conv.persona_key in {
            "elderly_cardholder", "eccentric_grandma", "confused_cia_agent",
            "confused_tech_guy", "bureaucratic_clerk",
        }
        # Fake identity is created once and saved on the conversation
        from src.messaging.fake_identity import luhn_valid
        ident = (conv.metadata_json or {}).get("identity")
        assert ident and luhn_valid(ident["card_number"])
        assert re.match(r"^\d{3}-\d{2}-\d{4}$", ident["ssn"])
        assert re.match(r"^\d{9}$", ident["routing_number"])
        assert conv.message_count == 2
        messages = db.query(ConversationMessage).filter_by(conversation_id=conv.id).order_by(ConversationMessage.id).all()
        assert [m.direction for m in messages] == ["inbound", "outbound"]
        assert messages[1].external_id == "pho_msg_out_1"
        kinds = {e.kind for e in db.query(IntelEntity).filter_by(conversation_id=conv.id).all()}
        assert {"sender_handle", "phone", "payment_method"} <= kinds
        # Mentioned callback number is recorded as a suspected number
        from src.core.models import ScamNumber
        assert db.query(ScamNumber).filter_by(phone_number="+14155550199").first() is not None
        # Webhook event marked processed
        ev = db.query(WebhookEvent).filter_by(event_id="pho_evt_1").first()
        assert ev is not None and ev.processed is True
    finally:
        db.close()

    # Admin APIs see the conversation and evidence
    listing = client.get("/api/conversations", headers=API_HEADERS)
    assert listing.status_code == 200
    items = listing.json()["items"]
    assert len(items) == 1
    conv_id = items[0]["id"]
    assert items[0]["peer_handle"] == "+15557650101"

    detail = client.get(f"/api/conversations/{conv_id}", headers=API_HEADERS).json()
    assert len(detail["messages"]) == 2
    assert len(detail["intel"]) >= 2

    transcript = client.get(f"/api/conversations/{conv_id}/transcript.txt", headers=API_HEADERS)
    assert transcript.status_code == 200
    assert "Scammer: Hello dear" in transcript.text
    assert "Bot: Oh dear, a gift card?" in transcript.text

    csv_resp = client.get("/api/export/scammers.csv", headers=API_HEADERS)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "+15557650101" in csv_resp.text
    assert "gift_card" in csv_resp.text
    assert f"/api/conversations/{conv_id}/audio" in csv_resp.text

    # API key required
    assert client.get("/api/conversations").status_code == 403
    assert client.get("/api/export/scammers.csv").status_code == 403


def test_whatsapp_uses_same_honeypot(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Oh hello, who is this?")
    event = _event(
        event_id="pho_evt_wa_1",
        message_id="pho_msg_wa_1",
        platform="whatsapp",
        handle="+15557650303",
        space_id="pho_spc_wa_1",
        content={"type": "text", "format": "plain", "text": "Congratulations! You have won a lottery prize."},
    )
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        response = _post_webhook(client, event)
        assert response.status_code == 200
        assert fake.send_text.await_count == 1

    db = SessionLocal()
    try:
        conv = db.query(Conversation).one()
        assert conv.channel == "whatsapp"
        assert conv.space_id == "pho_spc_wa_1"
        assert conv.is_scam is True
        assert conv.scam_type == "lottery"
    finally:
        db.close()


def test_trusted_user_gets_plain_reply(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    reg = client.post("/api/users", json={"phone_number": "+15557650202", "name": "Owner"}, headers=API_HEADERS)
    assert reg.status_code == 201
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="should not be called")
    event = _event(
        event_id="pho_evt_trusted",
        message_id="pho_msg_trusted",
        handle="+15557650202",
        space_id="pho_spc_trusted",
        content={"type": "text", "format": "plain", "text": "Send me a gift card right now, urgent!"},
    )
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        assert _post_webhook(client, event).status_code == 200
        assert reply_mock.await_count == 0
        assert fake.send_text.await_count == 1
        assert "trusted list" in fake.send_text.await_args.kwargs["text"]

    db = SessionLocal()
    try:
        conv = db.query(Conversation).one()
        assert conv.mode == "trusted"
        assert conv.is_scam is True  # evidence is still scored and recorded
    finally:
        db.close()


def test_ignores_agent_messages_groups_and_unknown_events(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    with patch("src.messaging.agent.photon_client", fake):
        assert _post_webhook(client, _event(event_id="evt_a", sent_kind="agent")).status_code == 200
        assert _post_webhook(client, _event(event_id="evt_b", space_kind="group")).status_code == 200
        delivered = {
            "id": "evt_delivered",
            "type": "message.delivered",
            "data": {"object": {"id": "pho_msg_x"}},
        }
        resp = _post_webhook(client, delivered)
        assert resp.status_code == 200
        assert fake.send_text.await_count == 0
    db = SessionLocal()
    try:
        assert db.query(Conversation).count() == 0
    finally:
        db.close()


def test_fake_identity_is_valid_and_consistent():
    from src.messaging.fake_identity import (
        generate_identity, luhn_valid,
    )

    a = generate_identity("+15557650101|imessage", "elderly_cardholder")
    b = generate_identity("+15557650101|imessage", "elderly_cardholder")
    c = generate_identity("+15557650999|imessage", "elderly_cardholder")
    assert a == b
    assert a["card_number"] != c["card_number"]
    assert luhn_valid(a["card_number"]) and len(a["card_number"]) == 16
    assert a["card_number"].startswith("4")
    assert re.match(r"^\d{3}-\d{2}-\d{4}$", a["ssn"])
    area = int(a["ssn"][:3])
    assert 100 <= area <= 899 and area != 666
    routing = a["routing_number"]
    assert re.match(r"^\d{9}$", routing)
    digits = [int(d) for d in routing]
    assert (3 * (digits[0] + digits[3] + digits[6]) + 7 * (digits[1] + digits[4] + digits[7]) + (digits[2] + digits[5] + digits[8])) % 10 == 0
    assert a["zip"] and a["state"] and a["address"] and a["email"].count("@") == 1


def test_fake_identity_stays_same_for_same_conversation(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Sure, dear.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        e1 = _event(content={"type": "text", "format": "plain", "text": "What is your social security number?"})
        assert _post_webhook(client, e1).status_code == 200
        e2 = _event(
            event_id="pho_evt_2", message_id="pho_msg_in_2",
            content={"type": "text", "format": "plain", "text": "And your card number and address?"},
        )
        assert _post_webhook(client, e2).status_code == 200
    prompts = [call.args[1] for call in reply_mock.await_args_list]
    assert len(prompts) == 2
    import re as _re
    ssn1 = _re.search(r"Social Security Number: ([0-9-]+)", prompts[0]).group(1)
    ssn2 = _re.search(r"Social Security Number: ([0-9-]+)", prompts[1]).group(1)
    card1 = _re.search(r"Debit card: (\d+)", prompts[0]).group(1)
    card2 = _re.search(r"Debit card: (\d+)", prompts[1]).group(1)
    assert ssn1 == ssn2 and card1 == card2


def test_random_persona_sticks_to_same_number_and_picks_its_photo(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Oh dear, here you go.")
    picks = iter(["eccentric_grandma", "confused_tech_guy"])
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock), \
         patch("src.messaging.agent.pick_persona_key", lambda db: next(picks)):
        # Same number, two messages: persona is chosen once and kept
        e1 = _event(content={"type": "text", "format": "plain", "text": "Hi, can you send me a photo of your card?"})
        assert _post_webhook(client, e1).status_code == 200
        e2 = _event(
            event_id="pho_evt_2", message_id="pho_msg_in_2",
            content={"type": "text", "format": "plain", "text": "Please send a photo of the card now."},
        )
        assert _post_webhook(client, e2).status_code == 200
        assert fake.send_text.await_count == 2
        sent_text = fake.send_text.await_args.kwargs["text"]
        token = re.search(r"/t/([A-Za-z0-9]+)", sent_text).group(1)

        # A different number gets the next random persona
        other = _event(
            event_id="pho_evt_3", message_id="pho_msg_in_3", handle="+15557650999",
            space_id="pho_spc_9", agent_id="pho_usr_agent_9",
            content={"type": "text", "format": "plain", "text": "Hello?"},
        )
        assert _post_webhook(client, other).status_code == 200

    db = SessionLocal()
    try:
        convs = db.query(Conversation).order_by(Conversation.id.asc()).all()
        assert [c.persona_key for c in convs] == ["eccentric_grandma", "confused_tech_guy"]
        grandma_id = convs[0].id
    finally:
        db.close()

    # The tracked photo matches the conversation's persona
    page = client.get(f"/t/{token}")
    assert page.status_code == 200
    photo = client.get(f"/t/{token}/photo.jpg?view=1")
    assert photo.status_code == 200
    with open("src/static/photos/eccentric_grandma.jpg", "rb") as f:
        assert photo.content == f.read()

    # In "photo" preview mode the og:image is present and works for preview bots
    monkeypatch.setattr(settings, "TRACKED_PREVIEW", "photo")
    rich = client.get(f"/t/{token}")
    assert 'property="og:image"' in rich.text
    assert "photo could not be displayed" not in rich.text.lower()
    assert client.get(f"/t/{token}/photo.jpg").status_code == 200

    # Checking the conversation detail still shows the stored persona
    detail = client.get(f"/api/conversations/{grandma_id}", headers=API_HEADERS).json()
    assert detail["persona_key"] == "eccentric_grandma"


# --- Tracked evidence links, hits, number pools ---


def test_tracked_link_hits_geo_and_pools(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    # Client IP headers are only trusted when the operator enables the proxy setting.
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", True)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Sure, here is what you asked for.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        event = _event(
            content={
                "type": "text",
                "format": "plain",
                "text": "Please take a photo of your card and send it to me. Visit https://scam-pay.example/claim",
            }
        )
        assert _post_webhook(client, event).status_code == 200
        sent_text = fake.send_text.await_args.kwargs["text"]
        match = re.search(r"/t/([A-Za-z0-9]+)", sent_text)
        assert match, f"tracked link missing from reply: {sent_text}"
        token = match.group(1)

        # Second scammer handle shares the same link and script -> pool
        event2 = _event(
            event_id="pho_evt_2",
            message_id="pho_msg_in_2",
            handle="+15557650404",
            agent_handle="+15557650199",
            space_id="pho_spc_2",
            agent_id="pho_usr_agent_2",
            content={
                "type": "text",
                "format": "plain",
                "text": "Please take a photo of your card and send it to me. Visit https://scam-pay.example/claim",
            },
        )
        assert _post_webhook(client, event2).status_code == 200

    # Scammer opens the link from a phone
    hit = client.get(
        f"/t/{token}",
        headers={
            "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1",
            "x-forwarded-for": "8.8.8.8",
            "cf-ipcountry": "NG",
            "cf-ipcity": "Lagos",
            "accept-language": "en-NG,en;q=0.9",
        },
    )
    assert hit.status_code == 200
    assert "text/html" in hit.headers["content-type"]
    assert f"/t/{token}.png" in hit.text  # tracking pixel embedded
    assert f"/t/{token}/photo.jpg" in hit.text  # shows a photo of a person, not a card

    # Tease mode: bare photo URL is a 404 (preview bots get no image), the page uses ?view=1
    assert client.get(f"/t/{token}/photo.jpg").status_code == 404
    assert "photo could not be displayed" in hit.text.lower()
    assert 'property="og:image"' not in hit.text
    photo = client.get(f"/t/{token}/photo.jpg?view=1")
    assert photo.status_code == 200
    assert photo.headers["content-type"] == "image/jpeg"
    assert client.get("/t/does-not-exist/photo.jpg?view=1").status_code == 404

    # Link-preview bot fetches it -> flagged as bot, not used for location
    bot_hit = client.get(f"/t/{token}", headers={"user-agent": "facebookexternalhit/1.1"})
    assert bot_hit.status_code == 200

    pixel = client.get(f"/t/{token}.png", headers={"user-agent": "Mozilla/5.0"})
    assert pixel.status_code == 200
    assert pixel.headers["content-type"] == "image/png"

    assert client.get("/t/does-not-exist").status_code == 404

    db = SessionLocal()
    try:
        link = db.query(TrackedLink).filter_by(token=token).one()
        assert link.conversation_id is not None
        hits = db.query(TrackedHit).filter_by(link_id=link.id).order_by(TrackedHit.id).all()
        real_hits = [h for h in hits if not h.is_bot and h.hit_type == "link"]
        bot_hits = [h for h in hits if h.is_bot]
        assert len(real_hits) == 1
        assert real_hits[0].country == "NG"
        assert real_hits[0].city == "Lagos"
        assert real_hits[0].ip == "8.8.8.8"
        assert "iPhone" in real_hits[0].user_agent
        assert len(bot_hits) == 1
    finally:
        db.close()

    pools = client.get("/api/intel/pools", headers=API_HEADERS)
    assert pools.status_code == 200
    data = pools.json()
    shared = {(c["kind"], c["value"]) for c in data["clusters"]}
    assert ("url", "https://scam-pay.example/claim") in shared
    url_cluster = next(c for c in data["clusters"] if c["value"] == "https://scam-pay.example/claim")
    assert set(url_cluster["handles"]) == {"+15557650101", "+15557650404"}
    assert url_cluster["handle_count"] == 2
    # Same opening script from two handles
    assert any(c["handle_count"] == 2 for c in data["script_clusters"])

    # CSV includes the tracked location (non-bot hits only)
    csv_resp = client.get("/api/export/scammers.csv?include_all=true", headers=API_HEADERS)
    assert "NG" in csv_resp.text
    assert "Lagos" in csv_resp.text


# --- Personas & users admin ---


def test_personas_crud_and_conversation_persona_switch(client):
    listing = client.get("/api/personas", headers=API_HEADERS)
    assert listing.status_code == 200
    personas = listing.json()
    assert len(personas) >= 5
    assert sum(1 for p in personas if p["is_default"]) == 1
    old_default = next(p for p in personas if p["is_default"])

    created = client.post("/api/personas", json={
        "key": "grumpy_farmer",
        "name": "Grumpy Farmer",
        "description": "Test persona",
        "system_prompt": "You are a grumpy farmer who never answers questions directly and keeps talking about the weather.",
        "greeting": "Yep?",
        "is_default": True,
    }, headers=API_HEADERS)
    assert created.status_code == 201
    new_persona = created.json()
    assert new_persona["is_default"] is True

    # Duplicate key rejected
    dup = client.post("/api/personas", json={
        "key": "grumpy_farmer", "name": "Dup", "system_prompt": "You are a duplicate persona used for tests.",
    }, headers=API_HEADERS)
    assert dup.status_code == 400

    # Previous default is no longer default
    refreshed = {p["key"]: p for p in client.get("/api/personas", headers=API_HEADERS).json()}
    assert refreshed[old_default["key"]]["is_default"] is False

    # Cannot delete default persona
    assert client.delete(f"/api/personas/{new_persona['id']}", headers=API_HEADERS).status_code == 400

    # Update prompt + deactivate
    patched = client.patch(f"/api/personas/{new_persona['id']}", json={
        "system_prompt": "You are a grumpy farmer who talks only about turnips and never answers questions.",
        "is_default": False,
        "is_active": False,
    }, headers=API_HEADERS)
    assert patched.status_code == 200
    assert "turnips" in patched.json()["system_prompt"]
    assert patched.json()["is_active"] is False

    deleted = client.delete(f"/api/personas/{new_persona['id']}", headers=API_HEADERS)
    assert deleted.status_code == 200

    # Old default can now be deleted (not default anymore) -> set it back first
    client.patch(f"/api/personas/{old_default['id']}", json={"is_default": True}, headers=API_HEADERS)
    assert client.delete(f"/api/personas/{old_default['id']}", headers=API_HEADERS).status_code == 400

    # Personas are protected by the API key
    assert client.get("/api/personas").status_code == 403


def test_users_add_update_remove(client):
    created = client.post("/api/users", json={
        "phone_number": "+15557650505", "name": "Alice", "email": "alice@example.com",
    }, headers=API_HEADERS)
    assert created.status_code == 201
    user_id = created.json()["id"]

    users = client.get("/api/users", headers=API_HEADERS)
    assert users.status_code == 200
    assert any(u["id"] == user_id for u in users.json())

    updated = client.patch(f"/api/users/{user_id}", json={"name": "Alice B", "notification_enabled": False},
                           headers=API_HEADERS)
    assert updated.status_code == 200
    assert updated.json()["name"] == "Alice B"
    assert updated.json()["notification_enabled"] is False

    removed = client.delete(f"/api/users/{user_id}", headers=API_HEADERS)
    assert removed.status_code == 200
    assert all(u["id"] != user_id for u in client.get("/api/users", headers=API_HEADERS).json())
    assert client.get("/api/users").status_code == 403


def test_conversation_detail_patch_and_bundle(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Oh my, tell me more.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        assert _post_webhook(client, _event(content={
            "type": "text", "format": "plain",
            "text": "Send me a Zelle payment or your account will be closed.",
        })).status_code == 200

    conv_id = client.get("/api/conversations", headers=API_HEADERS).json()["items"][0]["id"]
    patched = client.patch(f"/api/conversations/{conv_id}", json={
        "persona_key": "eccentric_grandma", "status": "closed", "notes": "reported to FTC",
    }, headers=API_HEADERS)
    assert patched.status_code == 200
    assert patched.json()["persona_key"] == "eccentric_grandma"
    assert patched.json()["status"] == "closed"
    assert patched.json()["notes"] == "reported to FTC"
    assert client.get(f"/api/conversations/{conv_id}", headers=API_HEADERS).json()["notes"] == "reported to FTC"

    bad = client.patch(f"/api/conversations/{conv_id}", json={"persona_key": "nope"}, headers=API_HEADERS)
    assert bad.status_code == 400

    from fastapi import HTTPException
    with patch("src.api.admin_routes._render_conversation_audio", AsyncMock(side_effect=HTTPException(503, "no tts"))):
        bundle = client.get(f"/api/conversations/{conv_id}/bundle.zip", headers=API_HEADERS)
    assert bundle.status_code == 200
    assert bundle.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(bundle.content)) as zf:
        names = set(zf.namelist())
        assert {"transcript.txt", "conversation.json", "messages.json", "evidence.json", "tracked_hits.json", "audio_note.txt"} <= names
        assert "+15557650101" in zf.read("transcript.txt").decode()

    stats = client.get("/api/stats", headers=API_HEADERS)
    assert stats.status_code == 200
    assert stats.json()["conversations"] == 1
    assert stats.json()["scam_conversations"] == 1
    assert stats.json()["intel_entities"] >= 1


def test_integrations_status_hides_secrets(client, monkeypatch):
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-secret-value")
    monkeypatch.setattr(settings, "PHOTON_API_KEY", "pho_sk_secret")
    monkeypatch.setattr(settings, "PHOTON_PROJECT_ID", "pho_prj_test")
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "STT_PROVIDER", "openai")
    monkeypatch.setattr(settings, "TTS_PROVIDER", "elevenlabs")
    monkeypatch.setattr(settings, "ELEVENLABS_API_KEY", "")
    response = client.get("/api/integrations", headers=API_HEADERS)
    assert response.status_code == 200
    data = response.json()["integrations"]
    by_key = {i["key"]: i for i in data}
    assert by_key["llm"]["configured"] is True
    assert by_key["photon"]["configured"] is True
    assert by_key["tts"]["configured"] is False
    assert by_key["stt"]["configured"] is True
    assert by_key["twilio"]["configured"] is False
    assert "sk-secret-value" not in response.text
    assert "pho_sk_secret" not in response.text
    assert WEBHOOK_SECRET not in response.text
    assert client.get("/api/integrations").status_code == 403


def test_transfer_webhook_dials_configured_number(client, monkeypatch):
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", "")
    monkeypatch.setattr(settings, "TRANSFER_NUMBER", "+15557650909")
    monkeypatch.setattr(settings, "TWILIO_PHONE_NUMBER", "+15557650900")
    response = client.post("/telephony/transfer", data={"From": "+15557650101", "CallSid": "CA_T"})
    assert response.status_code == 200
    assert "<Dial" in response.text
    assert "+15557650909" in response.text
    assert "callerId=\"+15557650900\"" in response.text

    monkeypatch.setattr(settings, "TRANSFER_NUMBER", "")
    response = client.post("/telephony/transfer", data={"From": "+15557650101", "CallSid": "CA_T2"})
    assert response.status_code == 200
    assert "not configured" in response.text.lower()


def test_dashboard_and_favicon(client):
    page = client.get("/dashboard/")
    assert page.status_code == 200
    assert "/dashboard/favicon.svg" in page.text
    favicon = client.get("/dashboard/favicon.svg")
    assert favicon.status_code == 200
    assert "svg" in favicon.headers["content-type"]
    root_icon = client.get("/favicon.ico")
    assert root_icon.status_code == 200
    # PWA: manifest, service worker and icons
    assert "manifest.webmanifest" in page.text
    manifest = client.get("/dashboard/manifest.webmanifest")
    assert manifest.status_code == 200
    data = manifest.json()
    assert data["start_url"] == "/dashboard/"
    assert data["display"] == "standalone"
    assert len(data["icons"]) >= 2
    sw = client.get("/dashboard/sw.js")
    assert sw.status_code == 200
    assert "javascript" in sw.headers["content-type"]
    for icon in ("icon-192.png", "icon-512.png", "apple-touch-icon.png"):
        assert client.get(f"/dashboard/{icon}").status_code == 200


def test_reply_delay_looks_human(monkeypatch):
    import random
    from src.messaging.agent import compute_reply_delay

    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "REPLY_DELAY_MIN", 3.0)
    monkeypatch.setattr(settings, "REPLY_DELAY_MAX", 20.0)
    monkeypatch.setattr(settings, "REPLY_TYPING_CPS", 14.0)

    rng = random.Random(7)
    short = compute_reply_delay("Hi", rng)
    long = compute_reply_delay("Oh dear, let me find my glasses. " * 20, rng)
    assert short >= 3.0
    assert long <= 20.0
    assert short < long or short == 3.0

    # Never an instant reply when delay is enabled
    assert compute_reply_delay("hello", rng) >= 3.0

    # Disabled when the bounds are zero
    monkeypatch.setattr(settings, "REPLY_DELAY_MIN", 0.0)
    monkeypatch.setattr(settings, "REPLY_DELAY_MAX", 0.0)
    assert compute_reply_delay("hello", rng) == 0.0

    # Tests never sleep
    monkeypatch.setattr(settings, "ENV", "testing")
    monkeypatch.setattr(settings, "REPLY_DELAY_MIN", 3.0)
    monkeypatch.setattr(settings, "REPLY_DELAY_MAX", 20.0)
    assert compute_reply_delay("hello", rng) == 0.0


def test_edge_tts_free_provider(client, monkeypatch, tmp_path):
    import asyncio
    import sys
    import types
    from src.core import tts_engine

    captured = {}

    class FakeCommunicate:
        def __init__(self, text, voice):
            captured["text"] = text
            captured["voice"] = voice

        async def save(self, path):
            with open(path, "wb") as f:
                f.write(b"ID3fake-mp3")

    fake_mod = types.ModuleType("edge_tts")
    fake_mod.Communicate = FakeCommunicate
    monkeypatch.setitem(sys.modules, "edge_tts", fake_mod)
    monkeypatch.delenv("EDGE_TTS_VOICE", raising=False)

    out = tmp_path / "edge.mp3"
    result = asyncio.run(tts_engine._synthesize_tts_edge_async("hello there", str(out)))
    assert result == str(out)
    assert out.read_bytes() == b"ID3fake-mp3"
    assert captured == {"text": "hello there", "voice": "en-US-GuyNeural"}

    # The integration status page reports edge TTS as configured without any API key
    monkeypatch.setattr(settings, "TTS_PROVIDER", "edge")
    data = client.get("/api/integrations", headers=API_HEADERS).json()["integrations"]
    tts = next(i for i in data if i["key"] == "tts")
    assert tts["configured"] is True
    assert "edge" in tts["name"]


def test_stt_openai_provider_falls_back_to_local(client, monkeypatch, tmp_path):
    import importlib
    stt = importlib.import_module("src.nlp.transcribe_audio")

    monkeypatch.setattr(settings, "STT_PROVIDER", "openai")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-test")
    calls = {"openai": 0, "local": 0}

    def fake_openai(path):
        calls["openai"] += 1
        return "hello from hosted whisper"

    def fake_local(path):
        calls["local"] += 1
        return "hello from local whisper"

    monkeypatch.setattr(stt, "_transcribe_openai", fake_openai)
    monkeypatch.setattr(stt, "_transcribe_local", fake_local)
    assert stt.transcribe_audio("x.wav") == "hello from hosted whisper"
    assert calls == {"openai": 1, "local": 0}

    def broken_openai(path):
        raise RuntimeError("network down")

    monkeypatch.setattr(stt, "_transcribe_openai", broken_openai)
    assert stt.transcribe_audio("x.wav") == "hello from local whisper"
    assert calls["local"] == 1
