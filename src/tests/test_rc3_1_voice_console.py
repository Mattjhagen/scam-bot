"""RC3.1 human-in-the-loop voice console synthetic prototype tests.

Uses synthetic calls, contacts, evidence, memory and mocked/changed settings only.
No live Twilio/Photon calls, forwarding changes, credentials, or production access.
"""

import time
import uuid

import jwt as pyjwt
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from twilio.request_validator import RequestValidator

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    CallRecord,
    Case,
    ContactMemory,
    Conversation,
    ConversationMessage,
    EvidenceItem,
    MemoryFact,
    SecurityEvent,
)
from src.evidence import vault
from src.main import app
from src.memory import contact_memory
from src.telephony import voice_console

AUTH = {"X-API-Key": "test-api-key"}
PROJECT_A = "proj-voice-a"
PROJECT_B = "proj-voice-b"


@pytest.fixture(autouse=True)
def console_settings(monkeypatch):
    monkeypatch.setattr(settings, "ENV", "testing")
    monkeypatch.setattr(settings, "PHOTON_PROJECT_ID", PROJECT_A)
    monkeypatch.setattr(settings, "VOICE_CONSOLE_ENABLED", True)
    monkeypatch.setattr(settings, "VOICE_CONSOLE_LIVE_ANSWER_ENABLED", False)
    monkeypatch.setattr(settings, "VOICE_FORWARDING_ENABLED", False)
    monkeypatch.setattr(settings, "VOICE_CONSOLE_SYNTHETIC_ENABLED", False)
    monkeypatch.setattr(settings, "VOICE_CONSOLE_TOKEN_TTL_SECONDS", 300)
    monkeypatch.setattr(settings, "VOICE_CONSOLE_OPERATOR_ID", "operator-a")
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", "test_twilio_token")
    monkeypatch.setattr(settings, "PUBLIC_HOST", "scam.packieai.help")
    monkeypatch.setattr(settings, "TWILIO_ACCOUNT_SID", "")
    monkeypatch.setattr(settings, "TWILIO_API_KEY_SID", "")
    monkeypatch.setattr(settings, "TWILIO_API_KEY_SECRET", "")
    monkeypatch.setattr(settings, "TWILIO_TWIML_APP_SID", "")
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _seed_contact(
    db,
    phone,
    project=PROJECT_A,
    *,
    name="Synthetic Caller",
    text="I paid with a gift card and I need the refund today.",
    evidence_text="Synthetic prior text evidence.",
):
    contact = contact_memory.get_or_create_contact(
        db, "imessage", phone, project_id=project, commit=False,
    )
    contact.display_name = name
    conv = Conversation(
        channel="imessage",
        space_id=f"pho_spc_{uuid.uuid4().hex[:8]}",
        peer_handle=phone,
        peer_display_name=name,
        mode="honeypot",
        message_count=1,
        metadata_json={"contact_id": contact.id, "project_id": project},
    )
    db.add(conv)
    db.flush()
    msg = ConversationMessage(
        conversation_id=conv.id,
        direction="inbound",
        sender_handle=phone,
        text=text,
        external_id=f"pho_msg_{uuid.uuid4().hex[:8]}",
    )
    db.add(msg)
    db.flush()
    contact_memory.ingest_inbound(db, contact, conv, msg, text)
    contact_memory.ensure_investigation_case(db, contact)
    case_id = contact_case_id = contact.case_id
    evidence = vault.add_evidence(
        db,
        evidence_type="text_message",
        source="photon",
        channel="imessage",
        case_id=case_id,
        conversation_id=conv.id,
        content_text=evidence_text,
        provider_message_id=f"pho_msg_{uuid.uuid4().hex[:8]}",
        phone=phone,
        meta={"project_id": project},
        commit=False,
    )
    meta = dict(contact.metadata_json or {})
    cls_meta = dict(meta.get("classification") or {})
    cls_meta["contradictory_evidence"] = [
        {"phrase": "bank", "message_id": msg.id, "quote": "Caller said they work at a bank"}
    ]
    cls_meta["operator_review"] = {
        "status": "needs_more_evidence", "reviewed_by": "operator-a", "note": "Check account claim",
    }
    meta["classification"] = cls_meta
    meta["known_inconsistencies"] = [f"Caller gave two different account numbers ({project})"]
    contact.metadata_json = meta
    db.commit()
    db.refresh(contact)
    db.refresh(evidence)
    return contact, conv, msg, evidence, contact_case_id


def _token(client, project=PROJECT_A, operator=None, api_key=True):
    headers = dict(AUTH) if api_key else {}
    if operator is not None:
        headers["X-Test-Operator"] = operator
    response = client.post(
        "/api/voice-console/token",
        json={"project_id": project},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _create_incoming(client, phone, *, project=PROJECT_A, headers=None, call_sid=None):
    body = {"from_number": phone, "to_number": "+16282982802"}
    if call_sid:
        body["call_sid"] = call_sid
    response = client.post(
        "/api/voice-console/synthetic/incoming",
        json=body,
        headers=headers or AUTH,
    )
    assert response.status_code == 201, response.text
    return response.json()["call"]


def _sign(url, form):
    return RequestValidator("test_twilio_token").compute_signature(url, form)


def test_scoped_token_is_short_lived_and_keeps_twilio_secrets_server_side(client):
    response = client.post("/api/voice-console/token", json={"project_id": PROJECT_A}, headers=AUTH)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["mode"] == "synthetic"
    assert data["live_audio_enabled"] is False
    assert data["twilio_voice_token"] is None
    assert data["expires_in"] == 300
    assert set(data["scopes"]) == {voice_console.READ_SCOPE, voice_console.CONTROL_SCOPE}
    assert data["project_id"] == PROJECT_A
    assert data["operator"] == "operator-a"
    assert "test_twilio_token" not in response.text
    assert "TWILIO_AUTH_TOKEN" not in data

    claims = voice_console.decode_console_token(data["token"])
    assert claims and claims["sub"] == "operator-a"
    assert claims["project_id"] == PROJECT_A
    assert claims["exp"] - claims["iat"] == 300

    # Primary operator authentication is required to mint tokens.
    assert client.post("/api/voice-console/token", json={}).status_code in (401, 403)


def test_token_validation_rejects_expired_tampered_and_wrong_scope(client):
    data = _token(client)
    bad_token = data["token"][:-2] + "xx"
    assert client.get("/api/voice-console/calls", headers={"Authorization": f"Bearer {bad_token}"}).status_code == 401

    now = int(time.time())
    expired = pyjwt.encode(
        {
            "sub": "operator-a", "scope": "voice_console:read voice_console:control",
            "project_id": PROJECT_A, "iat": now - 600, "nbf": now - 600, "exp": now - 60,
            "jti": "expired-test", "aud": voice_console.TOKEN_AUDIENCE,
            "iss": voice_console.TOKEN_ISSUER, "token_type": voice_console.TOKEN_TYPE,
        },
        settings.API_KEY, algorithm="HS256",
    )
    assert client.get("/api/voice-console/calls", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

    read_only = voice_console.mint_console_token("operator-a", PROJECT_A, scopes=[voice_console.READ_SCOPE])
    assert client.get(
        "/api/voice-console/calls", headers={"Authorization": f"Bearer {read_only['token']}"},
    ).status_code == 200
    # A read-only token cannot inject or control calls.
    denied = client.post(
        "/api/voice-console/synthetic/incoming",
        json={"from_number": "+15550001111"},
        headers={"Authorization": f"Bearer {read_only['token']}"},
    )
    assert denied.status_code == 403

    # A token scoped to project A cannot request project B.
    denied_project = client.get(
        f"/api/voice-console/calls?project_id={PROJECT_B}",
        headers={"Authorization": f"Bearer {data['token']}"},
    )
    assert denied_project.status_code == 403


def test_live_browser_token_mint_is_gated_and_uses_server_side_voice_grant(client, monkeypatch):
    # Live answering off -> synthetic mode only.
    off = _token(client)
    assert off["mode"] == "synthetic" and off["twilio_voice_token"] is None

    monkeypatch.setattr(settings, "VOICE_CONSOLE_LIVE_ANSWER_ENABLED", True)
    monkeypatch.setattr(settings, "TWILIO_ACCOUNT_SID", "AC" + "0" * 32)
    monkeypatch.setattr(settings, "TWILIO_API_KEY_SID", "SK" + "0" * 32)
    monkeypatch.setattr(settings, "TWILIO_API_KEY_SECRET", "synthetic-api-key-secret")
    monkeypatch.setattr(settings, "TWILIO_TWIML_APP_SID", "AP" + "0" * 32)
    response = client.post("/api/voice-console/token", json={"project_id": PROJECT_A}, headers=AUTH)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["mode"] == "twilio_voice"
    assert data["live_audio_enabled"] is True
    assert data["twilio_voice_token"]
    assert "test_twilio_token" not in response.text
    assert "synthetic-api-key-secret" not in response.text
    decoded_twilio = pyjwt.decode(data["twilio_voice_token"], options={"verify_signature": False})
    assert decoded_twilio["grants"]["voice"]["incoming"]["allow"] is True
    assert decoded_twilio["grants"]["identity"].startswith("op_")
    assert decoded_twilio["exp"] - decoded_twilio["nbf"] <= 300

    # Live enabled without browser credentials fails closed.
    monkeypatch.setattr(settings, "TWILIO_API_KEY_SECRET", "")
    failed = client.post("/api/voice-console/token", json={"project_id": PROJECT_A}, headers=AUTH)
    assert failed.status_code == 503


def test_pre_call_briefing_resolves_project_contact_history_cases_evidence_and_memory(client):
    phone = "+15550102030"
    db = SessionLocal()
    try:
        contact_a, conv, msg, evidence, case_a = _seed_contact(
            db, phone, PROJECT_A,
            text="I paid with a gift card and I need the refund today.",
            evidence_text="Project A prior message evidence",
        )
        contact_b, _, _, _, _ = _seed_contact(
            db, phone, PROJECT_B,
            name="Other Project Caller",
            text="SECRET_PROJECT_B_HISTORY should never leak.",
            evidence_text="Project B evidence must stay isolated",
        )
        contact_a_id = contact_a.id
        contact_b_id = contact_b.id
        evidence_uid = evidence.evidence_uid
        case_number = db.query(Case).filter_by(id=case_a).one().case_number
    finally:
        db.close()

    call = _create_incoming(client, phone)
    briefing = call["briefing"]
    assert call["synthetic"] is True
    assert call["project_id"] == PROJECT_A
    assert call["state"] == "ringing"
    assert call["contact_id"] == contact_a_id
    assert briefing["private_to_operator"] is True
    assert "verify before use" in briefing["disclaimer"].lower()
    assert briefing["caller"]["contact_id"] == contact_a_id
    assert briefing["caller"]["contact_id"] != contact_b_id
    assert any("gift card" in (m.get("text") or "") for m in briefing["recent_text_history"])
    assert not any("SECRET_PROJECT_B_HISTORY" in (m.get("text") or "") for m in briefing["recent_text_history"])
    assert briefing["persistent_memory"]["long_term_summary"]
    assert any("gift card" in f["fact"] for f in briefing["persistent_memory"]["recent_facts"])
    assert briefing["risk_classification"]["confidence_type"] == "heuristic"
    assert briefing["risk_classification"]["calibrated_probability"] is None
    assert briefing["cases"] and briefing["cases"][0]["case_number"] == case_number
    assert any(e["evidence_uid"] == evidence_uid for e in briefing["evidence"])
    assert "Project B evidence" not in str(briefing["evidence"])
    details = " ".join(i["detail"] for i in briefing["known_inconsistencies"])
    assert "two different account numbers" in details
    assert "Caller said they work at a bank" in details
    assert "Check account claim" in details
    assert briefing["consent_requirements"]["transcription_requires_consent"] is True
    assert call["consent"]["basis"] == "pending"

    db = SessionLocal()
    try:
        events = [e.kind for e in db.query(SecurityEvent).all()]
        assert "voice_console_incoming_call" in events
    finally:
        db.close()

    detail = client.get(f"/api/voice-console/calls/{call['call_sid']}", headers=AUTH)
    assert detail.status_code == 200
    assert detail.json()["briefing"]["summary"] == briefing["summary"]
    db = SessionLocal()
    try:
        assert any(e.kind == "voice_console_briefing_viewed" for e in db.query(SecurityEvent).all())
    finally:
        db.close()


def test_project_isolation_for_console_tokens(client):
    phone_a = "+15550102031"
    phone_b = "+15550102032"
    db = SessionLocal()
    try:
        contact_a, *_ = _seed_contact(db, phone_a, PROJECT_A)
        contact_b, *_ = _seed_contact(db, phone_b, PROJECT_B)
        contact_a_id, contact_b_id = contact_a.id, contact_b.id
    finally:
        db.close()

    token_a = _token(client, PROJECT_A)["token"]
    token_b = _token(client, PROJECT_B)["token"]
    call_a = _create_incoming(client, phone_a, headers={"Authorization": f"Bearer {token_a}"})
    call_b = _create_incoming(client, phone_b, headers={"Authorization": f"Bearer {token_b}"})
    assert call_a["contact_id"] == contact_a_id
    assert call_b["contact_id"] == contact_b_id
    assert "SECRET" not in str(call_a["briefing"]) and PROJECT_B not in str(call_a["briefing"])

    list_a = client.get("/api/voice-console/calls", headers={"Authorization": f"Bearer {token_a}"}).json()
    list_b = client.get("/api/voice-console/calls", headers={"Authorization": f"Bearer {token_b}"}).json()
    assert [c["call_sid"] for c in list_a["items"]] == [call_a["call_sid"]]
    assert [c["call_sid"] for c in list_b["items"]] == [call_b["call_sid"]]
    assert client.get(
        f"/api/voice-console/calls/{call_b['call_sid']}",
        headers={"Authorization": f"Bearer {token_a}"},
    ).status_code == 404
    assert client.post(
        f"/api/voice-console/calls/{call_b['call_sid']}/actions",
        json={"action": "answer"},
        headers={"Authorization": f"Bearer {token_a}"},
    ).status_code == 404


def test_answer_mute_end_transcript_consent_analysis_memory_and_evidence(client):
    phone = "+15550102033"
    db = SessionLocal()
    try:
        contact, *_ = _seed_contact(db, phone, PROJECT_A)
        contact_id = contact.id
    finally:
        db.close()
    token_a = _token(client, PROJECT_A)["token"]
    auth = {"Authorization": f"Bearer {token_a}"}
    call = _create_incoming(client, phone, headers=auth)
    sid = call["call_sid"]

    # Transcript before consent and before answer is rejected.
    no_consent = client.post(
        f"/api/voice-console/calls/{sid}/transcript",
        json={"speaker": "caller", "text": "I need a gift card."}, headers=auth,
    )
    assert no_consent.status_code == 409

    answered = client.post(f"/api/voice-console/calls/{sid}/actions", json={"action": "answer"}, headers=auth)
    assert answered.status_code == 200, answered.text
    assert answered.json()["state"] == "answered"
    assert answered.json()["assigned_operator"] == "operator-a"

    blocked = client.post(
        f"/api/voice-console/calls/{sid}/transcript",
        json={"speaker": "caller", "text": "I need a gift card."}, headers=auth,
    )
    assert blocked.status_code == 409

    consent = client.post(
        f"/api/voice-console/calls/{sid}/consent",
        json={
            "ai_notice_acknowledged": True,
            "recording_consent": True,
            "transcription_consent": True,
            "basis": "notice_and_continue",
        },
        headers=auth,
    )
    assert consent.status_code == 200, consent.text
    assert consent.json()["consent"]["transcription_consent"] is True
    assert consent.json()["consent"]["basis"] == "notice_and_continue"

    t1 = client.post(
        f"/api/voice-console/calls/{sid}/transcript",
        json={"speaker": "caller", "text": "I paid with a gift card and I need the refund today. My account number is 1234."},
        headers=auth,
    )
    assert t1.status_code == 200, t1.text
    t2 = client.post(
        f"/api/voice-console/calls/{sid}/transcript",
        json={"speaker": "operator", "text": "Please repeat the payment request in your own words."},
        headers=auth,
    )
    assert t2.status_code == 200, t2.text
    assert len(t2.json()["transcript"]) == 2

    analysis = client.post(
        f"/api/voice-console/calls/{sid}/analysis",
        json={"question": "What should I ask next?"},
        headers=auth,
    )
    assert analysis.status_code == 200, analysis.text
    body = analysis.json()["analysis"]
    assert body["private_to_operator"] is True
    assert any("gift-card" in c["cue"] for c in body["risk_cues"])
    assert body["suggested_questions"]
    assert "Private AI-assisted" in body["disclaimer"]

    muted = client.post(f"/api/voice-console/calls/{sid}/actions", json={"action": "mute"}, headers=auth)
    assert muted.status_code == 200 and muted.json()["muted"] is True
    unmuted = client.post(f"/api/voice-console/calls/{sid}/actions", json={"action": "unmute"}, headers=auth)
    assert unmuted.status_code == 200 and unmuted.json()["muted"] is False

    ended = client.post(
        f"/api/voice-console/calls/{sid}/actions",
        json={"action": "end", "notes": "Caller repeated the gift-card request."},
        headers=auth,
    )
    assert ended.status_code == 200, ended.text
    final = ended.json()
    assert final["state"] == "ended"
    assert final["summary"]["text"]
    assert final["summary"]["memory_updated"] is True
    assert final["summary"]["evidence_uid"]
    assert "Caller statements" in final["summary"]["text"]
    assert "Operator notes" in final["summary"]["text"]

    db = SessionLocal()
    try:
        memory = db.query(ContactMemory).filter_by(contact_id=contact_id).one()
        assert f"Voice call {sid}" in (memory.long_term_summary or "")
        facts = db.query(MemoryFact).filter_by(contact_id=contact_id).all()
        fact_types = {f.fact_type for f in facts}
        assert "ai_summary" in fact_types
        assert "contact_statement" in fact_types
        assert any(sid in (f.fact or "") for f in facts if f.fact_type == "ai_summary")
        assert any("gift card" in (f.fact or "").lower() for f in facts if f.fact_type == "contact_statement")
        evidence = db.query(EvidenceItem).filter_by(provider_message_id=sid, evidence_type="transcript").one()
        assert evidence.source == "operator_console"
        assert evidence.case_id is not None
        assert "Caller:" in (evidence.content_text or "")
        assert evidence.ai_analysis and "gift-card" in (evidence.ai_analysis or "").lower() or "gift card" in (evidence.ai_analysis or "").lower()
        call_record = db.query(CallRecord).filter_by(call_sid=sid).one()
        assert call_record.transcript and "Caller:" in call_record.transcript
        events = [e.kind for e in db.query(SecurityEvent).all()]
        for kind in (
            "voice_console_call_action", "voice_console_consent_updated",
            "voice_console_transcript_segment", "voice_console_private_analysis",
            "voice_console_incoming_call",
        ):
            assert kind in events
    finally:
        db.close()

    # Ended calls reject further actions and transcript additions.
    assert client.post(f"/api/voice-console/calls/{sid}/actions", json={"action": "mute"}, headers=auth).status_code == 409
    assert client.post(
        f"/api/voice-console/calls/{sid}/transcript",
        json={"speaker": "caller", "text": "late"}, headers=auth,
    ).status_code == 409


def test_decline_and_assigned_operator_authorization(client):
    phone = "+15550102034"
    call = _create_incoming(client, phone)
    token_a = _token(client, PROJECT_A)["token"]
    auth_a = {"Authorization": f"Bearer {token_a}"}
    answered = client.post(f"/api/voice-console/calls/{call['call_sid']}/actions", json={"action": "answer"}, headers=auth_a)
    assert answered.status_code == 200

    # Another operator's scoped token cannot control a call assigned to operator-a.
    token_b = voice_console.mint_console_token("operator-b", PROJECT_A)["token"]
    blocked = client.post(
        f"/api/voice-console/calls/{call['call_sid']}/actions",
        json={"action": "mute"},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert blocked.status_code == 403

    declined_call = _create_incoming(client, "+15550102035")
    declined = client.post(
        f"/api/voice-console/calls/{declined_call['call_sid']}/actions",
        json={"action": "decline"}, headers=auth_a,
    )
    assert declined.status_code == 200
    assert declined.json()["state"] == "declined"
    again = client.post(
        f"/api/voice-console/calls/{declined_call['call_sid']}/actions",
        json={"action": "answer"}, headers=auth_a,
    )
    assert again.status_code == 409


def test_websocket_requires_scoped_token_and_pushes_incoming_notifications(client):
    # Missing, invalid and read-forbidden tokens are rejected before accept.
    for path in ("/api/voice-console/ws", "/api/voice-console/ws?token=not-a-token"):
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(path):
                pass
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/api/voice-console/ws?token=not-a-token"):
            pass
    assert exc_info.value.code == 1008

    token = _token(client, PROJECT_A)["token"]
    phone = "+15550102036"
    with client.websocket_connect(f"/api/voice-console/ws?token={token}") as ws:
        connected = ws.receive_json()
        assert connected["event"] == "connected"
        assert connected["project_id"] == PROJECT_A
        assert connected["operator"] == "operator-a"
        ws.send_json({"event": "ping"})
        assert ws.receive_json()["event"] == "pong"

        call = _create_incoming(client, phone, headers={"Authorization": f"Bearer {token}"})
        notification = ws.receive_json()
        assert notification["event"] == "incoming_call"
        assert notification["call"]["call_sid"] == call["call_sid"]
        assert notification["call"]["briefing"]["private_to_operator"] is True


def test_operator_voice_webhook_keeps_twilio_signature_auth_and_forwarding_off(client):
    path = "/telephony/operator-voice"
    form = {"CallSid": f"CA_{uuid.uuid4().hex[:10]}", "From": "+15550102037", "To": "+16282982802"}
    form["CallSid"] = "CA_" + uuid.uuid4().hex[:10]
    # Missing signature is rejected before anything else.
    assert client.post(path, data=form).status_code == 403

    # Default flags: forwarding OFF; signed request gets an honest disabled message, no Client dial.
    url = f"https://scam.packieai.help{path}"
    signed = client.post(path, data=form, headers={"X-Twilio-Signature": _sign(url, form)})
    assert signed.status_code == 200
    assert "not enabled" in signed.text
    assert "<Client>" not in signed.text

    # Only with explicit live-answer + forwarding flags and synthetic Twilio voice config
    # does the handler return a browser Client dial.
    settings.VOICE_CONSOLE_LIVE_ANSWER_ENABLED = True
    settings.VOICE_FORWARDING_ENABLED = True
    settings.TWILIO_ACCOUNT_SID = "AC" + "0" * 32
    settings.TWILIO_API_KEY_SID = "SK" + "0" * 32
    settings.TWILIO_API_KEY_SECRET = "synthetic-secret"
    settings.TWILIO_TWIML_APP_SID = "AP" + "0" * 32
    try:
        enabled = client.post(path, data=form, headers={"X-Twilio-Signature": _sign(url, form)})
        assert enabled.status_code == 200, enabled.text
        assert "<Dial" in enabled.text and "<Client>op_" in enabled.text
        assert "consent" in enabled.text.lower()
        db = SessionLocal()
        try:
            record = db.query(CallRecord).filter_by(call_sid=form["CallSid"]).one()
            assert record.metadata_json["operator_console"]["provider"] == "twilio"
            assert record.metadata_json["operator_console"]["state"] == "ringing"
        finally:
            db.close()
    finally:
        settings.VOICE_CONSOLE_LIVE_ANSWER_ENABLED = False
        settings.VOICE_FORWARDING_ENABLED = False
        settings.TWILIO_ACCOUNT_SID = ""
        settings.TWILIO_API_KEY_SID = ""
        settings.TWILIO_API_KEY_SECRET = ""
        settings.TWILIO_TWIML_APP_SID = ""


def test_voice_console_disabled_fails_closed(client, monkeypatch):
    monkeypatch.setattr(settings, "VOICE_CONSOLE_ENABLED", False)
    assert client.post("/api/voice-console/token", json={}, headers=AUTH).status_code == 403
    assert client.get("/api/voice-console/calls", headers=AUTH).status_code == 403
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/voice-console/ws?token=anything"):
            pass
