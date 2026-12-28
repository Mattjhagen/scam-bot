"""RC3.1 supplemental Twilio security tests.

Uses only synthetic credentials and mocked/simulated Twilio requests. No live calls,
messages, production systems, Cloudflare policy changes or deployments are involved.
"""

import base64
import re
import time
import uuid
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
from twilio.request_validator import RequestValidator

from src.config import settings, validate_startup
from src.core import cf_access
from src.core.database import SessionLocal
from src.core.models import CallRecord
from src.main import app
from src.telephony import media_stream
from src.tests.test_honeypot import WEBHOOK_SECRET, _event, _make_fake_photon, _post_webhook

TWILIO_TOKEN = "test_twilio_token"
PUBLIC_HOST = "scam.packieai.help"


@pytest.fixture(autouse=True)
def reset_stream_state(monkeypatch):
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", TWILIO_TOKEN)
    monkeypatch.setattr(settings, "PUBLIC_HOST", PUBLIC_HOST)
    monkeypatch.setattr(settings, "ENV", "testing")
    monkeypatch.setattr(settings, "RECORD_CALLS", False)
    monkeypatch.setattr(settings, "SCAMBOT_TEST_MODE", "victim")
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    media_stream.reset_stream_security_state()
    yield
    media_stream.reset_stream_security_state()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _sign(url: str, form: dict, token: str = TWILIO_TOKEN) -> str:
    return RequestValidator(token).compute_signature(url, form)


def _http_form(call_sid: str):
    return {
        "From": "+15551234567",
        "To": "+16282982802",
        "CallSid": call_sid,
        "RecordingSid": "RE_test",
        "RecordingUrl": "https://example.invalid/recording",
        "RecordingStatus": "completed",
        "CallStatus": "completed",
        "StreamSid": "MZ_test",
        "StreamStatus": "stopped",
    }


HTTP_WEBHOOKS = [
    "/telephony/voice",
    "/telephony/transfer",
    "/telephony/recording-status",
    "/telephony/call-status",
    "/telephony/stream-status",
]


def _post_signed(client, path: str, form: dict, *, form_for_signature=None, headers=None, url=None):
    signature = _sign(url or f"https://{PUBLIC_HOST}{path}", form_for_signature or form)
    request_headers = {"X-Twilio-Signature": signature}
    if headers:
        request_headers.update(headers)
    return client.post(path, data=form, headers=request_headers)


def _create_call(client, call_sid: str | None = None, *, from_number="+15551234567"):
    call_sid = call_sid or f"CA_{uuid.uuid4().hex[:12]}"
    form = {"From": from_number, "To": "+16282982802", "CallSid": call_sid}
    response = _post_signed(client, "/telephony/voice", form)
    assert response.status_code == 200, response.text
    return call_sid, response


def _ws_signature(path: str, *, host: str = PUBLIC_HOST, query: str = "") -> str:
    url = f"wss://{host}{path}{query}"
    return RequestValidator(TWILIO_TOKEN).compute_signature(url, {})


def _assert_ws_rejected(client, path: str, headers: dict):
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(path, headers=headers):
            pass
    assert exc_info.value.code == 1008


def _wait_for_session(stream_sid: str, present: bool = True, timeout: float = 2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if (media_stream.get_session(stream_sid) is not None) == present:
            return
        time.sleep(0.005)
    assert (media_stream.get_session(stream_sid) is not None) == present


# --- HTTP webhook signature enforcement ---


@pytest.mark.parametrize("path", HTTP_WEBHOOKS)
def test_every_http_webhook_rejects_missing_signature(client, path):
    form = _http_form(f"CA_missing_{uuid.uuid4().hex[:8]}")
    response = client.post(path, data=form)
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("text/xml")


@pytest.mark.parametrize("path", HTTP_WEBHOOKS)
def test_every_http_webhook_rejects_forged_and_invalid_signature(client, path):
    form = _http_form(f"CA_invalid_{uuid.uuid4().hex[:8]}")
    forged = _sign(f"https://{PUBLIC_HOST}{path}", {"CallSid": "different"})
    invalid_values = ["not-a-signature", forged, _sign(f"https://{PUBLIC_HOST}{path}", form, "wrong_token")]
    for signature in invalid_values:
        response = client.post(path, data=form, headers={"X-Twilio-Signature": signature})
        assert response.status_code == 403, (path, signature)


def test_valid_signed_http_callbacks_are_accepted(client, monkeypatch):
    monkeypatch.setattr(settings, "RECORD_CALLS", True)
    call_sid = f"CA_valid_{uuid.uuid4().hex[:8]}"
    form = _http_form(call_sid)

    voice = _post_signed(client, "/telephony/voice", form)
    assert voice.status_code == 200
    xml = voice.text
    assert "<Response>" in xml
    assert "automated AI service" in xml
    assert "recorded and transcribed" in xml
    assert "If you do not consent to recording, please hang up" in xml
    stream_match = re.search(r'<Stream[^>]+url="([^"]+)"', xml)
    assert stream_match, xml
    stream_url = stream_match.group(1)
    assert stream_url.startswith(f"wss://{PUBLIC_HOST}/telephony/media-stream/")
    assert '<Parameter name="from" value="+15551234567"' in xml
    assert '<Parameter name="to" value="+16282982802"' in xml
    token = stream_url.rsplit("/", 1)[-1]
    db = SessionLocal()
    try:
        record = db.query(CallRecord).filter_by(call_sid=call_sid).one()
        assert record.metadata_json["stream_token"] == token
        assert record.metadata_json["ai_disclosed"] is True
        assert record.metadata_json["recording_consent_notice"] == "continue_after_recording_notice"
    finally:
        db.close()

    assert _post_signed(client, "/telephony/transfer", form).status_code == 200
    assert _post_signed(client, "/telephony/recording-status", form).status_code == 200
    assert _post_signed(client, "/telephony/call-status", form).status_code == 200
    assert _post_signed(client, "/telephony/stream-status", form).status_code == 200


def test_ai_disclosure_and_transcription_notice_without_recording(client):
    _, response = _create_call(client)
    xml = response.text
    assert "automated AI service" in xml
    assert "transcribed for quality and evidence purposes" in xml
    assert "If you do not consent, please hang up" in xml


# --- Cloudflare public URL reconstruction ---


def test_cloudflare_public_host_url_reconstruction_includes_query(client):
    path = "/telephony/transfer?source=cf&b=2&a=1"
    form = _http_form(f"CA_cf_{uuid.uuid4().hex[:8]}")
    signed_url = f"https://{PUBLIC_HOST}{path}"
    response = _post_signed(client, path, form, url=signed_url)
    assert response.status_code == 200

    # Signature over the path without query must not pass.
    wrong = _post_signed(client, path, form, url=f"https://{PUBLIC_HOST}/telephony/transfer")
    assert wrong.status_code == 403


def test_cloudflare_forwarded_headers_without_public_host(client, monkeypatch):
    monkeypatch.setattr(settings, "PUBLIC_HOST", "")
    path = "/telephony/stream-status?source=cf"
    form = _http_form(f"CA_cf_headers_{uuid.uuid4().hex[:8]}")
    headers = {
        "Host": "scam.packieai.help",
        "X-Forwarded-Proto": "https",
        "CF-Connecting-IP": "203.0.113.10",
    }
    signed_url = f"https://scam.packieai.help{path}"
    response = _post_signed(client, path, form, headers=headers, url=signed_url)
    assert response.status_code == 200

    # X-Forwarded-Host and CF-Visitor scheme also reconstruct the public URL.
    headers2 = {
        "Host": "internal:8000",
        "X-Forwarded-Host": "edge.packieai.help",
        "CF-Visitor": '{"scheme":"https"}',
    }
    response2 = _post_signed(
        client, path, form, headers=headers2,
        url=f"https://edge.packieai.help{path}",
    )
    assert response2.status_code == 200


# --- Production fail-closed behavior ---


def test_missing_production_twilio_token_rejects_http_and_websocket(client, monkeypatch):
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", "")
    path = "/telephony/voice"
    response = client.post(path, data=_http_form("CA_prod_missing"))
    assert response.status_code == 403

    _assert_ws_rejected(client, "/telephony/media-stream", {"X-Twilio-Signature": "anything"})


def test_missing_production_credentials_fail_startup(monkeypatch):
    monkeypatch.setattr(settings, "ENV", "production")
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "sk-synthetic")
    monkeypatch.setattr(settings, "API_KEY", "s" * 32)
    monkeypatch.setattr(settings, "TWILIO_ACCOUNT_SID", "")
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", "")
    monkeypatch.setattr(settings, "TWILIO_PHONE_NUMBER", "")
    monkeypatch.setattr(settings, "PUBLIC_HOST", "")
    with pytest.raises(SystemExit):
        validate_startup()

    monkeypatch.setattr(settings, "TWILIO_ACCOUNT_SID", "AC" + "0" * 32)
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", "synthetic-token")
    monkeypatch.setattr(settings, "TWILIO_PHONE_NUMBER", "+16282982802")
    monkeypatch.setattr(settings, "PUBLIC_HOST", PUBLIC_HOST)
    validate_startup()


def test_telephony_middleware_exemptions_are_narrow(client, monkeypatch):
    monkeypatch.setattr(settings, "CF_ACCESS_TEAM_DOMAIN", "testteam.cloudflareaccess.com")
    monkeypatch.setattr(settings, "CF_ACCESS_AUD", "aud-tag-123")
    monkeypatch.setattr(cf_access, "verify_access_jwt", lambda token, team_domain=None, aud=None: None)

    # Unknown telephony paths no longer bypass Cloudflare Access.
    assert client.get("/telephony/unknown").status_code == 403
    assert client.get("/telephony").status_code == 403
    # Exact public path reaches routing (405 GET on a POST-only route, not CF 403).
    assert client.get("/telephony/voice").status_code == 405
    # Exact Twilio webhook paths remain reachable and still enforce Twilio signatures.
    response = client.post("/telephony/voice", data={})
    assert response.status_code == 403
    assert response.headers["content-type"].startswith("text/xml")
    assert "Cloudflare Access" not in response.text


# --- WebSocket authentication and call/session binding ---


def test_websocket_rejects_missing_and_invalid_signatures(client):
    _assert_ws_rejected(client, "/telephony/media-stream", {})
    _assert_ws_rejected(client, "/telephony/media-stream", {"X-Twilio-Signature": "invalid"})
    wrong_url = RequestValidator(TWILIO_TOKEN).compute_signature(
        "wss://other.example/telephony/media-stream", {}
    )
    _assert_ws_rejected(client, "/telephony/media-stream", {"X-Twilio-Signature": wrong_url})
    # Twilio <Stream> URLs do not support query strings.
    query_sig = RequestValidator(TWILIO_TOKEN).compute_signature(
        f"wss://{PUBLIC_HOST}/telephony/media-stream?callSid=x", {}
    )
    _assert_ws_rejected(
        client, "/telephony/media-stream?callSid=x",
        {"X-Twilio-Signature": query_sig},
    )


def test_websocket_unknown_call_session_is_rejected_before_processing(client):
    stream_sid = f"MZ_unknown_{uuid.uuid4().hex[:8]}"
    headers = {"X-Twilio-Signature": _ws_signature("/telephony/media-stream")}
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/telephony/media-stream", headers=headers) as ws:
            ws.send_json({
                "event": "start",
                "streamSid": stream_sid,
                "start": {"streamSid": stream_sid, "callSid": "CA_does_not_exist"},
            })
            ws.receive_json()
    assert exc_info.value.code == 1008
    assert media_stream.get_session(stream_sid) is None


def test_websocket_unknown_stream_token_is_rejected_before_accept(client):
    path = "/telephony/media-stream/not-a-real-token"
    headers = {"X-Twilio-Signature": _ws_signature(path)}
    _assert_ws_rejected(client, path, headers)


def test_authorized_media_stream_with_call_token(client):
    call_sid, voice = _create_call(client)
    stream_url = re.search(r'<Stream[^>]+url="([^"]+)"', voice.text).group(1)
    token = stream_url.rsplit("/", 1)[-1]
    stream_sid = f"MZ_token_{uuid.uuid4().hex[:8]}"
    headers = {"X-Twilio-Signature": _sign(stream_url, {})}

    with client.websocket_connect(f"/telephony/media-stream/{token}", headers=headers) as ws:
        ws.send_json({"event": "connected"})
        ws.send_json({
            "event": "start",
            "streamSid": stream_sid,
            "start": {
                "streamSid": stream_sid,
                "callSid": call_sid,
                "customParameters": {"from": "+15551234567", "to": "+16282982802"},
            },
        })
        _wait_for_session(stream_sid, True)
        ws.send_json({
            "event": "media",
            "streamSid": stream_sid,
            "media": {"payload": base64.b64encode(b"\xff" * 160).decode()},
        })
        ws.send_json({"event": "stop", "streamSid": stream_sid, "stop": {"callSid": call_sid}})
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()

    _wait_for_session(stream_sid, False)
    db = SessionLocal()
    try:
        record = db.query(CallRecord).filter_by(call_sid=call_sid).one()
        assert record.metadata_json["stream_consumed"] is True
        assert record.metadata_json["stream_sid"] == stream_sid
    finally:
        db.close()

    # Replaying the same stream token after use is rejected at the handshake.
    _assert_ws_rejected(client, f"/telephony/media-stream/{token}", headers)


def test_authorized_media_stream_plain_endpoint_and_trailing_slash_signature(client):
    call_sid, _ = _create_call(client)
    stream_sid = f"MZ_plain_{uuid.uuid4().hex[:8]}"
    headers = {"X-Twilio-Signature": _ws_signature("/telephony/media-stream/")}
    with client.websocket_connect("/telephony/media-stream", headers=headers) as ws:
        ws.send_json({
            "event": "start",
            "streamSid": stream_sid,
            "start": {"streamSid": stream_sid, "callSid": call_sid},
        })
        _wait_for_session(stream_sid, True)
        ws.send_json({"event": "stop", "streamSid": stream_sid, "stop": {"callSid": call_sid}})
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    _wait_for_session(stream_sid, False)


def test_duplicate_stream_sessions_and_replay_are_rejected(client):
    call_sid, _ = _create_call(client)
    first_stream = f"MZ_dup1_{uuid.uuid4().hex[:8]}"
    second_stream = f"MZ_dup2_{uuid.uuid4().hex[:8]}"
    headers = {"X-Twilio-Signature": _ws_signature("/telephony/media-stream")}

    with client.websocket_connect("/telephony/media-stream", headers=headers) as ws1:
        ws1.send_json({
            "event": "start",
            "streamSid": first_stream,
            "start": {"streamSid": first_stream, "callSid": call_sid},
        })
        _wait_for_session(first_stream, True)

        # A second stream for the same call while the first is active is rejected.
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/telephony/media-stream", headers=headers) as ws2:
                ws2.send_json({
                    "event": "start",
                    "streamSid": second_stream,
                    "start": {"streamSid": second_stream, "callSid": call_sid},
                })
                ws2.receive_json()
        assert exc_info.value.code == 1008
        assert media_stream.get_session(second_stream) is None
        assert media_stream.get_session(first_stream) is not None

        # Duplicate start on the same socket is also rejected.
        ws1.send_json({
            "event": "start",
            "streamSid": second_stream,
            "start": {"streamSid": second_stream, "callSid": call_sid},
        })
        with pytest.raises(WebSocketDisconnect) as dup_start:
            ws1.receive_json()
        assert dup_start.value.code == 1008

    # Replaying the same call/stream after it ended is rejected.
    for replay_stream in (first_stream, second_stream, f"MZ_dup3_{uuid.uuid4().hex[:8]}"):
        with pytest.raises(WebSocketDisconnect) as replay:
            with client.websocket_connect("/telephony/media-stream", headers=headers) as ws3:
                ws3.send_json({
                    "event": "start",
                    "streamSid": replay_stream,
                    "start": {"streamSid": replay_stream, "callSid": call_sid},
                })
                ws3.receive_json()
        assert replay.value.code == 1008
        assert media_stream.get_session(replay_stream) is None


def test_media_or_stop_with_mismatched_stream_sid_is_rejected(client):
    call_sid, _ = _create_call(client)
    stream_sid = f"MZ_bind_{uuid.uuid4().hex[:8]}"
    other_stream = f"MZ_other_{uuid.uuid4().hex[:8]}"
    headers = {"X-Twilio-Signature": _ws_signature("/telephony/media-stream")}
    with client.websocket_connect("/telephony/media-stream", headers=headers) as ws:
        ws.send_json({
            "event": "start",
            "streamSid": stream_sid,
            "start": {"streamSid": stream_sid, "callSid": call_sid},
        })
        ws.send_json({
            "event": "media",
            "streamSid": other_stream,
            "media": {"payload": base64.b64encode(b"\xff" * 160).decode()},
        })
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_json()
        assert exc_info.value.code == 1008
    _wait_for_session(stream_sid, False)


# --- Existing Photon integration preserved ---


def test_photon_webhook_signature_and_public_path_remain_working(client):
    event = _event(
        message_id=f"pho_msg_{uuid.uuid4().hex[:10]}",
        event_id=f"pho_evt_{uuid.uuid4().hex[:10]}",
        content={"type": "text", "format": "plain", "text": "Hello from RC3.1 test"},
    )
    fake = _make_fake_photon()
    mock = AsyncMock(return_value="Hello dear.")
    with patch("src.messaging.agent.photon_client", fake), \
         patch("src.messaging.agent.generate_reply_with_prompt", mock):
        response = _post_webhook(client, event)
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True
    assert _post_webhook(client, event, tamper_signature=True).status_code == 400

    # Photon remains public when the Cloudflare Access gate is enabled.
    monkeypatch_team = "testteam.cloudflareaccess.com"
    old_team, old_aud = settings.CF_ACCESS_TEAM_DOMAIN, settings.CF_ACCESS_AUD
    settings.CF_ACCESS_TEAM_DOMAIN = monkeypatch_team
    settings.CF_ACCESS_AUD = "aud-tag-123"
    try:
        event2 = _event(
            message_id=f"pho_msg_{uuid.uuid4().hex[:10]}",
            event_id=f"pho_evt_{uuid.uuid4().hex[:10]}",
            content={"type": "text", "format": "plain", "text": "Still public"},
        )
        with patch("src.messaging.agent.photon_client", fake), \
             patch("src.messaging.agent.generate_reply_with_prompt", AsyncMock(return_value="Yes dear.")):
            response2 = _post_webhook(client, event2)
        assert response2.status_code == 200, response2.text
    finally:
        settings.CF_ACCESS_TEAM_DOMAIN = old_team
        settings.CF_ACCESS_AUD = old_aud
