import asyncio
import base64
import json
import logging
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.responses import Response, PlainTextResponse
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session
from sqlalchemy.ext.mutable import MutableDict
from twilio.twiml.voice_response import VoiceResponse

from ..config import settings
from ..core import scam_database
from ..core.database import get_db, SessionLocal
from ..core.models import CallRecord, CallStatus, ScamNumber, ScamReport, User, ScamType
from ..core.schemas import (
    ScamNumberResponse,
    ScamReportResponse,
    ScamReportCreate,
    UserCreate,
    UserResponse,
)
from ..core.rate_limiter import _report_limiter

logger = logging.getLogger("scambot")
from ..telephony.media_stream import (
    claim_authorized_stream_session,
    end_session,
    get_session,
    handle_media_chunk,
    drain_response_queue,
    save_session_transcript,
)
from ..telephony.twilio_security import (
    clean_public_host,
    validate_twilio_http_request,
    validate_twilio_websocket_handshake,
)

router = APIRouter()

_ws_connections: dict[str, WebSocket] = {}

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def _validate_twilio_request(request: Request, form_data: dict) -> bool:
    """Validate a Twilio HTTP callback against its public URL (query included)."""
    return validate_twilio_http_request(request, form_data)


def _log_ws_security_event(kind: str, detail: str):
    try:
        from ..core.security import log_event
        log_event(kind, "warning", actor="twilio", detail=detail)
    except Exception:
        pass


async def _reject_ws(websocket: WebSocket, reason: str):
    _log_ws_security_event("invalid_twilio_signature", reason)
    try:
        await websocket.close(code=1008, reason="unauthorized")
    except Exception:
        pass


def _cleanup_ws_binding(stream_sid: str, websocket: WebSocket, save_transcript: bool = False):
    if not stream_sid:
        return
    session = get_session(stream_sid)
    if session is not None and _ws_connections.get(stream_sid) is websocket:
        if save_transcript:
            try:
                save_session_transcript(session)
            except Exception as exc:
                logger.warning("[WS] Failed to save transcript: %s", type(exc).__name__)
        end_session(stream_sid)
    if _ws_connections.get(stream_sid) is websocket:
        _ws_connections.pop(stream_sid, None)


def _claim_stream_token(stream_token: str) -> tuple[Optional[str], Optional[str]]:
    """Atomically mark a per-call stream token as claimed, returning its CallSid."""
    if not stream_token:
        return None, "missing_stream_token"
    db = SessionLocal()
    try:
        record = None
        records = db.query(CallRecord).order_by(CallRecord.id.desc()).limit(1000).all()
        token_bytes = stream_token.encode("utf-8")
        for candidate in records:
            meta = candidate.metadata_json or {}
            expected = str(meta.get("stream_token") or "")
            if expected and secrets.compare_digest(expected.encode("utf-8"), token_bytes):
                record = candidate
                break
        if record is None:
            return None, "unknown_stream_token"
        if str(record.status) in (CallStatus.COMPLETED.value, CallStatus.FAILED.value):
            return None, "call_not_active"
        meta = dict(record.metadata_json or {})
        if meta.get("stream_consumed") or meta.get("stream_token_claimed"):
            return None, "stream_token_already_used"
        meta["stream_token_claimed"] = True
        meta["stream_token_claimed_at"] = datetime.now(timezone.utc).isoformat()
        record.metadata_json = meta
        db.commit()
        return record.call_sid, None
    except Exception as exc:
        db.rollback()
        logger.warning("[WS] Stream token claim failed: %s", type(exc).__name__)
        return None, "token_claim_error"
    finally:
        db.close()


def _require_api_key(api_key: Optional[str] = None):
    """Allow a valid API key, or a verified Cloudflare Access browser session."""
    from ..core import cf_access

    key_valid = bool(settings.API_KEY and api_key and secrets.compare_digest(str(api_key), str(settings.API_KEY)))
    if not settings.API_KEY:
        if settings.ENV == "production":
            if cf_access.has_verified_access():
                if cf_access.csrf_required_for_current_request() and not cf_access.csrf_valid_for_current_request():
                    raise HTTPException(status_code=403, detail="CSRF validation failed")
                return
            raise HTTPException(status_code=503, detail="API authentication is not configured")
        if cf_access.csrf_required_for_current_request() and not cf_access.csrf_valid_for_current_request():
            raise HTTPException(status_code=403, detail="CSRF validation failed")
        return
    if key_valid:
        return
    if cf_access.has_verified_access():
        if cf_access.csrf_required_for_current_request() and not cf_access.csrf_valid_for_current_request():
            raise HTTPException(status_code=403, detail="CSRF validation failed")
        return
    raise HTTPException(status_code=403, detail="Invalid API key")


# --- Twilio Webhooks ---

@router.post("/telephony/voice")
async def voice_webhook(request: Request):
    form = await request.form()
    from_number = form.get("From", "")
    call_sid = form.get("CallSid", "")

    if not _validate_twilio_request(request, dict(form)):
        return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>",
                        media_type="text/xml", status_code=403)

    db = SessionLocal()
    try:
        is_scam, confidence, scam_type, db_match = scam_database.detect_scam(db, from_number, "")

        to_number = str(form.get("To", "") or "")
        record = scam_database.create_or_update_call_record(db, call_sid, from_number, to_number or None)
        try:
            from ..distribution.attribution import attribute_call
            if attribute_call(db, call_sid, str(form.get("To", "") or "")):
                db.commit()
        except Exception as exc:
            logger.warning("[DISTRIBUTION] Call attribution failed: %s", type(exc).__name__)

        if is_scam and db_match:
            record.scam_detected = True
            record.scam_confidence = confidence
            if record.metadata_json is None:
                record.metadata_json = {}
            record.metadata_json["scam_type"] = scam_type.value if scam_type else ""
            record.metadata_json["known_scam"] = True
            record.metadata_json["ai_disclosed"] = True
            record.metadata_json["recording_consent_notice"] = "hangup_if_no_consent"
            db.commit()

            resp = VoiceResponse()
            resp.say(
                "This number has been identified as a known scam source. "
                "This is an automated AI service. "
                "This call is being recorded for evidence. If you do not consent, please hang up.",
                voice="Polly.Joanna",
                language="en-US",
            )
            resp.hangup()
            return Response(content=str(resp), media_type="text/xml")

        resp = VoiceResponse()
        if settings.RECORD_CALLS:
            consent_notice = (
                "This call is recorded and transcribed for quality and evidence purposes. "
                "If you do not consent to recording, please hang up now. "
            )
            consent_mode = "continue_after_recording_notice"
        else:
            consent_notice = (
                "This call is transcribed for quality and evidence purposes. "
                "If you do not consent, please hang up now. "
            )
            consent_mode = "continue_after_transcription_notice"
        resp.say(
            "Hello, you are now connected to PackieAI, an automated AI service. "
            + consent_notice
            + "Please state your name and reason for calling.",
            voice="alice",
            language="en-US",
        )
        resp.pause(length=2)

        host = clean_public_host()
        if host:
            stream_token = secrets.token_urlsafe(24)
            meta = dict(record.metadata_json or {})
            meta.update({
                "stream_token": stream_token,
                "stream_consumed": False,
                "stream_token_claimed": False,
                "ai_disclosed": True,
                "recording_consent_notice": consent_mode,
            })
            record.metadata_json = meta
            db.commit()
            stream_url = f"wss://{host}/telephony/media-stream/{stream_token}"
            connect = resp.connect()
            stream = connect.stream(
                url=stream_url,
                track="inbound_track",
                status_callback=f"https://{host}/telephony/stream-status",
            )
            stream.parameter(name="from", value=str(from_number or ""))
            stream.parameter(name="to", value=to_number)

        if settings.RECORD_CALLS:
            resp.record(
                recording_status_callback=f"https://{host}/telephony/recording-status" if host else None,
                max_length=300,
            )

        resp.hangup()
        return Response(content=str(resp), media_type="text/xml")
    finally:
        db.close()


@router.post("/telephony/transfer")
async def transfer_call(request: Request):
    """Twilio webhook that forwards an answered call to TRANSFER_NUMBER (honeypot line or human).

    App users (or carriers) can point a call to this URL when a call needs to be handed off.
    """
    form = await request.form()
    if not _validate_twilio_request(request, dict(form)):
        return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>",
                        media_type="text/xml", status_code=403)

    resp = VoiceResponse()
    target = (settings.TRANSFER_NUMBER or "").strip()
    if target:
        resp.say("Please hold while we connect you.", voice="alice")
        if settings.TWILIO_PHONE_NUMBER:
            dial = resp.dial(caller_id=settings.TWILIO_PHONE_NUMBER, timeout=30)
        else:
            dial = resp.dial(timeout=30)
        dial.number(target)
    else:
        resp.say("Call transfer is not configured.", voice="alice")
    resp.hangup()
    return Response(content=str(resp), media_type="text/xml")


@router.post("/telephony/recording-status")
async def recording_status(request: Request):
    form = await request.form()
    call_sid = form.get("CallSid", "")
    recording_sid = form.get("RecordingSid", "")
    recording_url = form.get("RecordingUrl", "")

    if not _validate_twilio_request(request, dict(form)):
        return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>",
                        media_type="text/xml", status_code=403)

    db = SessionLocal()
    try:
        record = scam_database.update_call_record(
            db, call_sid,
            recording_sid=recording_sid,
            recording_url=recording_url,
            status=CallStatus.COMPLETED,
            ended_at=datetime.now(timezone.utc),
        )
        if record:
            fresh_db = SessionLocal()
            asyncio.ensure_future(_run_notify_async(fresh_db, call_sid))
    finally:
        db.close()

    return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>", media_type="text/xml")


async def _run_notify_async(fresh_db, call_sid: str):
    from ..core.notifier import notify_user_after_call
    try:
        await notify_user_after_call(fresh_db, call_sid)
    finally:
        fresh_db.close()


@router.post("/telephony/call-status")
async def call_status(request: Request):
    form = await request.form()
    call_sid = form.get("CallSid", "")
    status_val = form.get("CallStatus", "")

    if not _validate_twilio_request(request, dict(form)):
        return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>",
                        media_type="text/xml", status_code=403)

    db = SessionLocal()
    try:
        record = db.query(CallRecord).filter_by(call_sid=call_sid).first()
        if record:
            if status_val == "completed":
                record.status = CallStatus.COMPLETED
                record.ended_at = datetime.now(timezone.utc)
            elif status_val in ("ringing", "in-progress"):
                record.status = CallStatus.HANDLED
            db.commit()
    finally:
        db.close()

    return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>", media_type="text/xml")


@router.post("/telephony/stream-status")
async def stream_status(request: Request):
    form = await request.form()
    if not _validate_twilio_request(request, dict(form)):
        return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>",
                        media_type="text/xml", status_code=403)
    return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>", media_type="text/xml")


@router.websocket("/telephony/media-stream")
async def websocket_media_stream(websocket: WebSocket):
    await _run_media_stream_ws(websocket)


@router.websocket("/telephony/media-stream/{stream_token}")
async def websocket_media_stream_token(websocket: WebSocket, stream_token: str):
    await _run_media_stream_ws(websocket, stream_token=stream_token)


async def _run_media_stream_ws(websocket: WebSocket, stream_token: Optional[str] = None):
    """Authenticate a Twilio Media Streams WebSocket before accept and processing."""
    if not validate_twilio_websocket_handshake(websocket):
        await _reject_ws(websocket, "websocket_handshake_signature_invalid")
        return

    expected_call_sid: Optional[str] = None
    if stream_token is not None:
        expected_call_sid, token_reason = _claim_stream_token(stream_token)
        if expected_call_sid is None:
            _log_ws_security_event("twilio_stream_rejected", token_reason or "stream_token_rejected")
            await _reject_ws(websocket, token_reason or "stream_token_rejected")
            return

    await websocket.accept()
    stream_sid: str = ""
    try:
        while True:
            data = await websocket.receive_text()
            msg = json.loads(data)
            if not isinstance(msg, dict):
                _log_ws_security_event("twilio_stream_rejected", "invalid_message_shape")
                _cleanup_ws_binding(stream_sid, websocket)
                await _reject_ws(websocket, "invalid_message_shape")
                return
            event = msg.get("event", "")

            if event == "start":
                if stream_sid:
                    _log_ws_security_event("twilio_stream_rejected", "duplicate_start")
                    _cleanup_ws_binding(stream_sid, websocket, save_transcript=True)
                    await _reject_ws(websocket, "duplicate_start")
                    return
                start = msg.get("start") or {}
                if not isinstance(start, dict):
                    start = {}
                root_stream = str(msg.get("streamSid") or "")
                start_stream = str(start.get("streamSid") or "")
                candidate_stream = root_stream or start_stream
                if root_stream and start_stream and root_stream != start_stream:
                    _log_ws_security_event("twilio_stream_rejected", "stream_sid_mismatch")
                    await _reject_ws(websocket, "stream_sid_mismatch")
                    return
                call_sid = str(start.get("callSid") or "")
                custom = start.get("customParameters") or {}
                if not isinstance(custom, dict):
                    custom = {}
                from_number = str(custom.get("from") or "")
                to_number = str(custom.get("to") or "")

                session, claim_reason = claim_authorized_stream_session(
                    call_sid,
                    candidate_stream,
                    from_number,
                    to_number,
                    expected_call_sid=expected_call_sid,
                    allow_claimed_token=stream_token is not None,
                )
                if session is None:
                    _log_ws_security_event(
                        "twilio_stream_rejected",
                        f"reason={claim_reason} call_sid_present={bool(call_sid)}",
                    )
                    await _reject_ws(websocket, claim_reason or "unauthorized_call_session")
                    return

                stream_sid = session.stream_sid
                _ws_connections[stream_sid] = websocket

                if settings.RECORD_CALLS:
                    Path(settings.RECORDING_DIR).mkdir(parents=True, exist_ok=True)

                # Test mode: scammer speaks first (Beat 1 opener)
                if settings.SCAMBOT_TEST_MODE == "scammer":
                    from ..telephony.media_stream import queue_scammer_opener

                    await queue_scammer_opener(session)

            elif event == "media":
                session = get_session(stream_sid) if stream_sid else None
                if not stream_sid or session is None or _ws_connections.get(stream_sid) is not websocket:
                    _log_ws_security_event("twilio_stream_rejected", "media_before_start")
                    await _reject_ws(websocket, "media_before_start")
                    return
                msg_stream = str(msg.get("streamSid") or "")
                if msg_stream != stream_sid:
                    _log_ws_security_event("twilio_stream_rejected", "media_stream_sid_mismatch")
                    _cleanup_ws_binding(stream_sid, websocket, save_transcript=True)
                    await _reject_ws(websocket, "media_stream_sid_mismatch")
                    return

                media = msg.get("media") or {}
                payload = media.get("payload", "") if isinstance(media, dict) else ""
                if payload:
                    ulaw_data = base64.b64decode(payload)
                    await handle_media_chunk(session, ulaw_data)

                    if session.response_queue:
                        mulaw_b64 = await drain_response_queue(session)
                        if mulaw_b64:
                            mulaw_bytes = base64.b64decode(mulaw_b64)
                            for i in range(0, len(mulaw_bytes), 160):
                                chunk = base64.b64encode(mulaw_bytes[i:i + 160]).decode()
                                await websocket.send_json({
                                    "event": "media",
                                    "streamSid": stream_sid,
                                    "media": {"payload": chunk},
                                })

            elif event == "stop":
                session = get_session(stream_sid) if stream_sid else None
                if not session or _ws_connections.get(stream_sid) is not websocket:
                    _log_ws_security_event("twilio_stream_rejected", "stop_without_session")
                    await _reject_ws(websocket, "stop_without_session")
                    return
                stop = msg.get("stop") or {}
                if not isinstance(stop, dict):
                    stop = {}
                msg_stream = str(msg.get("streamSid") or stop.get("streamSid") or "")
                if msg_stream and msg_stream != stream_sid:
                    _log_ws_security_event("twilio_stream_rejected", "stop_stream_sid_mismatch")
                    _cleanup_ws_binding(stream_sid, websocket, save_transcript=True)
                    await _reject_ws(websocket, "stop_stream_sid_mismatch")
                    return
                stop_call = str(stop.get("callSid") or "")
                if stop_call and stop_call != session.call_sid:
                    _log_ws_security_event("twilio_stream_rejected", "stop_call_sid_mismatch")
                    _cleanup_ws_binding(stream_sid, websocket, save_transcript=True)
                    await _reject_ws(websocket, "stop_call_sid_mismatch")
                    return
                save_session_transcript(session)
                end_session(stream_sid)
                if _ws_connections.get(stream_sid) is websocket:
                    _ws_connections.pop(stream_sid, None)
                await websocket.close(1000)
                return

    except WebSocketDisconnect:
        _cleanup_ws_binding(stream_sid, websocket, save_transcript=bool(stream_sid))
    except Exception as e:
        logger.error("[WS] Error: %s", type(e).__name__)
        _cleanup_ws_binding(stream_sid, websocket, save_transcript=bool(stream_sid))
        try:
            await websocket.close(1011)
        except Exception:
            pass


# --- REST API endpoints ---

@router.post("/api/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register_user(user_in: UserCreate, db: Session = Depends(get_db),
                        api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    existing = db.query(User).filter_by(phone_number=user_in.phone_number).first()
    if existing:
        raise HTTPException(status_code=400, detail="User already exists")
    user = User(**user_in.model_dump())
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/api/scam-reports", response_model=ScamReportResponse, status_code=status.HTTP_201_CREATED)
async def submit_scam_report(request: Request, report_in: ScamReportCreate, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    allowed, retry_after = _report_limiter.check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    _, report = scam_database.add_scam_report(
        db, report_in.phone_number, report_in.reported_by,
        report_in.scam_type, report_in.notes,
    )

    if settings.SEND_SMS_NOTES and report_in.reported_by:
        import asyncio
        from ..core.notifier import send_scam_report_confirmation
        try:
            asyncio.ensure_future(send_scam_report_confirmation(report_in.reported_by, report.id, report_in.phone_number))
        except RuntimeError:
            pass

    return report


@router.get("/api/scam-numbers", response_model=list[ScamNumberResponse])
async def list_scam_numbers(skip: int = 0, limit: int = 100, search: str = None,
                            api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    db = SessionLocal()
    try:
        query = db.query(ScamNumber)
        if search:
            like_pattern = f"%{search}%"
            query = query.filter(
                ScamNumber.phone_number.contains(search) |
                ScamNumber.caller_name.like(like_pattern)
            )
        numbers = query.offset(skip).limit(limit).all()
        return numbers
    finally:
        db.close()


@router.get("/api/calls", response_model=list)
async def list_calls(skip: int = 0, limit: int = 50,
                     api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    db = SessionLocal()
    try:
        records = db.query(CallRecord).order_by(CallRecord.started_at.desc()).offset(skip).limit(limit).all()
        return [
            {
                "id": r.id,
                "call_sid": r.call_sid,
                "from_number": r.from_number,
                "to_number": r.to_number,
                "status": r.status.value if r.status else "unknown",
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "ended_at": r.ended_at.isoformat() if r.ended_at else None,
                "recording_url": r.recording_url,
                "transcript": r.transcript,
                "scam_detected": r.scam_detected,
                "scam_confidence": r.scam_confidence,
            }
            for r in records
        ]
    finally:
        db.close()


@router.get("/api/calls/{call_sid}")
async def get_call_detail(call_sid: str, api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    db = SessionLocal()
    try:
        record = db.query(CallRecord).filter_by(call_sid=call_sid).first()
        if not record:
            raise HTTPException(status_code=404, detail="Call not found")
        return {
            "id": record.id,
            "call_sid": record.call_sid,
            "from_number": record.from_number,
            "to_number": record.to_number,
            "status": record.status.value if record.status else "unknown",
            "started_at": record.started_at.isoformat() if record.started_at else None,
            "ended_at": record.ended_at.isoformat() if record.ended_at else None,
            "recording_url": record.recording_url,
            "recording_sid": record.recording_sid,
            "transcript": record.transcript,
            "scam_detected": record.scam_detected,
            "scam_confidence": record.scam_confidence,
            "metadata": record.metadata_json,
        }
    finally:
        db.close()


@router.get("/api/calls/{call_sid}/export", response_class=PlainTextResponse)
async def export_call_transcript(call_sid: str, api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    db = SessionLocal()
    try:
        record = db.query(CallRecord).filter_by(call_sid=call_sid).first()
        if not record:
            raise HTTPException(status_code=404, detail="Call not found")
        duration_str = "Unknown"
        if record.started_at and record.ended_at:
            delta = record.ended_at - record.started_at
            secs = int(delta.total_seconds())
            duration_str = f"{secs // 60}m {secs % 60}s"

        scam_type = "Unknown"
        if record.metadata_json and record.metadata_json.get("scam_type"):
            scam_type = record.metadata_json["scam_type"]

        lines = [
            "=== PackieAI Call Transcript ===",
            f"Call SID: {record.call_sid}",
            f"From: {record.from_number}",
            f"To: {record.to_number or 'N/A'}",
            f"Started: {record.started_at.isoformat() if record.started_at else 'N/A'}",
            f"Ended: {record.ended_at.isoformat() if record.ended_at else 'N/A'}",
            f"Duration: {duration_str}",
            f"Scam Detected: {'Yes' if record.scam_detected else 'No'}",
            f"Confidence: {record.scam_confidence:.0%}" if record.scam_confidence > 0 else "Confidence: N/A",
            f"Scam Type: {scam_type}",
            f"Recording: {record.recording_url or 'N/A'}",
            "",
            "=== Transcript ===",
            record.transcript or "No transcript available",
        ]
        text = "\n".join(lines)
        return Response(content=text, media_type="text/plain", headers={
            "Content-Disposition": f"attachment; filename=packieai_transcript_{call_sid}.txt"
        })
    finally:
        db.close()


@router.post("/api/scam-numbers/bulk-import")
async def bulk_import_scam_numbers(numbers: List[dict], db: Session = Depends(get_db),
                                   api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    added = 0
    errors = []
    for entry in numbers:
        try:
            phone = scam_database.normalize_phone_number(entry["phone_number"])
            existing = db.query(ScamNumber).filter_by(phone_number=phone).first()
            if existing:
                existing.report_count = entry.get("report_count", existing.report_count)
                existing.last_seen = datetime.now(timezone.utc)
                if entry.get("scam_type"):
                    existing.scam_type = ScamType(entry["scam_type"])
                if entry.get("confidence") is not None:
                    existing.confidence = entry["confidence"]
                if entry.get("caller_name"):
                    existing.caller_name = entry["caller_name"]
                if entry.get("notes"):
                    existing.notes = entry["notes"]
                if entry.get("is_blocked") is not None:
                    existing.is_blocked = entry["is_blocked"]
                existing.metadata_json.update(entry.get("metadata_json", {}))
                db.add(existing)
            else:
                new_num = ScamNumber(
                    phone_number=phone,
                    caller_name=entry.get("caller_name"),
                    scam_type=ScamType(entry.get("scam_type", "general")),
                    notes=entry.get("notes"),
                    confidence=entry.get("confidence", 0.5),
                    is_blocked=entry.get("is_blocked", True),
                    metadata_json=entry.get("metadata_json", {}),
                )
                db.add(new_num)
                added += 1
        except Exception as e:
            errors.append({"entry": entry, "error": str(e)})
    db.commit()
    return {"added": added, "errors": errors}


@router.get("/health")
async def health_check():
    from sqlalchemy import text
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception as e:
        logger.error("[HEALTH] Database check failed: %s", type(e).__name__)
        return Response(
            content=json.dumps({"status": "unhealthy", "database": "error"}),
            media_type="application/json",
            status_code=503,
        )
    finally:
        db.close()
    return {"status": "healthy", "service": "PackieAI", "version": "1.0.0", "database": db_status}


@router.get("/api/scam-types")
async def get_scam_types():
    return [{"value": t.value, "label": t.value.replace("_", " ").title()} for t in ScamType]
