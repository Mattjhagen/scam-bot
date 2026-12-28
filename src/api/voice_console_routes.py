"""API and WebSocket routes for the human-operated voice intelligence console.

All routes require operator authentication (existing API key / Cloudflare Access
session) or a short-lived, operator- and project-scoped console bearer token.
Twilio credentials stay server-side; browser audio tokens are minted only when
live browser answering is explicitly enabled.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from twilio.twiml.voice_response import VoiceResponse

from ..config import settings
from ..core import cf_access
from ..core.database import SessionLocal
from ..core.models import CallRecord
from ..core.security import log_event
from ..telephony import voice_console
from ..telephony.twilio_security import validate_twilio_http_request
from .routes import API_KEY_HEADER, _require_api_key

logger = logging.getLogger("scambot.voice_console")
router = APIRouter()

_WS_CONNECTIONS: dict[int, dict] = {}
_WS_NEXT_ID = 1


class OperatorContext(dict):
    @property
    def operator(self) -> str:
        return str(self.get("operator") or "operator")

    @property
    def project_id(self) -> str:
        return str(self.get("project_id") or voice_console.default_project_id())

    @property
    def scopes(self) -> list[str]:
        return list(self.get("scopes") or [])


def _primary_operator(request: Request, api_key: Optional[str]) -> dict:
    _require_api_key(api_key)
    if cf_access.has_verified_access():
        identity = cf_access.access_identity(request).get("email") or "cf-operator"
    else:
        identity = getattr(settings, "VOICE_CONSOLE_OPERATOR_ID", "operator") or "api-key-operator"
    return {
        "operator": str(identity)[:200],
        "auth_type": "primary",
        "scopes": list(voice_console.DEFAULT_SCOPES),
        "project_id": None,
    }


def _resolve_operator(
    request: Request,
    api_key: Optional[str],
    authorization: Optional[str],
    required_scope: str,
    project_id: Optional[str] = None,
) -> OperatorContext:
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        claims = voice_console.decode_console_token(token)
        if not claims:
            raise HTTPException(status_code=401, detail="Invalid or expired voice console token")
        if not voice_console.has_scope(claims, required_scope):
            raise HTTPException(status_code=403, detail="Voice console token scope is insufficient")
        token_project = str(claims.get("project_id") or "")
        if project_id is not None and str(project_id).strip() != token_project:
            raise HTTPException(status_code=403, detail="Project is outside this token scope")
        return OperatorContext({
            "operator": str(claims.get("sub")),
            "auth_type": "console_token",
            "scopes": claims.get("scopes") or [],
            "project_id": token_project,
            "claims": claims,
        })
    ctx = OperatorContext(_primary_operator(request, api_key))
    ctx["project_id"] = str(project_id if project_id is not None else voice_console.default_project_id()).strip() or voice_console.default_project_id()
    return ctx


def _require_enabled():
    if not voice_console.console_enabled():
        raise HTTPException(status_code=403, detail="Voice console is disabled")


def _http_error(exc: voice_console.VoiceConsoleError):
    raise HTTPException(status_code=exc.status_code, detail=exc.message)


async def _broadcast(project_id: str, payload: dict):
    stale = []
    for conn_id, entry in list(_WS_CONNECTIONS.items()):
        if str(entry.get("project_id") or "") != str(project_id or ""):
            continue
        try:
            await entry["websocket"].send_json(payload)
        except Exception:
            stale.append(conn_id)
    for conn_id in stale:
        _WS_CONNECTIONS.pop(conn_id, None)


@router.get("/api/voice-console/config")
def voice_console_config(
    request: Request,
    project_id: Optional[str] = Query(None),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    ctx = _resolve_operator(request, api_key, authorization, voice_console.READ_SCOPE, project_id)
    status = voice_console.console_status()
    status["project_id"] = ctx.project_id
    status["operator"] = ctx.operator
    status["auth_type"] = ctx.get("auth_type")
    return status


@router.post("/api/voice-console/token")
def issue_voice_console_token(
    request: Request,
    payload: dict = Body(default={}),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
):
    _require_enabled()
    ctx = OperatorContext(_primary_operator(request, api_key))
    payload = payload or {}
    project = str(payload.get("project_id") if payload.get("project_id") is not None else voice_console.default_project_id()).strip()
    project = project or voice_console.default_project_id()
    ttl = payload.get("ttl_seconds")
    try:
        issued = voice_console.mint_console_token(ctx.operator, project, ttl=ttl)
        twilio_token = voice_console.mint_twilio_voice_token(ctx.operator, ttl=ttl)
    except voice_console.VoiceConsoleError as exc:
        _http_error(exc)
    issued["operator_identity"] = voice_console.voice_identity(ctx.operator)
    issued["twilio_voice_token"] = twilio_token
    issued["live_audio_enabled"] = bool(twilio_token)
    issued["mode"] = "twilio_voice" if twilio_token else "synthetic"
    issued["features"] = voice_console.console_status()
    log_event(
        "voice_console_token_issued", "info", request=request, actor=ctx.operator,
        detail=f"project={project} ttl={issued['expires_in']} live_audio={bool(twilio_token)}",
    )
    return issued


@router.get("/api/voice-console/calls")
def list_voice_console_calls(
    request: Request,
    project_id: Optional[str] = Query(None),
    state: Optional[str] = Query(None),
    include_ended: bool = Query(False),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    ctx = _resolve_operator(request, api_key, authorization, voice_console.READ_SCOPE, project_id)
    db = SessionLocal()
    try:
        items = voice_console.list_console_calls(
            db, ctx.project_id, state=state, include_ended=include_ended,
        )
    finally:
        db.close()
    return {
        "project_id": ctx.project_id,
        "items": items,
        "incoming": [c for c in items if c.get("state") == "ringing"],
        "active_count": len([c for c in items if c.get("state") in ("ringing", "answered")]),
        "console": voice_console.console_status(),
    }


@router.post("/api/voice-console/synthetic/incoming", status_code=201)
async def synthetic_incoming_call(
    request: Request,
    payload: dict = Body(default={}),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    payload = payload or {}
    ctx = _resolve_operator(
        request, api_key, authorization, voice_console.CONTROL_SCOPE, payload.get("project_id"),
    )
    if not voice_console.synthetic_allowed():
        raise HTTPException(status_code=403, detail="Synthetic calls are disabled in this environment")
    from_number = str(payload.get("from_number") or "").strip()
    if not from_number:
        raise HTTPException(status_code=422, detail="from_number is required")
    db = SessionLocal()
    try:
        try:
            record, created = voice_console.create_incoming_call(
                db,
                from_number=from_number,
                to_number=str(payload.get("to_number") or "").strip() or None,
                project_id=ctx.project_id,
                call_sid=str(payload.get("call_sid") or "").strip() or None,
                provider="synthetic",
                actor=ctx.operator,
            )
        except voice_console.VoiceConsoleError as exc:
            _http_error(exc)
        data = voice_console.serialize_call(record)
    finally:
        db.close()
    if created:
        await _broadcast(ctx.project_id, {"event": "incoming_call", "call": data, "project_id": ctx.project_id})
    return {"created": created, "call": data, "project_id": ctx.project_id}


@router.get("/api/voice-console/calls/{call_sid}")
def get_voice_console_call(
    call_sid: str,
    request: Request,
    project_id: Optional[str] = Query(None),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    ctx = _resolve_operator(request, api_key, authorization, voice_console.READ_SCOPE, project_id)
    db = SessionLocal()
    try:
        try:
            data = voice_console.get_console_call(db, call_sid, ctx.project_id)
        except voice_console.VoiceConsoleError as exc:
            _http_error(exc)
    finally:
        db.close()
    log_event(
        "voice_console_briefing_viewed", "info", request=request, actor=ctx.operator,
        detail=f"call_sid={call_sid} project={ctx.project_id}",
    )
    return data


@router.post("/api/voice-console/calls/{call_sid}/actions")
async def voice_console_call_action(
    call_sid: str,
    request: Request,
    payload: dict = Body(default={}),
    project_id: Optional[str] = Query(None),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    payload = payload or {}
    ctx = _resolve_operator(
        request, api_key, authorization, voice_console.CONTROL_SCOPE,
        project_id if project_id is not None else payload.get("project_id"),
    )
    db = SessionLocal()
    try:
        try:
            record, data = voice_console.apply_call_action(
                db, call_sid, ctx.project_id, str(payload.get("action") or ""),
                ctx.operator, payload,
            )
        except voice_console.VoiceConsoleError as exc:
            _http_error(exc)
    finally:
        db.close()
    await _broadcast(ctx.project_id, {"event": "call_updated", "call": data, "project_id": ctx.project_id})
    return data


@router.post("/api/voice-console/calls/{call_sid}/consent")
async def voice_console_call_consent(
    call_sid: str,
    request: Request,
    payload: dict = Body(default={}),
    project_id: Optional[str] = Query(None),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    payload = payload or {}
    ctx = _resolve_operator(
        request, api_key, authorization, voice_console.CONTROL_SCOPE,
        project_id if project_id is not None else payload.get("project_id"),
    )
    consent = payload.get("consent") if isinstance(payload.get("consent"), dict) else payload
    db = SessionLocal()
    try:
        try:
            data = voice_console.update_call_consent(db, call_sid, ctx.project_id, consent, ctx.operator)
        except voice_console.VoiceConsoleError as exc:
            _http_error(exc)
    finally:
        db.close()
    await _broadcast(ctx.project_id, {"event": "call_updated", "call": data, "project_id": ctx.project_id})
    return data


@router.post("/api/voice-console/calls/{call_sid}/transcript")
async def voice_console_transcript(
    call_sid: str,
    request: Request,
    payload: dict = Body(default={}),
    project_id: Optional[str] = Query(None),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    payload = payload or {}
    ctx = _resolve_operator(
        request, api_key, authorization, voice_console.CONTROL_SCOPE,
        project_id if project_id is not None else payload.get("project_id"),
    )
    db = SessionLocal()
    try:
        try:
            data = voice_console.save_transcript_segment(db, call_sid, ctx.project_id, payload, ctx.operator)
        except voice_console.VoiceConsoleError as exc:
            _http_error(exc)
    finally:
        db.close()
    await _broadcast(ctx.project_id, {"event": "transcript_updated", "call": data, "project_id": ctx.project_id})
    return data


@router.post("/api/voice-console/calls/{call_sid}/analysis")
async def voice_console_analysis(
    call_sid: str,
    request: Request,
    payload: dict = Body(default={}),
    project_id: Optional[str] = Query(None),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
    authorization: Optional[str] = Header(None, alias="Authorization"),
):
    _require_enabled()
    payload = payload or {}
    ctx = _resolve_operator(
        request, api_key, authorization, voice_console.CONTROL_SCOPE,
        project_id if project_id is not None else payload.get("project_id"),
    )
    db = SessionLocal()
    try:
        try:
            analysis = voice_console.run_private_analysis(
                db, call_sid, ctx.project_id, ctx.operator, payload.get("question"),
            )
            record = db.query(CallRecord).filter_by(call_sid=call_sid).first()
            data = voice_console.serialize_call(record) if record else None
        except voice_console.VoiceConsoleError as exc:
            _http_error(exc)
    finally:
        db.close()
    await _broadcast(ctx.project_id, {"event": "private_analysis", "analysis": analysis, "call": data, "project_id": ctx.project_id})
    return {"analysis": analysis, "call": data}


@router.websocket("/api/voice-console/ws")
async def voice_console_websocket(websocket: WebSocket, token: Optional[str] = Query(None)):
    """Real-time operator notifications + call updates. Token must be short-lived and scoped."""
    global _WS_NEXT_ID
    if not voice_console.console_enabled():
        await websocket.close(code=1008, reason="voice console disabled")
        return
    header_auth = websocket.headers.get("authorization") or ""
    raw_token = token or (header_auth.split(" ", 1)[1].strip() if header_auth.lower().startswith("bearer ") else "")
    claims = voice_console.decode_console_token(raw_token or "")
    if not claims or not voice_console.has_scope(claims, voice_console.READ_SCOPE):
        await websocket.close(code=1008, reason="invalid voice console token")
        return
    project = str(claims.get("project_id") or "")
    operator = str(claims.get("sub") or "operator")
    await websocket.accept()
    conn_id = _WS_NEXT_ID
    _WS_NEXT_ID += 1
    _WS_CONNECTIONS[conn_id] = {
        "websocket": websocket, "project_id": project, "operator": operator,
        "connected_at": time.time(),
    }
    log_event(
        "voice_console_ws_connected", "info", actor=operator,
        detail=f"project={project} connection_id={conn_id}",
    )
    try:
        db = SessionLocal()
        try:
            active = voice_console.list_console_calls(db, project, include_ended=False)
        finally:
            db.close()
        await websocket.send_json({
            "event": "connected", "project_id": project, "operator": operator,
            "scopes": claims.get("scopes") or [], "active_calls": active,
        })
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except ValueError:
                await websocket.send_json({"event": "error", "detail": "invalid json"})
                continue
            if isinstance(msg, dict) and msg.get("event") == "ping":
                await websocket.send_json({"event": "pong", "project_id": project})
            else:
                await websocket.send_json({"event": "error", "detail": "use REST endpoints for call actions"})
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.info("Voice console WebSocket error: %s", type(exc).__name__)
    finally:
        _WS_CONNECTIONS.pop(conn_id, None)


@router.post("/telephony/operator-voice")
async def operator_voice_webhook(request: Request):
    """Twilio/Photon-forwarded inbound call handler. Live routing is OFF by default.

    When explicitly enabled after staging, returns <Dial><Client> so an authorized
    browser operator answers. Signature validation and fail-closed production token
    checks match the other Twilio telephony webhooks.
    """
    form = await request.form()
    if not validate_twilio_http_request(request, dict(form)):
        return Response(content="<?xml version='1.0' encoding='UTF-8'?><Response></Response>",
                        media_type="text/xml", status_code=403)
    resp = VoiceResponse()
    if not voice_console.forwarding_enabled():
        resp.say("The PackieAI operator console is not enabled for live calls.", voice="alice")
        resp.hangup()
        return Response(content=str(resp), media_type="text/xml")

    call_sid = str(form.get("CallSid") or "").strip()
    from_number = str(form.get("From") or "").strip()
    to_number = str(form.get("To") or "").strip() or None
    if not call_sid or not from_number:
        resp.say("This call could not be matched to an operator console record.", voice="alice")
        resp.hangup()
        return Response(content=str(resp), media_type="text/xml")
    db = SessionLocal()
    try:
        try:
            record, _ = voice_console.create_incoming_call(
                db, from_number=from_number, to_number=to_number, call_sid=call_sid,
                provider="twilio", actor="twilio",
            )
            call_data = voice_console.serialize_call(record)
        except voice_console.VoiceConsoleError as exc:
            logger.info("Operator voice webhook rejected call: %s", exc.reason)
            resp.say("The operator console is unavailable.", voice="alice")
            resp.hangup()
            return Response(content=str(resp), media_type="text/xml")
    finally:
        db.close()
    await _broadcast(call_data.get("project_id") or "", {"event": "incoming_call", "call": call_data, "project_id": call_data.get("project_id")})
    operator = getattr(settings, "VOICE_CONSOLE_OPERATOR_ID", "operator") or "operator"
    resp.say(
        "This is an automated AI service. A human operator may answer. "
        "This call is transcribed only if you consent. If you do not consent, please hang up.",
        voice="alice",
    )
    dial = resp.dial(timeout=30)
    dial.client(voice_console.voice_identity(operator))
    return Response(content=str(resp), media_type="text/xml")
