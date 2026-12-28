"""Admin API: personas, users, conversations, evidence, exports (API-key protected)."""

import csv
import io
import json
import logging
import os
import re
import zipfile
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, Response
from sqlalchemy.orm import Session

from ..config import settings
from ..core import scam_database
from ..core.database import SessionLocal, get_db
from ..core.models import (
    AIGenerationJob,
    Conversation,
    ConversationMessage,
    IntelEntity,
    Persona,
    ScamNumber,
    TrackedHit,
    TrackedLink,
    User,
)
from ..core.schemas import (
    PersonaCreate,
    PersonaResponse,
    PersonaUpdate,
    UserResponse,
    UserUpdate,
)
from ..messaging import conversation_style, inbox_control, intel as intel_mod, scheduler
from ..messaging.agent import photon_client
from ..messaging.personas import seed_personas
from .routes import API_KEY_HEADER, _require_api_key
from ..core import file_safety
from ..core.security import log_event

logger = logging.getLogger("scambot.admin")

router = APIRouter()


def _iso(value) -> Optional[str]:
    return value.isoformat() if value else None


def outbox_state_label(state: Optional[str]) -> Optional[str]:
    """Operator-facing delivery label. 'submitted' is never shown as delivered."""
    if not state:
        return None
    from ..messaging import outbox

    labels = {
        outbox.QUEUED: "Queued",
        outbox.PENDING_APPROVAL: "Pending approval",
        outbox.SUBMITTED: "Submitted - not delivered yet",
        outbox.ACCEPTED: "Accepted - awaiting delivery receipt",
        outbox.DELIVERED: "Delivered",
        outbox.FAILED: "Failed - not sent",
        outbox.CANCELLED: "Cancelled - not sent",
        outbox.UNKNOWN: "Unknown outcome - may or may not be delivered",
    }
    return labels.get(str(state), str(state))


def _persona_dict(p: Persona) -> dict:
    return {
        "id": p.id,
        "key": p.key,
        "name": p.name,
        "description": p.description,
        "system_prompt": p.system_prompt,
        "greeting": p.greeting,
        "voice_id": p.voice_id,
        "is_active": p.is_active,
        "is_default": p.is_default,
        "created_at": _iso(p.created_at),
        "updated_at": _iso(p.updated_at),
    }


# --- Personas ---


@router.get("/api/personas")
async def list_personas(db: Session = Depends(get_db), api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    seed_personas(db)
    personas = db.query(Persona).order_by(Persona.id.asc()).all()
    return [_persona_dict(p) for p in personas]


@router.post("/api/personas", status_code=201)
async def create_persona(payload: PersonaCreate, db: Session = Depends(get_db),
                         api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    if db.query(Persona).filter_by(key=payload.key).first():
        raise HTTPException(status_code=400, detail="A persona with this key already exists")
    data = payload.model_dump()
    if data.get("is_default"):
        db.query(Persona).update({Persona.is_default: False})
    persona = Persona(**data)
    db.add(persona)
    db.commit()
    db.refresh(persona)
    return _persona_dict(persona)


@router.patch("/api/personas/{persona_id}")
async def update_persona(persona_id: int, payload: PersonaUpdate, db: Session = Depends(get_db),
                         api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    persona = db.query(Persona).filter_by(id=persona_id).first()
    if not persona:
        raise HTTPException(status_code=404, detail="Persona not found")
    updates = payload.model_dump(exclude_unset=True)
    if "key" in updates and updates["key"] != persona.key:
        if db.query(Persona).filter_by(key=updates["key"]).first():
            raise HTTPException(status_code=400, detail="A persona with this key already exists")
    if updates.get("is_default"):
        db.query(Persona).filter(Persona.id != persona.id).update({Persona.is_default: False})
    for field, value in updates.items():
        setattr(persona, field, value)
    db.add(persona)
    db.commit()
    db.refresh(persona)
    return _persona_dict(persona)


@router.delete("/api/personas/{persona_id}")
async def delete_persona(persona_id: int, db: Session = Depends(get_db),
                         api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    persona = db.query(Persona).filter_by(id=persona_id).first()
    if not persona:
        raise HTTPException(status_code=404, detail="Persona not found")
    if persona.is_default:
        raise HTTPException(status_code=400, detail="Set another persona as default before deleting this one")
    db.delete(persona)
    db.commit()
    return {"deleted": True, "id": persona_id}


# --- Users (app users allowed to use the honeypot line) ---


@router.get("/api/users", response_model=list[UserResponse])
async def list_users(db: Session = Depends(get_db), api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    return db.query(User).order_by(User.id.asc()).all()


@router.patch("/api/users/{user_id}", response_model=UserResponse)
async def update_user(user_id: int, payload: UserUpdate, db: Session = Depends(get_db),
                      api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(user, field, value)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.delete("/api/users/{user_id}")
async def delete_user(user_id: int, db: Session = Depends(get_db),
                      api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(user)
    db.commit()
    return {"deleted": True, "id": user_id}


# --- Conversations / inbox ---


def _conversation_summary(db: Session, conv: Conversation) -> dict:
    intel_count = db.query(IntelEntity).filter_by(conversation_id=conv.id).count()
    link_ids = [l.id for l in db.query(TrackedLink.id).filter_by(conversation_id=conv.id).all()]
    hit_count = 0
    if link_ids:
        hit_count = db.query(TrackedHit).filter(TrackedHit.link_id.in_(link_ids)).count()
    last = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conv.id)
        .order_by(ConversationMessage.id.desc())
        .first()
    )
    return {
        "id": conv.id,
        "channel": conv.channel,
        "space_id": conv.space_id,
        "peer_handle": conv.peer_handle,
        "peer_display_name": conv.peer_display_name,
        "persona_key": conv.persona_key,
        "mode": conv.mode,
        "status": conv.status,
        "is_scam": conv.is_scam,
        "scam_score": conv.scam_score or 0.0,
        "scam_type": conv.scam_type,
        "message_count": conv.message_count or 0,
        "first_message_at": _iso(conv.first_message_at),
        "last_message_at": _iso(conv.last_message_at),
        "intel_count": intel_count,
        "tracked_hits": hit_count,
        "last_message_preview": ((last.text or "")[:140] if last else ""),
        "notes": (conv.metadata_json or {}).get("admin_notes", ""),
        "style": conversation_style.style_info(conv),
        "followups_enabled": scheduler.followups_enabled(conv),
        **(inbox_control.mode_info(conv)),
    }


@router.get("/api/conversations")
async def list_conversations(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    channel: Optional[str] = None,
    scam_only: bool = False,
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
):
    _require_api_key(api_key)
    query = db.query(Conversation)
    if channel:
        query = query.filter(Conversation.channel == channel)
    if scam_only:
        query = query.filter(Conversation.is_scam == True)  # noqa: E712
    total = query.count()
    conversations = (
        query.order_by(Conversation.last_message_at.desc()).offset(offset).limit(limit).all()
    )
    return {"total": total, "items": [_conversation_summary(db, c) for c in conversations]}


@router.get("/api/conversations/{conversation_id}")
async def get_conversation(conversation_id: int, db: Session = Depends(get_db),
                           api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    messages = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conv.id)
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    entities = (
        db.query(IntelEntity)
        .filter_by(conversation_id=conv.id)
        .order_by(IntelEntity.id.asc())
        .all()
    )
    links = db.query(TrackedLink).filter_by(conversation_id=conv.id).order_by(TrackedLink.id.asc()).all()
    link_data = []
    for link in links:
        hits = db.query(TrackedHit).filter_by(link_id=link.id).order_by(TrackedHit.id.asc()).all()
        link_data.append({
            "id": link.id,
            "token": link.token,
            "url": intel_mod.build_tracked_url(link.token),
            "kind": link.kind,
            "label": link.label,
            "hit_count": link.hit_count or 0,
            "created_at": _iso(link.created_at),
            "hits": [
                {
                    "id": h.id,
                    "hit_type": h.hit_type,
                    "ip": h.ip,
                    "user_agent": h.user_agent,
                    "is_bot": h.is_bot,
                    "country": h.country,
                    "region": h.region,
                    "city": h.city,
                    "isp": h.isp,
                    "asn": h.asn,
                    "latitude": h.latitude,
                    "longitude": h.longitude,
                    "timezone": h.timezone,
                    "accept_language": h.accept_language,
                    "referer": h.referer,
                    "headers": h.headers_json,
                    "created_at": _iso(h.created_at),
                }
                for h in hits
            ],
        })
    summary = _conversation_summary(db, conv)
    latest_job = (
        db.query(AIGenerationJob).filter_by(conversation_id=conv.id)
        .order_by(AIGenerationJob.id.desc()).first()
    )
    latest_ai_draft = None
    if latest_job is not None:
        latest_ai_draft = {
            "job_id": latest_job.job_id,
            "state": latest_job.state,
            "label": {
                "drafted": "AI draft - not submitted",
                "submitted": "AI draft submitted to outbox",
                "operator_review": "AI draft needs operator review",
                "cancelled": "AI draft cancelled",
                "stale": "AI draft stale - not sent",
                "queued": "AI draft queued",
                "running": "AI draft generating",
                "retry_wait": "AI draft waiting to retry",
            }.get(latest_job.state, latest_job.state),
            "has_draft": bool(latest_job.draft_text),
            "provider": latest_job.actual_provider or latest_job.provider,
            "updated_at": _iso(latest_job.updated_at),
        }

    def _message_row(m: ConversationMessage) -> dict:
        meta = m.meta or {}
        state = meta.get("delivery_outcome") or meta.get("outbox_state") if m.direction == "outbound" else None
        return {
            "id": m.id,
            "direction": m.direction,
            "text": m.text,
            "content_type": m.content_type,
            "external_id": m.external_id,
            "meta": m.meta,
            "operator": meta.get("operator") if m.direction == "outbound" else None,
            "source": meta.get("source") if m.direction == "outbound" else None,
            "delivery_status": state,
            "delivery_label": outbox_state_label(state),
            "provider_message_id": (meta.get("provider_message_id") or m.external_id) if m.direction == "outbound" else None,
            "created_at": _iso(m.created_at),
        }

    summary.update({
        "messages": [_message_row(m) for m in messages],
        "inbox_control": {
            "conversation_id": conv.id,
            "project_id": inbox_control.conversation_project(conv),
            "channel": conv.channel,
            **inbox_control.mode_info(conv),
            "capability": inbox_control.manual_send_capability(db, conv),
        },
        "style": conversation_style.style_info(conv),
        "pacing": scheduler.pacing_info(conv),
        "followups_enabled": scheduler.followups_enabled(conv),
        "scheduled_actions": scheduler.list_actions(db, conv)[-20:],
        "next_scheduled_action": next(
            (a for a in scheduler.list_actions(db, conv) if a["status"] == scheduler.SCHEDULED), None
        ),
        "latest_ai_draft": latest_ai_draft,
        "intel": [
            {
                "id": e.id,
                "kind": e.kind,
                "value": e.value,
                "raw_value": e.raw_value,
                "source": e.source,
                "confidence": e.confidence,
                "notes": e.notes,
                "created_at": _iso(e.created_at),
            }
            for e in entities
        ],
        "tracked_links": link_data,
    })
    return summary


@router.patch("/api/conversations/{conversation_id}")
async def update_conversation(conversation_id: int, payload: dict = Body(...),
                              db: Session = Depends(get_db),
                              api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if "persona_key" in payload:
        key = payload["persona_key"]
        if key in (None, ""):
            conv.persona_key = None
        else:
            persona = db.query(Persona).filter_by(key=key).first()
            if not persona:
                raise HTTPException(status_code=400, detail="Unknown persona key")
            conv.persona_key = persona.key
    status_changed_to_closed = False
    if "status" in payload and payload["status"] in ("active", "closed"):
        if payload["status"] == "closed" and str(conv.status or "active") != "closed":
            status_changed_to_closed = True
        conv.status = payload["status"]
    if "mode" in payload and payload["mode"] in ("honeypot", "trusted"):
        conv.mode = payload["mode"]
    if "is_scam" in payload:
        conv.is_scam = bool(payload["is_scam"])
    if "notes" in payload:
        conv.metadata_json["admin_notes"] = str(payload["notes"])
    if status_changed_to_closed:
        scheduler.cancel_pending_actions(
            db, conv, reason="conversation_closed", actor="dashboard-operator",
        )
    db.add(conv)
    db.commit()
    db.refresh(conv)
    return _conversation_summary(db, conv)


# --- Evidence / pools / stats ---


@router.get("/api/intel")
async def list_intel(
    kind: Optional[str] = None,
    conversation_id: Optional[int] = None,
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
):
    _require_api_key(api_key)
    query = db.query(IntelEntity, Conversation.peer_handle).join(
        Conversation, IntelEntity.conversation_id == Conversation.id
    )
    if kind:
        query = query.filter(IntelEntity.kind == kind)
    if conversation_id:
        query = query.filter(IntelEntity.conversation_id == conversation_id)
    rows = query.order_by(IntelEntity.id.desc()).limit(limit).all()
    return [
        {
            "id": entity.id,
            "conversation_id": entity.conversation_id,
            "peer_handle": handle,
            "kind": entity.kind,
            "value": entity.value,
            "raw_value": entity.raw_value,
            "source": entity.source,
            "confidence": entity.confidence,
            "notes": entity.notes,
            "created_at": _iso(entity.created_at),
        }
        for entity, handle in rows
    ]


@router.get("/api/intel/pools")
async def get_pools(db: Session = Depends(get_db), api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    return intel_mod.detect_pools(db)


@router.get("/api/integrations")
async def get_integrations(api_key: Optional[str] = Depends(API_KEY_HEADER)):
    """Which external services are configured (booleans only; never returns secrets)."""
    _require_api_key(api_key)
    tts_provider = (settings.TTS_PROVIDER or "gtts").lower()
    tts_ready = {
        "edge": True,
        "elevenlabs": bool(settings.ELEVENLABS_API_KEY and settings.ELEVENLABS_VOICE_ID),
        "polly": bool(settings.AWS_ACCESS_KEY_ID and settings.AWS_SECRET_ACCESS_KEY),
        "kokoro": bool(settings.ENABLE_LOCAL_TTS),
        "piper": bool(settings.ENABLE_LOCAL_TTS),
        "gtts": True,
    }.get(tts_provider, False)
    stt_provider = (settings.STT_PROVIDER or "local").lower()
    stt_ready = True if stt_provider not in ("openai", "whisper_api", "api") else bool(settings.OPENAI_API_KEY)
    tracking_built = bool(settings.TRACKED_LINK_BASE or settings.PUBLIC_HOST)
    return {
        "integrations": [
            {
                "key": "llm", "name": "OpenAI (persona replies + summaries)",
                "configured": bool(settings.OPENAI_API_KEY), "env_vars": ["OPENAI_API_KEY", "OPENAI_MODEL"],
                "detail": f"model: {settings.OPENAI_MODEL}",
            },
            {
                "key": "photon", "name": "Photon (iMessage + WhatsApp honeypot)",
                "configured": bool(settings.PHOTON_API_KEY and settings.PHOTON_PROJECT_ID),
                "env_vars": ["PHOTON_API_KEY", "PHOTON_PROJECT_ID", "PHOTON_WEBHOOK_SECRET"],
                "detail": "webhook secret " + ("set" if settings.PHOTON_WEBHOOK_SECRET else "NOT set (signature check off)"),
            },
            {
                "key": "twilio", "name": "Twilio (phone number, calls, SMS, transfer)",
                "configured": bool(settings.TWILIO_ACCOUNT_SID and settings.TWILIO_AUTH_TOKEN and settings.TWILIO_PHONE_NUMBER),
                "env_vars": ["TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_PHONE_NUMBER"],
                "detail": f"transfer number: {'set' if settings.TRANSFER_NUMBER else 'not set'}",
            },
            {
                "key": "tts", "name": f"Text-to-speech ({tts_provider})",
                "configured": bool(tts_ready), "env_vars": ["TTS_PROVIDER", "EDGE_TTS_VOICE", "ELEVENLABS_API_KEY", "ELEVENLABS_VOICE_ID"],
                "detail": "provider keys " + ("set" if tts_ready else "NOT set"),
            },
            {
                "key": "stt", "name": f"Speech-to-text ({stt_provider})",
                "configured": bool(stt_ready), "env_vars": ["STT_PROVIDER", "OPENAI_TRANSCRIBE_MODEL"],
                "detail": "local faster-whisper" if stt_provider == "local" else "OpenAI transcription API",
            },
            {
                "key": "tracking", "name": "Tracked evidence links (open IP + area)",
                "configured": tracking_built, "env_vars": ["PUBLIC_HOST", "TRACKED_LINK_BASE", "GEOIP_ENABLED"],
                "detail": f"geoip: {'on' if settings.GEOIP_ENABLED else 'off'}",
            },
        ]
    }


@router.get("/api/stats")
async def get_stats(db: Session = Depends(get_db), api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    return {
        "conversations": db.query(Conversation).count(),
        "scam_conversations": db.query(Conversation).filter(Conversation.is_scam == True).count(),  # noqa: E712
        "intel_entities": db.query(IntelEntity).count(),
        "tracked_links": db.query(TrackedLink).count(),
        "tracked_hits": db.query(TrackedHit).count(),
        "personas": db.query(Persona).count(),
        "users": db.query(User).count(),
        "scam_numbers": db.query(ScamNumber).count(),
    }


# --- Transcripts, TTS audio, bundles, CSV exports ---


def _transcript_text(db: Session, conv: Conversation) -> str:
    messages = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conv.id)
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    lines = [
        "=== PackieAI Honeypot Conversation ===",
        f"Conversation ID: {conv.id}",
        f"Channel: {conv.channel}",
        f"Scammer handle: {conv.peer_handle}",
        f"Mode: {conv.mode}",
        f"Persona: {conv.persona_key or 'N/A'}",
        f"Scam detected: {'Yes' if conv.is_scam else 'No'}",
        f"Scam score: {(conv.scam_score or 0):.0%}",
        f"Scam type: {conv.scam_type or 'Unknown'}",
        f"Started: {_iso(conv.first_message_at) or 'N/A'}",
        f"Last message: {_iso(conv.last_message_at) or 'N/A'}",
        "",
        "=== Transcript ===",
    ]
    for msg in messages:
        speaker = "Scammer" if msg.direction == "inbound" else "Bot"
        ts = _iso(msg.created_at) or ""
        lines.append(f"[{ts}] {speaker}: {msg.text or '[no text]'}")
    if not messages:
        lines.append("No messages.")
    return "\n".join(lines)


def _tts_speech_text(db: Session, conv: Conversation) -> str:
    messages = (
        db.query(ConversationMessage)
        .filter_by(conversation_id=conv.id)
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    parts = []
    for msg in messages:
        if not msg.text:
            continue
        speaker = "Scammer" if msg.direction == "inbound" else "Bot"
        parts.append(f"{speaker}: {msg.text}")
    return "\n".join(parts) or "No messages in this conversation."


async def _render_conversation_audio(db: Session, conv: Conversation, provider: Optional[str] = None) -> tuple[str, str]:
    """Synthesize a listenable audio file of the conversation. Returns (path, media_type)."""
    from ..core.tts_engine import synthesize_tts_async

    os.makedirs(settings.EXPORT_DIR, exist_ok=True)
    providers = [provider] if provider else [settings.TTS_PROVIDER, "gtts"]
    text = _tts_speech_text(db, conv)
    last_error: Optional[Exception] = None
    seen = set()
    for prov in providers:
        if not prov or prov in seen:
            continue
        seen.add(prov)
        ext = "wav" if prov in ("kokoro", "piper") else "mp3"
        path = os.path.join(settings.EXPORT_DIR, f"conversation_{conv.id}.{ext}")
        if os.path.exists(path) and os.path.getsize(path) > 0:
            return path, ("audio/wav" if ext == "wav" else "audio/mpeg")
        try:
            await synthesize_tts_async(text, path, provider=prov)
            if os.path.exists(path) and os.path.getsize(path) > 0:
                return path, ("audio/wav" if ext == "wav" else "audio/mpeg")
        except Exception as exc:
            last_error = exc
            logger.warning("[EXPORT] TTS provider %s failed for conversation %s: %s", prov, conv.id, exc)
            if prov == "piper" or prov == "kokoro":
                continue
        except BaseException as exc:  # pragma: no cover
            last_error = exc
    raise HTTPException(status_code=503, detail=f"TTS audio could not be generated: {last_error}")


@router.get("/api/conversations/{conversation_id}/transcript.txt", response_class=PlainTextResponse)
async def export_transcript(conversation_id: int, db: Session = Depends(get_db),
                            api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return Response(
        content=_transcript_text(db, conv),
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="honeypot_conversation_{conversation_id}.txt"'},
    )


@router.get("/api/conversations/{conversation_id}/audio")
async def export_audio(conversation_id: int, provider: Optional[str] = None,
                       db: Session = Depends(get_db),
                       api_key: Optional[str] = Depends(API_KEY_HEADER)):
    _require_api_key(api_key)
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    path, media_type = await _render_conversation_audio(db, conv, provider)
    ext = os.path.splitext(path)[1]
    return FileResponse(
        path,
        media_type=media_type,
        filename=f"honeypot_conversation_{conversation_id}{ext}",
    )


@router.get("/api/conversations/{conversation_id}/bundle.zip")
async def export_bundle(conversation_id: int, db: Session = Depends(get_db),
                        api_key: Optional[str] = Depends(API_KEY_HEADER)):
    """ZIP evidence bundle for authorities: transcript, JSON evidence, audio (when TTS is available)."""
    _require_api_key(api_key)
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")

    messages = db.query(ConversationMessage).filter_by(conversation_id=conv.id).order_by(ConversationMessage.id.asc()).all()
    entities = db.query(IntelEntity).filter_by(conversation_id=conv.id).order_by(IntelEntity.id.asc()).all()
    links = db.query(TrackedLink).filter_by(conversation_id=conv.id).order_by(TrackedLink.id.asc()).all()
    hits = (
        db.query(TrackedHit).filter(TrackedHit.link_id.in_([l.id for l in links])).order_by(TrackedHit.id.asc()).all()
        if links else []
    )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("transcript.txt", _transcript_text(db, conv))
        zf.writestr("conversation.json", json.dumps({
            "id": conv.id, "channel": conv.channel, "peer_handle": conv.peer_handle,
            "mode": conv.mode, "persona_key": conv.persona_key, "is_scam": conv.is_scam,
            "scam_score": conv.scam_score, "scam_type": conv.scam_type,
            "first_message_at": _iso(conv.first_message_at), "last_message_at": _iso(conv.last_message_at),
        }, indent=2))
        zf.writestr("messages.json", json.dumps([
            {"id": m.id, "direction": m.direction, "text": m.text, "content_type": m.content_type,
             "external_id": m.external_id, "meta": m.meta, "created_at": _iso(m.created_at)}
            for m in messages
        ], indent=2, default=str))
        zf.writestr("evidence.json", json.dumps([
            {"kind": e.kind, "value": e.value, "raw_value": e.raw_value, "source": e.source,
             "confidence": e.confidence, "notes": e.notes, "created_at": _iso(e.created_at)}
            for e in entities
        ], indent=2))
        zf.writestr("tracked_hits.json", json.dumps([
            {"link_token": next((l.token for l in links if l.id == h.link_id), None),
             "hit_type": h.hit_type, "ip": h.ip, "user_agent": h.user_agent, "is_bot": h.is_bot,
             "country": h.country, "region": h.region, "city": h.city, "isp": h.isp, "asn": h.asn,
             "latitude": h.latitude, "longitude": h.longitude, "headers": h.headers_json,
             "created_at": _iso(h.created_at)}
            for h in hits
        ], indent=2, default=str))
        try:
            audio_path, _ = await _render_conversation_audio(db, conv)
            zf.write(audio_path, arcname=os.path.basename(audio_path))
        except HTTPException:
            zf.writestr("audio_note.txt", "TTS audio could not be generated for this conversation.")

    return Response(
        content=buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="honeypot_bundle_{conversation_id}.zip"'},
    )


ATTACHMENT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024


@router.get("/api/attachments/{attachment_id}")
async def download_attachment(attachment_id: str, db: Session = Depends(get_db),
                              api_key: Optional[str] = Depends(API_KEY_HEADER)):
    """Download an inbound voice note / attachment (e.g. scammer audio) from Photon and cache it.

    Attachment IDs are validated (no path traversal). Files are stored outside the web root,
    served as attachments with a server-chosen media type and never executed or rendered.
    """
    _require_api_key(api_key)
    if not ATTACHMENT_ID_RE.match(attachment_id or ""):
        log_event("blocked_attachment", "warning", detail="invalid attachment id", actor="api")
        raise HTTPException(status_code=400, detail="Invalid attachment id")
    if not photon_client.configured:
        raise HTTPException(status_code=503, detail="Photon is not configured")
    os.makedirs(settings.ATTACHMENT_DIR, mode=0o700, exist_ok=True)
    base_dir = os.path.realpath(settings.ATTACHMENT_DIR)

    def _inside(path: str) -> bool:
        real = os.path.realpath(path)
        return os.path.commonpath([base_dir, real]) == base_dir

    cached_meta = os.path.join(base_dir, f"{attachment_id}.meta")
    if os.path.exists(cached_meta) and _inside(cached_meta):
        try:
            with open(cached_meta) as f:
                meta = json.load(f)
            path = meta.get("path", "")
            if path and _inside(path) and os.path.isfile(path):
                ext = file_safety.safe_extension(path) or ".bin"
                media = file_safety.safe_content_type_for_path(path)
                return FileResponse(
                    path, media_type=media, filename=f"attachment{ext}",
                    headers={"Content-Disposition": f'attachment; filename="attachment{ext}"'},
                )
        except Exception:
            pass
    try:
        data, content_type = await photon_client.download_attachment(attachment_id)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not download attachment: {exc}")
    if len(data) > MAX_ATTACHMENT_BYTES:
        log_event("blocked_attachment", "warning", detail="attachment too large", actor="api")
        raise HTTPException(status_code=413, detail="Attachment too large")
    ext, media = file_safety.safe_extension_for_content_type(content_type, data)
    path = os.path.join(base_dir, f"{attachment_id}{ext}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    with open(cached_meta, "w") as f:
        json.dump({"path": path, "content_type": media}, f)
    try:
        os.chmod(cached_meta, 0o600)
    except OSError:
        pass
    return FileResponse(
        path, media_type=media, filename=f"attachment{ext}",
        headers={"Content-Disposition": f'attachment; filename="attachment{ext}"'},
    )


@router.get("/api/export/scammers.csv")
async def export_scammers_csv(
    include_all: bool = Query(False),
    db: Session = Depends(get_db),
    api_key: Optional[str] = Depends(API_KEY_HEADER),
):
    """CSV of scammers, their handles, intel, tracked-link locations and audio links."""
    _require_api_key(api_key)
    query = db.query(Conversation)
    if not include_all:
        query = query.filter(Conversation.is_scam == True)  # noqa: E712
    conversations = query.order_by(Conversation.first_message_at.asc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "conversation_id", "peer_handle", "channels", "persona", "mode", "is_scam", "scam_score",
        "scam_type", "phone_numbers", "links", "emails", "wallets", "cashapp", "bank_accounts",
        "payment_methods", "tracked_link_count", "tracked_hits", "location_country",
        "location_region", "location_city", "location_isp", "ip_addresses",
        "first_message_at", "last_message_at", "message_count", "transcript_url", "audio_url",
        "bundle_url",
    ])

    for conv in conversations:
        entities = db.query(IntelEntity).filter_by(conversation_id=conv.id).all()
        by_kind: dict[str, list[str]] = {}
        for entity in entities:
            by_kind.setdefault(entity.kind, []).append(entity.value)

        links = db.query(TrackedLink).filter_by(conversation_id=conv.id).all()
        hits = (
            db.query(TrackedHit).filter(TrackedHit.link_id.in_([l.id for l in links]))
            .filter(TrackedHit.is_bot == False)  # noqa: E712
            .order_by(TrackedHit.id.asc()).all()
            if links else []
        )
        countries = sorted({h.country for h in hits if h.country})
        regions = sorted({h.region for h in hits if h.region})
        cities = sorted({h.city for h in hits if h.city})
        isps = sorted({h.isp for h in hits if h.isp})
        ips = sorted({h.ip for h in hits if h.ip})

        wallets = by_kind.get("wallet_btc", []) + by_kind.get("wallet_eth", []) + by_kind.get("wallet_trx", [])
        phone_numbers = sorted(set(by_kind.get("phone", [])))
        writer.writerow([
            conv.id,
            conv.peer_handle,
            conv.channel,
            conv.persona_key or "",
            conv.mode,
            "yes" if conv.is_scam else "no",
            f"{conv.scam_score or 0:.2f}",
            conv.scam_type or "",
            "; ".join(phone_numbers),
            "; ".join(by_kind.get("url", [])),
            "; ".join(by_kind.get("email", [])),
            "; ".join(wallets),
            "; ".join(by_kind.get("cashapp", [])),
            "; ".join(by_kind.get("bank_account", []) + by_kind.get("routing_number", [])),
            "; ".join(by_kind.get("payment_method", [])),
            len(links),
            len(hits),
            "; ".join(countries),
            "; ".join(regions),
            "; ".join(cities),
            "; ".join(isps),
            "; ".join(ips),
            _iso(conv.first_message_at) or "",
            _iso(conv.last_message_at) or "",
            conv.message_count or 0,
            f"/api/conversations/{conv.id}/transcript.txt",
            f"/api/conversations/{conv.id}/audio",
            f"/api/conversations/{conv.id}/bundle.zip",
        ])

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="scammers.csv"'},
    )
