"""Authenticated PackieAI Inbox human-intervention API (mode, manual send, continuity).

Uses the same dashboard authentication as the rest of the API: a valid API key or a
verified Cloudflare Access browser session (with CSRF protection). Provider credentials
never leave the server.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..config import settings
from ..core.models import (
    AIGenerationJob,
    Conversation,
)
from ..memory import conversation_memory
from ..messaging import conversation_style, inbox_control, scheduler
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _conv_or_404(db: Session, conversation_id: int) -> Conversation:
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return conv


def _check_project(conv: Conversation, project_id: Optional[str]) -> None:
    if project_id is None or str(project_id).strip() == "":
        return
    if str(project_id).strip() != scheduler.conversation_project(conv):
        raise HTTPException(status_code=403, detail="Conversation does not belong to this project.")


class ModeRequest(BaseModel):
    mode: str
    project_id: Optional[str] = None
    actor: Optional[str] = None


class ManualMessageRequest(BaseModel):
    text: str = ""
    idempotency_key: Optional[str] = None
    project_id: Optional[str] = None
    actor: Optional[str] = None
    content_type: str = "text"
    attachment_id: Optional[str] = None


class StyleRequest(BaseModel):
    style: str
    project_id: Optional[str] = None
    actor: Optional[str] = None


class FollowupSettingsRequest(BaseModel):
    enabled: bool
    project_id: Optional[str] = None
    actor: Optional[str] = None


class FollowupCreateRequest(BaseModel):
    text: str = ""
    reason: str = ""
    due_at: Optional[str] = None
    idempotency_key: Optional[str] = None
    project_id: Optional[str] = None
    actor: Optional[str] = None


class FactCorrectionRequest(BaseModel):
    text: Optional[str] = None
    category: Optional[str] = None
    status: Optional[str] = None
    attribution: Optional[str] = None
    note: Optional[str] = None
    reviewer: Optional[str] = None
    project_id: Optional[str] = None


def _control_payload(db: Session, conv: Conversation) -> dict:
    actions = scheduler.list_actions(db, conv)
    next_action = next((a for a in actions if a["status"] == scheduler.SCHEDULED), None)
    latest_job = (
        db.query(AIGenerationJob)
        .filter_by(conversation_id=conv.id)
        .order_by(AIGenerationJob.id.desc()).first()
    )
    ai_draft = None
    if latest_job is not None:
        ai_draft = {
            "job_id": latest_job.job_id,
            "state": latest_job.state,
            "label": {
                "drafted": "AI draft - not submitted",
                "submitted": "AI draft submitted",
                "operator_review": "AI draft needs operator review",
                "cancelled": "AI draft cancelled",
                "stale": "AI draft stale",
            }.get(latest_job.state, latest_job.state),
            "has_draft": bool(latest_job.draft_text),
            "provider": latest_job.actual_provider or latest_job.provider,
            "updated_at": latest_job.updated_at.isoformat() if latest_job.updated_at else None,
        }
    return {
        "conversation_id": conv.id,
        "project_id": inbox_control.conversation_project(conv),
        "channel": conv.channel,
        "status": conv.status,
        "mode": inbox_control.mode_info(conv),
        "capability": inbox_control.manual_send_capability(db, conv),
        "style": conversation_style.style_info(conv),
        "pacing": scheduler.pacing_info(conv),
        "followups_enabled": scheduler.followups_enabled(conv),
        "global_followups_enabled": bool(getattr(settings, "FOLLOWUPS_ENABLED", True)),
        "next_scheduled_action": next_action,
        "scheduled_actions": actions[-20:],
        "latest_ai_draft": ai_draft,
    }


@router.get("/api/inbox/conversations/{conversation_id}/control", dependencies=[Depends(_auth)])
def get_inbox_control(conversation_id: int, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    return _control_payload(db, conv)


@router.post("/api/inbox/conversations/{conversation_id}/mode", dependencies=[Depends(_auth)])
async def change_conversation_mode(conversation_id: int, payload: ModeRequest, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    try:
        return await inbox_control.switch_reply_mode(
            db, conv, payload.mode,
            actor=payload.actor or "dashboard-operator",
            project_id=payload.project_id,
        )
    except inbox_control.InboxControlError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


@router.post("/api/inbox/conversations/{conversation_id}/messages", dependencies=[Depends(_auth)])
async def send_manual_message(conversation_id: int, payload: ManualMessageRequest, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    try:
        return await inbox_control.send_manual_message(
            db, conv, payload.text,
            actor=payload.actor or "dashboard-operator",
            idempotency_key=payload.idempotency_key,
            content_type=payload.content_type,
            attachment_id=payload.attachment_id,
            project_id=payload.project_id,
        )
    except inbox_control.InboxControlError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


# --- Per-conversation conversational style -------------------------------------------------


@router.get("/api/inbox/conversations/{conversation_id}/style", dependencies=[Depends(_auth)])
def get_conversation_style(conversation_id: int, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    return conversation_style.style_info(conv)


@router.post("/api/inbox/conversations/{conversation_id}/style", dependencies=[Depends(_auth)])
def set_conversation_style(conversation_id: int, payload: StyleRequest, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    _check_project(conv, payload.project_id)
    try:
        return conversation_style.set_style(
            db, conv, payload.style, actor=payload.actor or "dashboard-operator",
        )
    except conversation_style.StyleError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# --- Per-conversation pacing and availability ---------------------------------------------


@router.get("/api/inbox/conversations/{conversation_id}/pacing", dependencies=[Depends(_auth)])
def get_conversation_pacing(conversation_id: int, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    return scheduler.pacing_info(conv)


@router.post("/api/inbox/conversations/{conversation_id}/pacing", dependencies=[Depends(_auth)])
def update_conversation_pacing(conversation_id: int, payload: dict = None, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    payload = dict(payload or {})
    _check_project(conv, payload.get("project_id"))
    try:
        return scheduler.update_pacing(
            db, conv, payload, actor=str(payload.get("actor") or "dashboard-operator"),
        )
    except scheduler.SchedulerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


# --- Scheduled follow-ups ----------------------------------------------------------------


@router.get("/api/inbox/conversations/{conversation_id}/followups", dependencies=[Depends(_auth)])
def list_conversation_followups(conversation_id: int, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    actions = scheduler.list_actions(db, conv)
    return {
        "conversation_id": conv.id,
        "project_id": scheduler.conversation_project(conv),
        "followups_enabled": scheduler.followups_enabled(conv),
        "next_scheduled_action": next((a for a in actions if a["status"] == scheduler.SCHEDULED), None),
        "items": actions,
    }


@router.post("/api/inbox/conversations/{conversation_id}/followups/settings", dependencies=[Depends(_auth)])
def update_followup_settings(conversation_id: int, payload: FollowupSettingsRequest, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    _check_project(conv, payload.project_id)
    return scheduler.set_followups_enabled(
        db, conv, payload.enabled, actor=payload.actor or "dashboard-operator",
    )


@router.post("/api/inbox/conversations/{conversation_id}/followups", status_code=201, dependencies=[Depends(_auth)])
def create_conversation_followup(conversation_id: int, payload: FollowupCreateRequest, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    _check_project(conv, payload.project_id)
    try:
        action, created = scheduler.create_followup(
            db, conv,
            text=payload.text,
            reason=payload.reason,
            due_at=payload.due_at,
            actor=payload.actor or "dashboard-operator",
            idempotency_key=payload.idempotency_key,
        )
    except scheduler.SchedulerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    result = dict(action)
    result["created"] = bool(created)
    return result


@router.post("/api/inbox/conversations/{conversation_id}/followups/{action_id}/cancel", dependencies=[Depends(_auth)])
def cancel_conversation_followup(conversation_id: int, action_id: str, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    try:
        return scheduler.cancel_action(
            db, conv, action_id, actor="dashboard-operator", reason="operator_cancelled",
        )
    except scheduler.SchedulerError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


# --- Conversation-scoped memory inspection and correction --------------------------------


@router.get("/api/inbox/conversations/{conversation_id}/memory", dependencies=[Depends(_auth)])
def get_conversation_memory(conversation_id: int, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    facts = conversation_memory.list_facts(db, conv, include_superseded=True)
    return {
        "conversation_id": conv.id,
        "project_id": scheduler.conversation_project(conv),
        "style": conversation_style.style_info(conv),
        "facts": facts,
        "active_count": sum(1 for f in facts if f["is_active"]),
        "superseded_count": sum(1 for f in facts if not f["is_active"]),
        "note": (
            "Conversation-scoped facts are isolated to this conversation and project. "
            "Claims are unverified. Inferred notes are guesses. Outbound facts keep delivery status. "
            "Older contact-level memory stays available on the contact profile."
        ),
        "audit": list((conv.metadata_json or {}).get("conversation_memory_audit") or [])[-20:],
    }


@router.patch("/api/inbox/conversations/{conversation_id}/memory/facts/{fact_id}", dependencies=[Depends(_auth)])
def correct_conversation_memory_fact(
    conversation_id: int, fact_id: int, payload: FactCorrectionRequest, db: Session = Depends(get_db),
):
    conv = _conv_or_404(db, conversation_id)
    _check_project(conv, payload.project_id)
    try:
        row = conversation_memory.correct_fact(
            db, conv, fact_id,
            fact_text=payload.text,
            category=payload.category,
            status=payload.status or conversation_memory.OPERATOR_CONFIRMED,
            attribution=payload.attribution or conversation_memory.OPERATOR_STATED,
            reviewer=payload.reviewer or "dashboard-operator",
            note=payload.note,
            commit=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if row is None:
        raise HTTPException(status_code=404, detail="Conversation memory fact not found")
    return {"fact": conversation_memory.serialize_fact(row)}


@router.delete("/api/inbox/conversations/{conversation_id}/memory/facts/{fact_id}", dependencies=[Depends(_auth)])
def delete_conversation_memory_fact(conversation_id: int, fact_id: int, db: Session = Depends(get_db)):
    conv = _conv_or_404(db, conversation_id)
    if not conversation_memory.delete_fact(db, conv, fact_id, reviewer="dashboard-operator", commit=True):
        raise HTTPException(status_code=404, detail="Conversation memory fact not found")
    return {"deleted": True, "fact_id": fact_id, "conversation_id": conv.id}
