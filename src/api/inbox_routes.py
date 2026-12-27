"""Authenticated PackieAI Inbox human-intervention API (mode switch, manual send).

Uses the same dashboard authentication as the rest of the API: a valid API key or a
verified Cloudflare Access browser session (with CSRF protection). Provider credentials
never leave the server.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.models import Conversation
from ..messaging import inbox_control
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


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


@router.get("/api/inbox/conversations/{conversation_id}/control", dependencies=[Depends(_auth)])
def get_inbox_control(conversation_id: int, db: Session = Depends(get_db)):
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    return {
        "conversation_id": conv.id,
        "project_id": inbox_control.conversation_project(conv),
        "channel": conv.channel,
        "status": conv.status,
        "mode": inbox_control.mode_info(conv),
        "capability": inbox_control.manual_send_capability(db, conv),
    }


@router.post("/api/inbox/conversations/{conversation_id}/mode", dependencies=[Depends(_auth)])
async def change_conversation_mode(conversation_id: int, payload: ModeRequest, db: Session = Depends(get_db)):
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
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
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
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
