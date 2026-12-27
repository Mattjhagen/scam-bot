"""Authenticated outbox diagnostics and human controls (approve, cancel, retry, dispatch)."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..config import settings
from ..core.database import get_db
from ..core.models import OutboxMessage
from ..messaging import outbox
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


@router.get("/api/outbox/health", dependencies=[Depends(_auth)])
def outbox_health(db: Session = Depends(get_db)):
    return outbox.outbox_health(db)


@router.get("/api/outbox", dependencies=[Depends(_auth)])
def list_outbox(
    state: Optional[str] = None,
    conversation_id: Optional[int] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(OutboxMessage)
    if state:
        if state not in outbox.ALL_STATES:
            raise HTTPException(status_code=422, detail="state must be a known outbox state")
        query = query.filter(OutboxMessage.state == state)
    if conversation_id is not None:
        query = query.filter(OutboxMessage.conversation_id == conversation_id)
    total = query.count()
    rows = query.order_by(OutboxMessage.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "states": list(outbox.ALL_STATES),
        "require_approval": bool(getattr(settings, "OUTBOX_REQUIRE_APPROVAL", False)),
        "note": "Unknown delivery outcomes are never retried automatically. Operator approval is required to retry them.",
        "items": [outbox.serialize(row) for row in rows],
    }


@router.get("/api/outbox/{outbox_id}", dependencies=[Depends(_auth)])
def get_outbox_message(outbox_id: int, db: Session = Depends(get_db)):
    row = db.query(OutboxMessage).filter_by(id=outbox_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Outbox message not found")
    return outbox.serialize(row)


@router.post("/api/outbox/{outbox_id}/cancel", dependencies=[Depends(_auth)])
def cancel_outbox_message(outbox_id: int, payload: Optional[dict] = None, db: Session = Depends(get_db)):
    payload = payload or {}
    reason = str(payload.get("reason") or "")[:300]
    row, error = outbox.cancel_message(db, outbox_id, actor=str(payload.get("actor") or "operator"), reason=reason)
    if error == "not_found":
        raise HTTPException(status_code=404, detail="Outbox message not found")
    if error:
        raise HTTPException(status_code=409, detail=outbox.CANCEL_BLOCKED_EXPLANATIONS.get(error, error))
    return outbox.serialize(row)


@router.post("/api/outbox/{outbox_id}/approve", dependencies=[Depends(_auth)])
def approve_outbox_message(outbox_id: int, payload: Optional[dict] = None, db: Session = Depends(get_db)):
    payload = payload or {}
    row, error = outbox.approve_message(db, outbox_id, actor=str(payload.get("actor") or "operator"))
    if error == "not_found":
        raise HTTPException(status_code=404, detail="Outbox message not found")
    if error == "not_pending_approval":
        raise HTTPException(status_code=409, detail="Message is not waiting for approval")
    return outbox.serialize(row)


@router.post("/api/outbox/{outbox_id}/retry", dependencies=[Depends(_auth)])
def retry_outbox_message(outbox_id: int, payload: Optional[dict] = None, db: Session = Depends(get_db)):
    payload = payload or {}
    row, error = outbox.retry_message(
        db, outbox_id, actor=str(payload.get("actor") or "operator"), reason=str(payload.get("reason") or "")[:300],
    )
    if error == "not_found":
        raise HTTPException(status_code=404, detail="Outbox message not found")
    if error == "not_retryable":
        raise HTTPException(status_code=409, detail="Only failed or unknown messages can be retried by an operator")
    return outbox.serialize(row)


@router.post("/api/outbox/dispatch", dependencies=[Depends(_auth)])
async def dispatch_due_now(limit: int = Query(25, ge=1, le=100)):
    results = await outbox.dispatch_due_outbox(limit=limit)
    return {"attempted": len(results), "results": results}
