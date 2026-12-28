"""Authenticated RC4 AI provider manager diagnostics and operator controls.

Health is read from stored job/provider records only. No request is sent to Modal,
so no GPU is woken. No secret or message content is returned.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..ai import provider_manager
from ..core.database import get_db
from ..core.models import AIGenerationJob
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


class BudgetRequest(BaseModel):
    soft_budget_usd: Optional[float] = None
    reset_usage: bool = False
    clear_override: bool = False


class CancelRequest(BaseModel):
    reason: Optional[str] = "operator_cancelled"


@router.get("/api/ai/health", dependencies=[Depends(_auth)])
@router.get("/api/ai/providers", dependencies=[Depends(_auth)])
@router.get("/api/ai/providers/health", dependencies=[Depends(_auth)])
def ai_provider_health(db: Session = Depends(get_db)):
    return provider_manager.provider_health(db)


@router.get("/api/ai/jobs", dependencies=[Depends(_auth)])
def list_ai_jobs(
    state: Optional[str] = None,
    conversation_id: Optional[int] = None,
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(AIGenerationJob)
    if state:
        if state not in provider_manager.ALL_STATES:
            raise HTTPException(status_code=422, detail="state must be a known generation job state")
        query = query.filter(AIGenerationJob.state == state)
    if conversation_id is not None:
        query = query.filter(AIGenerationJob.conversation_id == conversation_id)
    total = query.count()
    rows = query.order_by(AIGenerationJob.id.desc()).limit(limit).all()
    return {
        "total": total,
        "states": list(provider_manager.ALL_STATES),
        "items": [provider_manager.serialize_job(row) for row in rows],
    }


@router.post("/api/ai/jobs/{job_id}/retry", dependencies=[Depends(_auth)])
def retry_ai_job(job_id: str, db: Session = Depends(get_db)):
    job, error = provider_manager.retry_job(db, job_id, actor="operator")
    if error == "not_found":
        raise HTTPException(status_code=404, detail="Generation job not found")
    if error == "not_retryable":
        raise HTTPException(status_code=409, detail="Only operator-review jobs can be retried")
    return {
        "job": provider_manager.serialize_job(job),
        "note": "The job was queued again. The generation worker resumes it; no message is sent until a fresh AI-mode and stale-draft check passes.",
    }


@router.post("/api/ai/jobs/{job_id}/cancel", dependencies=[Depends(_auth)])
def cancel_ai_job(job_id: str, payload: Optional[CancelRequest] = None, db: Session = Depends(get_db)):
    job = provider_manager.get_job(db, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Generation job not found")
    if job.state == provider_manager.SUBMITTED:
        raise HTTPException(status_code=409, detail="The generation job was already handed to the outbox and cannot be cancelled here")
    cancelled = provider_manager.cancel_job(db, job_id, (payload.reason if payload else "operator_cancelled") or "operator_cancelled", actor="operator")
    return {"job": provider_manager.serialize_job(cancelled)}


@router.post("/api/ai/providers/modal/budget", dependencies=[Depends(_auth)])
@router.patch("/api/ai/providers/modal/budget", dependencies=[Depends(_auth)])
def update_modal_budget(payload: BudgetRequest, db: Session = Depends(get_db)):
    try:
        return provider_manager.set_budget(
            db,
            soft_budget_usd=payload.soft_budget_usd,
            reset_usage=payload.reset_usage,
            clear_override=payload.clear_override,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
