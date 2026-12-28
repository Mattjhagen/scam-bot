"""Authenticated verification-message review and protected code reveal/copy.

Uses the same dashboard authentication as every other sensitive API: valid API key
or verified Cloudflare Access browser session, with CSRF for state changes. Every
record is scoped to one owner and one Photon project. Codes are revealed only on an
explicit operator request and every reveal/copy is audited. Codes are never returned
by list endpoints and are never sent to providers by this module.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..messaging import verification
from ..notifications import push
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()

_NO_STORE = {"Cache-Control": "no-store, max-age=0", "Pragma": "no-cache"}


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


class RevealRequest(BaseModel):
    project_id: str
    action: str = "reveal"


class ReviewRequest(BaseModel):
    project_id: str


def _require_project(project_id: Optional[str]) -> str:
    project = str(project_id or "").strip()
    if not project:
        raise HTTPException(status_code=422, detail="project_id is required")
    if len(project) > 120:
        raise HTTPException(status_code=422, detail="project_id is too long")
    return project


@router.get("/api/verification-messages", dependencies=[Depends(_auth)])
def list_verification_messages(
    request: Request,
    response: Response,
    project_id: str = Query(..., min_length=1, max_length=120),
    conversation_id: Optional[int] = Query(None, ge=1),
    limit: int = Query(100, ge=1, le=200),
    db: Session = Depends(get_db),
):
    project = _require_project(project_id)
    owner = push.owner_from_request(request)
    items = verification.list_verifications(
        db, project_id=project, owner=owner,
        conversation_id=conversation_id, limit=limit,
    )
    response.headers.update(_NO_STORE)
    return {
        "items": items,
        "project_id": project,
        "owner_scope": "verified_owner" if owner != push.DEFAULT_OWNER else "shared_api_key_owner",
        "note": (
            "Verification messages are scoped to the verified owner and exact project. "
            "Codes are never included in this list; reveal or copy only on operator action."
        ),
    }


@router.post("/api/verification-messages/{verification_uid}/reveal", dependencies=[Depends(_auth)])
def reveal_verification_code(
    verification_uid: str,
    payload: RevealRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    project = _require_project(payload.project_id)
    action = str(payload.action or "reveal").strip().lower()
    if action not in ("reveal", "copy"):
        raise HTTPException(status_code=422, detail="action must be reveal or copy")
    try:
        result = verification.reveal_code(
            db, verification_uid=verification_uid, project_id=project,
            owner=push.owner_from_request(request), action=action,
        )
    except verification.VerificationAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    response.headers.update(_NO_STORE)
    return result


@router.post("/api/verification-messages/{verification_uid}/review", dependencies=[Depends(_auth)])
def review_verification_message(
    verification_uid: str,
    payload: ReviewRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    project = _require_project(payload.project_id)
    try:
        result = verification.mark_reviewed(
            db, verification_uid=verification_uid, project_id=project,
            owner=push.owner_from_request(request),
        )
    except verification.VerificationAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)
    response.headers.update(_NO_STORE)
    return result
