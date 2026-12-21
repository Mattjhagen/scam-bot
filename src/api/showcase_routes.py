"""Admin approval routes and public read-only endpoint for the conversation live feed."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.models import PublicShowcase
from ..showcase import manager
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


# --- Public feed (no API key; ONLY admin-approved, sanitized rows) ---

@router.get("/api/public/showcase")
def public_showcase(response: Response, limit: int = Query(12, ge=1, le=30), db: Session = Depends(get_db)):
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["Cache-Control"] = "no-store"
    return manager.public_feed(db, limit=limit)


# --- Admin approval and management ---

@router.get("/api/showcase", dependencies=[Depends(_auth)])
def list_showcase(
    status: Optional[str] = None,
    conversation_id: Optional[int] = None,
    db: Session = Depends(get_db),
):
    query = db.query(PublicShowcase)
    if status:
        if status not in ("published", "removed"):
            raise HTTPException(status_code=422, detail="status must be 'published' or 'removed'")
        query = query.filter(PublicShowcase.status == status)
    if conversation_id is not None:
        query = query.filter(PublicShowcase.conversation_id == conversation_id)
    rows = query.order_by(PublicShowcase.id.desc()).all()
    return {
        "items": [manager.serialize_admin(db, r) for r in rows],
        "total": len(rows),
        "note": "Approved conversations appear on packieai.help. Phone numbers are removed automatically. Nothing is published without this admin action.",
    }


@router.post("/api/showcase", status_code=201, dependencies=[Depends(_auth)])
def approve_showcase(payload: dict, db: Session = Depends(get_db)):
    row = manager.approve_conversation(db, payload)
    return manager.serialize_admin(db, row)


def _get_or_404(db: Session, showcase_id: int) -> PublicShowcase:
    row = db.query(PublicShowcase).filter_by(id=showcase_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Showcase item not found")
    return row


@router.get("/api/showcase/{showcase_id}", dependencies=[Depends(_auth)])
def get_showcase(showcase_id: int, db: Session = Depends(get_db)):
    return manager.serialize_admin(db, _get_or_404(db, showcase_id))


@router.patch("/api/showcase/{showcase_id}", dependencies=[Depends(_auth)])
def update_showcase(showcase_id: int, payload: dict, db: Session = Depends(get_db)):
    row = manager.update_showcase(db, _get_or_404(db, showcase_id), payload)
    return manager.serialize_admin(db, row)


@router.post("/api/showcase/{showcase_id}/refresh", dependencies=[Depends(_auth)])
def refresh_showcase(showcase_id: int, payload: Optional[dict] = None, db: Session = Depends(get_db)):
    row = manager.refresh_showcase(db, _get_or_404(db, showcase_id), payload or {})
    return manager.serialize_admin(db, row)


@router.delete("/api/showcase/{showcase_id}", dependencies=[Depends(_auth)])
def delete_showcase(showcase_id: int, db: Session = Depends(get_db)):
    row = _get_or_404(db, showcase_id)
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": showcase_id}
