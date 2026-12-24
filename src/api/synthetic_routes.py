"""API routes for synthetic test personas (development / QA / demo only).

These records live in separate tables and are never linked to real contacts,
conversations, evidence or investigation cases.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.models import SyntheticPersona, SyntheticSessionMemory, SyntheticTestSession
from ..integrations import fakeaddressgenerator as fag
from ..synthetic import persona_manager
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _persona_or_404(db: Session, persona_id: int) -> SyntheticPersona:
    row = db.query(SyntheticPersona).filter_by(id=persona_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Synthetic persona not found")
    return row


@router.get("/api/synthetic/provider", dependencies=[Depends(_auth)])
def synthetic_provider_status():
    return fag.provider_status()


@router.get("/api/synthetic/personas", dependencies=[Depends(_auth)])
def list_synthetic_personas(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return {
        "items": persona_manager.list_personas(db, limit, offset),
        "label": persona_manager.SYNTHETIC_LABEL,
        "notice": "Synthetic test identities only. Never use for KYC, financial applications, account registration, identity verification or contacting real people.",
    }


@router.post("/api/synthetic/personas", status_code=201, dependencies=[Depends(_auth)])
def create_synthetic_persona(payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    country = str(payload.get("country") or "United States").strip()
    if not country or len(country) > 80:
        raise HTTPException(status_code=422, detail="country must be 1-80 characters")
    seed = payload.get("seed")
    if seed is not None:
        try:
            seed = int(seed)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="seed must be an integer")
    provider_result = None
    if payload.get("skip_provider") is True:
        provider_result = {"ok": False, "status": "skipped", "fields": {}, "raw": None,
                           "missing_fields": list(fag.CORE_FIELDS), "note": "Provider call skipped by request."}
    row = persona_manager.create_persona(db, country=country, seed=seed, provider_result=provider_result)
    data = persona_manager.serialize_persona(db, row)
    data["label"] = persona_manager.SYNTHETIC_LABEL
    return data


@router.get("/api/synthetic/personas/{persona_id}", dependencies=[Depends(_auth)])
def get_synthetic_persona(persona_id: int, db: Session = Depends(get_db)):
    return persona_manager.serialize_persona(db, _persona_or_404(db, persona_id))


@router.post("/api/synthetic/personas/{persona_id}/reset", dependencies=[Depends(_auth)])
def reset_synthetic_persona(persona_id: int, payload: dict = None, db: Session = Depends(get_db)):
    row = _persona_or_404(db, persona_id)
    payload = payload or {}
    country = payload.get("country") or row.country
    seed = payload.get("seed")
    if seed is not None:
        try:
            seed = int(seed)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="seed must be an integer")
    row = persona_manager.reset_persona(db, row, country=country, seed=seed)
    return persona_manager.serialize_persona(db, row)


@router.delete("/api/synthetic/personas/{persona_id}", dependencies=[Depends(_auth)])
def delete_synthetic_persona(persona_id: int, db: Session = Depends(get_db)):
    row = _persona_or_404(db, persona_id)
    persona_manager.delete_persona(db, row)
    return {"deleted": True, "id": persona_id, "note": "Only the synthetic record and its test sessions were deleted. Real contacts and cases were not touched."}


@router.post("/api/synthetic/personas/{persona_id}/assign", status_code=201, dependencies=[Depends(_auth)])
def assign_synthetic_persona(persona_id: int, payload: dict = None, db: Session = Depends(get_db)):
    row = _persona_or_404(db, persona_id)
    payload = payload or {}
    session_id = payload.get("session_id")
    if session_id is not None:
        try:
            session_id = int(session_id)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="session_id must be an integer")
    try:
        session = persona_manager.assign_to_session(db, row, title=payload.get("title"), session_id=session_id)
    except persona_manager.SyntheticPersonaError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    data = persona_manager.serialize_session(session)
    data["persona"] = persona_manager.serialize_persona(db, row)
    return data


@router.get("/api/synthetic/sessions", dependencies=[Depends(_auth)])
def list_synthetic_sessions(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    return {"items": persona_manager.list_sessions(db, limit), "notice": "Test conversations only. They are not real messages."}


@router.post("/api/synthetic/sessions/{session_id}/messages", status_code=201, dependencies=[Depends(_auth)])
def add_synthetic_session_message(session_id: int, payload: dict = None, db: Session = Depends(get_db)):
    """Authorized QA/demo simulation turn. Keeps persona state and facts per session."""
    session = db.query(SyntheticTestSession).filter_by(id=session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Synthetic test session not found")
    payload = payload or {}
    try:
        persona_manager.append_simulation_message(
            db, session,
            role=str(payload.get("role") or "user"),
            text=str(payload.get("text") or ""),
            persona_key=payload.get("persona_key"),
        )
    except persona_manager.SyntheticPersonaError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    data = persona_manager.serialize_session(session)
    data["memory"] = persona_manager.serialize_session_memory(db, session)
    return data


@router.get("/api/synthetic/sessions/{session_id}/memory", dependencies=[Depends(_auth)])
def get_synthetic_session_memory(session_id: int, db: Session = Depends(get_db)):
    session = db.query(SyntheticTestSession).filter_by(id=session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Synthetic test session not found")
    return persona_manager.serialize_session_memory(db, session)


@router.delete("/api/synthetic/sessions/{session_id}", dependencies=[Depends(_auth)])
def delete_synthetic_session(session_id: int, db: Session = Depends(get_db)):
    session = db.query(SyntheticTestSession).filter_by(id=session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Synthetic test session not found")
    db.query(SyntheticSessionMemory).filter_by(session_id=session.id).delete()
    db.delete(session)
    db.commit()
    return {"deleted": True, "id": session_id}
