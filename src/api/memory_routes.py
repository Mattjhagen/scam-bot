"""Authenticated memory inspector, trusted sender, retention and test controls."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.log_redaction import mask_phone
from ..core.models import Contact, ContactMemory, MemoryFact, MemorySummarySegment
from ..intelligence import scam_classifier
from ..memory import contact_memory, policy
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _contact_or_404(db: Session, contact_id: int) -> Contact:
    contact = db.query(Contact).filter_by(id=contact_id).first()
    if not contact:
        raise HTTPException(status_code=404, detail="Contact not found")
    return contact


@router.get("/api/memory/overview", dependencies=[Depends(_auth)])
def memory_overview(db: Session = Depends(get_db)):
    contacts = db.query(Contact).count()
    return {
        "contacts": contacts,
        "memories": db.query(ContactMemory).count(),
        "facts": db.query(MemoryFact).count(),
        "summary_segments": db.query(MemorySummarySegment).count(),
        "retention": policy.get_retention_policy(db),
        "trusted_senders": policy.list_trusted_senders(db),
        "note": "Memory is isolated per sender and Photon project. A verified phone identity is shared across linked channels in the same project; non-phone handles stay platform-scoped. Phone numbers are masked in logs only.",
    }


@router.get("/api/memory/trusted-senders", dependencies=[Depends(_auth)])
def list_trusted_senders(db: Session = Depends(get_db)):
    return {"items": policy.list_trusted_senders(db)}


@router.post("/api/memory/trusted-senders", status_code=201, dependencies=[Depends(_auth)])
def add_trusted_sender(payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    try:
        row = policy.add_trusted_sender(
            db,
            identifier=str(payload.get("identifier") or ""),
            platform=str(payload.get("platform") or "*"),
            project_id=payload.get("project_id"),
            label=payload.get("label"),
            created_by=str(payload.get("created_by") or "dashboard"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    row = dict(row)
    row["identifier_masked"] = mask_phone(row.get("identifier"))
    return row


@router.delete("/api/memory/trusted-senders/{sender_id}", dependencies=[Depends(_auth)])
def delete_trusted_sender(sender_id: int, db: Session = Depends(get_db)):
    if not policy.remove_trusted_sender(db, sender_id):
        raise HTTPException(status_code=404, detail="Trusted sender not found")
    return {"deleted": True, "id": sender_id}


@router.get("/api/memory/retention", dependencies=[Depends(_auth)])
def get_retention(db: Session = Depends(get_db)):
    return policy.get_retention_policy(db)


@router.put("/api/memory/retention", dependencies=[Depends(_auth)])
def set_retention(payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    for key in ("message_retention_days", "fact_retention_days"):
        if key in payload and payload[key] is not None:
            try:
                value = int(payload[key])
            except (TypeError, ValueError):
                raise HTTPException(status_code=422, detail=f"{key} must be an integer")
            if value < 0:
                raise HTTPException(status_code=422, detail=f"{key} must be 0 or more")
    return policy.update_retention_policy(
        db,
        message_retention_days=payload.get("message_retention_days"),
        fact_retention_days=payload.get("fact_retention_days"),
        deletion_enabled=payload.get("deletion_enabled"),
        updated_by=str(payload.get("updated_by") or "dashboard"),
    )


@router.post("/api/memory/retention/run", dependencies=[Depends(_auth)])
def run_retention(payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    try:
        result = policy.run_retention(
            db,
            now=datetime.now(timezone.utc),
            dry_run=bool(payload.get("dry_run", False)),
        )
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Retention failed: {type(exc).__name__}")
    return result


@router.delete("/api/contacts/{contact_id}/memory", dependencies=[Depends(_auth)])
def delete_contact_memory(
    contact_id: int,
    delete_messages: bool = Query(False, description="Also delete this contact's message history"),
    delete_classifications: bool = Query(False, description="Also delete classification history"),
    delete_contact: bool = Query(False, description="Delete the contact and its conversations too"),
    db: Session = Depends(get_db),
):
    contact = _contact_or_404(db, contact_id)
    result = policy.delete_contact_data(
        db, contact,
        delete_messages=delete_messages,
        delete_classifications=delete_classifications,
        delete_contact=delete_contact,
    )
    result["contact_id"] = contact_id
    return result


@router.post("/api/memory/testing/probe", dependencies=[Depends(_auth)])
def probe_memory(payload: dict = None, db: Session = Depends(get_db)):
    """Read-only recall test for the authenticated dashboard. Sends no messages."""
    payload = payload or {}
    contact_id = payload.get("contact_id")
    if contact_id is None:
        raise HTTPException(status_code=422, detail="contact_id is required")
    try:
        contact_id = int(contact_id)
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="contact_id must be an integer")
    contact = _contact_or_404(db, contact_id)
    query = str(payload.get("query") or "").strip()
    result = policy.probe_contact_memory(db, contact, query)
    result["classification"] = scam_classifier.current_classification(db, contact.id)
    result["test_only"] = True
    return result
