"""API routes for contact profiles, persistent memory, classification and message history."""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..cases import case_manager
from ..core.database import get_db
from ..core.models import Contact, ContactMemory, Conversation, ConversationMessage, ScamClassification
from ..intelligence import scam_classifier
from ..memory import contact_memory
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _contact_or_404(db: Session, contact_id: int) -> Contact:
    contact = db.query(Contact).filter_by(id=contact_id).first()
    if not contact:
        raise HTTPException(status_code=404, detail="Contact not found")
    return contact


def _serialize_contact_summary(db: Session, contact: Contact) -> dict:
    convs = contact_memory.contact_conversations(db, contact)
    msg_count = contact_memory.contact_message_count(db, contact)
    cls = scam_classifier.current_classification(db, contact.id)
    memory = db.query(ContactMemory).filter_by(contact_id=contact.id).first()
    return {
        "id": contact.id,
        "contact_uid": contact.contact_uid,
        "phone_number": contact.phone_number,
        "normalized_phone": contact.normalized_phone,
        "platform": contact.platform,
        "display_name": contact.display_name,
        "first_seen_at": contact.first_seen_at.isoformat() if contact.first_seen_at else None,
        "last_seen_at": contact.last_seen_at.isoformat() if contact.last_seen_at else None,
        "conversation_count": len(convs),
        "message_count": msg_count,
        "case_id": contact.case_id,
        "classification": cls,
        "last_summary": (memory.long_term_summary if memory else None),
        "has_memory": memory is not None,
    }


@router.get("/api/contacts", dependencies=[Depends(_auth)])
def list_contacts(
    q: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    try:
        contact_memory.backfill_missing_contacts(db)
    except Exception:
        db.rollback()
    query = db.query(Contact)
    if q:
        like = f"%{q}%"
        query = query.filter(or_(Contact.normalized_phone.ilike(like), Contact.phone_number.ilike(like), Contact.display_name.ilike(like)))
    total = query.count()
    rows = query.order_by(Contact.last_seen_at.desc(), Contact.id.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize_contact_summary(db, c) for c in rows], "limit": limit, "offset": offset}


@router.get("/api/contacts/{contact_id}", dependencies=[Depends(_auth)])
def get_contact(contact_id: int, db: Session = Depends(get_db)):
    contact = _contact_or_404(db, contact_id)
    data = _serialize_contact_summary(db, contact)
    data["memory_detail"] = contact_memory.serialize_memory(db, contact)
    data["classification_history"] = scam_classifier.classification_history(db, contact.id)
    data["classification_snapshots"] = scam_classifier.classification_snapshots(db, contact.id)
    convs = contact_memory.contact_conversations(db, contact)
    data["conversations"] = [{
        "id": c.id, "channel": c.channel, "space_id": c.space_id, "peer_handle": c.peer_handle,
        "persona_key": c.persona_key, "mode": c.mode, "is_scam": c.is_scam, "scam_type": c.scam_type,
        "message_count": c.message_count,
        "first_message_at": c.first_message_at.isoformat() if c.first_message_at else None,
        "last_message_at": c.last_message_at.isoformat() if c.last_message_at else None,
    } for c in convs]
    if contact.case_id:
        from ..core.models import Case
        case = db.query(Case).filter_by(id=contact.case_id).first()
        if case:
            try:
                data["case"] = case_manager.serialize_case(case, case_manager.get_case_detail(db, case))
            except Exception:
                data["case"] = case_manager.serialize_case(case)
    else:
        data["case"] = None
    return data


@router.get("/api/contacts/{contact_id}/memory", dependencies=[Depends(_auth)])
def get_contact_memory(contact_id: int, db: Session = Depends(get_db)):
    contact = _contact_or_404(db, contact_id)
    data = contact_memory.serialize_memory(db, contact)
    data["classification"] = scam_classifier.current_classification(db, contact.id)
    data["classification_history"] = scam_classifier.classification_history(db, contact.id)
    return data


@router.get("/api/contacts/{contact_id}/messages", dependencies=[Depends(_auth)])
def contact_messages(
    contact_id: int, direction: Optional[str] = None, q: Optional[str] = None,
    start: Optional[str] = None, end: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    contact = _contact_or_404(db, contact_id)
    conv_ids = [c.id for c in contact_memory.contact_conversations(db, contact)]
    if not conv_ids:
        return {"total": 0, "items": [], "limit": limit, "offset": offset}
    query = db.query(ConversationMessage).filter(ConversationMessage.conversation_id.in_(conv_ids))
    if direction in ("inbound", "outbound"):
        query = query.filter(ConversationMessage.direction == direction)
    if q:
        query = query.filter(ConversationMessage.text.ilike(f"%{q}%"))
    for key, value, op in (("start", start, "gte"), ("end", end, "lte")):
        if not value:
            continue
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=422, detail=f"{key} must be an ISO date or datetime")
        if dt.tzinfo:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        column = ConversationMessage.created_at
        query = query.filter(column >= dt if op == "gte" else column <= dt)
    total = query.count()
    rows = query.order_by(ConversationMessage.created_at.asc(), ConversationMessage.id.asc()).offset(offset).limit(limit).all()
    return {
        "total": total, "limit": limit, "offset": offset,
        "items": [{
            "id": m.id, "conversation_id": m.conversation_id, "direction": m.direction,
            "text": m.text, "content_type": m.content_type,
            "created_at": m.created_at.isoformat() if m.created_at else None,
        } for m in rows],
    }


@router.post("/api/contacts/{contact_id}/classify", dependencies=[Depends(_auth)])
def reclassify_contact(contact_id: int, db: Session = Depends(get_db)):
    contact = _contact_or_404(db, contact_id)
    result = scam_classifier.classify_contact(db, contact, commit=True)
    return {"contact_id": contact.id, "result": result, "current": scam_classifier.current_classification(db, contact.id)}


class FactVerifyRequest(BaseModel):
    reviewer: Optional[str] = None
    note: Optional[str] = None


class FactCorrectRequest(BaseModel):
    text: str
    reviewer: Optional[str] = None
    note: Optional[str] = None


class ClassificationReviewRequest(BaseModel):
    review_status: str = "reviewed"
    reviewer: Optional[str] = None
    note: Optional[str] = None


@router.post("/api/contacts/{contact_id}/classification/review", dependencies=[Depends(_auth)])
def review_classification(contact_id: int, payload: ClassificationReviewRequest, db: Session = Depends(get_db)):
    """Operator review of the current heuristic classification; does not alter evidence or score."""
    contact = _contact_or_404(db, contact_id)
    review = scam_classifier.set_operator_review(
        db, contact.id, review_status=payload.review_status, reviewer=payload.reviewer, note=payload.note, commit=True,
    )
    return {"contact_id": contact.id, "operator_review": review, "current": scam_classifier.current_classification(db, contact.id)}


@router.post("/api/contacts/{contact_id}/facts/{fact_id}/verify", dependencies=[Depends(_auth)])
def verify_contact_fact(contact_id: int, fact_id: int, payload: Optional[FactVerifyRequest] = None, db: Session = Depends(get_db)):
    """Operator confirms one contact-scoped fact as verified. Does not alter other contacts."""
    contact = _contact_or_404(db, contact_id)
    payload = payload or FactVerifyRequest()
    result = contact_memory.confirm_fact(
        db, contact, fact_id, reviewer=payload.reviewer, note=payload.note, commit=True,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Fact not found for this contact")
    return {"contact_id": contact.id, "verified": result, "current": scam_classifier.current_classification(db, contact.id)}


@router.post("/api/contacts/{contact_id}/facts/{fact_id}/correct", dependencies=[Depends(_auth)])
def correct_contact_fact(contact_id: int, fact_id: int, payload: FactCorrectRequest, db: Session = Depends(get_db)):
    """Operator correction: supersede the old fact (kept as history) and add a verified fact."""
    contact = _contact_or_404(db, contact_id)
    try:
        result = contact_memory.correct_fact(
            db, contact, fact_id, payload.text, reviewer=payload.reviewer, note=payload.note, commit=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if result is None:
        raise HTTPException(status_code=404, detail="Fact not found for this contact")
    return {"contact_id": contact.id, "correction": result, "memory": contact_memory.serialize_memory(db, contact)}


@router.get("/api/contacts/{contact_id}/case", dependencies=[Depends(_auth)])
def contact_case(contact_id: int, db: Session = Depends(get_db)):
    contact = _contact_or_404(db, contact_id)
    if not contact.case_id:
        return {"case": None}
    from ..core.models import Case
    case = db.query(Case).filter_by(id=contact.case_id).first()
    if not case:
        return {"case": None}
    return {"case": case_manager.serialize_case(case, case_manager.get_case_detail(db, case))}
