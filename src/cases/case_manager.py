"""Case management: create cases, attach conversations, notes, exports."""

import io
import json
import os
import zipfile
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import (
    Case,
    CaseConversation,
    CaseNote,
    CaseReport,
    Conversation,
    EvidenceItem,
)
from ..evidence.evidence_export import build_manifest
from ..evidence.vault import log_access, serialize_custody, serialize_evidence
from ..reporting.report_generator import generate_case_pdf
from ..core.models import ChainOfCustodyEvent
from .case_timeline import build_case_timeline

CASE_STATUSES = ["new", "reviewing", "active", "awaiting_evidence", "ready_for_reporting", "reported", "closed"]
CASE_PRIORITIES = ["low", "normal", "high", "urgent"]


class CaseError(ValueError):
    pass


def _next_case_number(db: Session) -> str:
    year = datetime.now(timezone.utc).year
    prefix = f"CASE-{year}-"
    count = db.query(Case).filter(Case.case_number.like(prefix + "%")).count()
    return f"{prefix}{count + 1:04d}"


def create_case(
    db: Session, title: str, description: Optional[str] = None,
    priority: str = "normal", status: str = "new", actor: str = "owner",
) -> Case:
    title = (title or "").strip()
    if not title:
        raise CaseError("Case title is required")
    if len(title) > 200:
        raise CaseError("Case title is too long")
    if priority not in CASE_PRIORITIES:
        raise CaseError(f"Invalid priority. Use one of: {', '.join(CASE_PRIORITIES)}")
    if status not in CASE_STATUSES:
        raise CaseError(f"Invalid status. Use one of: {', '.join(CASE_STATUSES)}")
    case = Case(
        case_number=_next_case_number(db), title=title, description=(description or "").strip() or None,
        priority=priority, status=status,
    )
    db.add(case)
    db.flush()
    db.add(CaseNote(case_id=case.id, author=actor, text="Case created."))
    db.commit()
    return case


def update_case(db: Session, case: Case, **fields) -> Case:
    for key in ("title", "description", "priority", "status", "reported_to"):
        if key in fields and fields[key] is not None:
            value = fields[key]
            if key == "status" and value not in CASE_STATUSES:
                raise CaseError("Invalid status")
            if key == "priority" and value not in CASE_PRIORITIES:
                raise CaseError("Invalid priority")
            setattr(case, key, value.strip() if isinstance(value, str) else value)
    case.updated_at = datetime.now(timezone.utc)
    db.commit()
    return case


def add_note(db: Session, case: Case, text: str, author: str = "owner") -> CaseNote:
    text = (text or "").strip()
    if not text:
        raise CaseError("Note text is required")
    note = CaseNote(case_id=case.id, author=author, text=text[:10000])
    case.updated_at = datetime.now(timezone.utc)
    db.add(note)
    db.commit()
    return note


def add_conversation(db: Session, case: Case, conversation_id: int) -> CaseConversation:
    conv = db.query(Conversation).filter_by(id=conversation_id).first()
    if not conv:
        raise CaseError("Conversation not found")
    existing = db.query(CaseConversation).filter_by(case_id=case.id, conversation_id=conversation_id).first()
    if existing:
        return existing
    link = CaseConversation(case_id=case.id, conversation_id=conversation_id)
    db.add(link)
    # Attach conversation evidence to the case (does not change original content or hash)
    for item in db.query(EvidenceItem).filter_by(conversation_id=conversation_id, case_id=None).all():
        item.case_id = case.id
        db.add(ChainOfCustodyEvent(evidence_id=item.id, event_type="linked_case", description=f"Linked to case {case.case_number}", actor="owner"))
    case.updated_at = datetime.now(timezone.utc)
    db.commit()
    return link


def attach_evidence(db: Session, case: Case, evidence_id: int) -> EvidenceItem:
    item = db.query(EvidenceItem).filter_by(id=evidence_id).first()
    if not item:
        raise CaseError("Evidence not found")
    if item.case_id and item.case_id != case.id:
        raise CaseError("Evidence already belongs to another case")
    item.case_id = case.id
    db.add(ChainOfCustodyEvent(evidence_id=item.id, event_type="linked_case", description=f"Attached to case {case.case_number}", actor="owner"))
    db.commit()
    return item


def case_evidence(db: Session, case: Case) -> list[EvidenceItem]:
    conv_ids = [l.conversation_id for l in db.query(CaseConversation).filter_by(case_id=case.id).all()]
    query = db.query(EvidenceItem)
    if conv_ids:
        query = query.filter((EvidenceItem.case_id == case.id) | (EvidenceItem.conversation_id.in_(conv_ids)))
    else:
        query = query.filter(EvidenceItem.case_id == case.id)
    return query.order_by(EvidenceItem.collected_at.asc()).all()


def serialize_case(case: Case, detail: Optional[dict] = None) -> dict:
    data = {
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "status": case.status,
        "priority": case.priority,
        "opened_at": case.opened_at.isoformat() if case.opened_at else None,
        "updated_at": case.updated_at.isoformat() if case.updated_at else None,
        "reported_to": case.reported_to,
        "metadata": case.metadata_json or {},
    }
    if detail:
        data.update(detail)
    return data


def get_case_detail(db: Session, case: Case) -> dict:
    conv_ids = [l.conversation_id for l in db.query(CaseConversation).filter_by(case_id=case.id).all()]
    conversations = []
    for c in db.query(Conversation).filter(Conversation.id.in_(conv_ids)).all() if conv_ids else []:
        conversations.append({
            "id": c.id, "channel": c.channel, "peer_handle": c.peer_handle,
            "message_count": c.message_count, "is_scam": c.is_scam, "scam_type": c.scam_type,
            "first_message_at": c.first_message_at.isoformat() if c.first_message_at else None,
            "last_message_at": c.last_message_at.isoformat() if c.last_message_at else None,
        })
    notes = [{
        "id": n.id, "author": n.author, "text": n.text,
        "created_at": n.created_at.isoformat() if n.created_at else None,
    } for n in db.query(CaseNote).filter_by(case_id=case.id).order_by(CaseNote.created_at.asc()).all()]
    evidence = [serialize_evidence(e) for e in case_evidence(db, case)]
    reports = [{
        "id": r.id, "kind": r.kind, "filename": r.filename, "sha256": r.sha256,
        "size_bytes": r.size_bytes, "generated_at": r.generated_at.isoformat() if r.generated_at else None,
        "submitted_to": r.submitted_to, "submitted_at": r.submitted_at.isoformat() if r.submitted_at else None,
    } for r in db.query(CaseReport).filter_by(case_id=case.id).order_by(CaseReport.id.desc()).all()]
    from ..core.models import Contact as _Contact, DistributionAttribution as _Attr, DistributionCampaign as _Camp
    contact_ids = [c.id for c in db.query(_Contact).filter_by(case_id=case.id).all()]
    distribution = []
    if contact_ids:
        for attr in db.query(_Attr).filter(_Attr.contact_id.in_(contact_ids)).order_by(_Attr.id.asc()).all():
            camp = db.query(_Camp).filter_by(id=attr.campaign_id).first()
            distribution.append({
                "id": attr.id, "campaign_uid": camp.campaign_uid if camp else None,
                "platform": camp.platform if camp else None, "method": attr.method,
                "outcome": attr.outcome, "created_at": attr.created_at.isoformat() if attr.created_at else None,
            })
    return {
        "conversations": conversations,
        "notes": notes,
        "evidence": evidence,
        "timeline": build_case_timeline(db, case.id),
        "reports": reports,
        "distribution_attributions": distribution,
    }


def list_cases(db: Session, status: Optional[str] = None, limit: int = 100, offset: int = 0) -> list[dict]:
    query = db.query(Case)
    if status:
        query = query.filter_by(status=status)
    rows = query.order_by(Case.updated_at.desc()).offset(offset).limit(limit).all()
    result = []
    for case in rows:
        detail = get_case_detail(db, case)
        result.append(serialize_case(case, {
            "conversation_count": len(detail["conversations"]),
            "evidence_count": len(detail["evidence"]),
            "note_count": len(detail["notes"]),
            "report_count": len(detail["reports"]),
        }))
    return result


def export_case_zip(db: Session, case: Case, actor: str = "api") -> tuple[str, bytes]:
    """Complete case export: JSON, timeline, evidence records, original files, manifest, PDF."""
    detail = get_case_detail(db, case)
    pdf_name, pdf = generate_case_pdf(db, case)
    evidence = case_evidence(db, case)
    manifest = build_manifest(db, evidence)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("case.json", json.dumps(serialize_case(case, detail), indent=2, default=str))
        zf.writestr("timeline.json", json.dumps(detail["timeline"], indent=2, default=str))
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        zf.writestr("report/" + pdf_name, pdf)
        for item in evidence:
            zf.writestr(f"evidence/{item.evidence_uid}.json", json.dumps(serialize_evidence(item, include_content=True), indent=2, default=str))
            if item.file_path and os.path.isfile(item.file_path):
                zf.write(item.file_path, f"evidence/files/{item.evidence_uid}{os.path.splitext(item.file_path)[1]}")
        custody = []
        for item in evidence:
            for row in db.query(ChainOfCustodyEvent).filter_by(evidence_id=item.id).order_by(ChainOfCustodyEvent.id.asc()).all():
                entry = serialize_custody(row)
                entry["evidence_uid"] = item.evidence_uid
                custody.append(entry)
        zf.writestr("chain_of_custody.json", json.dumps(custody, indent=2))
    for item in evidence:
        log_access(db, item, "exported", actor=actor, detail=f"case:{case.case_number}")
    return f"{case.case_number}-case-export.zip", buffer.getvalue()
