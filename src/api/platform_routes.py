"""API routes for the intelligence and evidence platform.

All routes require X-API-Key when settings.API_KEY is set (same rule as the
existing admin API). Expensive lookups are rate limited per client.
"""

import csv
import io
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ..cases import case_manager
from ..cases.case_manager import CaseError
from ..config import settings
from ..core.database import get_db
from ..core.models import (
    Case,
    CaseConversation,
    CaseNote,
    CaseReport,
    ChainOfCustodyEvent,
    CommunityIndicator,
    Conversation,
    DomainIntel,
    EvidenceAccessLog,
    EvidenceItem,
    IntelEntity,
    PhoneIntel,
    ScamNumber,
    TrackedHit,
    WalletIntel,
)
from ..core import file_safety
from ..core.security import log_event
from ..evidence import vault
from ..evidence.evidence_export import export_evidence_bundle
from ..intelligence import crypto_intel, domain_intel, phone_intel, relationship_graph
from ..reporting.authority_templates import CLASSIFICATION_LABELS, REPORTING_DESTINATIONS
from ..reporting.report_generator import generate_case_pdf
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
BLOCKED_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".com", ".scr", ".msi", ".ps1", ".vbs", ".js", ".jar", ".sh", ".py", ".php"}
_RATE: dict[str, deque] = defaultdict(deque)


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _rate_limit(request: Request, bucket: str, limit: int = 30, window: int = 60) -> None:
    who = (request.headers.get("x-api-key") or (request.client.host if request.client else "anon"))[:16]
    key = f"{bucket}:{who}"
    now = time.monotonic()
    q = _RATE[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(status_code=429, detail="Rate limit reached. Try again shortly.")
    q.append(now)


# --- Overview / intel ---

@router.get("/api/intel/overview", dependencies=[Depends(_auth)])
def intel_overview(db: Session = Depends(get_db)):
    phone_rows = phone_intel.list_phones(db, limit=100000)
    domain_rows = domain_intel.list_domains(db, limit=100000)
    wallet_rows = crypto_intel.list_wallets(db, limit=100000)
    evidence_count = db.query(func.count(EvidenceItem.id)).scalar() or 0
    case_count = db.query(func.count(Case.id)).scalar() or 0
    hit_count = db.query(func.count(TrackedHit.id)).scalar() or 0
    return {
        "phone_numbers": len(phone_rows),
        "domains": len(domain_rows),
        "wallet_addresses": len(wallet_rows),
        "tracked_link_events": hit_count,
        "evidence_records": evidence_count,
        "cases": case_count,
        "repeated_phones": [p for p in phone_rows if (p.get("conversation_count") or 0) + (p.get("report_count") or 0) > 1][:10],
        "repeated_domains": [d["domain"] for d in domain_rows if len((d.get("risk_indicators") or {})) > 0][:10],
        "newest_phones": [p["phone_number"] for p in phone_rows[:5]],
        "newest_domains": [d["domain"] for d in domain_rows[:5]],
        "newest_wallets": [w["address"] for w in wallet_rows[:5]],
        "community_indicators": db.query(func.count(CommunityIndicator.id)).scalar() or 0,
    }


@router.get("/api/intel/phones", dependencies=[Depends(_auth)])
def intel_phones(q: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return {"items": phone_intel.list_phones(db, q, limit, offset), "limit": limit, "offset": offset}


@router.post("/api/intel/phone/enrich", dependencies=[Depends(_auth)])
def intel_phone_enrich(request: Request, payload: dict, db: Session = Depends(get_db)):
    _rate_limit(request, "enrich")
    phone = str(payload.get("phone") or "").strip()
    if not phone or len(phone) > 40:
        raise HTTPException(status_code=422, detail="phone is required")
    return phone_intel.enrich_phone(db, phone)


@router.get("/api/intel/domains", dependencies=[Depends(_auth)])
def intel_domains(q: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return {"items": domain_intel.list_domains(db, q, limit, offset), "limit": limit, "offset": offset}


@router.post("/api/intel/domain/enrich", dependencies=[Depends(_auth)])
def intel_domain_enrich(request: Request, payload: dict, db: Session = Depends(get_db)):
    _rate_limit(request, "enrich")
    url = str(payload.get("url") or "").strip()
    if not url or len(url) > 2000:
        raise HTTPException(status_code=422, detail="url is required")
    fetch = bool(payload.get("fetch", True))
    return domain_intel.enrich_domain(db, url, fetch=fetch)


@router.post("/api/intel/url/inspect", dependencies=[Depends(_auth)])
def intel_url_inspect(request: Request, payload: dict, db: Session = Depends(get_db)):
    _rate_limit(request, "inspect", limit=20)
    url = str(payload.get("url") or "").strip()
    if not url:
        raise HTTPException(status_code=422, detail="url is required")
    return domain_intel.safe_inspect_url(db, url)


@router.get("/api/intel/wallets", dependencies=[Depends(_auth)])
def intel_wallets(q: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return {"items": crypto_intel.list_wallets(db, q, limit, offset), "limit": limit, "offset": offset}


@router.get("/api/intel/lookups", dependencies=[Depends(_auth)])
def intel_lookups(kind: Optional[str] = None, limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    return {"items": domain_intel.recent_lookups(db, kind, limit)}


@router.get("/api/graph", dependencies=[Depends(_auth)])
def graph(indicator: Optional[str] = None, limit: int = Query(400, ge=1, le=1000), db: Session = Depends(get_db)):
    return relationship_graph.build_graph(db, indicator=indicator, limit=limit)


@router.get("/api/intel/export.csv", dependencies=[Depends(_auth)])
def intel_export_csv(kind: str = Query("phones"), db: Session = Depends(get_db)):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    if kind == "phones":
        rows = phone_intel.list_phones(db, limit=100000)
        cols = ["phone_number", "e164", "country_code", "region_hint", "carrier", "number_type", "provider", "first_seen", "last_seen", "conversation_count", "message_count", "report_count"]
    elif kind == "domains":
        rows = domain_intel.list_domains(db, limit=100000)
        cols = ["domain", "original_url_sample", "registrar", "created_date", "domain_age_days", "ip_address", "ssl_issuer", "ssl_expires", "http_status", "first_seen", "last_seen", "last_lookup_at"]
    elif kind == "wallets":
        rows = crypto_intel.list_wallets(db, limit=100000)
        cols = ["address", "network", "explorer_url", "first_seen", "last_seen", "observation_count"]
    elif kind == "evidence":
        rows = [vault.serialize_evidence(e) for e in db.query(EvidenceItem).order_by(EvidenceItem.id.asc()).limit(100000).all()]
        cols = ["evidence_uid", "case_id", "evidence_type", "source", "channel", "original_timestamp", "collected_at", "sha256", "phone", "url", "wallet", "verification_status", "confidence"]
    else:
        raise HTTPException(status_code=422, detail="kind must be phones, domains, wallets or evidence")
    writer.writerow(cols)
    for r in rows:
        writer.writerow([r.get(c) if r.get(c) is not None else "" for c in cols])
    return Response(
        content=buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="packieai-{kind}.csv"'},
    )


# --- Evidence vault ---

def _evidence_or_404(db: Session, evidence_id: int) -> EvidenceItem:
    item = db.query(EvidenceItem).filter_by(id=evidence_id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return item


@router.get("/api/evidence", dependencies=[Depends(_auth)])
def list_evidence(
    case_id: Optional[int] = None, conversation_id: Optional[int] = None,
    evidence_type: Optional[str] = None, q: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db),
):
    query = db.query(EvidenceItem)
    if case_id is not None:
        query = query.filter(EvidenceItem.case_id == case_id)
    if conversation_id is not None:
        query = query.filter(EvidenceItem.conversation_id == conversation_id)
    if evidence_type:
        query = query.filter(EvidenceItem.evidence_type == evidence_type)
    if q:
        query = query.filter(or_(EvidenceItem.content_text.ilike(f"%{q}%"), EvidenceItem.evidence_uid.ilike(f"%{q}%")))
    total = query.count()
    rows = query.order_by(EvidenceItem.collected_at.desc(), EvidenceItem.id.desc()).offset(offset).limit(limit).all()
    return {"total": total, "limit": limit, "offset": offset, "items": [vault.serialize_evidence(r) for r in rows]}


@router.post("/api/evidence", status_code=201, dependencies=[Depends(_auth)])
async def create_evidence(
    request: Request,
    evidence_type: str = Form(...), source: str = Form("manual"), content_text: Optional[str] = Form(None),
    case_id: Optional[int] = Form(None), conversation_id: Optional[int] = Form(None),
    phone: Optional[str] = Form(None), url: Optional[str] = Form(None), wallet: Optional[str] = Form(None),
    email: Optional[str] = Form(None), payment_id: Optional[str] = Form(None),
    verification_status: str = Form("verified_observation"), ai_analysis: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None), db: Session = Depends(get_db),
):
    if verification_status not in CLASSIFICATION_LABELS:
        raise HTTPException(status_code=422, detail="Invalid verification_status")
    allowed_types = {"text_message", "voice_recording", "transcript", "image", "attachment", "url", "tracking_event", "phone_intel", "domain_intel", "crypto_intel", "payment", "report", "other"}
    if evidence_type not in allowed_types:
        raise HTTPException(status_code=422, detail="Invalid evidence_type")
    if case_id is not None and not db.query(Case).filter_by(id=case_id).first():
        raise HTTPException(status_code=404, detail="Case not found")
    if conversation_id is not None and not db.query(Conversation).filter_by(id=conversation_id).first():
        raise HTTPException(status_code=404, detail="Conversation not found")
    file_bytes = None
    file_name = None
    file_type = None
    if file is not None:
        file_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(file_bytes) > MAX_UPLOAD_BYTES:
            log_event("blocked_upload", "warning", request, detail="file too large (limit 10 MB)")
            raise HTTPException(status_code=413, detail="File too large (limit 10 MB)")
        try:
            checked = file_safety.validate_upload(file.filename, file_bytes, file.content_type)
        except file_safety.UnsafeFileError as exc:
            log_event("blocked_upload", "warning", request, detail=f"upload rejected: {exc}")
            raise HTTPException(status_code=415, detail=str(exc))
        file_name = checked["safe_name"]
        file_type = checked["media_type"]
    if file_bytes is None and not content_text:
        raise HTTPException(status_code=422, detail="Provide content_text or a file")
    item = vault.add_evidence(
        db, evidence_type=evidence_type, source=source[:60], conversation_id=conversation_id, case_id=case_id,
        content_text=content_text, file_bytes=file_bytes, file_name=file_name, file_type=file_type,
        phone=phone, url=url, wallet=wallet, email=email, payment_id=payment_id,
        ai_analysis=ai_analysis, verification_status=verification_status, actor="api",
    )
    return vault.serialize_evidence(item, include_content=True)


@router.get("/api/evidence/{evidence_id}", dependencies=[Depends(_auth)])
def get_evidence(evidence_id: int, db: Session = Depends(get_db)):
    item = _evidence_or_404(db, evidence_id)
    vault.log_access(db, item, "viewed", actor="api")
    return vault.serialize_evidence(item, include_content=True)


@router.post("/api/evidence/{evidence_id}/verify", dependencies=[Depends(_auth)])
def verify_evidence(evidence_id: int, db: Session = Depends(get_db)):
    return vault.verify_evidence(db, _evidence_or_404(db, evidence_id))


@router.get("/api/evidence/{evidence_id}/history", dependencies=[Depends(_auth)])
def evidence_history(evidence_id: int, db: Session = Depends(get_db)):
    item = _evidence_or_404(db, evidence_id)
    access = db.query(EvidenceAccessLog).filter_by(evidence_id=item.id).order_by(EvidenceAccessLog.id.asc()).all()
    custody = db.query(ChainOfCustodyEvent).filter_by(evidence_id=item.id).order_by(ChainOfCustodyEvent.id.asc()).all()
    return {"evidence_uid": item.evidence_uid, "access_log": [vault.serialize_access_log(a) for a in access], "chain_of_custody": [vault.serialize_custody(c) for c in custody]}


@router.get("/api/evidence/{evidence_id}/download", dependencies=[Depends(_auth)])
def download_evidence(evidence_id: int, db: Session = Depends(get_db)):
    item = _evidence_or_404(db, evidence_id)
    if item.file_path and os.path.isfile(item.file_path):
        # Only serve files from inside the evidence directory.
        base = os.path.realpath(vault.evidence_dir())
        real = os.path.realpath(item.file_path)
        if os.path.commonpath([base, real]) != base:
            raise HTTPException(status_code=404, detail="Evidence file is outside the evidence store")
        vault.log_access(db, item, "downloaded", actor="api")
        ext = file_safety.safe_extension(real) or ".bin"
        media = file_safety.safe_content_type_for_path(real)
        return FileResponse(
            real, filename=f"{item.evidence_uid}{ext}", media_type=media,
            headers={"X-Evidence-SHA256": item.sha256 or "", "Content-Disposition": f'attachment; filename="{item.evidence_uid}{ext}"'},
        )
    if item.content_text is not None:
        vault.log_access(db, item, "downloaded", actor="api")
        return Response(item.content_text, media_type="text/plain", headers={"X-Evidence-SHA256": item.sha256 or "", "Content-Disposition": f'attachment; filename="{item.evidence_uid}.txt"'})
    raise HTTPException(status_code=404, detail="No stored file or content for this evidence")


@router.post("/api/evidence/export", dependencies=[Depends(_auth)])
def export_evidence(payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    ids = payload.get("evidence_ids")
    case_id = payload.get("case_id")
    if ids:
        try:
            items = db.query(EvidenceItem).filter(EvidenceItem.id.in_([int(i) for i in ids])).all()
        except Exception:
            raise HTTPException(status_code=422, detail="evidence_ids must be a list of integers")
        if not items:
            raise HTTPException(status_code=404, detail="No evidence found")
    elif case_id is not None:
        items = db.query(EvidenceItem).filter_by(case_id=int(case_id)).all()
        if not items:
            raise HTTPException(status_code=404, detail="No evidence in this case")
    else:
        raise HTTPException(status_code=422, detail="Provide evidence_ids or case_id")
    data = export_evidence_bundle(db, items)
    return Response(content=data, media_type="application/zip", headers={"Content-Disposition": 'attachment; filename="packieai-evidence-bundle.zip"'})


# --- Cases ---

def _case_or_404(db: Session, case_id: int) -> Case:
    case = db.query(Case).filter_by(id=case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.get("/api/cases", dependencies=[Depends(_auth)])
def list_cases(status: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return {"items": case_manager.list_cases(db, status, limit, offset), "statuses": case_manager.CASE_STATUSES, "priorities": case_manager.CASE_PRIORITIES}


@router.post("/api/cases", status_code=201, dependencies=[Depends(_auth)])
def create_case(payload: dict, db: Session = Depends(get_db)):
    try:
        case = case_manager.create_case(db, payload.get("title", ""), payload.get("description"), payload.get("priority", "normal"), payload.get("status", "new"))
    except CaseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return case_manager.serialize_case(case)


@router.get("/api/cases/{case_id}", dependencies=[Depends(_auth)])
def get_case(case_id: int, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    return case_manager.serialize_case(case, case_manager.get_case_detail(db, case))


@router.patch("/api/cases/{case_id}", dependencies=[Depends(_auth)])
def patch_case(case_id: int, payload: dict, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    try:
        case = case_manager.update_case(db, case, **payload)
    except CaseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return case_manager.serialize_case(case)


@router.post("/api/cases/{case_id}/notes", status_code=201, dependencies=[Depends(_auth)])
def add_case_note(case_id: int, payload: dict, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    try:
        note = case_manager.add_note(db, case, payload.get("text", ""), payload.get("author", "owner"))
    except CaseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"id": note.id, "text": note.text, "author": note.author, "created_at": note.created_at.isoformat() if note.created_at else None}


@router.post("/api/cases/{case_id}/conversations", status_code=201, dependencies=[Depends(_auth)])
def add_case_conversation(case_id: int, payload: dict, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    try:
        link = case_manager.add_conversation(db, case, int(payload.get("conversation_id", 0)))
    except (CaseError, ValueError, TypeError):
        raise HTTPException(status_code=422, detail="Valid conversation_id is required")
    return {"case_id": case.id, "conversation_id": link.conversation_id}


@router.post("/api/cases/{case_id}/evidence", status_code=201, dependencies=[Depends(_auth)])
def add_case_evidence(case_id: int, payload: dict, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    try:
        item = case_manager.attach_evidence(db, case, int(payload.get("evidence_id", 0)))
    except (CaseError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return vault.serialize_evidence(item)


@router.get("/api/cases/{case_id}/timeline", dependencies=[Depends(_auth)])
def case_timeline(case_id: int, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    from ..cases.case_timeline import build_case_timeline
    return {"case_number": case.case_number, "events": build_case_timeline(db, case.id)}


@router.post("/api/cases/{case_id}/report", dependencies=[Depends(_auth)])
def case_report(case_id: int, request: Request, db: Session = Depends(get_db)):
    _rate_limit(request, "report", limit=10)
    case = _case_or_404(db, case_id)
    filename, pdf = generate_case_pdf(db, case)
    report = db.query(CaseReport).filter_by(case_id=case.id).order_by(CaseReport.id.desc()).first()
    return {"report_id": report.id if report else None, "filename": filename, "sha256": report.sha256 if report else None, "size_bytes": len(pdf), "note": "Report generated for human review. Nothing was submitted automatically."}


@router.get("/api/cases/{case_id}/export", dependencies=[Depends(_auth)])
def case_export(case_id: int, db: Session = Depends(get_db)):
    case = _case_or_404(db, case_id)
    filename, data = case_manager.export_case_zip(db, case)
    return Response(content=data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.post("/api/cases/{case_id}/reporting-log", dependencies=[Depends(_auth)])
def case_reporting_log(case_id: int, payload: dict, db: Session = Depends(get_db)):
    """Record that the user submitted the case somewhere. Never submits anything itself."""
    case = _case_or_404(db, case_id)
    target = str(payload.get("submitted_to") or "").strip()
    if not target:
        raise HTTPException(status_code=422, detail="submitted_to is required (for example: IC3 complaint number)")
    case.reported_to = target[:500]
    case.status = "reported"
    now = datetime.now(timezone.utc)
    report = db.query(CaseReport).filter_by(case_id=case.id).order_by(CaseReport.id.desc()).first()
    if report:
        report.submitted_to = target[:500]
        report.submitted_at = now
    db.add(CaseNote(case_id=case.id, author="owner", text=f"Reported to: {target[:500]}"))
    db.commit()
    return case_manager.serialize_case(case)


# --- Reports ---

@router.get("/api/reports", dependencies=[Depends(_auth)])
def list_reports(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.query(CaseReport).order_by(CaseReport.id.desc()).limit(limit).all()
    return {"items": [{
        "id": r.id, "case_id": r.case_id, "kind": r.kind, "filename": r.filename, "sha256": r.sha256,
        "size_bytes": r.size_bytes, "generated_at": r.generated_at.isoformat() if r.generated_at else None,
        "submitted_to": r.submitted_to, "submitted_at": r.submitted_at.isoformat() if r.submitted_at else None,
    } for r in rows], "destinations": REPORTING_DESTINATIONS}


@router.get("/api/reports/destinations", dependencies=[Depends(_auth)])
def report_destinations():
    return {"destinations": REPORTING_DESTINATIONS, "note": "PackieAI does not submit reports. Use these links yourself after review."}


@router.get("/api/reports/{report_id}/download", dependencies=[Depends(_auth)])
def download_report(report_id: int, db: Session = Depends(get_db)):
    report = db.query(CaseReport).filter_by(id=report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    if not os.path.isfile(report.file_path):
        raise HTTPException(status_code=404, detail="Report file is missing")
    return FileResponse(report.file_path, filename=report.filename, media_type="application/pdf", headers={"X-Evidence-SHA256": report.sha256 or ""})


# --- Community intelligence ---

COMMUNITY_TYPES = {"phone", "url", "domain", "wallet", "email", "handle", "template"}


def _normalize_indicator(indicator_type: str, value: str) -> str:
    value = (value or "").strip()
    if indicator_type == "phone":
        return phone_intel.normalize_phone(value).get("e164") or value
    if indicator_type in ("url",):
        return domain_intel.parse_url(value)["normalized_url"]
    if indicator_type == "domain":
        return value.lower().lstrip("www.").rstrip("/")
    if indicator_type == "email":
        return value.lower()
    if indicator_type == "wallet":
        return value.lower() if value.startswith("0x") else value
    if indicator_type == "template":
        return " ".join(value.lower().split())[:500]
    return value.lower()


def _reporter_hash(raw: str) -> str:
    import hashlib
    return hashlib.sha256((raw or "anonymous").encode("utf-8")).hexdigest()[:32]


def _serialize_community(row: CommunityIndicator) -> dict:
    return {
        "id": row.id, "indicator_type": row.indicator_type, "value": row.indicator_value,
        "normalized_value": row.normalized_value, "note": row.note, "confidence": row.confidence,
        "status": row.status, "report_count": row.report_count,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "moderation_note": row.moderation_note,
        "disclaimer": "Community reports are unverified user submissions, not confirmed facts.",
    }


@router.post("/api/community/submit", status_code=201, dependencies=[Depends(_auth)])
def community_submit(request: Request, payload: dict, db: Session = Depends(get_db)):
    _rate_limit(request, "community", limit=30)
    if not settings.COMMUNITY_SUBMISSIONS_ENABLED:
        raise HTTPException(status_code=403, detail="Community submissions are disabled")
    indicator_type = str(payload.get("indicator_type") or "").strip().lower()
    value = str(payload.get("value") or "").strip()
    if indicator_type not in COMMUNITY_TYPES:
        raise HTTPException(status_code=422, detail=f"indicator_type must be one of: {', '.join(sorted(COMMUNITY_TYPES))}")
    if not value or len(value) > 1000:
        raise HTTPException(status_code=422, detail="value is required (max 1000 characters)")
    if indicator_type == "phone" and not phone_intel.normalize_phone(value).get("e164"):
        raise HTTPException(status_code=422, detail="Phone number could not be normalized")
    normalized = _normalize_indicator(indicator_type, value)
    reporter = _reporter_hash(str(payload.get("reporter") or request.headers.get("x-api-key") or "anonymous"))
    existing = db.query(CommunityIndicator).filter_by(indicator_type=indicator_type, normalized_value=normalized).first()
    if existing:
        if existing.status == "removed":
            raise HTTPException(status_code=409, detail="This indicator was removed by moderation")
        existing.report_count = (existing.report_count or 1) + 1
        existing.confidence = min(0.85, round(0.25 + 0.08 * existing.report_count, 2))
        existing.updated_at = datetime.now(timezone.utc)
        db.commit()
        data = _serialize_community(existing)
        data["duplicate"] = True
        return data
    row = CommunityIndicator(
        indicator_type=indicator_type, indicator_value=value[:1000], normalized_value=normalized[:1000],
        note=(str(payload.get("note") or "")[:2000] or None), reporter_hash=reporter,
        confidence=0.25, status="reported", report_count=1,
    )
    db.add(row)
    db.commit()
    data = _serialize_community(row)
    data["duplicate"] = False
    return data


@router.get("/api/community", dependencies=[Depends(_auth)])
def community_list(indicator_type: Optional[str] = None, q: Optional[str] = None, status: Optional[str] = None, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    query = db.query(CommunityIndicator)
    if indicator_type:
        query = query.filter_by(indicator_type=indicator_type)
    if status:
        query = query.filter_by(status=status)
    else:
        query = query.filter(CommunityIndicator.status != "removed")
    if q:
        query = query.filter(or_(CommunityIndicator.normalized_value.ilike(f"%{q}%"), CommunityIndicator.indicator_value.ilike(f"%{q}%")))
    rows = query.order_by(CommunityIndicator.report_count.desc(), CommunityIndicator.id.desc()).offset(offset).limit(limit).all()
    return {"items": [_serialize_community(r) for r in rows], "limit": limit, "offset": offset}


@router.get("/api/community/lookup", dependencies=[Depends(_auth)])
def community_lookup(indicator_type: str, value: str, db: Session = Depends(get_db)):
    if indicator_type not in COMMUNITY_TYPES:
        raise HTTPException(status_code=422, detail="Invalid indicator_type")
    normalized = _normalize_indicator(indicator_type, value)
    rows = db.query(CommunityIndicator).filter_by(indicator_type=indicator_type, normalized_value=normalized).filter(CommunityIndicator.status != "removed").all()
    return {"normalized": normalized, "reports": [_serialize_community(r) for r in rows], "disclaimer": "Community reports are unverified user submissions."}


@router.patch("/api/community/{indicator_id}", dependencies=[Depends(_auth)])
def community_moderate(indicator_id: int, payload: dict, db: Session = Depends(get_db)):
    row = db.query(CommunityIndicator).filter_by(id=indicator_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Indicator not found")
    status = str(payload.get("status") or "").strip().lower()
    if status not in {"reported", "reviewing", "confirmed", "rejected", "removed"}:
        raise HTTPException(status_code=422, detail="Invalid status")
    row.status = status
    if payload.get("moderation_note") is not None:
        row.moderation_note = str(payload["moderation_note"])[:2000]
    if status == "confirmed":
        row.confidence = min(0.95, max(row.confidence or 0.3, 0.6))
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    return _serialize_community(row)


@router.post("/api/community/{indicator_id}/report-abuse", dependencies=[Depends(_auth)])
def community_report_abuse(indicator_id: int, payload: dict = None, db: Session = Depends(get_db)):
    row = db.query(CommunityIndicator).filter_by(id=indicator_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Indicator not found")
    row.status = "reviewing"
    row.moderation_note = ("Abuse report: " + str((payload or {}).get("reason") or "no reason given"))[:2000]
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    return _serialize_community(row)
