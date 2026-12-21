"""Storage and CRUD helpers for the Honeypot Distribution Center."""

import re
import secrets
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    CaseNote,
    Contact,
    Conversation,
    DistributionAttribution,
    DistributionCampaign,
    DistributionOpportunity,
    DistributionScript,
)
from . import scripts as script_mod
from . import scoring

OPPORTUNITY_STATUSES = ["discovered", "saved", "contacted", "published", "rejected"]
CAMPAIGN_STATUSES = ["planned", "active", "paused", "removed"]
VERIFICATION_STATUSES = ["verified", "verified_policy", "needs_review"]
OUTCOMES = ["unclassified", "suspicious", "confirmed_scam", "false_positive"]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value else None


def _valid_http_url(url: str) -> bool:
    try:
        p = urlparse((url or "").strip())
        return p.scheme in ("http", "https") and bool(p.hostname) and len(url) <= 500
    except Exception:
        return False


def _digits(number: str) -> str:
    return re.sub(r"\D", "", number or "")


def same_number(a: Optional[str], b: Optional[str]) -> bool:
    da, db_ = _digits(a), _digits(b)
    if not da or not db_:
        return False
    if da == db_:
        return True
    return len(da) >= 10 and len(db_) >= 10 and da[-10:] == db_[-10:]


# --- Opportunities ---

def serialize_opportunity(row: DistributionOpportunity, include_scripts: bool = False) -> dict:
    data = {
        "id": row.id,
        "name": row.name,
        "url": row.url,
        "category": row.category,
        "description": row.description,
        "geography": row.geography,
        "audience_type": row.audience_type,
        "publication_requirements": row.publication_requirements,
        "phone_numbers_permitted": bool(row.phone_numbers_permitted),
        "outreach_permitted": bool(row.outreach_permitted),
        "submission_method": row.submission_method,
        "registration_required": bool(row.registration_required),
        "audience_relevance": row.audience_relevance,
        "intelligence_value": row.intelligence_value,
        "tos_considerations": row.tos_considerations,
        "privacy_considerations": row.privacy_considerations,
        "source_urls": row.source_urls or [],
        "source_note": row.source_note,
        "source": row.source,
        "verification_status": row.verification_status,
        "verified_at": row.verified_at,
        "checked_at": _iso(row.checked_at),
        "reachable": row.reachable,
        "reachability_note": row.reachability_note,
        "score": round(float(row.score or 0), 1),
        "rating": row.rating,
        "score_factors": row.score_factors or {},
        "why_recommended": row.why_recommended,
        "disadvantages": row.disadvantages,
        "recommended_action": row.recommended_action,
        "status": row.status,
        "status_note": row.status_note,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }
    if include_scripts:
        data["script_formats"] = list(script_mod.FORMAT_IDS)
    return data


def rescore(row: DistributionOpportunity) -> dict:
    result = scoring.score_opportunity(row)
    row.score = result["score"]
    row.rating = result["rating"]
    row.why_recommended = result["why_recommended"]
    row.disadvantages = result["disadvantages"]
    row.recommended_action = result["recommended_action"]
    row.score_factors = result["factors"]
    return result


def _clean_source_urls(value) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:10]:
        url = str(item or "").strip()
        if url and _valid_http_url(url) and url not in out:
            out.append(url)
    return out


def create_manual_opportunity(db: Session, payload: dict) -> DistributionOpportunity:
    name = str(payload.get("name") or "").strip()
    url = str(payload.get("url") or "").strip()
    if not name or len(name) > 200:
        raise HTTPException(status_code=422, detail="name is required (max 200 characters)")
    if not _valid_http_url(url):
        raise HTTPException(status_code=422, detail="A valid http(s) url is required")
    source_urls = _clean_source_urls(payload.get("source_urls") or payload.get("source_url"))
    if not source_urls:
        raise HTTPException(status_code=422, detail="At least one valid source_url is required. Leads without a verifiable source are not accepted.")
    verification = str(payload.get("verification_status") or "needs_review").lower()
    if verification not in VERIFICATION_STATUSES:
        raise HTTPException(status_code=422, detail=f"verification_status must be one of: {', '.join(VERIFICATION_STATUSES)}")
    tos = str(payload.get("tos_considerations") or "").strip()[:4000]
    if verification in ("verified", "verified_policy"):
        if not tos or not str(payload.get("source_note") or "").strip():
            raise HTTPException(status_code=422, detail="Verified leads need source_note and tos_considerations")
    row = DistributionOpportunity(
        name=name,
        url=url,
        category=str(payload.get("category") or "Other").strip()[:60],
        description=str(payload.get("description") or "")[:4000] or None,
        geography=str(payload.get("geography") or "Global")[:120],
        audience_type=str(payload.get("audience_type") or "")[:200] or None,
        publication_requirements=str(payload.get("publication_requirements") or "")[:4000] or None,
        phone_numbers_permitted=bool(payload.get("phone_numbers_permitted", False)),
        outreach_permitted=bool(payload.get("outreach_permitted", False)),
        submission_method=str(payload.get("submission_method") or "")[:300] or None,
        registration_required=bool(payload.get("registration_required", False)),
        audience_relevance=str(payload.get("audience_relevance") or "")[:2000] or None,
        intelligence_value=str(payload.get("intelligence_value") or "")[:2000] or None,
        tos_considerations=tos or None,
        privacy_considerations=str(payload.get("privacy_considerations") or "")[:2000] or None,
        source_urls=source_urls,
        source_note=str(payload.get("source_note") or "")[:2000] or None,
        source="manual",
        verification_status=verification,
        verified_at=datetime.now(timezone.utc).strftime("%Y-%m-%d") if verification in ("verified", "verified_policy") else None,
        score_factors=payload.get("score_factors") if isinstance(payload.get("score_factors"), dict) else {},
        status="saved",
    )
    db.add(row)
    db.flush()
    rescore(row)
    db.commit()
    db.refresh(row)
    return row


_OPP_EDITABLE = {
    "name", "url", "category", "description", "geography", "audience_type", "publication_requirements",
    "phone_numbers_permitted", "outreach_permitted", "submission_method", "registration_required",
    "audience_relevance", "intelligence_value", "tos_considerations", "privacy_considerations",
    "source_urls", "source_note", "verification_status", "status", "status_note",
}


def update_opportunity(db: Session, row: DistributionOpportunity, payload: dict) -> DistributionOpportunity:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    updates = {k: v for k, v in payload.items() if k in _OPP_EDITABLE}
    if "url" in updates and not _valid_http_url(str(updates["url"])):
        raise HTTPException(status_code=422, detail="A valid http(s) url is required")
    if "source_urls" in updates:
        urls = _clean_source_urls(updates["source_urls"])
        if not urls:
            raise HTTPException(status_code=422, detail="At least one valid source_url is required")
        updates["source_urls"] = urls
    if "status" in updates and updates["status"] not in OPPORTUNITY_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of: {', '.join(OPPORTUNITY_STATUSES)}")
    if "verification_status" in updates:
        updates["verification_status"] = str(updates["verification_status"]).lower()
        if updates["verification_status"] not in VERIFICATION_STATUSES:
            raise HTTPException(status_code=422, detail=f"verification_status must be one of: {', '.join(VERIFICATION_STATUSES)}")
    for key in ("name", "category", "geography", "audience_type", "submission_method"):
        if key in updates and updates[key] is not None:
            updates[key] = str(updates[key])[:200 if key != "category" and key != "geography" else 120]
    for key in ("phone_numbers_permitted", "outreach_permitted", "registration_required"):
        if key in updates:
            if not isinstance(updates[key], bool):
                raise HTTPException(status_code=422, detail=f"{key} must true or false")
    if "score_factors" in payload and isinstance(payload["score_factors"], dict):
        updates["score_factors"] = payload["score_factors"]
    for key, value in updates.items():
        setattr(row, key, value)
    if row.verification_status in ("verified", "verified_policy"):
        if not (row.source_urls or []) or not (row.source_note or "").strip() or not (row.tos_considerations or "").strip() or not (row.phone_numbers_permitted is not None):
            db.rollback()
            raise HTTPException(status_code=422, detail="Verified leads need source_urls, source_note and tos_considerations")
        row.verified_at = row.verified_at or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rescore(row)
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


def refresh_opportunity(db: Session, row: DistributionOpportunity) -> DistributionOpportunity:
    """Re-check URL reachability with the SSRF-safe inspector. Does not change policy fields."""
    from ..intelligence import domain_intel

    try:
        result = domain_intel.safe_inspect_url(db, row.url, fetch=bool(settings.INTEL_SAFE_FETCH))
        row.reachable = bool(result.get("fetched") or result.get("http_status"))
        row.reachability_note = (result.get("note") or f"HTTP {result.get('http_status')}")[:300]
    except Exception as exc:
        row.reachable = False
        row.reachability_note = f"Check failed: {type(exc).__name__}"
    row.checked_at = _utcnow()
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


# --- Scripts ---

def serialize_script(row: DistributionScript, opportunity_name: Optional[str] = None) -> dict:
    return {
        "id": row.id,
        "opportunity_id": row.opportunity_id,
        "opportunity_name": opportunity_name,
        "campaign_id": row.campaign_id,
        "format": row.format,
        "format_label": script_mod.FORMAT_LABELS.get(row.format, row.format),
        "content": row.content,
        "honeypot_number": row.honeypot_number,
        "generated_by": row.generated_by,
        "is_edited": bool(row.is_edited),
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def generate_scripts(
    db: Session,
    opportunity: DistributionOpportunity,
    formats: Optional[list[str]] = None,
    campaign: Optional[DistributionCampaign] = None,
    regenerate: bool = False,
) -> list[DistributionScript]:
    number = script_mod.honeypot_number()
    formats = formats or list(script_mod.FORMAT_IDS)
    if not isinstance(formats, list) or not formats:
        raise HTTPException(status_code=422, detail="formats must be a non-empty list")
    for fmt in formats:
        if fmt not in script_mod.FORMAT_IDS:
            raise HTTPException(status_code=422, detail=f"Unknown format: {fmt}")
    if not opportunity.phone_numbers_permitted:
        allowed = {"partnership_inquiry", "collaboration_email"}
        blocked = [f for f in formats if f not in allowed]
        if blocked:
            raise HTTPException(
                status_code=422,
                detail="This platform does not permit public honeypot number listings (or policy is unverified). Only partnership_inquiry and collaboration_email scripts can be generated.",
            )
    campaign_uid = campaign.campaign_uid if campaign else None
    out = []
    for fmt in formats:
        existing = (
            db.query(DistributionScript)
            .filter_by(opportunity_id=opportunity.id, campaign_id=(campaign.id if campaign else None), format=fmt)
            .order_by(DistributionScript.id.desc())
            .first()
        )
        if existing and existing.is_edited and not regenerate:
            out.append(existing)
            continue
        generated = script_mod.generate_script(fmt, number, opportunity, campaign_uid)
        if existing:
            existing.content = generated["content"]
            existing.honeypot_number = number
            existing.generated_by = generated["generated_by"]
            existing.is_edited = False
            existing.updated_at = _utcnow()
            out.append(existing)
        else:
            row = DistributionScript(
                opportunity_id=opportunity.id,
                campaign_id=(campaign.id if campaign else None),
                format=fmt,
                content=generated["content"],
                honeypot_number=number,
                generated_by=generated["generated_by"],
                is_edited=False,
            )
            db.add(row)
            out.append(row)
    db.commit()
    for row in out:
        db.refresh(row)
    return out


def regenerate_script(db: Session, row: DistributionScript) -> DistributionScript:
    number = script_mod.honeypot_number()
    opportunity = db.query(DistributionOpportunity).filter_by(id=row.opportunity_id).first() if row.opportunity_id else None
    campaign = db.query(DistributionCampaign).filter_by(id=row.campaign_id).first() if row.campaign_id else None
    if opportunity and not opportunity.phone_numbers_permitted and row.format not in ("partnership_inquiry", "collaboration_email"):
        raise HTTPException(status_code=422, detail="Only partnership_inquiry and collaboration_email scripts are allowed for this platform.")
    generated = script_mod.generate_script(row.format, number, opportunity, campaign.campaign_uid if campaign else None)
    row.content = generated["content"]
    row.honeypot_number = number
    row.generated_by = generated["generated_by"]
    row.is_edited = False
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


def edit_script(db: Session, row: DistributionScript, content: str) -> DistributionScript:
    content = str(content or "").strip()
    if len(content) > 4000:
        raise HTTPException(status_code=422, detail="Script is too long")
    script_mod.validate_script_content(content, row.honeypot_number or script_mod.honeypot_number())
    row.content = content
    row.is_edited = True
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


# --- Campaigns ---

def _parse_dt(value) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid date/time; use ISO format")


def serialize_campaign(db: Session, row: DistributionCampaign) -> dict:
    attribution_count = db.query(DistributionAttribution).filter_by(campaign_id=row.id).count()
    opportunity = db.query(DistributionOpportunity).filter_by(id=row.opportunity_id).first() if row.opportunity_id else None
    return {
        "id": row.id,
        "campaign_uid": row.campaign_uid,
        "opportunity_id": row.opportunity_id,
        "opportunity_name": opportunity.name if opportunity else None,
        "name": row.name,
        "platform": row.platform,
        "publication_url": row.publication_url,
        "contact_number": row.contact_number,
        "published_at": _iso(row.published_at),
        "status": row.status,
        "notes": row.notes,
        "landing_path": f"/d/{row.campaign_uid}",
        "attribution_count": attribution_count,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }


def _new_campaign_uid(db: Session) -> str:
    for _ in range(20):
        uid = "DC-" + secrets.token_hex(3).upper()
        if not db.query(DistributionCampaign).filter_by(campaign_uid=uid).first():
            return uid
    raise HTTPException(status_code=500, detail="Could not allocate campaign ID")


def create_campaign(db: Session, payload: dict) -> DistributionCampaign:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    platform = str(payload.get("platform") or "").strip()
    opportunity_id = payload.get("opportunity_id")
    opportunity = None
    if opportunity_id is not None:
        try:
            opportunity = db.query(DistributionOpportunity).filter_by(id=int(opportunity_id)).first()
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="opportunity_id must be an integer")
        if not opportunity:
            raise HTTPException(status_code=422, detail="Opportunity not found")
        platform = platform or opportunity.name
    if not platform or len(platform) > 200:
        raise HTTPException(status_code=422, detail="platform is required (max 200 characters)")
    publication_url = str(payload.get("publication_url") or "").strip()
    if publication_url and not _valid_http_url(publication_url):
        raise HTTPException(status_code=422, detail="publication_url must be a valid http(s) URL")
    status = str(payload.get("status") or "planned").lower()
    if status not in CAMPAIGN_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of: {', '.join(CAMPAIGN_STATUSES)}")
    number = str(payload.get("contact_number") or settings.HONEYPOT_CONTACT_NUMBER or "").strip()[:40]
    published_at = _parse_dt(payload.get("published_at"))
    if status == "active" and published_at is None:
        published_at = datetime.now(timezone.utc).replace(tzinfo=None)
    uid = str(payload.get("campaign_uid") or "").strip().upper()
    if uid:
        if not re.match(r"^[A-Z0-9_-]{3,24}$", uid):
            raise HTTPException(status_code=422, detail="campaign_uid must be 3-24 letters, digits, hyphen or underscore")
        if db.query(DistributionCampaign).filter_by(campaign_uid=uid).first():
            raise HTTPException(status_code=409, detail="campaign_uid already exists")
    else:
        uid = _new_campaign_uid(db)
    row = DistributionCampaign(
        campaign_uid=uid,
        opportunity_id=opportunity.id if opportunity else None,
        name=str(payload.get("name") or platform)[:200],
        platform=platform,
        publication_url=publication_url or None,
        contact_number=number or None,
        published_at=published_at,
        status=status,
        notes=str(payload.get("notes") or "")[:4000] or None,
    )
    db.add(row)
    if opportunity and status == "published":
        opportunity.status = "published"
    db.commit()
    db.refresh(row)
    return row


def update_campaign(db: Session, row: DistributionCampaign, payload: dict) -> DistributionCampaign:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    if "platform" in payload:
        platform = str(payload["platform"] or "").strip()
        if not platform:
            raise HTTPException(status_code=422, detail="platform cannot be empty")
        row.platform = platform[:200]
    if "name" in payload:
        row.name = str(payload["name"] or "")[:200] or None
    if "publication_url" in payload:
        url = str(payload["publication_url"] or "").strip()
        if url and not _valid_http_url(url):
            raise HTTPException(status_code=422, detail="publication_url must be a valid http(s) URL")
        row.publication_url = url or None
    if "contact_number" in payload:
        row.contact_number = str(payload["contact_number"] or "").strip()[:40] or None
    if "published_at" in payload:
        row.published_at = _parse_dt(payload["published_at"])
    if "status" in payload:
        status = str(payload["status"] or "").lower()
        if status not in CAMPAIGN_STATUSES:
            raise HTTPException(status_code=422, detail=f"status must be one of: {', '.join(CAMPAIGN_STATUSES)}")
        row.status = status
        if status == "active" and row.published_at is None:
            row.published_at = datetime.now(timezone.utc).replace(tzinfo=None)
        if status == "removed":
            for attr in db.query(DistributionAttribution).filter_by(campaign_id=row.id).all():
                attr.notes = ((attr.notes or "") + " [campaign removed]").strip()[:1000]
    if "notes" in payload:
        row.notes = str(payload["notes"] or "")[:4000] or None
    row.updated_at = _utcnow()
    db.commit()
    db.refresh(row)
    return row


def delete_campaign(db: Session, row: DistributionCampaign) -> None:
    db.query(DistributionAttribution).filter_by(campaign_id=row.id).delete()
    db.query(DistributionScript).filter_by(campaign_id=row.id).update({DistributionScript.campaign_id: None})
    db.delete(row)
    db.commit()


def serialize_attribution(db: Session, row: DistributionAttribution) -> dict:
    campaign = db.query(DistributionCampaign).filter_by(id=row.campaign_id).first()
    contact = db.query(Contact).filter_by(id=row.contact_id).first() if row.contact_id else None
    conv = db.query(Conversation).filter_by(id=row.conversation_id).first() if row.conversation_id else None
    return {
        "id": row.id,
        "campaign_id": row.campaign_id,
        "campaign_uid": campaign.campaign_uid if campaign else None,
        "platform": campaign.platform if campaign else None,
        "contact_id": row.contact_id,
        "contact_uid": contact.contact_uid if contact else None,
        "contact_handle": (contact.phone_number or contact.normalized_phone) if contact else None,
        "contact_case_id": contact.case_id if contact else None,
        "conversation_id": row.conversation_id,
        "conversation_peer": conv.peer_handle if conv else None,
        "call_sid": row.call_sid,
        "method": row.method,
        "confidence": row.confidence,
        "outcome": row.outcome,
        "notes": row.notes,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }
