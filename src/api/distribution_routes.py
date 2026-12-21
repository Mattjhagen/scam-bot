"""API routes for the Honeypot Distribution Center (admin auth; nothing auto-publishes)."""

import html
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from ..config import settings
from ..core.database import get_db
from ..core.models import (
    DistributionAttribution,
    DistributionCampaign,
    DistributionOpportunity,
    DistributionScript,
)
from ..distribution import analytics as analytics_mod
from ..distribution import attribution as attribution_mod
from ..distribution import catalog, discovery, manager, scripts as script_mod
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _opp_or_404(db: Session, opp_id: int) -> DistributionOpportunity:
    row = db.query(DistributionOpportunity).filter_by(id=opp_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Opportunity not found")
    return row


def _script_or_404(db: Session, script_id: int) -> DistributionScript:
    row = db.query(DistributionScript).filter_by(id=script_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Script not found")
    return row


def _campaign_or_404(db: Session, campaign_id: int) -> DistributionCampaign:
    row = db.query(DistributionCampaign).filter_by(id=campaign_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return row


def _script_dict(db: Session, row: DistributionScript, opp_names: Optional[dict] = None) -> dict:
    if opp_names is None:
        opp = db.query(DistributionOpportunity).filter_by(id=row.opportunity_id).first() if row.opportunity_id else None
        name = opp.name if opp else None
    else:
        name = opp_names.get(row.opportunity_id)
    return manager.serialize_script(row, name)


@router.get("/api/distribution/overview", dependencies=[Depends(_auth)])
def distribution_overview(db: Session = Depends(get_db)):
    rows = db.query(DistributionOpportunity).all()
    return {
        "honeypot_number": settings.HONEYPOT_CONTACT_NUMBER or "",
        "honeypot_number_configured": bool(settings.HONEYPOT_CONTACT_NUMBER),
        "honeypot_number_hint": "Set HONEYPOT_CONTACT_NUMBER in .env. Use a dedicated research number, never a personal number.",
        "opportunity_count": len(rows),
        "by_status": {s: sum(1 for r in rows if r.status == s) for s in manager.OPPORTUNITY_STATUSES},
        "by_rating": {r: sum(1 for x in rows if x.rating == r) for r in ["Excellent", "Good", "Moderate", "Poor", "Not recommended"]},
        "categories": sorted({r.category for r in rows if r.category}),
        "geographies": sorted({r.geography for r in rows if r.geography}),
        "formats": script_mod.FORMATS,
        "campaign_statuses": manager.CAMPAIGN_STATUSES,
        "attribution_outcomes": manager.OUTCOMES,
        "ai_enabled": bool(settings.DISTRIBUTION_AI_ENABLED),
        "last_checked_at": max((r.checked_at.isoformat() for r in rows if r.checked_at), default=None),
        "research_note": (
            "Research verified 2026-12-21: no external public forum or scam directory was found that explicitly permits publishing a "
            "research/honeypot phone number in advance. Owned website and owned GitHub repository are the verified public placements. "
            "Scam directories and scambait communities are listed with their rules and rated Not recommended. Research labs/nonprofits are "
            "outreach-only. AI-suggested leads are saved as unverified and are never recommended until checked by an administrator."
        ),
        "publishing_note": "PackieAI never publishes or submits the number anywhere. Every placement is manual and recorded by an administrator.",
        "security_note": "Campaign data is admin-only. Attribution uses dedicated numbers, reference codes or manual links, never IP addresses.",
    }


@router.get("/api/distribution/opportunities", dependencies=[Depends(_auth)])
def list_opportunities(
    category: Optional[str] = None,
    geography: Optional[str] = None,
    status: Optional[str] = None,
    rating: Optional[str] = None,
    q: Optional[str] = None,
    min_score: Optional[float] = None,
    sort: str = Query("score", pattern="^(score|name|volume_likelihood|updated)$"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(DistributionOpportunity)
    if category:
        query = query.filter(DistributionOpportunity.category == category)
    if geography:
        query = query.filter(DistributionOpportunity.geography == geography)
    if status:
        query = query.filter(DistributionOpportunity.status == status)
    if rating:
        query = query.filter(DistributionOpportunity.rating == rating)
    if min_score is not None:
        query = query.filter(DistributionOpportunity.score >= min_score)
    if q:
        like = f"%{q}%"
        query = query.filter(
            DistributionOpportunity.name.ilike(like)
            | DistributionOpportunity.category.ilike(like)
            | DistributionOpportunity.description.ilike(like)
            | DistributionOpportunity.geography.ilike(like)
        )
    rows = query.all()
    if sort == "name":
        rows.sort(key=lambda r: (r.name or "").lower())
    elif sort == "updated":
        rows.sort(key=lambda r: r.updated_at or r.created_at, reverse=True)
    else:
        rows.sort(key=lambda r: ((r.score_factors or {}).get("volume_likelihood", 0) if sort == "volume_likelihood" else 0, r.score or 0), reverse=True)
    total = len(rows)
    rows = rows[offset:offset + limit]
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [manager.serialize_opportunity(r, include_scripts=True) for r in rows],
        "disclaimer": "Scores are an assessment, not legal advice. Platform rules and a verifiable source always come first. Never publish on a platform unless its policy allows it.",
    }


@router.post("/api/distribution/discover", dependencies=[Depends(_auth)])
def discover_opportunities(payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    use_ai = bool(payload.get("use_ai", False))
    refresh = bool(payload.get("refresh_catalog", True))
    result = discovery.discover(
        db,
        query=str(payload.get("query") or "")[:200],
        category=str(payload.get("category") or "") or None,
        geography=str(payload.get("geography") or "") or None,
        use_ai=use_ai,
        refresh_catalog=refresh,
    )
    return result


@router.post("/api/distribution/opportunities", status_code=201, dependencies=[Depends(_auth)])
def add_opportunity(payload: dict, db: Session = Depends(get_db)):
    return manager.serialize_opportunity(manager.create_manual_opportunity(db, payload), include_scripts=True)


@router.get("/api/distribution/opportunities/{opp_id}", dependencies=[Depends(_auth)])
def get_opportunity(opp_id: int, db: Session = Depends(get_db)):
    row = _opp_or_404(db, opp_id)
    data = manager.serialize_opportunity(row, include_scripts=True)
    db_scripts = db.query(DistributionScript).filter_by(opportunity_id=row.id).order_by(DistributionScript.id.desc()).all()
    data["scripts"] = [_script_dict(db, s, {row.id: row.name}) for s in db_scripts]
    return data


@router.patch("/api/distribution/opportunities/{opp_id}", dependencies=[Depends(_auth)])
def patch_opportunity(opp_id: int, payload: dict, db: Session = Depends(get_db)):
    row = manager.update_opportunity(db, _opp_or_404(db, opp_id), payload)
    return manager.serialize_opportunity(row, include_scripts=True)


@router.post("/api/distribution/opportunities/{opp_id}/refresh", dependencies=[Depends(_auth)])
def refresh_one_opportunity(opp_id: int, db: Session = Depends(get_db)):
    row = manager.refresh_opportunity(db, _opp_or_404(db, opp_id))
    return manager.serialize_opportunity(row)


@router.post("/api/distribution/opportunities/{opp_id}/scripts", status_code=201, dependencies=[Depends(_auth)])
def create_scripts(opp_id: int, payload: dict = None, db: Session = Depends(get_db)):
    payload = payload or {}
    opp = _opp_or_404(db, opp_id)
    campaign = None
    if payload.get("campaign_id") is not None:
        try:
            campaign = _campaign_or_404(db, int(payload["campaign_id"]))
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="campaign_id must be an integer")
    formats = payload.get("formats")
    if formats is not None and not isinstance(formats, list):
        raise HTTPException(status_code=422, detail="formats must be a list")
    rows = manager.generate_scripts(db, opp, formats=formats, campaign=campaign, regenerate=bool(payload.get("regenerate", False)))
    warning = None
    if not opp.phone_numbers_permitted:
        warning = "This platform does not permit public honeypot number listings (or policy is unverified). Only outreach formats were allowed."
    return {
        "opportunity_id": opp.id,
        "warning": warning,
        "items": [_script_dict(db, r, {opp.id: opp.name}) for r in rows],
    }


@router.get("/api/distribution/scripts", dependencies=[Depends(_auth)])
def list_scripts(
    opportunity_id: Optional[int] = None,
    campaign_id: Optional[int] = None,
    format: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = db.query(DistributionScript)
    if opportunity_id is not None:
        query = query.filter_by(opportunity_id=opportunity_id)
    if campaign_id is not None:
        query = query.filter_by(campaign_id=campaign_id)
    if format:
        query = query.filter_by(format=format)
    rows = query.order_by(DistributionScript.id.desc()).limit(limit).all()
    names = {o.id: o.name for o in db.query(DistributionOpportunity).all()}
    return {"items": [_script_dict(db, r, names) for r in rows], "formats": script_mod.FORMATS}


@router.patch("/api/distribution/scripts/{script_id}", dependencies=[Depends(_auth)])
def edit_script(script_id: int, payload: dict, db: Session = Depends(get_db)):
    if not isinstance(payload, dict) or "content" not in payload:
        raise HTTPException(status_code=422, detail="content is required")
    row = manager.edit_script(db, _script_or_404(db, script_id), payload.get("content"))
    return _script_dict(db, row)


@router.post("/api/distribution/scripts/{script_id}/regenerate", dependencies=[Depends(_auth)])
def regenerate_script(script_id: int, db: Session = Depends(get_db)):
    row = manager.regenerate_script(db, _script_or_404(db, script_id))
    return _script_dict(db, row)


@router.delete("/api/distribution/scripts/{script_id}", dependencies=[Depends(_auth)])
def delete_script(script_id: int, db: Session = Depends(get_db)):
    row = _script_or_404(db, script_id)
    db.delete(row)
    db.commit()
    return {"deleted": True, "id": script_id}


@router.get("/api/distribution/campaigns", dependencies=[Depends(_auth)])
def list_campaigns(status: Optional[str] = None, db: Session = Depends(get_db)):
    query = db.query(DistributionCampaign)
    if status:
        query = query.filter_by(status=status)
    rows = query.order_by(DistributionCampaign.id.desc()).all()
    return {
        "items": [manager.serialize_campaign(db, r) for r in rows],
        "statuses": manager.CAMPAIGN_STATUSES,
        "note": "Campaigns are manual records of placements. Nothing is published automatically.",
    }


@router.post("/api/distribution/campaigns", status_code=201, dependencies=[Depends(_auth)])
def create_campaign(payload: dict, db: Session = Depends(get_db)):
    row = manager.create_campaign(db, payload)
    return manager.serialize_campaign(db, row)


@router.patch("/api/distribution/campaigns/{campaign_id}", dependencies=[Depends(_auth)])
def patch_campaign(campaign_id: int, payload: dict, db: Session = Depends(get_db)):
    row = manager.update_campaign(db, _campaign_or_404(db, campaign_id), payload)
    return manager.serialize_campaign(db, row)


@router.delete("/api/distribution/campaigns/{campaign_id}", dependencies=[Depends(_auth)])
def delete_campaign(campaign_id: int, db: Session = Depends(get_db)):
    row = _campaign_or_404(db, campaign_id)
    manager.delete_campaign(db, row)
    return {"deleted": True, "id": campaign_id, "note": "Campaign record and its attribution links were removed. Contact/case records were not deleted."}


@router.get("/api/distribution/attributions", dependencies=[Depends(_auth)])
def list_attributions(campaign_id: Optional[int] = None, limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    query = db.query(DistributionAttribution)
    if campaign_id is not None:
        query = query.filter_by(campaign_id=campaign_id)
    rows = query.order_by(DistributionAttribution.id.desc()).limit(limit).all()
    return {"items": [manager.serialize_attribution(db, r) for r in rows], "outcomes": manager.OUTCOMES}


@router.post("/api/distribution/attributions", status_code=201, dependencies=[Depends(_auth)])
def manual_attribute(payload: dict, db: Session = Depends(get_db)):
    row = attribution_mod.manual_attribute(db, payload)
    return manager.serialize_attribution(db, row)


@router.patch("/api/distribution/attributions/{attribution_id}", dependencies=[Depends(_auth)])
def patch_attribution(attribution_id: int, payload: dict, db: Session = Depends(get_db)):
    row = db.query(DistributionAttribution).filter_by(id=attribution_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Attribution not found")
    row = attribution_mod.update_outcome(db, row, payload)
    return manager.serialize_attribution(db, row)


@router.get("/api/distribution/analytics", dependencies=[Depends(_auth)])
def distribution_analytics(db: Session = Depends(get_db)):
    return analytics_mod.analytics(db)


@router.get("/d/{campaign_uid}", response_class=HTMLResponse)
def campaign_landing_page(campaign_uid: str, db: Session = Depends(get_db)):
    """Public campaign instruction page. No cookies, no pixel, no IP-based attribution."""
    campaign = db.query(DistributionCampaign).filter_by(campaign_uid=campaign_uid.upper()).first()
    if not campaign or campaign.status == "removed" or not campaign.contact_number:
        return HTMLResponse("<!doctype html><html><body><h1>Not found</h1></body></html>", status_code=404)
    number = html.escape(campaign.contact_number)
    code = html.escape(campaign.campaign_uid)
    platform = html.escape(campaign.platform or "our research page")
    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>PackieAI research contact</title>
<style>body{{font-family:system-ui,sans-serif;background:#0b0f17;color:#e5e7eb;margin:0;padding:32px;line-height:1.5}}
main{{max-width:560px;margin:0 auto}}a{{color:#93c5fd}}.box{{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:20px;margin:16px 0}}
small{{color:#9ca3af}}</style></head>
<body><main>
<h1>PackieAI research contact</h1>
<div class="box"><p><b>Controlled scam-research / fraud-reporting line</b></p>
<p>Phone: <b>{number}</b></p>
<p>Reference code: <b>{code}</b></p></div>
<p>This is a controlled fraud-research honeypot run by the PackieAI project. Calls and texts to this line may be recorded and
stored as evidence for scam research. It is not an emergency service and not a general support line.</p>
<p>We never ask for money, passwords, card numbers or other sensitive information. Do not send them.</p>
<p><small>Listing source: {platform}. Published manually by the project owner. No hidden tracking is used on this page.</small></p>
</main></body></html>"""
    return HTMLResponse(body, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow"})
