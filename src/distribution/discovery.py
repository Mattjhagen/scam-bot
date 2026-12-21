"""Opportunity discovery: verified catalog refresh plus optional AI suggestions.

AI output is never trusted as fact. Every AI-suggested lead is stored as
'needs_review' with phone_numbers_permitted=False, so the scoring safety cap marks
it Not recommended until an administrator checks the real site and its policy.
Catalog entries are real pages checked on 2026-12-21 with source URLs.
"""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import DistributionOpportunity
from . import catalog, manager, scoring

logger = logging.getLogger("scambot.distribution.discovery")


def _extract_json(text: str):
    text = (text or "").strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text).strip()
    start = min([i for i in (text.find("["), text.find("{")) if i >= 0], default=-1)
    if start < 0:
        raise ValueError("no JSON found")
    return json.loads(text[start:])


def _ai_candidates(query: str, category: Optional[str], geography: Optional[str]) -> tuple[list[dict], Optional[str]]:
    """Return (candidate list, note). Never raises for missing AI."""
    if not settings.DISTRIBUTION_AI_ENABLED:
        return [], "AI discovery is disabled (DISTRIBUTION_AI_ENABLED=false)."
    try:
        from ..core.ai_config import resolve_ai_config
        from ..nlp.generate_reply import _runtime_client

        if resolve_ai_config() is None and not settings.OPENAI_API_KEY:
            return [], "No AI provider is configured. Set one in Settings or OPENAI_API_KEY to enable AI suggestions. The verified catalog is still refreshed."
        system = (
            "You help an anti-fraud research project find legitimate places to publish a controlled scam-research (honeypot) phone number. "
            "Return ONLY a JSON array (max 5 items). Each item must have: name, url, category, geography, description, source_url, why. "
            "Only suggest real, existing websites. Never invent a website, submission method or policy. Prefer owned research pages, research labs, "
            "anti-fraud nonprofits and opt-in research directories. Do NOT suggest dating profiles, fake jobs, fake hardship ads, emergency aid communities, "
            "impersonation, or platforms where automated solicitation/honeypot activity is prohibited. If you are unsure whether a site allows "
            "publishing a research number, say so in why. Every item must include a real source_url."
        )
        user = (
            f"Research query: {query or 'places to publish a legitimate scam-research honeypot contact number'}. "
            f"Category filter: {category or 'any'}. Geography filter: {geography or 'any'}."
        )
        client, model = _runtime_client(sync=True)
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            temperature=0.3,
            max_tokens=900,
            stream=False,
        )
        data = _extract_json((response.choices[0].message.content or ""))
        if isinstance(data, dict):
            data = data.get("opportunities") or data.get("items") or []
        if not isinstance(data, list):
            return [], "AI response was not a list. No leads were added."
        return [item for item in data if isinstance(item, dict)], None
    except Exception as exc:
        logger.info("Distribution AI discovery unavailable: %s", type(exc).__name__)
        return [], "AI discovery could not run (provider error or invalid JSON). No AI leads were added."


def ai_discover(db: Session, query: str = "", category: Optional[str] = None, geography: Optional[str] = None) -> dict:
    """Create unverified AI-suggested candidates. Requires URL + source_url; URL is checked safely."""
    candidates, note = _ai_candidates(query, category, geography)
    if not candidates:
        return {"created": 0, "skipped": 0, "items": [], "note": note}
    from ..intelligence import domain_intel

    created = []
    skipped = 0
    for item in candidates[:5]:
        name = str(item.get("name") or "").strip()[:200]
        url = str(item.get("url") or "").strip()
        source_url = str(item.get("source_url") or "").strip()
        if not name or not manager._valid_http_url(url) or not manager._valid_http_url(source_url):
            skipped += 1
            continue
        if db.query(DistributionOpportunity).filter_by(url=url).first():
            skipped += 1
            continue
        try:
            inspection = domain_intel.safe_inspect_url(db, url, fetch=bool(settings.INTEL_SAFE_FETCH))
            reachable = bool(inspection.get("fetched") or inspection.get("http_status"))
            reach_note = (inspection.get("note") or f"HTTP {inspection.get('http_status')}")[:200]
        except Exception:
            reachable = False
            reach_note = "URL not checked"
        row = DistributionOpportunity(
            name=name,
            url=url,
            category=str(item.get("category") or "AI suggestion")[:60],
            description=str(item.get("description") or "")[:2000] or "AI-suggested candidate. Verify the site and policy manually.",
            geography=str(item.get("geography") or "Unknown")[:120],
            audience_type="Unknown - verify manually",
            publication_requirements="Not verified. Check the site's own rules before doing anything.",
            phone_numbers_permitted=False,
            outreach_permitted=False,
            submission_method="Not verified. Find the official contact page yourself.",
            registration_required=False,
            audience_relevance=str(item.get("why") or "AI-suggested; not verified.")[:1000],
            intelligence_value="Unknown - not verified",
            tos_considerations="AI suggestion only. Policy is NOT verified. Do not publish the honeypot number here until an administrator checks the site's terms and records the source.",
            privacy_considerations="Review privacy and data handling before sharing any research data.",
            source_urls=[source_url],
            source_note="AI-suggested candidate. Only the main URL was checked for reachability; the source and policy still need manual review.",
            source="ai_suggestion",
            verification_status="needs_review",
            verified_at=None,
            checked_at=datetime.now(timezone.utc),
            reachable=reachable,
            reachability_note=reach_note,
            score_factors={},
            status="discovered",
        )
        db.add(row)
        db.flush()
        manager.rescore(row)
        created.append(row)
    db.commit()
    for row in created:
        db.refresh(row)
    return {
        "created": len(created),
        "skipped": skipped,
        "items": [manager.serialize_opportunity(r) for r in created],
        "note": "AI-suggested leads are unverified and marked Not recommended until an administrator verifies the source and policy.",
    }


def discover(
    db: Session,
    *,
    query: str = "",
    category: Optional[str] = None,
    geography: Optional[str] = None,
    use_ai: bool = False,
    refresh_catalog: bool = True,
) -> dict:
    result = {"catalog": None, "ai": None, "note": ""}
    if refresh_catalog:
        result["catalog"] = catalog.refresh_catalog(db)
    if use_ai:
        result["ai"] = ai_discover(db, query=query, category=category, geography=geography)
    else:
        result["note"] = "Verified catalog refreshed. Tick AI suggestions to ask the configured AI provider for more candidates (they are saved as unverified)."
    total = db.query(DistributionOpportunity).count()
    result["total_opportunities"] = total
    return result
