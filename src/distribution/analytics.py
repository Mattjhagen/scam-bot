"""Performance analytics for the Honeypot Distribution Center."""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import (
    CallRecord,
    Contact,
    Conversation,
    DistributionAttribution,
    DistributionCampaign,
    EvidenceItem,
    IntelEntity,
    MemoryFact,
    ScamClassification,
)
from ..intelligence.scam_classifier import CATEGORIES, LABELS

SUSPICIOUS_LABELS = {"suspicious", "potential_scam", "probable_scam", "strong_indicators_of_fraud"}
CONFIRMED_LABELS = {"probable_scam", "strong_indicators_of_fraud"}


def _naive(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=None) if dt.tzinfo else dt


def _contact_conversations(db: Session, contact: Contact) -> list[Conversation]:
    rows = db.query(Conversation).all()
    return [c for c in rows if (c.metadata_json or {}).get("contact_id") == contact.id]


def _attribution_facts(db: Session, attr: DistributionAttribution) -> dict:
    contact = db.query(Contact).filter_by(id=attr.contact_id).first() if attr.contact_id else None
    conversation = db.query(Conversation).filter_by(id=attr.conversation_id).first() if attr.conversation_id else None
    conv_ids = set()
    if conversation is not None:
        conv_ids.add(conversation.id)
    convs = _contact_conversations(db, contact) if contact is not None else []
    for c in convs:
        conv_ids.add(c.id)

    classification = None
    categories: list[str] = []
    if contact is not None:
        rows = db.query(ScamClassification).filter_by(contact_id=contact.id, is_current=True).all()
        primary = next((r for r in rows if r.is_primary), None)
        if primary is not None:
            classification = primary
            categories = [r.category for r in rows if r.label not in ("unclassified", "insufficient_evidence")]
    is_suspicious = attr.outcome in ("suspicious", "confirmed_scam") or (
        classification is not None and classification.label in SUSPICIOUS_LABELS
    )
    is_confirmed = attr.outcome == "confirmed_scam" or (
        classification is not None and classification.label in CONFIRMED_LABELS
    )
    if conversation is not None and conversation.is_scam and attr.outcome == "unclassified":
        is_suspicious = True
    if attr.call_sid:
        call = db.query(CallRecord).filter_by(call_sid=attr.call_sid).first()
        if call is not None:
            if call.scam_detected:
                is_suspicious = True
            if call.scam_detected and call.scam_confidence and call.scam_confidence >= 0.8 and attr.outcome == "unclassified":
                is_confirmed = True

    intel_count = db.query(IntelEntity).filter(IntelEntity.conversation_id.in_(list(conv_ids))).count() if conv_ids else 0
    evidence_count = db.query(EvidenceItem).filter(EvidenceItem.conversation_id.in_(list(conv_ids))).count() if conv_ids else 0
    facts_count = db.query(MemoryFact).filter_by(contact_id=contact.id).count() if contact is not None else 0
    return {
        "suspicious": is_suspicious,
        "confirmed": is_confirmed,
        "outcome": attr.outcome,
        "categories": categories,
        "intel": intel_count,
        "evidence": evidence_count,
        "facts": facts_count,
        "classification_label": classification.label if classification is not None else None,
    }


def analytics(db: Session) -> dict:
    campaigns = db.query(DistributionCampaign).order_by(DistributionCampaign.id.asc()).all()
    attributions = db.query(DistributionAttribution).order_by(DistributionAttribution.id.asc()).all()
    campaign_map = {c.id: c for c in campaigns}

    per_campaign = {
        c.id: {
            "campaign_id": c.id, "campaign_uid": c.campaign_uid, "platform": c.platform, "status": c.status,
            "incoming_contacts": 0, "suspicious_contacts": 0, "confirmed_scam_indicators": 0,
            "false_positive_contacts": 0, "intel_entities": 0, "evidence_items": 0, "memory_facts": 0,
            "scam_categories": {}, "_times": [],
        }
        for c in campaigns
    }
    by_source: dict[str, dict] = {}
    category_totals: dict[str, int] = {}
    totals = {
        "incoming_contacts": 0, "suspicious_contacts": 0, "confirmed_scam_indicators": 0,
        "false_positive_contacts": 0, "intel_entities": 0, "evidence_items": 0, "memory_facts": 0,
    }
    times: list[float] = []

    for attr in attributions:
        campaign = campaign_map.get(attr.campaign_id)
        if campaign is None:
            continue
        bucket = per_campaign[campaign.id]
        facts = _attribution_facts(db, attr)
        bucket["incoming_contacts"] += 1
        totals["incoming_contacts"] += 1
        source = by_source.setdefault(campaign.platform, {
            "source": campaign.platform, "incoming_contacts": 0, "suspicious_contacts": 0,
            "confirmed_scam_indicators": 0, "false_positive_contacts": 0,
        })
        source["incoming_contacts"] += 1
        if facts["suspicious"]:
            bucket["suspicious_contacts"] += 1
            totals["suspicious_contacts"] += 1
            source["suspicious_contacts"] += 1
        if facts["confirmed"]:
            bucket["confirmed_scam_indicators"] += 1
            totals["confirmed_scam_indicators"] += 1
            source["confirmed_scam_indicators"] += 1
        if facts["outcome"] == "false_positive":
            bucket["false_positive_contacts"] += 1
            totals["false_positive_contacts"] += 1
            source["false_positive_contacts"] += 1
        bucket["intel_entities"] += facts["intel"]
        bucket["evidence_items"] += facts["evidence"]
        bucket["memory_facts"] += facts["facts"]
        totals["intel_entities"] += facts["intel"]
        totals["evidence_items"] += facts["evidence"]
        totals["memory_facts"] += facts["facts"]
        for cat in facts["categories"]:
            label = CATEGORIES.get(cat, cat)
            bucket["scam_categories"][label] = bucket["scam_categories"].get(label, 0) + 1
            category_totals[label] = category_totals.get(label, 0) + 1
        if campaign.published_at:
            delta = (_naive(attr.created_at) - _naive(campaign.published_at)).total_seconds() / 3600.0
            if delta >= 0:
                bucket["_times"].append(delta)
                times.append(delta)

    campaign_rows = []
    for c in campaigns:
        bucket = per_campaign[c.id]
        t = bucket.pop("_times")
        bucket["avg_time_to_first_contact_hours"] = round(sum(t) / len(t), 2) if t else None
        bucket["intel_generated"] = bucket["intel_entities"] + bucket["evidence_items"]
        campaign_rows.append(bucket)

    return {
        "totals": {
            "total_campaigns": len(campaigns),
            "active_placements": sum(1 for c in campaigns if c.status == "active"),
            "planned_placements": sum(1 for c in campaigns if c.status == "planned"),
            "paused_placements": sum(1 for c in campaigns if c.status == "paused"),
            "removed_placements": sum(1 for c in campaigns if c.status == "removed"),
            "total_attributions": len(attributions),
            "incoming_contacts": totals["incoming_contacts"],
            "suspicious_contacts": totals["suspicious_contacts"],
            "confirmed_scam_indicators": totals["confirmed_scam_indicators"],
            "false_positive_contacts": totals["false_positive_contacts"],
            "avg_time_to_first_contact_hours": round(sum(times) / len(times), 2) if times else None,
            "intelligence_generated": totals["intel_entities"] + totals["evidence_items"],
            "intel_entities": totals["intel_entities"],
            "evidence_items": totals["evidence_items"],
            "memory_facts": totals["memory_facts"],
        },
        "by_source": sorted(by_source.values(), key=lambda s: s["incoming_contacts"], reverse=True),
        "scam_category_distribution": dict(sorted(category_totals.items(), key=lambda kv: kv[1], reverse=True)),
        "campaigns": campaign_rows,
        "disclaimer": "Attribution uses dedicated campaign numbers, reference codes or manual admin links only. IP addresses and landing-page visits are never used as attribution.",
    }
