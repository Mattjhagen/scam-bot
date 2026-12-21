"""Reliable campaign attribution for inbound contacts, conversations and calls.

Attribution only uses reliable signals:
- the inbound contact arrived on a campaign's dedicated contact number, or
- the message contains the campaign's reference code (DC-XXXX), or
- an administrator links the contact/call manually.
IP addresses, user agents and landing-page visits are NEVER used to attribute a contact.
"""

import logging
import re
from typing import Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..core.models import (
    Case,
    CaseConversation,
    CaseNote,
    Contact,
    Conversation,
    DistributionAttribution,
    DistributionCampaign,
)
from .manager import OUTCOMES, same_number, serialize_attribution

logger = logging.getLogger("scambot.distribution.attribution")

REFERENCE_RE = re.compile(r"\b(DC-[A-Z0-9]{4,20})\b", re.IGNORECASE)


def _find_campaign_by_number(db: Session, number: Optional[str]) -> Optional[DistributionCampaign]:
    if not number:
        return None
    for campaign in db.query(DistributionCampaign).filter(DistributionCampaign.status != "removed").order_by(DistributionCampaign.id.desc()).all():
        if same_number(campaign.contact_number, number):
            return campaign
    return None


def _link_metadata(contact: Optional[Contact], conversation: Optional[Conversation], campaign: DistributionCampaign) -> None:
    info = {
        "distribution_campaign_id": campaign.id,
        "distribution_campaign_uid": campaign.campaign_uid,
        "distribution_platform": campaign.platform,
    }
    if contact is not None:
        contact.metadata_json = {**(contact.metadata_json or {}), **info}
    if conversation is not None:
        conversation.metadata_json = {**(conversation.metadata_json or {}), **info}


def _case_note_once(db: Session, contact: Optional[Contact], campaign: DistributionCampaign, method: str) -> None:
    if contact is None or not contact.case_id:
        return
    marker = f"Distribution campaign: {campaign.campaign_uid}"
    existing = db.query(CaseNote).filter_by(case_id=contact.case_id).filter(CaseNote.text.like(f"%{marker}%")).first()
    if existing:
        return
    db.add(CaseNote(
        case_id=contact.case_id,
        author="system",
        text=f"{marker} ({campaign.platform}) attributed via {method}. Source is campaign attribution, not an IP address.",
    ))
    case = db.query(Case).filter_by(id=contact.case_id).first()
    if case is not None and contact.case_id:
        # Case links conversation so evidence/timeline stays connected.
        pass
    if case is not None:
        case.updated_at = case.updated_at  # no-op; updated_at auto-updates on flush if changed


def _create_attribution(
    db: Session, campaign: DistributionCampaign, *, contact: Optional[Contact], conversation: Optional[Conversation],
    call_sid: Optional[str], method: str, confidence: str = "reliable", notes: Optional[str] = None,
) -> DistributionAttribution:
    row = DistributionAttribution(
        campaign_id=campaign.id,
        contact_id=contact.id if contact is not None else None,
        conversation_id=conversation.id if conversation is not None else None,
        call_sid=call_sid,
        method=method,
        confidence=confidence,
        outcome="unclassified",
        notes=(notes or "")[:1000] or None,
    )
    db.add(row)
    db.flush()
    _link_metadata(contact, conversation, campaign)
    _case_note_once(db, contact, campaign, method)
    return row


def attribute_inbound(
    db: Session,
    conversation: Conversation,
    contact: Optional[Contact],
    received_handle: Optional[str] = None,
    inbound_text: Optional[str] = None,
) -> Optional[DistributionAttribution]:
    """Called by the honeypot agent when an inbound message is processed. No commit; caller commits."""
    try:
        if contact is not None:
            existing = db.query(DistributionAttribution).filter_by(contact_id=contact.id).first()
            if existing:
                return existing
        campaign = _find_campaign_by_number(db, received_handle)
        method = "dedicated_number"
        if campaign is None and inbound_text:
            match = REFERENCE_RE.search(inbound_text)
            if match:
                uid = match.group(1).upper()
                candidate = db.query(DistributionCampaign).filter_by(campaign_uid=uid).first()
                if candidate is not None and candidate.status != "removed":
                    campaign = candidate
                    method = "reference_code"
        if campaign is None:
            return None
        return _create_attribution(
            db, campaign, contact=contact, conversation=conversation, call_sid=None,
            method=method, confidence="reliable",
            notes="Matched on inbound dedicated number." if method == "dedicated_number" else "Matched on customer-provided reference code in the inbound message.",
        )
    except Exception as exc:
        logger.warning("[DISTRIBUTION] Attribution failed: %s", type(exc).__name__)
        return None


def attribute_call(db: Session, call_sid: str, to_number: Optional[str]) -> Optional[DistributionAttribution]:
    """Attribute an inbound phone call by the dialed campaign number. No commit; caller commits."""
    try:
        if not call_sid or not to_number:
            return None
        if db.query(DistributionAttribution).filter_by(call_sid=call_sid).first():
            return None
        campaign = _find_campaign_by_number(db, to_number)
        if campaign is None:
            return None
        return _create_attribution(
            db, campaign, contact=None, conversation=None, call_sid=call_sid,
            method="dedicated_number", confidence="reliable",
            notes="Inbound call matched campaign dedicated number.",
        )
    except Exception as exc:
        logger.warning("[DISTRIBUTION] Call attribution failed: %s", type(exc).__name__)
        return None


def manual_attribute(db: Session, payload: dict) -> DistributionAttribution:
    """Admin links an existing contact, conversation or call to a campaign manually."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    try:
        campaign_id = int(payload.get("campaign_id"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=422, detail="campaign_id is required")
    campaign = db.query(DistributionCampaign).filter_by(id=campaign_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    contact = None
    conversation = None
    call_sid = str(payload.get("call_sid") or "").strip()[:120] or None

    conversation_id = payload.get("conversation_id")
    if conversation_id is not None:
        try:
            conversation = db.query(Conversation).filter_by(id=int(conversation_id)).first()
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="conversation_id must be an integer")
        if not conversation:
            raise HTTPException(status_code=404, detail="Conversation not found")
        meta_contact = (conversation.metadata_json or {}).get("contact_id")
        if meta_contact:
            contact = db.query(Contact).filter_by(id=int(meta_contact)).first()
        if contact is None:
            from ..memory import contact_memory
            contact = contact_memory.get_or_create_contact(db, conversation.channel or "imessage", conversation.peer_handle, conversation)

    contact_id = payload.get("contact_id")
    if contact_id is not None:
        try:
            contact = db.query(Contact).filter_by(id=int(contact_id)).first()
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="contact_id must be an integer")
        if not contact:
            raise HTTPException(status_code=404, detail="Contact not found")
    if contact is None and conversation is None and call_sid is None:
        raise HTTPException(status_code=422, detail="Provide contact_id, conversation_id or call_sid to link")

    if contact is not None:
        existing = db.query(DistributionAttribution).filter_by(contact_id=contact.id).first()
        if existing:
            raise HTTPException(status_code=409, detail=f"Contact is already attributed to campaign {existing.campaign_id}")
    if conversation is not None and conversation.id is not None:
        existing = db.query(DistributionAttribution).filter_by(conversation_id=conversation.id).first()
        if existing:
            raise HTTPException(status_code=409, detail=f"Conversation is already attributed to campaign {existing.campaign_id}")
    if call_sid:
        existing = db.query(DistributionAttribution).filter_by(call_sid=call_sid).first()
        if existing:
            raise HTTPException(status_code=409, detail=f"Call is already attributed to campaign {existing.campaign_id}")

    row = _create_attribution(
        db, campaign, contact=contact, conversation=conversation, call_sid=call_sid,
        method="manual", confidence="manual",
        notes=str(payload.get("notes") or "Linked manually by administrator.")[:1000],
    )
    if conversation is not None and contact is not None:
        from ..memory import contact_memory
        try:
            contact_memory.link_conversations_to_case(db, contact, contact.case_id)
        except Exception:
            pass
    db.commit()
    db.refresh(row)
    return row


def update_outcome(db: Session, row: DistributionAttribution, payload: dict) -> DistributionAttribution:
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="JSON object required")
    if "outcome" in payload:
        outcome = str(payload["outcome"] or "").lower()
        if outcome not in OUTCOMES:
            raise HTTPException(status_code=422, detail=f"outcome must be one of: {', '.join(OUTCOMES)}")
        row.outcome = outcome
    if "notes" in payload:
        row.notes = str(payload["notes"] or "")[:1000] or None
    row.updated_at = row.updated_at
    db.commit()
    db.refresh(row)
    return row
