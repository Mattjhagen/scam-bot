"""Case timeline assembly from messages, evidence, hits and notes."""

from sqlalchemy.orm import Session

from ..core.models import (
    CaseConversation,
    CaseNote,
    Conversation,
    ConversationMessage,
    EvidenceItem,
    TrackedHit,
    TrackedLink,
)


def build_case_timeline(db: Session, case_id: int) -> list[dict]:
    events = []
    conv_ids = [l.conversation_id for l in db.query(CaseConversation).filter_by(case_id=case_id).all()]
    if conv_ids:
        for m in db.query(ConversationMessage).filter(ConversationMessage.conversation_id.in_(conv_ids)).all():
            events.append({
                "at": m.created_at.isoformat() if m.created_at else None,
                "kind": f"message_{m.direction}",
                "title": ("Suspect message" if m.direction == "inbound" else "Honeypot AI reply") + f" (conversation #{m.conversation_id})",
                "text": m.text or "",
                "classification": "verified_observation" if m.direction == "inbound" else "ai_assessment",
                "conversation_id": m.conversation_id,
            })
        link_ids = [l.id for l in db.query(TrackedLink).filter(TrackedLink.conversation_id.in_(conv_ids)).all()]
        if link_ids:
            for h in db.query(TrackedHit).filter(TrackedHit.link_id.in_(link_ids)).all():
                events.append({
                    "at": h.created_at.isoformat() if h.created_at else None,
                    "kind": "tracking_event",
                    "title": f"Tracked link #{h.link_id} opened" + (" (automated)" if h.is_bot else ""),
                    "text": f"IP {h.ip or 'unknown'} - {h.isp or 'ISP unknown'} - {', '.join(filter(None, [h.city, h.region, h.country])) or 'location unknown'}",
                    "classification": "verified_observation",
                })
    for item in db.query(EvidenceItem).filter_by(case_id=case_id).all():
        events.append({
            "at": item.collected_at.isoformat() if item.collected_at else None,
            "kind": "evidence_collected",
            "title": f"Evidence {item.evidence_uid} collected",
            "text": f"{item.evidence_type} from {item.source}; sha256={item.sha256 or 'none'}",
            "classification": item.verification_status,
        })
    for n in db.query(CaseNote).filter_by(case_id=case_id).all():
        events.append({
            "at": n.created_at.isoformat() if n.created_at else None,
            "kind": "note",
            "title": f"Investigation note ({n.author})",
            "text": n.text,
            "classification": "human_note",
        })
    events.sort(key=lambda e: e["at"] or "")
    return events
