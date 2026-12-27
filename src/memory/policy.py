"""Memory policy: trusted senders, retention, deletion and testing probes.

All functions are scoped to a single contact. None of them delete evidence vault
records or investigation cases unless explicitly requested by an admin route.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    Contact,
    ContactMemory,
    Conversation,
    ConversationMessage,
    MemoryFact,
    MemoryRetentionPolicy,
    MemorySummarySegment,
    ScamClassification,
    TrustedSender,
)
from . import contact_memory


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _naive_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


# --- Trusted senders ---


def _normalize_identifier(identifier: str) -> str:
    return contact_memory.normalize_handle(identifier)


def list_trusted_senders(db: Session) -> list[dict]:
    rows = db.query(TrustedSender).order_by(TrustedSender.id.asc()).all()
    return [{
        "id": r.id,
        "identifier": r.identifier,
        "normalized_identifier": r.normalized_identifier,
        "platform": r.platform,
        "project_id": r.project_id,
        "label": r.label,
        "enabled": bool(r.enabled),
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    } for r in rows]


def add_trusted_sender(
    db: Session,
    identifier: str,
    platform: str = "*",
    project_id: Optional[str] = None,
    label: Optional[str] = None,
    created_by: str = "dashboard",
) -> dict:
    raw = (identifier or "").strip()
    if not raw:
        raise ValueError("identifier is required")
    normalized = _normalize_identifier(raw)
    platform = (platform or "*").strip().lower()[:30] or "*"
    # Trusted sender rows are scoped to one exact project. Empty means unassigned only.
    project = (project_id or "").strip()
    existing = (
        db.query(TrustedSender)
        .filter_by(normalized_identifier=normalized, platform=platform, project_id=project)
        .first()
    )
    if existing:
        existing.identifier = raw
        existing.label = label or existing.label
        existing.enabled = True
        db.commit()
        db.refresh(existing)
        return next(item for item in list_trusted_senders(db) if item["id"] == existing.id)
    row = TrustedSender(
        identifier=raw,
        normalized_identifier=normalized,
        platform=platform,
        project_id=project,
        label=(label or "")[:200] or None,
        enabled=True,
        created_by=(created_by or "dashboard")[:120],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return next(item for item in list_trusted_senders(db) if item["id"] == row.id)


def remove_trusted_sender(db: Session, sender_id: int) -> bool:
    row = db.query(TrustedSender).filter_by(id=sender_id).first()
    if not row:
        return False
    db.delete(row)
    db.commit()
    return True


def is_trusted_sender(
    db: Session,
    handle: str,
    platform: Optional[str] = None,
    project_id: Optional[str] = None,
) -> bool:
    raw = (handle or "").strip()
    if not raw:
        return False
    normalized = _normalize_identifier(raw)
    project = contact_memory.normalize_project(project_id)
    platform_key = (platform or "").strip().lower()
    rows = db.query(TrustedSender).filter_by(enabled=True).all()
    for row in rows:
        if row.normalized_identifier not in (raw.lower(), normalized):
            continue
        if row.platform not in ("*", "", platform_key):
            continue
        row_project = (row.project_id or "").strip()
        # Fail closed: permissions never cross project boundaries (no wildcard project).
        if row_project != project:
            continue
        return True
    return False


# --- Retention policy ---


def get_retention_policy(db: Session) -> dict:
    row = db.query(MemoryRetentionPolicy).order_by(MemoryRetentionPolicy.id.asc()).first()
    if row is None:
        row = MemoryRetentionPolicy(
            message_retention_days=max(0, int(settings.MEMORY_MESSAGE_RETENTION_DAYS)),
            fact_retention_days=max(0, int(settings.MEMORY_FACT_RETENTION_DAYS)),
            deletion_enabled=True,
            updated_by="config",
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return {
        "id": row.id,
        "message_retention_days": max(0, int(row.message_retention_days or 0)),
        "fact_retention_days": max(0, int(row.fact_retention_days or 0)),
        "deletion_enabled": bool(row.deletion_enabled),
        "updated_by": row.updated_by,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "note": "0 days keeps data forever. Retention removes old messages and facts, never cases or evidence.",
    }


def update_retention_policy(
    db: Session,
    message_retention_days: Optional[int] = None,
    fact_retention_days: Optional[int] = None,
    deletion_enabled: Optional[bool] = None,
    updated_by: str = "dashboard",
) -> dict:
    get_retention_policy(db)
    row = db.query(MemoryRetentionPolicy).order_by(MemoryRetentionPolicy.id.asc()).first()
    if message_retention_days is not None:
        row.message_retention_days = max(0, int(message_retention_days))
    if fact_retention_days is not None:
        row.fact_retention_days = max(0, int(fact_retention_days))
    if deletion_enabled is not None:
        row.deletion_enabled = bool(deletion_enabled)
    row.updated_by = (updated_by or "dashboard")[:120]
    row.updated_at = _utcnow()
    db.commit()
    return get_retention_policy(db)


def run_retention(db: Session, now: Optional[datetime] = None, dry_run: bool = False) -> dict:
    """Delete old messages and facts according to the active retention policy."""
    policy = get_retention_policy(db)
    if not policy["deletion_enabled"]:
        return {"ran": False, "reason": "deletion disabled", "policy": policy, "deleted": {}}
    current = _naive_utc(_utcnow() if now is None else now)
    deleted = {"messages": 0, "facts": 0, "summary_segments": 0}
    message_days = int(policy["message_retention_days"])
    fact_days = int(policy["fact_retention_days"])
    if message_days > 0:
        cutoff = current - timedelta(days=message_days)
        q = db.query(ConversationMessage).filter(ConversationMessage.created_at < cutoff)
        deleted["messages"] = q.count() if dry_run else q.delete(synchronize_session=False)
    if fact_days > 0:
        cutoff = current - timedelta(days=fact_days)
        q = db.query(MemoryFact).filter(MemoryFact.updated_at < cutoff)
        deleted["facts"] = q.count() if dry_run else q.delete(synchronize_session=False)
        sq = db.query(MemorySummarySegment).filter(MemorySummarySegment.updated_at < cutoff)
        deleted["summary_segments"] = sq.count() if dry_run else sq.delete(synchronize_session=False)
    if not dry_run:
        # Refresh summary counters for contacts whose old messages were removed.
        if deleted["messages"]:
            for memory in db.query(ContactMemory).all():
                contact = db.query(Contact).filter_by(id=memory.contact_id).first()
                if contact:
                    contact_memory.rebuild_summary(db, contact, memory)
        db.commit()
    return {
        "ran": not dry_run,
        "dry_run": dry_run,
        "policy": policy,
        "deleted": deleted,
        "cutoff_message_days": message_days,
        "cutoff_fact_days": fact_days,
    }


# --- Deletion controls ---


def delete_contact_data(
    db: Session,
    contact: Contact,
    *,
    delete_messages: bool = False,
    delete_classifications: bool = False,
    delete_contact: bool = False,
) -> dict:
    """Delete remembered data for exactly one contact (and only that contact)."""
    contact_id = contact.id
    conversations = contact_memory.contact_conversations(db, contact)
    conv_ids = [c.id for c in conversations]
    counts = {
        "facts": db.query(MemoryFact).filter_by(contact_id=contact_id).delete(synchronize_session=False),
        "summary_segments": db.query(MemorySummarySegment).filter_by(contact_id=contact_id).delete(synchronize_session=False),
        "memories": db.query(ContactMemory).filter_by(contact_id=contact_id).delete(synchronize_session=False),
        "messages": 0,
        "classifications": 0,
        "conversations": 0,
    }
    if delete_classifications:
        counts["classifications"] = db.query(ScamClassification).filter_by(contact_id=contact_id).delete(synchronize_session=False)
    if delete_messages and conv_ids:
        counts["messages"] = db.query(ConversationMessage).filter(ConversationMessage.conversation_id.in_(conv_ids)).delete(synchronize_session=False)
        for conv in conversations:
            conv.message_count = 0
    if delete_contact:
        counts["conversations"] = len(conv_ids)
        for conv in conversations:
            db.delete(conv)
        db.delete(contact)
    db.commit()
    return {"contact_id": contact_id, "deleted": counts, "kept_case": not delete_contact}


# --- Testing probe ---


def probe_contact_memory(db: Session, contact: Contact, query: str) -> dict:
    """Return a read-only recall snapshot for the authenticated test control."""
    from . import retrieval

    context = retrieval.retrieve_context(db, contact, None, query or "")
    context = dict(context or {})
    serialized = contact_memory.serialize_memory(db, contact)
    own_facts = {f["fact"] for f in serialized["facts"]["all"]}
    conv_ids = [c.id for c in contact_memory.contact_conversations(db, contact)]
    own_texts = set()
    if conv_ids:
        for row in db.query(ConversationMessage.text).filter(ConversationMessage.conversation_id.in_(conv_ids)).all():
            if row[0]:
                own_texts.add(row[0][:400])
    leaks = []
    if context.get("contact_id") != contact.id:
        leaks.append({"kind": "wrong_contact_id", "value": context.get("contact_id")})
    facts_ctx = context.get("established_facts") or {}
    for kind in ("verified_facts", "contact_statements", "unverified_claims", "packieai_statements", "shared_indicators"):
        for fact in facts_ctx.get(kind) or []:
            if fact not in own_facts:
                leaks.append({"kind": f"foreign_fact:{kind}", "value": fact[:120]})
    for item in (context.get("recent_messages") or []) + (context.get("relevant_history") or []) + (context.get("last_exchange") or []):
        text = item.get("text")
        if text and text not in own_texts:
            leaks.append({"kind": "foreign_message", "value": str(text)[:120]})
    return {
        "contact_id": contact.id,
        "contact_uid": contact.contact_uid,
        "platform": contact.platform,
        "project_id": contact_memory.recorded_project(contact.metadata_json),
        "query": query,
        "has_history": context.get("has_history"),
        "returning": context.get("returning"),
        "recent_message_count": len(context.get("recent_messages") or []),
        "relevant_history_count": len(context.get("relevant_history") or []),
        "summary_present": bool(context.get("long_term_summary")),
        "verified_facts": (context.get("established_facts") or {}).get("verified_facts") or [],
        "contact_statements": (context.get("established_facts") or {}).get("contact_statements") or [],
        "unverified_claims": (context.get("established_facts") or {}).get("unverified_claims") or [],
        "packieai_statements": (context.get("established_facts") or {}).get("packieai_statements") or [],
        "shared_indicators": (context.get("established_facts") or {}).get("shared_indicators") or [],
        "isolation_ok": len(leaks) == 0,
        "leaks": leaks,
        "memory": serialized.get("memory"),
    }
