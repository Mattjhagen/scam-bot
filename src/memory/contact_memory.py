"""Persistent per-contact memory: identity, facts, statements, summaries, classification.

Every query is scoped to one contact_id. Memory for contact A is never loaded
for contact B. Original messages are never replaced by summaries.
"""

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import (
    Case,
    CaseConversation,
    Contact,
    ContactMemory,
    Conversation,
    ConversationMessage,
    DistributionAttribution,
    MemoryFact,
    MemorySummarySegment,
    ScamClassification,
)
from ..messaging import intel
from ..intelligence import scam_classifier
from ..config import settings

FIRST_PERSON_RE = re.compile(
    r"\b(i am|i'm|i live|i work|i have|i had|i need|i want|i will|i'll|i can|i can't|i cannot|"
    r"i was|i know|i sent|i paid|i love|i miss|i feel|my |we are|we're|call me|i promise|"
    r"i don't|i do not|i never|i got|i found|i lost|i forgot|i remember|i think|i hope)\b",
    re.IGNORECASE,
)
TRIVIAL_STATEMENTS = {
    "i am fine", "i'm fine", "i am good", "i'm good", "i am ok", "i'm ok", "i am okay", "i'm okay",
    "i am here", "i'm here", "i am doing fine", "i'm doing fine", "i am doing good", "i'm doing good",
    "i am alright", "i'm alright", "i think so", "i don't know", "i do not know",
}
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
# Statements about future payments/actions are claims, not confirmed facts.
CLAIM_PATTERNS = re.compile(
    r"\b(i will pay|i'll pay|i will send|i'll send|i promise|i have sent|i sent the|i have paid|"
    r"i already paid|i transferred|i am sending|i'm sending|i need you to|i want you to)\b",
    re.IGNORECASE,
)
SHARED_FACT_KINDS = {"url", "email", "wallet_btc", "wallet_eth", "wallet_trx", "cashapp", "bank_account", "routing_number", "payment_method", "gift_card_brand"}
STATEMENT_MAX_LEN = 280


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def normalize_handle(handle: str) -> str:
    raw = (handle or "").strip()
    if not raw:
        return ""
    phone = intel.normalize_phone(raw)
    if phone:
        return phone
    return raw.lower()


def _new_contact_uid() -> str:
    return "CT-" + secrets.token_hex(5).upper()


def recorded_project(metadata: Optional[dict]) -> str:
    """Return only the project id recorded on a record. Missing means unassigned."""
    if not isinstance(metadata, dict):
        return ""
    return str(metadata.get("project_id") or "").strip()


def normalize_project(project_id: Optional[str]) -> str:
    """Resolve an event project id. None uses the configured default; "" stays unassigned."""
    if project_id is None:
        return str(settings.PHOTON_PROJECT_ID or "").strip()
    return str(project_id).strip()


PHONE_IDENTITY_RE = re.compile(r"\+[1-9]\d{5,14}")


def _identity_is_phone(normalized: str) -> bool:
    """An E.164 phone identity is the same person across linked messaging channels."""
    return bool(normalized and PHONE_IDENTITY_RE.fullmatch(normalized))


def contact_platforms(contact: Contact) -> list[str]:
    """All linked channels for this contact. Phone identities may span iMessage, WhatsApp, SMS."""
    meta = contact.metadata_json or {}
    platforms = []
    for value in [contact.platform] + list(meta.get("platforms") or []):
        p = str(value or "").strip().lower()
        if p and p not in platforms:
            platforms.append(p)
    return platforms


def _merge_recent_messages(first: Optional[dict], second: Optional[dict]) -> list[dict]:
    items = []
    for short in (first or {}, second or {}):
        for item in (short.get("recent_messages") or []):
            if isinstance(item, dict):
                items.append(item)
    items.sort(key=lambda x: x.get("at") or "")
    return items[-6:]


def _merge_cross_channel_contacts(db: Session, canonical: Contact, duplicates: list[Contact]) -> Contact:
    """Consolidate duplicate contact rows for the same phone identity and project.

    Existing production rows created by the old per-channel identity model are merged
    into the oldest contact without crossing the project boundary.
    """
    project = recorded_project(canonical.metadata_json)
    platforms = contact_platforms(canonical)
    memory = db.query(ContactMemory).filter_by(contact_id=canonical.id).first()
    first_seen = [canonical.first_seen_at] if canonical.first_seen_at else []
    last_seen = [canonical.last_seen_at] if canonical.last_seen_at else []

    for dup in duplicates:
        if dup.id == canonical.id:
            continue
        for p in contact_platforms(dup):
            if p not in platforms:
                platforms.append(p)
        if dup.first_seen_at:
            first_seen.append(dup.first_seen_at)
        if dup.last_seen_at:
            last_seen.append(dup.last_seen_at)
        if not canonical.display_name and dup.display_name:
            canonical.display_name = dup.display_name
        if not canonical.phone_number and dup.phone_number:
            canonical.phone_number = dup.phone_number

        db.query(MemoryFact).filter_by(contact_id=dup.id).update(
            {MemoryFact.contact_id: canonical.id}, synchronize_session=False,
        )
        db.query(MemorySummarySegment).filter_by(contact_id=dup.id).update(
            {MemorySummarySegment.contact_id: canonical.id}, synchronize_session=False,
        )
        db.query(ScamClassification).filter_by(contact_id=dup.id).update(
            {ScamClassification.contact_id: canonical.id}, synchronize_session=False,
        )
        dup_memory = db.query(ContactMemory).filter_by(contact_id=dup.id).first()
        if dup_memory is not None:
            if memory is None:
                dup_memory.contact_id = canonical.id
                memory = dup_memory
            else:
                short = dict(memory.short_term_context or {})
                dup_short = dict(dup_memory.short_term_context or {})
                short["recent_messages"] = _merge_recent_messages(short, dup_short)
                for key, value in dup_short.items():
                    if key != "recent_messages" and not short.get(key) and value:
                        short[key] = value
                memory.short_term_context = short
                topics, seen_topics = [], set()
                for item in list(memory.unresolved_topics or []) + list(dup_memory.unresolved_topics or []):
                    if not isinstance(item, dict):
                        continue
                    key = ((item.get("from") or ""), (item.get("text") or "").lower())
                    if key not in seen_topics:
                        seen_topics.add(key)
                        topics.append(item)
                memory.unresolved_topics = topics[-8:]
                db.delete(dup_memory)

        for conv in db.query(Conversation).order_by(Conversation.id.asc()).all():
            meta = dict(conv.metadata_json or {})
            if meta.get("contact_id") == dup.id and recorded_project(meta) == project:
                meta["contact_id"] = canonical.id
                conv.metadata_json = meta

        if dup.case_id and not canonical.case_id:
            canonical.case_id = dup.case_id
            case = db.query(Case).filter_by(id=dup.case_id).first()
            if case is not None:
                case.metadata_json = {
                    **(case.metadata_json or {}),
                    "contact_id": canonical.id,
                    "contact_handle": canonical.normalized_phone,
                }
        for attr in db.query(DistributionAttribution).filter_by(contact_id=dup.id).all():
            attr.contact_id = canonical.id
        db.flush()
        db.delete(dup)

    canonical.metadata_json = {
        **(canonical.metadata_json or {}),
        "project_id": project,
        "platforms": platforms,
    }
    if first_seen:
        canonical.first_seen_at = min(first_seen, key=lambda dt: _aware(dt))
    if last_seen:
        canonical.last_seen_at = max(last_seen, key=lambda dt: _aware(dt))

    # Deduplicate facts moved from the duplicate rows.
    seen_facts = set()
    for fact in db.query(MemoryFact).filter_by(contact_id=canonical.id).order_by(MemoryFact.id.asc()).all():
        key = (fact.fact_type, " ".join((fact.fact or "").lower().split()))
        if key in seen_facts:
            db.delete(fact)
        else:
            seen_facts.add(key)
    db.flush()
    memory = get_memory(db, canonical)
    rebuild_summary(db, canonical, memory)
    db.flush()
    return canonical


def get_or_create_contact(
    db: Session,
    platform: str,
    handle: str,
    conversation: Optional[Conversation] = None,
    commit: bool = False,
    project_id: Optional[str] = None,
) -> Contact:
    """One persistent identity per (verified phone handle, project) across channels.

    A valid E.164 phone number is the same identity on iMessage, WhatsApp and SMS,
    so memory follows the number across those channels inside one Photon project.
    Non-phone handles (email, Telegram username) stay scoped to their platform.
    Matching requires the recorded project id to equal the incoming project exactly.
    A legacy record with no project is never silently assigned to an unrelated project.
    Duplicate rows for the same identity and project are consolidated into the oldest row.
    """
    normalized = normalize_handle(handle)
    platform = (platform or "imessage").lower()
    project = normalize_project(project_id)
    phone_identity = _identity_is_phone(normalized)
    candidates = (
        db.query(Contact)
        .filter_by(normalized_phone=normalized)
        .order_by(Contact.id.asc())
        .all()
    )
    matches = [
        c for c in candidates
        if recorded_project(c.metadata_json) == project
        and (phone_identity or (c.platform or "").lower() == platform)
    ]
    contact = matches[0] if matches else None
    if contact is not None and len(matches) > 1:
        contact = _merge_cross_channel_contacts(db, contact, matches[1:])
    now = _utcnow()
    if contact is None:
        contact = Contact(
            contact_uid=_new_contact_uid(),
            phone_number=handle if raw_is_phone(handle) else None,
            normalized_phone=normalized,
            platform=platform,
            display_name=(conversation.peer_display_name if conversation else None),
            first_seen_at=now,
            last_seen_at=now,
            metadata_json={"project_id": project, "platforms": [platform]},
        )
        db.add(contact)
        db.flush()
        db.add(ContactMemory(contact_id=contact.id, short_term_context={}, established_facts=[], unresolved_topics=[]))
        db.flush()
    else:
        contact.last_seen_at = now
        platforms = contact_platforms(contact)
        if platform not in platforms:
            platforms.append(platform)
        contact.metadata_json = {
            **(contact.metadata_json or {}),
            "project_id": project,
            "platforms": platforms,
        }
        if conversation and conversation.peer_display_name and not contact.display_name:
            contact.display_name = conversation.peer_display_name
    if conversation is not None:
        conversation.metadata_json = {
            **(conversation.metadata_json or {}),
            "contact_id": contact.id,
            "project_id": project,
        }
        if conversation.channel:
            contact.phone_number = contact.phone_number or (handle if raw_is_phone(handle) else None)
    if conversation is not None and conversation.mode != "trusted" and not contact.case_id:
        ensure_investigation_case(db, contact)
    if commit:
        db.commit()
    return contact


def raw_is_phone(handle: str) -> bool:
    return (handle or "").strip().startswith("+")


def ensure_investigation_case(db: Session, contact: Contact):
    """Every contact gets one persistent investigation case (linked, not duplicated)."""
    from ..cases import case_manager

    if contact.case_id:
        return contact.case_id
    try:
        case = case_manager.create_case(
            db,
            title=f"Investigation: {contact.normalized_phone}",
            description=f"Automatic investigation record for contact {contact.normalized_phone} on {contact.platform}.",
            priority="normal",
            status="reviewing",
            actor="system",
        )
    except Exception:
        return None
    contact.case_id = case.id
    case.metadata_json = {**(case.metadata_json or {}), "contact_id": contact.id, "contact_handle": contact.normalized_phone}
    db.flush()
    link_conversations_to_case(db, contact, case.id)
    return case.id


def link_conversations_to_case(db: Session, contact: Contact, case_id: int) -> None:
    if not case_id:
        return
    for conv in contact_conversations(db, contact):
        existing = db.query(CaseConversation).filter_by(case_id=case_id, conversation_id=conv.id).first()
        if not existing:
            db.add(CaseConversation(case_id=case_id, conversation_id=conv.id))


def contact_conversations(db: Session, contact: Contact) -> list[Conversation]:
    """All conversations that belong to this contact within the same project boundary.

    Legacy conversations without contact_id link only when handle and recorded
    project match. For non-phone handles the platform must match too; a verified
    phone identity may link to its conversations on another channel. Records with
    a different or unknown project fail closed and are never attached elsewhere.
    """
    rows = db.query(Conversation).order_by(Conversation.id.asc()).all()
    contact_project = recorded_project(contact.metadata_json)
    linked = []
    for c in rows:
        meta = c.metadata_json or {}
        owner = meta.get("contact_id")
        if owner:
            if owner == contact.id and recorded_project(meta) == contact_project:
                linked.append(c)
            continue
        if c.channel != contact.platform and not _identity_is_phone(contact.normalized_phone):
            continue
        if normalize_handle(c.peer_handle) != contact.normalized_phone:
            continue
        if recorded_project(meta) != contact_project:
            continue
        linked.append(c)
    return linked


def get_memory(db: Session, contact: Contact) -> ContactMemory:
    memory = db.query(ContactMemory).filter_by(contact_id=contact.id).first()
    if memory is None:
        memory = ContactMemory(contact_id=contact.id, short_term_context={}, established_facts=[], unresolved_topics=[])
        db.add(memory)
        db.flush()
    return memory


ABBREVIATIONS = ("mr", "mrs", "ms", "dr", "prof", "st", "jr", "sr", "vs", "etc", "e.g", "i.e", "u.s", "a.m", "p.m", "inc", "ltd", "co", "no")


def _sentences(text: str) -> list[str]:
    """Split into sentences without breaking on common abbreviations (Mr., Dr., 3.5)."""
    protected = text or ""
    protected = re.sub(r"(\d)\.(\d)", r"\1<DOT>\2", protected)
    for abbr in ABBREVIATIONS:
        protected = re.sub(r"(?<![A-Za-z])(" + re.escape(abbr) + r")\.", r"\1<DOT>", protected, flags=re.IGNORECASE)
    parts = SENTENCE_SPLIT_RE.split(protected)
    return [p.replace("<DOT>", ".").strip(" \t-*•") for p in parts if p and p.strip()]


def extract_bot_statements(text: str, limit: int = 4) -> list[str]:
    """Statements and claims made by the PackieAI persona itself (for consistency)."""
    out: list[str] = []
    for sentence in _sentences(text):
        if len(sentence) < 6 or len(sentence) > STATEMENT_MAX_LEN:
            continue
        cleaned = " ".join(sentence.split())
        if cleaned.endswith("?"):
            continue
        if cleaned.lower().strip(".!?") in TRIVIAL_STATEMENTS:
            continue
        if cleaned not in out:
            out.append(cleaned)
        if len(out) >= limit:
            break
    return out


def extract_statements(text: str, limit: int = 3) -> list[str]:
    out: list[str] = []
    for sentence in _sentences(text):
        if len(sentence) < 8 or len(sentence) > STATEMENT_MAX_LEN:
            continue
        if not FIRST_PERSON_RE.search(sentence):
            continue
        cleaned = " ".join(sentence.split())
        if cleaned.lower().strip(".!?") in TRIVIAL_STATEMENTS:
            continue
        if cleaned not in out:
            out.append(cleaned)
        if len(out) >= limit:
            break
    return out


def _add_fact(
    db: Session, contact: Contact, fact: str, fact_type: str, message_id: Optional[int],
    source_type: str, confidence: float = 0.7,
) -> Optional[MemoryFact]:
    fact = " ".join((fact or "").split())[:STATEMENT_MAX_LEN]
    if not fact:
        return None
    existing = (
        db.query(MemoryFact)
        .filter_by(contact_id=contact.id, fact_type=fact_type)
        .filter(MemoryFact.fact.ilike(fact))
        .first()
    )
    if existing:
        existing.updated_at = _utcnow()
        existing.confidence = max(existing.confidence or 0, confidence)
        return existing
    row = MemoryFact(
        contact_id=contact.id, fact=fact, fact_type=fact_type, source_message_id=message_id,
        source_type=source_type, confidence=confidence, created_at=_utcnow(), updated_at=_utcnow(),
    )
    db.add(row)
    db.flush()
    return row


def _trim_facts(db: Session, contact: Contact) -> None:
    """Preserve all facts by default. Only trim when an operator sets a positive hard cap."""
    hard_cap = int(getattr(settings, "MEMORY_FACT_HARD_CAP", 0) or 0)
    if hard_cap <= 0:
        return
    rows = (
        db.query(MemoryFact).filter_by(contact_id=contact.id)
        .order_by(MemoryFact.updated_at.desc(), MemoryFact.id.desc()).all()
    )
    keep = {id(r) for r in rows[:max(1, hard_cap)]}
    for r in rows:
        if id(r) not in keep:
            db.delete(r)


def contact_message_count(db: Session, contact: Contact) -> int:
    conv_ids = [c.id for c in contact_conversations(db, contact)]
    if not conv_ids:
        return 0
    return db.query(ConversationMessage).filter(ConversationMessage.conversation_id.in_(conv_ids)).count()


def _update_rolling_segments(db: Session, contact: Contact) -> list[MemorySummarySegment]:
    """Compress older messages into compact rolling segments to save prompt tokens."""
    conv_ids = [c.id for c in contact_conversations(db, contact)]
    if not conv_ids:
        return []
    recent_limit = max(2, settings.MEMORY_RECENT_MESSAGES)
    messages = (
        db.query(ConversationMessage)
        .filter(ConversationMessage.conversation_id.in_(conv_ids))
        .order_by(ConversationMessage.id.asc())
        .all()
    )
    earlier = messages[:-recent_limit] if len(messages) > recent_limit else []
    if not earlier:
        return []
    chunk_size = max(5, int(getattr(settings, "MEMORY_SEGMENT_MESSAGES", 20)))
    segments = db.query(MemorySummarySegment).filter_by(contact_id=contact.id).order_by(MemorySummarySegment.id.asc()).all()
    existing_ends = {s.end_message_id for s in segments}
    for start in range(0, len(earlier), chunk_size):
        chunk = earlier[start:start + chunk_size]
        end_id = chunk[-1].id
        if end_id in existing_ends:
            continue
        lines = []
        for m in chunk:
            who = "Contact" if m.direction == "inbound" else "You"
            text = " ".join((m.text or "").split())[:160]
            if text:
                lines.append(f"{who}: {text}")
        if not lines:
            continue
        db.add(MemorySummarySegment(
            contact_id=contact.id,
            start_message_id=chunk[0].id,
            end_message_id=end_id,
            message_count=len(chunk),
            summary=" | ".join(lines)[:2000],
        ))
        existing_ends.add(end_id)
    db.flush()
    # Preserve rolling segments by default. Destructive capping is opt-in only.
    segment_cap = int(getattr(settings, "MEMORY_SEGMENT_HARD_CAP", 0) or 0)
    if segment_cap > 0:
        all_segments = db.query(MemorySummarySegment).filter_by(contact_id=contact.id).order_by(MemorySummarySegment.id.asc()).all()
        for old in all_segments[:-max(1, segment_cap)]:
            db.delete(old)
        db.flush()
    return db.query(MemorySummarySegment).filter_by(contact_id=contact.id).order_by(MemorySummarySegment.id.asc()).all()


def rebuild_summary(db: Session, contact: Contact, memory: ContactMemory) -> None:
    """Deterministic, incremental summary. Source messages stay untouched."""
    segments = _update_rolling_segments(db, contact)
    facts = (
        db.query(MemoryFact).filter_by(contact_id=contact.id)
        .order_by(MemoryFact.updated_at.desc(), MemoryFact.id.desc()).limit(max(20, settings.MEMORY_MAX_FACTS)).all()
    )
    def _latest(fact_type: str, n: int) -> list[str]:
        seen, out = set(), []
        for f in facts:
            if f.fact_type == fact_type and f.fact.lower() not in seen:
                seen.add(f.fact.lower())
                out.append(f.fact)
            if len(out) >= n:
                break
        return list(reversed(out))

    contact_said = _latest("contact_statement", settings.MEMORY_SUMMARY_ITEMS)
    verified = _latest("verified_fact", 6)
    bot_said = _latest("packieai_statement", 5)
    unverified = _latest("unverified_claim", 6)
    indicators = _latest("shared_indicator", 6)
    classification = scam_classifier.current_classification(db, contact.id)
    cls_text = classification.get("primary_label") or "Unclassified"
    if classification.get("secondary_labels"):
        cls_text += " (+ " + ", ".join(classification["secondary_labels"]) + ")"
    lines = [
        f"Contact {contact.normalized_phone} on {contact.platform}. Messages: {contact_message_count(db, contact)}.",
        f"Assessment: {cls_text} ({classification.get('label', 'Unclassified')}).",
    ]
    if verified:
        lines.append("Verified facts (operator-confirmed): " + " | ".join(verified))
    if contact_said:
        lines.append("Contact has said (user-stated, not verified): " + " | ".join(contact_said))
    if bot_said:
        lines.append("You (PackieAI victim persona) have said: " + " | ".join(bot_said))
    if unverified:
        lines.append("Unverified claims / assumptions (not confirmed): " + " | ".join(unverified))
    if indicators:
        lines.append("Shared indicators: " + " | ".join(indicators))
    if segments:
        lines.append("Earlier conversation segments (compressed):")
        for seg in segments[-4:]:
            lines.append(f"- messages {seg.start_message_id}-{seg.end_message_id}: {(seg.summary or '')[:400]}")
    unresolved = memory.unresolved_topics or []
    if unresolved:
        lines.append("Unresolved topics: " + " | ".join(u.get("text", "") for u in unresolved if isinstance(u, dict)))
    memory.long_term_summary = "\n".join(lines)
    memory.established_facts = [
        {"fact": f.fact, "fact_type": f.fact_type, "confidence": f.confidence,
         "source_message_id": f.source_message_id,
         "created_at": f.created_at.isoformat() if f.created_at else None}
        for f in reversed(facts)
    ]
    memory.summary_message_count = contact_message_count(db, contact)
    memory.last_updated = _utcnow()


def ingest_inbound(
    db: Session, contact: Contact, conversation: Conversation, message: ConversationMessage, text: str,
) -> None:
    """Store what the contact said, update memory and classification. Contact-scoped."""
    # Verification messages are never written to contact memory, including redacted text.
    if (message.meta or {}).get("suppress_memory") or (message.meta or {}).get("verification_uid"):
        return
    now = _aware(message.created_at) or _utcnow()
    contact.last_seen_at = now
    if contact.first_seen_at is None:
        contact.first_seen_at = now
    memory = get_memory(db, contact)

    # Facts: contact statements, claims and shared indicators
    for sentence in extract_statements(text or "", limit=3):
        # Separate user-stated facts from unverified claims/assumptions (payment promises,
        # "I sent" assertions, requests). Both are contact-derived and still unverified.
        if CLAIM_PATTERNS.search(sentence):
            fact_type, confidence = "unverified_claim", 0.45
        else:
            fact_type, confidence = "contact_statement", 0.6
        _add_fact(db, contact, sentence, fact_type, message.id, "inbound_message", confidence)
    for item in intel.extract_intel(text or ""):
        if item["kind"] in SHARED_FACT_KINDS:
            _add_fact(db, contact, f"{item['kind']}: {item['value']}", "shared_indicator", message.id, "inbound_message", 0.85)

    # Short-term memory
    short = dict(memory.short_term_context or {})
    recent = list(short.get("recent_messages") or [])
    recent.append({"direction": "inbound", "text": (text or "")[:300], "at": now.isoformat(), "message_id": message.id})
    short["recent_messages"] = recent[-6:]
    short["current_topic"] = _topic_from(message, text, contact.id)
    short["last_contact_message"] = (text or "")[:300]
    # The contact replied, so earlier bot questions are no longer unresolved.
    memory.unresolved_topics = []
    if "?" in (text or ""):
        memory.unresolved_topics = [{"from": "contact", "text": (text or "")[:200], "at": now.isoformat(), "message_id": message.id}]
    memory.short_term_context = short

    # Classification evolves with new messages (contact-scoped)
    _trim_facts(db, contact)
    scam_classifier.classify_contact(db, contact, commit=False)
    rebuild_summary(db, contact, memory)
    db.flush()


def _topic_from(message: ConversationMessage, text: str, contact_id: int) -> str:
    cleaned = " ".join((text or "").split())
    return cleaned[:120]


def ingest_outbound(
    db: Session, contact: Contact, conversation: Conversation, message: ConversationMessage, text: str,
) -> None:
    """Remember what PackieAI itself said, plus its open questions."""
    memory = get_memory(db, contact)
    now = _aware(message.created_at) or _utcnow()
    for sentence in extract_bot_statements(text or "", limit=4):
        _add_fact(db, contact, sentence, "packieai_statement", message.id, "outbound_message", 1.0)
    short = dict(memory.short_term_context or {})
    recent = list(short.get("recent_messages") or [])
    recent.append({"direction": "outbound", "text": (text or "")[:300], "at": now.isoformat(), "message_id": message.id})
    short["recent_messages"] = recent[-6:]
    short["last_packieai_message"] = (text or "")[:300]
    memory.short_term_context = short
    # Track the bot's own questions so returning conversations can pick them up.
    questions = [q for q in (memory.unresolved_topics or []) if isinstance(q, dict) and q.get("from") == "packieai"]
    for sentence in _sentences(text or ""):
        if sentence.strip().endswith("?") and 6 <= len(sentence) <= 200:
            questions.append({"from": "packieai", "text": sentence.strip(), "at": now.isoformat(), "message_id": message.id})
    memory.unresolved_topics = ([q for q in (memory.unresolved_topics or []) if not (isinstance(q, dict) and q.get("from") == "contact")] + questions)[-5:]
    _trim_facts(db, contact)
    rebuild_summary(db, contact, memory)
    db.flush()


def _fact_audit(db: Session, contact: Contact, entry: dict) -> None:
    meta = dict(contact.metadata_json or {})
    history = list(meta.get("fact_reviews") or [])
    history.append(entry)
    meta["fact_reviews"] = history[-50:]
    contact.metadata_json = meta


def confirm_fact(
    db: Session, contact: Contact, fact_id: int, reviewer: Optional[str] = None,
    note: Optional[str] = None, commit: bool = True,
) -> Optional[dict]:
    """Mark one contact-scoped fact as operator-confirmed. Never changes other contacts."""
    from ..core.models import MemoryFact as FactModel

    fact = db.query(FactModel).filter_by(id=fact_id, contact_id=contact.id).first()
    if fact is None:
        return None
    fact.fact_type = "verified_fact"
    fact.confidence = 1.0
    fact.updated_at = _utcnow()
    _fact_audit(db, contact, {
        "action": "verify", "fact_id": fact.id, "reviewer": (reviewer or "operator")[:120],
        "note": (note or "")[:500] or None, "at": _utcnow().isoformat(),
    })
    memory = get_memory(db, contact)
    rebuild_summary(db, contact, memory)
    db.flush()
    if commit:
        db.commit()
    return {
        "id": fact.id, "fact": fact.fact, "fact_type": fact.fact_type,
        "confidence": fact.confidence, "source_message_id": fact.source_message_id,
    }


def correct_fact(
    db: Session, contact: Contact, fact_id: int, corrected_text: str,
    reviewer: Optional[str] = None, note: Optional[str] = None, commit: bool = True,
) -> Optional[dict]:
    """Operator correction: keep the old fact as superseded history and add a verified fact."""
    from ..core.models import MemoryFact as FactModel

    fact = db.query(FactModel).filter_by(id=fact_id, contact_id=contact.id).first()
    if fact is None:
        return None
    cleaned = " ".join((corrected_text or "").split())[:STATEMENT_MAX_LEN]
    if not cleaned:
        raise ValueError("corrected text is required")
    fact.fact_type = "superseded_fact"
    fact.confidence = min(float(fact.confidence or 0.0), 0.2)
    fact.updated_at = _utcnow()
    corrected = _add_fact(
        db, contact, cleaned, "verified_fact", fact.source_message_id,
        "operator_correction", confidence=1.0,
    )
    if corrected is not None:
        corrected.updated_at = _utcnow()
    _fact_audit(db, contact, {
        "action": "correct", "fact_id": fact.id, "corrected_fact_id": corrected.id if corrected else None,
        "reviewer": (reviewer or "operator")[:120], "note": (note or "")[:500] or None,
        "at": _utcnow().isoformat(),
    })
    memory = get_memory(db, contact)
    rebuild_summary(db, contact, memory)
    db.flush()
    if commit:
        db.commit()
    return {
        "superseded": {"id": fact.id, "fact": fact.fact, "fact_type": fact.fact_type, "confidence": fact.confidence},
        "corrected": ({
            "id": corrected.id, "fact": corrected.fact, "fact_type": corrected.fact_type,
            "confidence": corrected.confidence, "source_message_id": corrected.source_message_id,
        } if corrected is not None else None),
    }


def serialize_memory(db: Session, contact: Contact) -> dict:
    memory = get_memory(db, contact)
    facts = (
        db.query(MemoryFact).filter_by(contact_id=contact.id)
        .order_by(MemoryFact.updated_at.desc(), MemoryFact.id.desc()).limit(200).all()
    )
    return {
        "contact_id": contact.id,
        "contact_uid": contact.contact_uid,
        "phone_number": contact.phone_number,
        "normalized_phone": contact.normalized_phone,
        "platform": contact.platform,
        "platforms": contact_platforms(contact),
        "display_name": contact.display_name,
        "first_seen_at": contact.first_seen_at.isoformat() if contact.first_seen_at else None,
        "last_seen_at": contact.last_seen_at.isoformat() if contact.last_seen_at else None,
        "case_id": contact.case_id,
        "memory": {
            "long_term_summary": memory.long_term_summary,
            "short_term_context": memory.short_term_context or {},
            "unresolved_topics": memory.unresolved_topics or [],
            "summary_message_count": memory.summary_message_count or 0,
            "last_updated": memory.last_updated.isoformat() if memory.last_updated else None,
        },
        "project_id": recorded_project(contact.metadata_json),
        "facts": {
            "contact_statements": [f.fact for f in facts if f.fact_type == "contact_statement"],
            "packieai_statements": [f.fact for f in facts if f.fact_type == "packieai_statement"],
            "shared_indicators": [f.fact for f in facts if f.fact_type == "shared_indicator"],
            "verified_facts": [f.fact for f in facts if f.fact_type == "verified_fact"],
            "unverified_claims": [f.fact for f in facts if f.fact_type == "unverified_claim"],
            "superseded_facts": [f.fact for f in facts if f.fact_type == "superseded_fact"],
            "all": [{"id": f.id, "fact": f.fact, "fact_type": f.fact_type, "confidence": f.confidence,
                     "source_message_id": f.source_message_id, "source_type": f.source_type,
                     "updated_at": f.updated_at.isoformat() if f.updated_at else None} for f in facts],
        },
        "summary_segments": [
            {"id": s.id, "start_message_id": s.start_message_id, "end_message_id": s.end_message_id,
             "message_count": s.message_count, "summary": s.summary,
             "created_at": s.created_at.isoformat() if s.created_at else None}
            for s in db.query(MemorySummarySegment).filter_by(contact_id=contact.id)
            .order_by(MemorySummarySegment.id.asc()).all()
        ],
    }


def backfill_missing_contacts(db: Session, max_conversations: int = 100) -> int:
    """Create contact records + memory for older conversations that have no contact_id yet."""
    created = 0
    conversations = db.query(Conversation).order_by(Conversation.id.asc()).all()
    for conv in conversations:
        meta = conv.metadata_json or {}
        if meta.get("contact_id"):
            continue
        if conv.mode == "trusted" or (conv.peer_handle or "").strip().lower() in ("", "unknown"):
            continue
        conv_project = recorded_project(conv.metadata_json)
        existing = db.query(Contact).filter_by(normalized_phone=normalize_handle(conv.peer_handle), platform=(conv.channel or "imessage").lower()).first()
        contact = get_or_create_contact(db, conv.channel or "imessage", conv.peer_handle, conv, project_id=conv_project)
        if contact.first_seen_at is None or (conv.first_message_at and _aware(conv.first_message_at) < _aware(contact.first_seen_at)):
            contact.first_seen_at = _aware(conv.first_message_at) or contact.first_seen_at
        if existing is None:
            created += 1
        # Build memory from this conversation's messages once (facts dedupe, original messages untouched)
        for msg in db.query(ConversationMessage).filter_by(conversation_id=conv.id).order_by(ConversationMessage.id.asc()).all():
            if not msg.text:
                continue
            if (msg.meta or {}).get("suppress_memory") or (msg.meta or {}).get("verification_uid"):
                continue
            if msg.direction == "inbound":
                ingest_inbound(db, contact, conv, msg, msg.text)
            elif msg.direction == "outbound":
                ingest_outbound(db, contact, conv, msg, msg.text)
        db.commit()
        if created >= max_conversations:
            break
    return created
