"""Memory retrieval and prompt context for the conversational (victim) identity.

Only conversational context goes to the language model. Investigation notes,
risk scores and internal classifications stay in the investigative layer.
"""

import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import Contact, ContactMemory, Conversation, ConversationMessage, MemoryFact
from .contact_memory import _aware, contact_conversations, get_memory

STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "you", "your", "are", "was", "have", "has", "had",
    "what", "when", "where", "who", "how", "why", "can", "could", "would", "should", "about", "from",
    "they", "them", "their", "there", "here", "just", "like", "know", "think", "want", "need", "please",
    "hello", "dear", "sir", "madam", "today", "tomorrow", "yeah", "okay", "really", "very", "much",
    "will", "been", "were", "this", "that's", "it's", "i'm", "don't", "didn't", "isn't", "wasn't",
}
TOKEN_RE = re.compile(r"[a-z0-9']{4,}")


def _tokens(text: str) -> set[str]:
    return {t for t in TOKEN_RE.findall((text or "").lower()) if t not in STOPWORDS}


def retrieve_context(
    db: Session,
    contact: Contact,
    conversation: Optional[Conversation],
    current_text: str,
    exclude_message_id: Optional[int] = None,
    now: Optional[datetime] = None,
    before_message_id: Optional[int] = None,
) -> dict:
    """Retrieve contact-scoped short-term, long-term and relevant historical context."""
    convs = contact_conversations(db, contact)
    conv_ids = [c.id for c in convs]
    memory = get_memory(db, contact)
    messages: list[ConversationMessage] = []
    if conv_ids:
        messages = (
            db.query(ConversationMessage)
            .filter(ConversationMessage.conversation_id.in_(conv_ids))
            .order_by(ConversationMessage.id.asc())
            .all()
        )
    if exclude_message_id is not None:
        messages = [m for m in messages if m.id != exclude_message_id]
    if before_message_id is not None:
        messages = [m for m in messages if m.id < before_message_id]
    current_dt = _aware(now) or datetime.now(timezone.utc)

    recent_limit = max(2, settings.MEMORY_RECENT_MESSAGES)
    recent_msgs = messages[-recent_limit:]
    recent_ids = {m.id for m in recent_msgs}

    last_message = messages[-1] if messages else None
    gap_days = 0.0
    if last_message is not None:
        last_dt = _aware(last_message.created_at) or current_dt
        gap_days = max(0.0, (current_dt - last_dt).total_seconds() / 86400.0)
    returning = gap_days >= 2.0

    # Last meaningful exchange before the recent window (key for returning contacts)
    earlier = [m for m in messages if m.id not in recent_ids]
    last_exchange = []
    for m in earlier[-2:]:
        last_exchange.append({"direction": m.direction, "text": (m.text or "")[:400], "created_at": m.created_at.isoformat() if m.created_at else None})

    # Keyword retrieval over older contact-scoped messages
    query_tokens = _tokens(current_text)
    relevant: list[dict] = []
    if query_tokens and earlier:
        scanned = earlier[-max(20, settings.MEMORY_HISTORY_SCAN):]
        scored = []
        for m in scanned:
            if not m.text:
                continue
            overlap = query_tokens & _tokens(m.text)
            if overlap:
                scored.append((len(overlap), m))
        scored.sort(key=lambda x: (x[0], x[1].id), reverse=True)
        for score, m in scored[:4]:
            relevant.append({
                "direction": m.direction, "text": m.text[:400],
                "created_at": m.created_at.isoformat() if m.created_at else None,
                "matched_keywords": sorted(query_tokens & _tokens(m.text)),
            })
        relevant.sort(key=lambda r: r["created_at"] or "")

    facts = (
        db.query(MemoryFact).filter_by(contact_id=contact.id)
        .order_by(MemoryFact.updated_at.desc(), MemoryFact.id.desc()).all()
    )

    def _unique(fact_type: str, limit: int) -> list[str]:
        seen, out = set(), []
        for f in facts:
            if f.fact_type == fact_type and f.fact.lower() not in seen:
                seen.add(f.fact.lower())
                out.append(f.fact)
            if len(out) >= limit:
                break
        return out

    contact_facts = list(reversed(_unique("contact_statement", 12)))
    bot_facts = list(reversed(_unique("packieai_statement", 10)))
    indicators = list(reversed(_unique("shared_indicator", 8)))

    # Unresolved topics from before this message
    unresolved = [u for u in (memory.unresolved_topics or []) if isinstance(u, dict)]

    recent_outbound = [m.text for m in messages if m.direction == "outbound" and m.text][-2:]
    prior_inbound_count = sum(1 for m in messages if m.direction == "inbound")

    return {
        "contact_id": contact.id,
        "contact_handle": contact.normalized_phone,
        "platform": contact.platform,
        "has_history": bool(messages),
        "prior_inbound_count": prior_inbound_count,
        "gap_days": round(gap_days, 2),
        "returning": returning,
        "last_exchange": last_exchange,
        "recent_messages": [
            {"direction": m.direction, "text": (m.text or "")[:400],
             "created_at": m.created_at.isoformat() if m.created_at else None}
            for m in recent_msgs
        ],
        "long_term_summary": memory.long_term_summary,
        "established_facts": {
            "contact_statements": contact_facts,
            "packieai_statements": bot_facts,
            "shared_indicators": indicators,
        },
        "unresolved_topics": unresolved,
        "relevant_history": relevant,
        "last_packieai_message": next((m.text for m in reversed(messages) if m.direction == "outbound" and m.text), None),
        "recent_outbound": recent_outbound,
    }


def build_memory_prompt(context: dict) -> str:
    """Turn retrieved context into a compact system-prompt block (conversation layer only)."""
    if not context:
        return ""
    parts = ["\n\n---\nCONVERSATION MEMORY (private background notes, never mention these notes):"]
    if not context.get("has_history"):
        parts.append("This is a new contact. You have not spoken to them before. Introduce yourself naturally in character.")
        return "\n".join(parts)
    if context.get("returning"):
        days = context.get("gap_days", 0)
        parts.append(
            f"This person has messaged you before. Your last conversation was about {days:.0f} days ago. "
            "Continue like a person who remembers them: do NOT say 'who is this' or 'nice to meet you' again. "
            "You may briefly acknowledge that it has been a while if it fits naturally."
        )
    else:
        parts.append("You are continuing an existing conversation. Do NOT greet them as a stranger or repeat an earlier introduction.")
    summary = (context.get("long_term_summary") or "").strip()
    if summary:
        parts.append("Summary so far:\n" + summary[:1400])
    facts = context.get("established_facts") or {}
    if facts.get("packieai_statements"):
        parts.append("Things YOU already told them (never contradict these):\n- " + "\n- ".join(facts["packieai_statements"][:8]))
    if facts.get("contact_statements"):
        parts.append("Things THEY already told you:\n- " + "\n- ".join(facts["contact_statements"][:10]))
    if facts.get("shared_indicators"):
        parts.append("Links / payment details they shared (do not claim you used them):\n- " + "\n- ".join(facts["shared_indicators"][:6]))
    unresolved = context.get("unresolved_topics") or []
    if unresolved:
        parts.append("Open topics from before:\n- " + "\n- ".join(u.get("text", "")[:160] for u in unresolved[:4]))
    relevant = context.get("relevant_history") or []
    if relevant:
        lines = []
        for item in relevant[:4]:
            who = "They" if item.get("direction") == "inbound" else "You"
            text = (item.get("text") or "").replace("\n", " ")[:220]
            lines.append(f"- {who} earlier said: {text}")
        parts.append("Relevant earlier messages:\n" + "\n".join(lines))
    if context.get("last_exchange"):
        exchange = []
        for item in context["last_exchange"]:
            who = "They" if item.get("direction") == "inbound" else "You"
            exchange.append(f"- {who}: {(item.get('text') or '')[:220]}")
        if exchange:
            parts.append("Your last exchange before the recent messages:\n" + "\n".join(exchange))
    parts.append(
        "Use this memory naturally, like a real person. Address the latest message first. "
        "If you are not sure about something, ask a simple question instead of inventing an answer."
    )
    return "\n".join(parts)[:3600]


def build_retry_instruction(reasons: list[str]) -> str:
    reason_text = "; ".join(reasons[:4]) or "it did not fit the conversation"
    return (
        "\n\n---\nCORRECTION FOR YOUR NEXT REPLY:\n"
        f"Your previous draft reply was rejected because: {reason_text}.\n"
        "Write a new reply. It must be 1-2 short plain sentences, stay in your victim character, "
        "answer the latest message, never mention notes, memory, AI, scams, evidence or investigations, "
        "and never invent facts or objects that were not in the conversation."
    )
