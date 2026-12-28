"""Small, stable set of per-conversation conversational styles (RC4).

Style affects tone and length only. It never changes factual accuracy, safety rules,
provider behavior or operator controls. The styles are for fictional adult test
personas; they must never be used to impersonate a real person.
"""

from __future__ import annotations

from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import Conversation

BALANCED = "balanced"
OUTGOING = "outgoing"
RESERVED = "reserved"
STYLES = (BALANCED, OUTGOING, RESERVED)
DEFAULT_STYLE = BALANCED

STYLE_META = {
    BALANCED: {
        "key": BALANCED,
        "label": "Balanced",
        "description": "Warm, natural and moderately brief. Usually one to three short sentences.",
    },
    OUTGOING: {
        "key": OUTGOING,
        "label": "More outgoing and talkative",
        "description": "Warmer and more talkative, usually two to four short sentences. Still answers the latest message first.",
    },
    RESERVED: {
        "key": RESERVED,
        "label": "More reserved and concise",
        "description": "Short and reserved. Usually one brief sentence with little extra detail.",
    },
}

STYLE_PROMPTS = {
    BALANCED: (
        "CONVERSATION STYLE: balanced. Be warm and natural, usually one to three short plain sentences. "
        "Answer the latest message first, recall an old subject only when it fits, and ask at most one useful question."
    ),
    OUTGOING: (
        "CONVERSATION STYLE: more outgoing and talkative. Use two to four short plain sentences, show mild warmth, "
        "and add a small reaction when it fits. Still answer the latest message first, do not ramble, and ask at most one useful question."
    ),
    RESERVED: (
        "CONVERSATION STYLE: more reserved and concise. Use one short plain sentence when possible. "
        "Answer directly, avoid extra small talk and avoid adding new questions unless the latest message needs one."
    ),
}


class StyleError(ValueError):
    """Invalid style input."""


def normalize_style(value: Optional[str]) -> str:
    key = str(value or "").strip().lower().replace("-", "_")
    aliases = {
        "more_outgoing": OUTGOING,
        "talkative": OUTGOING,
        "outgoing_talkative": OUTGOING,
        "more_reserved": RESERVED,
        "concise": RESERVED,
        "reserved_concise": RESERVED,
        "default": BALANCED,
    }
    key = aliases.get(key, key)
    if key not in STYLES:
        raise StyleError("style must be one of: balanced, outgoing, reserved")
    return key


def get_style(conversation: Optional[Conversation]) -> str:
    if conversation is None:
        return DEFAULT_STYLE
    meta = conversation.metadata_json or {}
    try:
        return normalize_style(meta.get("conversation_style") or DEFAULT_STYLE)
    except StyleError:
        return DEFAULT_STYLE


def style_info(conversation: Optional[Conversation]) -> dict:
    key = get_style(conversation)
    meta = (conversation.metadata_json or {}) if conversation is not None else {}
    return {
        **STYLE_META[key],
        "style": key,
        "changed_at": meta.get("conversation_style_changed_at"),
        "changed_by": meta.get("conversation_style_changed_by"),
        "available": list(STYLES),
        "note": "Style changes tone and length only. It does not change facts, safety rules or provider behavior.",
    }


def set_style(
    db: Session,
    conversation: Conversation,
    style: str,
    actor: Optional[str] = "dashboard-operator",
    *,
    commit: bool = True,
) -> dict:
    key = normalize_style(style)
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).isoformat()
    meta = dict(conversation.metadata_json or {})
    meta["conversation_style"] = key
    meta["conversation_style_changed_at"] = now
    meta["conversation_style_changed_by"] = " ".join(str(actor or "dashboard-operator").split())[:120]
    conversation.metadata_json = meta
    db.add(conversation)
    if commit:
        db.commit()
        db.refresh(conversation)
    return style_info(conversation)


def style_prompt(conversation_or_style) -> str:
    """Return the stable style instruction for a conversation or style key."""
    if isinstance(conversation_or_style, str):
        try:
            key = normalize_style(conversation_or_style)
        except StyleError:
            key = DEFAULT_STYLE
    else:
        key = get_style(conversation_or_style)
    return STYLE_PROMPTS[key]


# Fixed rule appended to every style so style changes never relax safety or truthfulness.
STYLE_SAFETY_RULE = (
    "Style rules change tone and length only. Never change facts or safety boundaries, never invent a fact or memory, "
    "never promise a specific return time unless a scheduled follow-up is listed, and never claim an activity occurred "
    "unless it is supported by the conversation, memory or configured fictional persona context. "
    "Do not impersonate a real person. Avoid repetitive questions, random new topics and unsolicited photos. "
    "If the contact asks several questions, answer the important ones first."
)
