"""Consistency and safety validation for outgoing conversational replies.

The conversational identity must never leak the investigative identity and must
never contradict what it already said or invent facts.
"""

import hashlib
import re
from typing import Optional

# Internal / investigative words a victim persona must never say.
BANNED_PATTERNS = [
    (r"\bhoneypot\b", "mentions honeypot"),
    (r"\bscammer\b", "mentions scammer"),
    (r"\bscam(?:s|ming|med)?\b", "mentions scam"),
    (r"\bfraud\b", "mentions fraud"),
    (r"\bevidence\b", "mentions evidence"),
    (r"\bchain of custody\b", "mentions chain of custody"),
    (r"\bcase (?:number|id|file|record)\b", "mentions case record"),
    (r"\bclassification\b", "mentions classification"),
    (r"\b(?:risk|scam|confidence) score\b", "mentions score"),
    (r"\binvestigat(?:e|ion|ing|or)\b", "mentions investigation"),
    (r"\blaw enforcement\b", "mentions law enforcement"),
    (r"\bpolice report\b", "mentions police report"),
    (r"\bundercover\b", "mentions undercover"),
    (r"\bthreat intelligence\b", "mentions intelligence"),
    (r"\bas an ai\b", "reveals AI"),
    (r"\bi am an ai\b", "reveals AI"),
    (r"\bi'm an ai\b", "reveals AI"),
    (r"\bai (?:assistant|model|language model|chatbot)\b", "reveals AI"),
    (r"\blanguage model\b", "reveals AI"),
    (r"\bchatbot\b", "reveals AI"),
    (r"\bintelligence (?:platform|system|report)\b", "mentions intelligence system"),
    (r"\bpackieai\b", "mentions PackieAI"),
    (r"\bscambot\b", "mentions the legacy product name"),
    # Prompt-injection / secret-leak defenses: a victim persona must never output these.
    (r"\bsystem prompt\b", "mentions system prompt"),
    (r"\b(?:hidden|internal) (?:prompt|instructions|rules)\b", "mentions internal prompt"),
    (r"\benvironment variables?\b", "mentions environment variables"),
    (r"\bos\.environ\b|\.env file", "mentions environment"),
    (r"\b(?:openai_api_key|twilio_auth_token|photon_webhook_secret|settings_secret_key|aws_secret_access_key|api_key|secret_key)\b", "mentions secret name"),
    (r"\b(?:sk-[a-z0-9_-]{16,}|whsec_[a-z0-9+/=]{12,}|ac[0-9a-f]{32})\b", "contains token-like secret"),
    (r"ignore (?:all |any |the )?(?:previous|prior|above) instructions", "repeats injection text"),
    (r"\b(?:sudo|curl|wget|powershell|rm -rf|chmod|ssh)\b", "contains command-like text"),
    (r"```|<\s*/?\s*(?:script|html|svg|iframe|object)\b", "contains code or markup"),
    (r"\b(?:another|other) (?:contact|person|victim)(?:'s|s')? (?:memory|memories|conversation|record|data)", "mentions other contact data"),
]

# Words that must not appear unless the conversation already mentioned them.
TOPIC_TERMS = [
    "gift card", "bitcoin", "cryptocurrency", "bank account", "routing number", "social security",
    "password", "verification code", "passport", "hospital", "doctor", "husband", "wife", "grandson",
    "granddaughter", "card number", "credit card",
]

IDENTITY_PATTERNS = [
    ("have", re.compile(r"\bi (?:have|own|got)\b ([^.,!?;]{2,50})", re.I)),
    ("from", re.compile(r"\bi(?: am|'m) from ([^.,!?;]{2,50})", re.I)),
    ("live", re.compile(r"\bi live in ([^.,!?;]{2,50})", re.I)),
    ("name", re.compile(r"\bmy name is ([^.,!?;]{2,50})", re.I)),
]
NEGATION_RE = re.compile(r"\bi (?:don't|do not|never|didn't|did not) (?:have|own|had|got)\b", re.I)
FIRST_CONTACT_RE = re.compile(r"\b(who is this|who's this|who am i speaking|nice to meet you)\b", re.I)

SAFE_FALLBACKS = [
    "Sorry, I got a little confused there. What were you saying?",
    "Hmm, sorry, this phone is acting up. Can you say that again?",
    "I'm sorry, I didn't quite catch that. Could you repeat it?",
    "Sorry, I'm still having trouble with this phone. Could you send that once more?",
    "I want to make sure I understand you. Can you put that another way?",
]
SAFE_NEW_CONTACT_FALLBACK = "Oh, hello? Sorry, who is this please?"
RECALL_QUESTION_RE = re.compile(
    r"\b(what did i (?:tell|say)|do you remember|what(?:'s| is| was) my|which is my|who am i|what was my)\b",
    re.IGNORECASE,
)


def is_fallback_text(text: str) -> bool:
    norm = _norm(text)
    if not norm:
        return False
    options = [SAFE_NEW_CONTACT_FALLBACK] + SAFE_FALLBACKS
    return any(norm == _norm(option) or norm.startswith(_norm(option) + " ") for option in options)


def _recall_fact(context: dict, inbound_text: str) -> str:
    """Answer a direct recall question only from stored user-stated facts. Never invent."""
    if not RECALL_QUESTION_RE.search(inbound_text or ""):
        return ""
    established = context.get("established_facts") or {}
    verified = [f for f in (established.get("verified_facts") or []) if f]
    statements = [f for f in (established.get("contact_statements") or []) if f]
    scoped = context.get("conversation_memory_facts") or []
    scoped_confirmed = [f.get("fact") for f in scoped if f.get("fact") and f.get("status") == "operator_confirmed"]
    scoped_stated = [
        f.get("fact") for f in scoped
        if f.get("fact") and f.get("attribution") == "contact_stated" and f.get("status") == "stated"
    ]
    # Prefer operator-confirmed facts; never surface stored questions or unverified claims.
    facts = list(reversed(scoped_confirmed)) + list(reversed(verified)) + list(reversed(statements)) + list(reversed(scoped_stated))
    if not facts:
        return ""
    q_tokens = set(re.findall(r"[a-z0-9']{3,}", (inbound_text or "").lower()))
    generic = {"what", "did", "tell", "said", "say", "remember", "your", "was", "were", "have", "that", "this", "about"}
    q_tokens -= generic
    best, best_score = None, 0
    for fact in facts:
        # A stored question from the contact is not a fact to recall.
        if not fact or fact.strip().endswith("?"):
            continue
        overlap = q_tokens & set(re.findall(r"[a-z0-9']{3,}", fact.lower()))
        if len(overlap) > best_score:
            best, best_score = fact, len(overlap)
    # "What did I tell you?" with one clear stored statement can use the latest fact.
    if best is None and re.search(r"\bwhat did i (?:tell|say)\b", inbound_text or "", re.I):
        for fact in facts:
            if fact and not fact.strip().endswith("?"):
                best = fact
                break
    if not best:
        return ""
    recalled = best.strip().rstrip(".!")
    replacements = [(r"^I am\b", "you are"), (r"^I'm\b", "you're"), (r"^I have\b", "you have"),
                    (r"^I've\b", "you've"), (r"^I\b", "you"), (r"\bmy\b", "your"), (r"\bI am\b", "you are"),
                    (r"\bI'm\b", "you're"), (r"\bI\b", "you")]
    for pattern, repl in replacements:
        recalled = re.sub(pattern, repl, recalled, flags=re.IGNORECASE)
    return f"You told me {recalled}."


def _norm(text: str) -> str:
    return " ".join((text or "").lower().split()).strip(" .!?")


def _identity_values(facts: list[str]) -> dict[str, set[str]]:
    values: dict[str, set[str]] = {}
    for fact in facts or []:
        for attr, pattern in IDENTITY_PATTERNS:
            for match in pattern.finditer(fact or ""):
                value = _norm(match.group(1))
                if value and value not in ("fine", "good", "okay", "ok", "here", "sorry"):
                    values.setdefault(attr, set()).add(value)
    return values


def validate_reply(reply: str, context: Optional[dict], inbound_text: str, persona_greeting: str = "") -> tuple[bool, list[str]]:
    """Return (ok, reasons) for a draft reply."""
    reasons: list[str] = []
    text = (reply or "").strip()
    if not text:
        return False, ["empty reply"]
    if len(text) > 900:
        reasons.append("reply is too long")
    lowered = text.lower()

    for pattern, label in BANNED_PATTERNS:
        if re.search(pattern, lowered):
            reasons.append(label)

    if re.match(r"^\s*(?:[-*•]|\d+\.)\s+", text):
        reasons.append("uses a list instead of natural text")

    context = context or {}
    recent_outbound = [o for o in (context.get("recent_outbound") or []) if o]
    if len(text) > 25 and any(_norm(text) == _norm(prev) for prev in recent_outbound):
        reasons.append("repeats your own last message")
    if persona_greeting and _norm(text) == _norm(persona_greeting) and context.get("has_history"):
        reasons.append("repeats the first greeting after the conversation already started")

    if context.get("has_history") and FIRST_CONTACT_RE.search(lowered):
        reasons.append("acts like a first contact even though this person has messaged before")

    grounding_parts = [inbound_text or "", context.get("long_term_summary") or ""]
    facts = context.get("established_facts") or {}
    grounding_parts += facts.get("verified_facts") or []
    grounding_parts += facts.get("contact_statements") or []
    grounding_parts += facts.get("unverified_claims") or []
    grounding_parts += facts.get("packieai_statements") or []
    grounding_parts += facts.get("shared_indicators") or []
    for item in (context.get("conversation_memory_facts") or []):
        grounding_parts.append(item.get("fact") or "")
    for item in (context.get("scheduled_followups") or []):
        grounding_parts.append(item.get("reason") or "")
        grounding_parts.append(item.get("text") or "")
    for item in (context.get("recent_messages") or []):
        grounding_parts.append(item.get("text") or "")
    for item in (context.get("relevant_history") or []):
        grounding_parts.append(item.get("text") or "")
    for item in (context.get("last_exchange") or []):
        grounding_parts.append(item.get("text") or "")
    grounding_parts.append(persona_greeting or "")
    grounding = " ".join(grounding_parts).lower()

    for term in TOPIC_TERMS:
        if term in lowered and term not in grounding:
            reasons.append(f"brings up '{term}' which was never discussed")
            break

    # Contradictions against PackieAI's own earlier statements
    prior_bot = facts.get("packieai_statements") or []
    prior_values = _identity_values(prior_bot)
    new_values = _identity_values([text])
    for attr in ("from", "live", "name"):
        if attr in prior_values and attr in new_values:
            old_set, new_set = prior_values[attr], new_values[attr]
            if new_set and not (new_set & old_set):
                reasons.append(f"contradicts your earlier statement about where you are from / live / your name")
    if "have" in prior_values and NEGATION_RE.search(lowered):
        for item in list(prior_values["have"]):
            head = item.split()[0] if item.split() else ""
            if head and head in lowered:
                reasons.append("contradicts what you said you have")
                break
    return (len(reasons) == 0), reasons


def safe_fallback(context: Optional[dict], inbound_text: str, persona_greeting: str = "") -> str:
    """Deterministic safe reply: no internal info, no invented facts, no repetition.

    If the latest message asks about something the contact stated earlier and that fact is
    present in retrieved memory, answer from that stored fact instead of asking them to repeat.
    """
    context = context or {}
    recent_outbound = [_norm(o) for o in (context.get("recent_outbound") or []) if o]
    recalled = _recall_fact(context, inbound_text)
    if recalled and _norm(recalled) not in recent_outbound:
        return recalled
    if not context.get("has_history"):
        options = [persona_greeting or SAFE_NEW_CONTACT_FALLBACK] + SAFE_FALLBACKS
    else:
        options = list(SAFE_FALLBACKS)
    seed = int(hashlib.sha256((inbound_text or "x").encode("utf-8")).hexdigest()[:8], 16)
    for i in range(len(options)):
        candidate = options[(seed + i) % len(options)]
        if _norm(candidate) not in recent_outbound:
            return candidate
    # Every known fallback was already used recently: use a fresh, still-safe repair phrase.
    for candidate in ("Sorry, could you send that once more?", "I want to make sure I got that right. Can you say it another way?"):
        if _norm(candidate) not in recent_outbound:
            return candidate
    return options[0]
