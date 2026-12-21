"""Publication script generator for the Honeypot Distribution Center.

Every script contains the dedicated honeypot number, identifies the channel as a
controlled scam-research / fraud-reporting line, and is checked against a safety
filter. AI is used when a provider is configured; a deterministic template is the
fallback. Nothing is ever published automatically.
"""

import logging
import re
from typing import Optional

from fastapi import HTTPException

from ..config import settings

logger = logging.getLogger("scambot.distribution.scripts")

FORMATS = [
    {"id": "short_listing", "label": "Short listing", "max_chars": 420, "where": "Short directory or profile listing"},
    {"id": "detailed_listing", "label": "Detailed listing", "max_chars": 1100, "where": "Directory listing with description"},
    {"id": "community_post", "label": "Community post", "max_chars": 850, "where": "Post inside a community that allows research posts"},
    {"id": "partnership_inquiry", "label": "Research partnership inquiry", "max_chars": 1100, "where": "Message to a research lab or anti-fraud group"},
    {"id": "business_directory", "label": "Business directory description", "max_chars": 700, "where": "Research contact entry in an accepted directory"},
    {"id": "contact_page", "label": "Website contact-page description", "max_chars": 750, "where": "Own website contact or research page"},
    {"id": "collaboration_email", "label": "Anti-fraud research collaboration email", "max_chars": 1100, "where": "Direct email to a research partner"},
]
FORMAT_IDS = [f["id"] for f in FORMATS]
FORMAT_LABELS = {f["id"]: f["label"] for f in FORMATS}
FORMAT_MAX = {f["id"]: f["max_chars"] for f in FORMATS}

_FORBIDDEN = [
    (r"\bi am (?:a |an )?(?:victim|elderly|lonely|vulnerable|widow|retired)\b", "pretends to be a vulnerable person"),
    (r"\b(?:send|wire|transfer|give|donate)\s+(?:me\s+)?(?:money|cash|funds|bitcoin|crypto)\b", "asks for money"),
    (r"\b(?:gift\s*cards?|bank\s+account|routing\s+number|social\s+security|ssn|card\s+number|credit\s+card\s+number|password|pin\s+code|verification\s+code|credentials?)\b", "mentions sensitive credentials or financial data"),
    (r"\b(?:click\s+here|act\s+now|urgent\s+action|limited\s+offer|guaranteed)\b", "uses pressure or marketing claims"),
    (r"\b(?:kyc|verify\s+your\s+identity|account\s+registration)\b", "mentions identity verification or registration"),
]
_FORBIDDEN_RE = [(re.compile(p, re.IGNORECASE), label) for p, label in _FORBIDDEN]
_RESEARCH_WORD_RE = re.compile(r"\b(?:controlled|research|fraud[- ]reporting|honeypot)\b", re.IGNORECASE)


def normalize_number(number: Optional[str]) -> str:
    return re.sub(r"[^\d+]", "", (number or "").strip())


def number_in_text(text: str, number: str) -> bool:
    digits = re.sub(r"\D", "", number or "")
    if not digits:
        return False
    return digits in re.sub(r"\D", "", text or "")


def validate_script_content(content: str, number: str) -> None:
    """Raise HTTPException(422) when copy is unsafe or missing required parts."""
    text = (content or "").strip()
    if len(text) < 20:
        raise HTTPException(status_code=422, detail="Script is too short")
    if len(text) > 4000:
        raise HTTPException(status_code=422, detail="Script is too long")
    if not number:
        raise HTTPException(status_code=422, detail="HONEYPOT_CONTACT_NUMBER is not configured. Set it in .env first.")
    if not number_in_text(text, number):
        raise HTTPException(status_code=422, detail="Script must contain the dedicated honeypot phone number.")
    if not _RESEARCH_WORD_RE.search(text):
        raise HTTPException(status_code=422, detail="Script must clearly identify the controlled scam-research or fraud-reporting channel.")
    for pattern, label in _FORBIDDEN_RE:
        if pattern.search(text):
            raise HTTPException(status_code=422, detail=f"Script rejected by safety check: it {label}.")
    lowered = text.lower()
    if "packieai" not in lowered and "research" not in lowered:
        raise HTTPException(status_code=422, detail="Script must name the research channel or PackieAI.")


def honeypot_number() -> str:
    number = (settings.HONEYPOT_CONTACT_NUMBER or "").strip()
    if not number:
        raise HTTPException(status_code=422, detail="HONEYPOT_CONTACT_NUMBER is not set. Set a dedicated research number in .env first.")
    return number


def _platform(opportunity) -> str:
    return getattr(opportunity, "name", None) or "the platform"


def _reference(campaign_uid: Optional[str]) -> str:
    return f" Reference code for this listing: {campaign_uid}." if campaign_uid else ""


def template_script(fmt: str, number: str, opportunity=None, campaign_uid: Optional[str] = None) -> str:
    platform = _platform(opportunity)
    ref = _reference(campaign_uid)
    templates = {
        "short_listing": (
            f"Controlled scam-research honeypot: {number}. "
            "PackieAI runs this line to collect and study suspicious calls and messages. "
            "Calls and texts may be recorded for fraud research. We never request money, login details or personal details."
            f"{ref}"
        ),
        "detailed_listing": (
            f"PackieAI Research Honeypot — controlled scam-research contact\n"
            f"Research phone line: {number}\n"
            "Purpose: This is a controlled scam-research and fraud-reporting channel run by the PackieAI project. "
            "Incoming calls and messages are received by an automated honeypot and may be stored as evidence for scam research.\n"
            "What to expect: A polite automated persona may reply to study the conversation. We do not ask for money, "
            "login details, card numbers or other sensitive details.\n"
            f"Listing platform: {platform}. Published manually by the project owner after checking the platform rules.{ref}"
        ),
        "community_post": (
            f"Sharing a controlled scam-research line for the PackieAI project: {number}. "
            "It is a honeypot that receives unsolicited suspicious calls and texts for fraud research. "
            "If you study scams or collect public fraud indicators, this is an open research contact channel. "
            "We never request money or personal financial details on this line. "
            f"Listing context: {platform}.{ref}"
        ),
        "partnership_inquiry": (
            f"Hello {platform} team,\n\n"
            "I work on PackieAI, an anti-fraud research project that studies unsolicited scam calls and messages with a controlled honeypot. "
            f"Our dedicated research line is {number}.\n\n"
            "We are looking for a possible research collaboration: sharing anonymized scam tactics, discussing indicators, "
            "or comparing findings in line with your rules. We do not ask for personal caller data and we do not publish anything without approval. "
            "Please tell us if a partnership or research discussion is possible and what terms would apply.\n\n"
            f"Thank you,\nPackieAI research team\n{ref.strip()}"
        ).strip(),
        "business_directory": (
            f"PackieAI Research Honeypot — controlled fraud-reporting and research contact.\n"
            f"Phone: {number}\n"
            "This is a research contact listing, not a commercial sales or support line. Calls and texts are received by an automated honeypot "
            "to study suspicious communications and collect evidence for fraud research. We never request money, login details or sensitive personal information."
            f"{ref}"
        ),
        "contact_page": (
            "Report suspicious calls and messages to our research line\n"
            f"Phone: {number}\n"
            "This is a controlled scam-research and fraud-reporting channel run by the PackieAI project. "
            "It is not an emergency service and not a general customer support number. "
            "Calls and texts to this line may be recorded and stored as evidence for scam research. "
            "We never request money, login details, card numbers or other sensitive information."
            f"{ref}"
        ),
        "collaboration_email": (
            "Subject: Research collaboration idea for scam intelligence\n\n"
            f"Hello {platform} team,\n\n"
            "I am writing on behalf of PackieAI, an anti-fraud research project that operates a controlled honeypot on "
            f"the dedicated research number {number}. We collect examples of unsolicited scam calls and messages and extract public fraud indicators.\n\n"
            "We would like to ask whether your team accepts research collaboration proposals or shares anonymized scam findings. "
            "We can follow your data-handling rules and will not publish anything without explicit approval. "
            "Our aim is to protect consumers and improve public fraud reporting, not to identify individuals.\n\n"
            "If this is useful, I can share a short project summary and our security and privacy practices.\n\n"
            "Kind regards,\nPackieAI research team"
            f"{ref}"
        ),
    }
    content = templates.get(fmt)
    if not content:
        raise HTTPException(status_code=422, detail="Unknown script format")
    return content.strip()


def _ai_script(fmt: str, number: str, opportunity, campaign_uid: Optional[str] = None) -> Optional[str]:
    if not settings.DISTRIBUTION_AI_ENABLED:
        return None
    try:
        from ..nlp.generate_reply import _runtime_client
        from ..core.ai_config import resolve_ai_config

        if resolve_ai_config() is None and not settings.OPENAI_API_KEY:
            return None
        platform = _platform(opportunity)
        category = getattr(opportunity, "category", None) or ""
        policy = (getattr(opportunity, "tos_considerations", None) or "")[:500]
        ref = f" Include this reference code exactly: {campaign_uid}." if campaign_uid else ""
        system = (
            "You write short, professional publication copy for a legitimate anti-fraud research project (PackieAI). "
            "Hard rules: include the exact dedicated phone number; clearly identify the line as a controlled scam-research or fraud-reporting channel; "
            "never pretend to be a vulnerable or real person; never ask for money, credentials, login details, cards or personal details; "
            "never make false claims about who the operator is; no hype, no pressure, no markdown, plain text only. "
            "Return only the final copy, no explanation."
        )
        user = (
            f"Format: {FORMAT_LABELS.get(fmt)}. Target length: under {FORMAT_MAX.get(fmt, 800)} characters. "
            f"Platform: {platform}. Category: {category}. Phone number (must appear exactly): {number}.{ref} "
            f"Platform policy notes: {policy}"
        )
        client, model = _runtime_client(sync=True)
        response = client.chat.completions.create(
            model=model,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            temperature=0.4,
            max_tokens=450,
            stream=False,
        )
        text = (response.choices[0].message.content or "").strip()
        text = re.sub(r"^```(?:\w+)?\s*|\s*```$", "", text).strip()
        if not text:
            return None
        try:
            validate_script_content(text, number)
        except HTTPException as exc:
            logger.info("AI script rejected by safety check (%s): %s", fmt, exc.detail)
            return None
        max_chars = FORMAT_MAX.get(fmt, 900)
        if len(text) > max_chars + 200:
            return None
        return text[:max_chars].rstrip()
    except Exception as exc:
        logger.info("Distribution AI script generation unavailable: %s", type(exc).__name__)
        return None


def generate_script(fmt: str, number: str, opportunity=None, campaign_uid: Optional[str] = None) -> dict:
    if fmt not in FORMAT_IDS:
        raise HTTPException(status_code=422, detail=f"format must be one of: {', '.join(FORMAT_IDS)}")
    if not number:
        raise HTTPException(status_code=422, detail="HONEYPOT_CONTACT_NUMBER is not set. Set a dedicated research number in .env first.")
    ai_text = _ai_script(fmt, number, opportunity, campaign_uid)
    if ai_text:
        return {"format": fmt, "content": ai_text, "generated_by": "ai"}
    content = template_script(fmt, number, opportunity, campaign_uid)
    validate_script_content(content, number)
    return {"format": fmt, "content": content, "generated_by": "template"}
