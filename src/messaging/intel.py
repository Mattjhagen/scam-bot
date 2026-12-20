"""Evidence/intel extraction, scam scoring, contact registration and number-pool detection."""

import logging
import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

import phonenumbers
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    Conversation,
    ConversationMessage,
    IntelEntity,
    ScamNumber,
    ScamType,
)

logger = logging.getLogger("scambot.intel")

# --- Extraction patterns ---

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>()\"']+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
BTC_LEGACY_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
BTC_BECH32_RE = re.compile(r"\bbc1[a-z0-9]{25,62}\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
TRON_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
CASHTAG_RE = re.compile(r"(?<![\w$])\$[A-Za-z][A-Za-z0-9_]{1,20}\b")
BANK_ACCOUNT_RE = re.compile(
    r"\b(?:account|acct|a/c)\s*(?:number|no\.?|num|#)?\s*[:\-]?\s*(\d{6,17})\b", re.IGNORECASE
)
ROUTING_RE = re.compile(
    r"\brouting\s*(?:number|no\.?|num|#)?\s*[:\-]?\s*(\d{9})\b", re.IGNORECASE
)

PAYMENT_METHODS = [
    ("gift_card", re.compile(r"\bgift\s*cards?\b|\bitunes\s*card\b|\bgoogle\s*play\s*card\b|\bsteam\s*card\b", re.I)),
    ("zelle", re.compile(r"\bzelle\b", re.I)),
    ("cash_app", re.compile(r"\bcash\s*app\b|\bcashapp\b", re.I)),
    ("venmo", re.compile(r"\bvenmo\b", re.I)),
    ("paypal", re.compile(r"\bpaypal\b", re.I)),
    ("bitcoin", re.compile(r"\bbitcoin\b|\bbtc\b", re.I)),
    ("crypto", re.compile(r"\bcrypto(?:currency)?\b|\busdt\b|\btether\b|\bethereum\b|\btrc20\b|\berc20\b", re.I)),
    ("wire_transfer", re.compile(r"\bwire\s*transfer\b|\bbank\s*transfer\b|\bwire\s*the\s*money\b", re.I)),
    ("western_union", re.compile(r"\bwestern\s*union\b", re.I)),
    ("moneygram", re.compile(r"\bmoney\s*gram\b|\bmoneygram\b", re.I)),
]

GIFT_CARD_BRANDS = [
    ("itunes", re.compile(r"\bitunes\b", re.I)),
    ("apple", re.compile(r"\bapple\b", re.I)),
    ("google_play", re.compile(r"\bgoogle\s*play\b", re.I)),
    ("steam", re.compile(r"\bsteam\b", re.I)),
    ("amazon", re.compile(r"\bamazon\b", re.I)),
]

# phrase, weight, category (category maps to ScamType values)
SCAM_PHRASES = [
    # Strong (payment rails / classic scripts)
    ("gift card", 0.35, "general"),
    ("itunes card", 0.35, "general"),
    ("google play card", 0.35, "general"),
    ("steam card", 0.35, "general"),
    ("zelle", 0.30, "bank_fraud"),
    ("cash app", 0.30, "bank_fraud"),
    ("cashapp", 0.30, "bank_fraud"),
    ("western union", 0.30, "general"),
    ("moneygram", 0.30, "general"),
    ("bitcoin wallet", 0.35, "investment"),
    ("crypto wallet", 0.35, "investment"),
    ("usdt", 0.30, "investment"),
    ("wire transfer", 0.25, "business_email"),
    ("verification code", 0.30, "bank_fraud"),
    ("one-time code", 0.30, "bank_fraud"),
    ("one time code", 0.30, "bank_fraud"),
    ("otp", 0.25, "bank_fraud"),
    ("social security", 0.30, "government"),
    ("irs", 0.30, "government"),
    ("arrest warrant", 0.35, "government"),
    ("your account has been suspended", 0.35, "bank_fraud"),
    ("your account is locked", 0.35, "bank_fraud"),
    ("account has been compromised", 0.30, "bank_fraud"),
    ("remote access", 0.30, "tech_support"),
    ("anydesk", 0.35, "tech_support"),
    ("teamviewer", 0.30, "tech_support"),
    ("you have won", 0.30, "lottery"),
    ("claim your prize", 0.35, "lottery"),
    ("guaranteed profit", 0.35, "investment"),
    ("guaranteed return", 0.35, "investment"),
    ("guaranteed returns", 0.35, "investment"),
    ("don't tell anyone", 0.30, "general"),
    ("do not tell anyone", 0.30, "general"),
    ("keep this between us", 0.25, "general"),
    ("wrong number", 0.20, "romance"),
    ("hey dear", 0.15, "romance"),
    ("hello dear", 0.15, "romance"),
    # Medium
    ("urgent", 0.12, "general"),
    ("act now", 0.15, "general"),
    ("congratulations", 0.15, "lottery"),
    ("package fee", 0.25, "lottery"),
    ("delivery fee", 0.25, "general"),
    ("customs fee", 0.25, "general"),
    ("processing fee", 0.20, "lottery"),
    ("refund", 0.15, "bank_fraud"),
    ("overpayment", 0.20, "bank_fraud"),
    ("investment", 0.15, "investment"),
    ("crypto", 0.15, "investment"),
    ("bitcoin", 0.15, "investment"),
    ("trading", 0.12, "investment"),
    ("job offer", 0.18, "general"),
    ("work from home", 0.15, "general"),
    ("bank account", 0.12, "bank_fraud"),
    ("card number", 0.20, "bank_fraud"),
    ("password", 0.15, "bank_fraud"),
    ("cvv", 0.25, "bank_fraud"),
    ("pin number", 0.20, "bank_fraud"),
    ("invoice", 0.12, "business_email"),
    ("verify your account", 0.30, "bank_fraud"),
    ("verify your identity", 0.25, "bank_fraud"),
    ("click the link", 0.20, "general"),
    ("click this link", 0.20, "general"),
    ("limited time", 0.12, "general"),
    ("final notice", 0.20, "government"),
    ("legal action", 0.20, "government"),
    ("warrant", 0.20, "government"),
    ("deportation", 0.25, "government"),
    ("tech support", 0.25, "tech_support"),
    ("microsoft support", 0.30, "tech_support"),
    ("apple support", 0.25, "tech_support"),
    ("computer virus", 0.25, "tech_support"),
    ("your computer", 0.15, "tech_support"),
    ("parcel", 0.12, "general"),
    ("courier", 0.10, "general"),
    ("suspended", 0.15, "government"),
    ("sue you", 0.20, "government"),
    ("kindly", 0.10, "general"),
    ("pre-approved", 0.15, "general"),
    ("loan", 0.08, "general"),
]

SHARED_INDICATOR_KINDS = (
    "url", "email", "wallet_btc", "wallet_eth", "wallet_trx",
    "cashapp", "phone", "routing_number", "bank_account",
)


def normalize_phone(value: str) -> Optional[str]:
    if not value:
        return None
    try:
        parsed = phonenumbers.parse(value, "US")
        if phonenumbers.is_valid_number(parsed):
            return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except Exception:
        return None
    return None


def normalize_url(raw: str) -> str:
    url = raw.strip().rstrip(".,;:!?)]}\"'")
    if url.lower().startswith("www."):
        url = "https://" + url
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower() or "https"
        netloc = parts.netloc.lower()
        path = parts.path.rstrip("/")
        return urlunsplit((scheme, netloc, path, parts.query, ""))
    except Exception:
        return url


def extract_intel(text: str) -> list[dict]:
    """Pull structured evidence out of a scammer message."""
    if not text:
        return []
    found: dict[tuple[str, str], dict] = {}

    def add(kind: str, value: str, raw: Optional[str] = None, confidence: float = 0.85):
        if not value:
            return
        key = (kind, value)
        if key not in found:
            found[key] = {"kind": kind, "value": value, "raw_value": raw or value, "confidence": confidence}

    for match in URL_RE.finditer(text):
        add("url", normalize_url(match.group(0)), match.group(0), 0.9)

    for match in EMAIL_RE.finditer(text):
        add("email", match.group(0).lower(), match.group(0), 0.9)

    try:
        for match in phonenumbers.PhoneNumberMatcher(text, "US"):
            e164 = phonenumbers.format_number(match.number, phonenumbers.PhoneNumberFormat.E164)
            add("phone", e164, match.raw_string, 0.9)
    except Exception:
        pass

    for match in BTC_BECH32_RE.finditer(text):
        add("wallet_btc", match.group(0), match.group(0), 0.9)
    for match in BTC_LEGACY_RE.finditer(text):
        add("wallet_btc", match.group(0), match.group(0), 0.85)
    for match in ETH_RE.finditer(text):
        add("wallet_eth", match.group(0).lower(), match.group(0), 0.9)
    for match in TRON_RE.finditer(text):
        add("wallet_trx", match.group(0), match.group(0), 0.9)

    for match in CASHTAG_RE.finditer(text):
        add("cashapp", match.group(0).lower(), match.group(0), 0.7)

    for match in BANK_ACCOUNT_RE.finditer(text):
        add("bank_account", match.group(1), match.group(0), 0.85)
    for match in ROUTING_RE.finditer(text):
        add("routing_number", match.group(1), match.group(0), 0.85)

    for method, pattern in PAYMENT_METHODS:
        if pattern.search(text):
            add("payment_method", method, pattern.search(text).group(0), 0.8)

    if any(p.search(text) for _, p in PAYMENT_METHODS if _ == "gift_card"):
        for brand, pattern in GIFT_CARD_BRANDS:
            if pattern.search(text):
                add("gift_card_brand", brand, pattern.search(text).group(0), 0.7)

    return list(found.values())


def score_scam_text(text: str) -> tuple[float, Optional[str]]:
    """Heuristic scam score (0..1) + best ScamType value for a message or conversation."""
    if not text:
        return 0.0, None
    lowered = text.lower()
    weight = 0.0
    categories: dict[str, float] = {}
    for phrase, w, category in SCAM_PHRASES:
        if phrase in lowered:
            weight += w
            categories[category] = categories.get(category, 0.0) + w
    if weight <= 0:
        return 0.0, None
    score = min(1.0, 0.15 + weight)
    best_category = max(categories, key=categories.get)
    return round(score, 3), best_category


def combined_scam_score(db: Session, peer_handle: str, text: str) -> tuple[float, Optional[str]]:
    score, category = score_scam_text(text)
    normalized = normalize_phone(peer_handle) if peer_handle else None
    if normalized:
        known = db.query(ScamNumber).filter_by(phone_number=normalized).first()
        if known and (known.is_blocked or (known.confidence or 0) >= 0.6):
            score = max(score, float(known.confidence or 0.0), 0.9)
            if not category and known.scam_type:
                category = known.scam_type.value if hasattr(known.scam_type, "value") else str(known.scam_type)
    return round(min(1.0, score), 3), category


def record_intel(db: Session, conversation: Conversation, text: str, source: str = "inbound_message") -> list[IntelEntity]:
    added: list[IntelEntity] = []
    for item in extract_intel(text):
        existing = (
            db.query(IntelEntity)
            .filter_by(conversation_id=conversation.id, kind=item["kind"], value=item["value"])
            .first()
        )
        if existing:
            continue
        entity = IntelEntity(
            conversation_id=conversation.id,
            kind=item["kind"],
            value=item["value"],
            raw_value=item.get("raw_value"),
            source=source,
            confidence=item.get("confidence", 0.8),
        )
        # Mentioned phone numbers are usually callback numbers: list them as suspected numbers.
        if item["kind"] == "phone":
            _upsert_phone_number(
                db, item["value"], confidence=0.45, is_blocked=False,
                notes=f"Number mentioned in honeypot conversation #{conversation.id}",
                source="honeypot_mentioned",
            )
        db.add(entity)
        added.append(entity)
    return added


def _upsert_phone_number(
    db: Session,
    phone: str,
    *,
    confidence: float = 0.5,
    is_blocked: bool = False,
    notes: Optional[str] = None,
    source: str = "honeypot",
    channel: Optional[str] = None,
    scam_type: Optional[str] = None,
) -> Optional[ScamNumber]:
    normalized = normalize_phone(phone)
    if not normalized:
        return None
    entry = db.query(ScamNumber).filter_by(phone_number=normalized).first()
    now = datetime.now(timezone.utc)
    scam_enum = ScamType.GENERAL
    if scam_type:
        try:
            scam_enum = ScamType(scam_type)
        except ValueError:
            scam_enum = ScamType.GENERAL
    if entry:
        entry.last_seen = now
        if (entry.confidence or 0) < confidence:
            entry.confidence = confidence
        if source == "honeypot" and (entry.metadata_json or {}).get("source") != "user_report":
            # Only auto-created records can be upgraded by the honeypot.
            if entry.metadata_json and entry.metadata_json.get("source") in ("honeypot", "honeypot_mentioned"):
                if scam_type and entry.scam_type == ScamType.GENERAL:
                    entry.scam_type = scam_enum
        if entry.metadata_json is not None:
            if channel:
                channels = set(entry.metadata_json.get("channels") or [])
                channels.add(channel)
                entry.metadata_json["channels"] = sorted(channels)
            if source == "honeypot" and entry.metadata_json.get("source") == "honeypot":
                entry.report_count = max(entry.report_count or 0, 1)
        return entry
    metadata = {"source": source, "auto": True}
    if channel:
        metadata["channels"] = [channel]
    entry = ScamNumber(
        phone_number=normalized,
        caller_name=None,
        scam_type=scam_enum,
        notes=notes,
        confidence=confidence,
        is_blocked=is_blocked,
        report_count=1 if source == "honeypot_mentioned" else 0,
        metadata_json=metadata,
    )
    db.add(entry)
    return entry


def register_contact(db: Session, conversation: Conversation, is_scam: bool = False, scam_type: Optional[str] = None) -> None:
    """Record the conversation's sender handle (and phone number, if any) as intel + scam number."""
    handle = conversation.peer_handle or ""
    if not handle:
        return
    normalized_handle = normalize_phone(handle) or handle.lower()
    existing = (
        db.query(IntelEntity)
        .filter_by(conversation_id=conversation.id, kind="sender_handle", value=handle.lower())
        .first()
    )
    if not existing:
        db.add(IntelEntity(
            conversation_id=conversation.id,
            kind="sender_handle",
            value=handle.lower(),
            raw_value=handle,
            source="conversation",
            confidence=1.0,
        ))

    if normalized_handle:
        phone_entity = (
            db.query(IntelEntity)
            .filter_by(conversation_id=conversation.id, kind="phone", value=normalized_handle)
            .first()
        )
        if not phone_entity:
            db.add(IntelEntity(
                conversation_id=conversation.id,
                kind="phone",
                value=normalized_handle,
                raw_value=handle,
                source="sender_handle",
                confidence=0.9,
                notes="Scammer sender handle",
            ))
        _upsert_phone_number(
            db,
            normalized_handle,
            confidence=0.75 if is_scam else 0.35,
            is_blocked=False,
            notes=f"Honeypot contact on {conversation.channel}",
            source="honeypot",
            channel=conversation.channel,
            scam_type=scam_type,
        )


def detect_pools(db: Session) -> dict:
    """Find scammer pools: one indicator (link, wallet, callback number...) used across many handles,
    plus handles sending the same opening script."""
    rows = db.query(IntelEntity, Conversation).join(
        Conversation, IntelEntity.conversation_id == Conversation.id
    ).filter(IntelEntity.kind.in_(SHARED_INDICATOR_KINDS)).all()

    groups: dict[tuple[str, str], dict] = {}
    for entity, conv in rows:
        key = (entity.kind, entity.value)
        group = groups.setdefault(key, {
            "kind": entity.kind,
            "value": entity.value,
            "handles": set(),
            "conversation_ids": set(),
            "channels": set(),
        })
        if conv.peer_handle:
            group["handles"].add(conv.peer_handle)
        group["conversation_ids"].add(conv.id)
        group["channels"].add(conv.channel)

    clusters = []
    for group in groups.values():
        if len(group["handles"]) >= 2 or len(group["conversation_ids"]) >= 2:
            clusters.append({
                "kind": group["kind"],
                "value": group["value"],
                "handles": sorted(group["handles"]),
                "conversation_ids": sorted(group["conversation_ids"]),
                "channels": sorted(group["channels"]),
                "handle_count": len(group["handles"]),
                "conversation_count": len(group["conversation_ids"]),
            })
    clusters.sort(key=lambda c: (-c["handle_count"], -c["conversation_count"], c["kind"]))

    # Same opening script from multiple handles (mass-run scam campaign)
    scripts: dict[str, dict] = {}
    conversations = db.query(Conversation).all()
    for conv in conversations:
        first = (
            db.query(ConversationMessage)
            .filter_by(conversation_id=conv.id, direction="inbound")
            .order_by(ConversationMessage.id.asc())
            .first()
        )
        if not first or not first.text:
            continue
        normalized = re.sub(r"[^a-z0-9 ]+", " ", first.text.lower())
        normalized = re.sub(r"\s+", " ", normalized).strip()
        if len(normalized) < 12:
            continue
        bucket = scripts.setdefault(normalized, {"script": first.text[:300], "handles": set(), "conversation_ids": set()})
        bucket["handles"].add(conv.peer_handle)
        bucket["conversation_ids"].add(conv.id)
    script_clusters = [
        {
            "script": bucket["script"],
            "handles": sorted(h for h in bucket["handles"] if h),
            "conversation_ids": sorted(bucket["conversation_ids"]),
            "handle_count": len(bucket["handles"]),
        }
        for bucket in scripts.values()
        if len(bucket["handles"]) >= 2
    ]
    script_clusters.sort(key=lambda c: -c["handle_count"])

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "clusters": clusters,
        "script_clusters": script_clusters,
    }


def build_tracked_url(token: str) -> str:
    base = getattr(settings, "TRACKED_LINK_BASE", "") or ""
    if not base:
        host = getattr(settings, "PUBLIC_HOST", "") or ""
        base = f"https://{host}" if host else ""
    if base:
        return f"{base.rstrip('/')}/t/{token}"
    return f"/t/{token}"
