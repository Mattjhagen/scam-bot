"""Multi-label scam classification engine.

Rule-based, deterministic and explainable: each category is supported by matched
phrases from the contact's inbound messages. Classification is an assessment,
not a legal determination. Nothing is forced when evidence is weak.
"""

import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import Contact, Conversation, ConversationMessage, ScamClassification

CATEGORIES = {
    "romance": "Romance scam",
    "financial": "Financial / investment scam",
    "investment_crypto": "Investment & cryptocurrency scam",
    "advance_fee": "Advance-fee fraud",
    "tech_support": "Technical support scam",
    "money_transfer": "Money transfer scam",
    "impersonation": "Impersonation scam",
    "phishing": "Phishing / account takeover",
    "employment": "Employment scam",
    "marketplace": "Marketplace / purchase scam",
    "extortion": "Extortion / blackmail",
    "charity_emergency": "Charity / emergency scam",
    "other_unknown": "Other / unknown",
}

LABELS = {
    "unclassified": "Unclassified",
    "insufficient_evidence": "Insufficient evidence",
    "suspicious": "Suspicious",
    "potential_scam": "Potential scam",
    "probable_scam": "Probable scam",
    "strong_indicators_of_fraud": "Strong indicators of fraud",
}

# (category, phrase, weight)
PHRASES = [
    # Romance
    ("romance", "soulmate", 0.35), ("romance", "my love", 0.3), ("romance", "my darling", 0.3),
    ("romance", "sweetheart", 0.25), ("romance", "i love you", 0.35), ("romance", "fell in love", 0.3),
    ("romance", "god brought us", 0.3), ("romance", "god brought you", 0.3), ("romance", "get to know you better", 0.25),
    ("romance", "dating site", 0.25), ("romance", "wrong number", 0.2), ("romance", "hey dear", 0.2),
    ("romance", "hello dear", 0.2), ("romance", "my dear", 0.2), ("romance", "missing you", 0.25),
    ("romance", "military", 0.3), ("romance", "deployed overseas", 0.35), ("romance", "stationed overseas", 0.35),
    ("romance", "widow", 0.15), ("romance", "overseas engineer", 0.3), ("romance", "doctor overseas", 0.3),
    ("romance", "travel expenses", 0.3), ("romance", "money for my flight", 0.35), ("romance", "flight ticket", 0.25),
    ("romance", "visit you", 0.2), ("romance", "come see you", 0.2), ("romance", "when we meet", 0.15),
    ("romance", "baby i need", 0.25), ("romance", "relationship", 0.2), ("romance", "marry me", 0.3),
    # Financial / investment
    ("financial", "investment", 0.25), ("financial", "invest", 0.2), ("financial", "trading group", 0.35),
    ("financial", "trading platform", 0.35), ("financial", "investment platform", 0.35), ("financial", "guaranteed return", 0.4),
    ("financial", "guaranteed returns", 0.4), ("financial", "guaranteed profit", 0.4), ("financial", "guaranteed income", 0.4),
    ("financial", "double your money", 0.4), ("financial", "roi", 0.25), ("financial", "forex", 0.3),
    ("financial", "cryptocurrency", 0.25), ("financial", "bitcoin", 0.2), ("financial", "usdt", 0.25),
    ("financial", "btc", 0.15), ("financial", "portfolio", 0.2), ("financial", "financial advisor", 0.25),
    ("financial", "financial adviser", 0.25), ("financial", "account manager", 0.15), ("financial", "signal group", 0.3),
    ("financial", "ponzi", 0.4), ("financial", "mining pool", 0.3), ("financial", "initial deposit", 0.3),
    ("financial", "minimum deposit", 0.35), ("financial", "start earning", 0.25), ("financial", "passive income", 0.25),
    ("financial", "profit", 0.15), ("financial", "advance fee", 0.35), ("financial", "processing fee", 0.15),
    ("financial", "crypto wallet", 0.3), ("financial", "wallet address", 0.25),
    # Money transfer
    ("money_transfer", "zelle", 0.35), ("money_transfer", "cash app", 0.35), ("money_transfer", "cashapp", 0.35),
    ("money_transfer", "venmo", 0.35), ("money_transfer", "wire transfer", 0.35), ("money_transfer", "bank transfer", 0.3),
    ("money_transfer", "gift card", 0.4), ("money_transfer", "itunes card", 0.4), ("money_transfer", "steam card", 0.4),
    ("money_transfer", "google play card", 0.4), ("money_transfer", "western union", 0.35), ("money_transfer", "moneygram", 0.35),
    ("money_transfer", "money order", 0.3), ("money_transfer", "send money", 0.25), ("money_transfer", "send me the money", 0.35),
    ("money_transfer", "transfer the money", 0.3), ("money_transfer", "forward the money", 0.4), ("money_transfer", "receive money", 0.25),
    ("money_transfer", "forward the package", 0.35), ("money_transfer", "use your bank account", 0.4),
    ("money_transfer", "receive and forward", 0.4), ("money_transfer", "send me funds", 0.3), ("money_transfer", "payment method", 0.15),
    ("money_transfer", "scratch the back", 0.3), ("money_transfer", "read me the code", 0.3),
    # Impersonation
    ("impersonation", "irs", 0.3), ("impersonation", "social security administration", 0.4),
    ("impersonation", "social security number", 0.25), ("impersonation", "medicare", 0.25),
    ("impersonation", "police department", 0.3), ("impersonation", "sheriff", 0.3), ("impersonation", "arrest warrant", 0.4),
    ("impersonation", "warrant", 0.25), ("impersonation", "court case", 0.2), ("impersonation", "fraud department", 0.3),
    ("impersonation", "your bank", 0.2), ("impersonation", "bank security", 0.25), ("impersonation", "microsoft support", 0.35),
    ("impersonation", "apple support", 0.3), ("impersonation", "tech support", 0.3), ("impersonation", "amazon support", 0.3),
    ("impersonation", "hr department", 0.25), ("impersonation", "your boss", 0.25), ("impersonation", "this is your son", 0.35),
    ("impersonation", "this is your grandson", 0.35), ("impersonation", "this is your granddaughter", 0.35),
    ("impersonation", "this is your daughter", 0.35), ("impersonation", "customs", 0.2), ("impersonation", "immigration", 0.25),
    ("impersonation", "government", 0.15), ("impersonation", "federal trade commission", 0.35), ("impersonation", "attorney general", 0.3),
    # Phishing / account takeover
    ("phishing", "verify your account", 0.4), ("phishing", "verify your identity", 0.35),
    ("phishing", "account has been suspended", 0.4), ("phishing", "account is locked", 0.4),
    ("phishing", "unusual login", 0.35), ("phishing", "suspicious login", 0.35), ("phishing", "click the link", 0.3),
    ("phishing", "click this link", 0.3), ("phishing", "login page", 0.3), ("phishing", "password", 0.2),
    ("phishing", "verification code", 0.35), ("phishing", "verification code", 0.35), ("phishing", "one-time code", 0.35),
    ("phishing", "one time code", 0.35), ("phishing", "otp", 0.35), ("phishing", "security code", 0.3),
    ("phishing", "account recovery", 0.35), ("phishing", "reset your password", 0.35), ("phishing", "confirm your details", 0.25),
    ("phishing", "update your payment", 0.3), ("phishing", "see attached", 0.2), ("phishing", "attached invoice", 0.25),
    ("phishing", "download the attachment", 0.25), ("phishing", "your account has been compromised", 0.35),
    # Employment
    ("employment", "job offer", 0.3), ("employment", "work from home", 0.25), ("employment", "remote job", 0.3),
    ("employment", "remote position", 0.25), ("employment", "recruiter", 0.25), ("employment", "recruitment", 0.2),
    ("employment", "hiring manager", 0.25), ("employment", "weekly pay", 0.2), ("employment", "salary", 0.15),
    ("employment", "training fee", 0.35), ("employment", "application fee", 0.3), ("employment", "upfront fee", 0.3),
    ("employment", "buy your equipment", 0.4), ("employment", "purchase equipment", 0.35), ("employment", "equipment check", 0.4),
    ("employment", "send you a check", 0.4), ("employment", "receive checks", 0.35), ("employment", "money mule", 0.45),
    ("employment", "reship", 0.35), ("employment", "package reshipping", 0.4), ("employment", "personal assistant", 0.3),
    # Marketplace
    ("marketplace", "overpayment", 0.35), ("marketplace", "shipping fee", 0.25), ("marketplace", "courier fee", 0.25),
    ("marketplace", "escrow", 0.3), ("marketplace", "purchase protection", 0.25), ("marketplace", "send the item", 0.25),
    ("marketplace", "marketplace", 0.15), ("marketplace", "buyer", 0.12), ("marketplace", "seller", 0.12),
    ("marketplace", "i paid you", 0.3), ("marketplace", "payment confirmation", 0.3), ("marketplace", "extra money", 0.25),
    ("marketplace", "refund the difference", 0.35), ("marketplace", "ebay", 0.2), ("marketplace", "craigslist", 0.2),
    ("marketplace", "facebook marketplace", 0.3), ("marketplace", "is the item still available", 0.2), ("marketplace", "sold my item", 0.2),
    # Extortion
    ("extortion", "sextortion", 0.5), ("extortion", "webcam", 0.3), ("extortion", "i have your contacts", 0.4),
    ("extortion", "expose you", 0.4), ("extortion", "expose your", 0.35), ("extortion", "publish your", 0.4),
    ("extortion", "send nudes", 0.4), ("extortion", "photos of you", 0.3), ("extortion", "i recorded", 0.3),
    ("extortion", "blackmail", 0.5), ("extortion", "ruin your life", 0.4), ("extortion", "tell your family", 0.35),
    ("extortion", "pay me or", 0.4), ("extortion", "i will share", 0.3), ("extortion", "i know where you live", 0.4),
    ("extortion", "hacked your", 0.35), ("extortion", "compromising", 0.3), ("extortion", "i have a video", 0.35),
    ("extortion", "i have photos", 0.35),
    # Charity / emergency
    ("charity_emergency", "donate", 0.25), ("charity_emergency", "donation", 0.25), ("charity_emergency", "charity", 0.25),
    ("charity_emergency", "fundraiser", 0.3), ("charity_emergency", "go fund me", 0.35), ("charity_emergency", "gofundme", 0.35),
    ("charity_emergency", "disaster relief", 0.4), ("charity_emergency", "hurricane", 0.25), ("charity_emergency", "earthquake", 0.25),
    ("charity_emergency", "flood", 0.2), ("charity_emergency", "relief fund", 0.35), ("charity_emergency", "medical emergency", 0.35),
    ("charity_emergency", "surgery", 0.2), ("charity_emergency", "hospital bill", 0.3), ("charity_emergency", "cancer treatment", 0.3),
    ("charity_emergency", "emergency bill", 0.3), ("charity_emergency", "help me pay", 0.25), ("charity_emergency", "sick mother", 0.2),
    # Investment / cryptocurrency (overlaps financial on purpose)
    ("investment_crypto", "cryptocurrency", 0.3), ("investment_crypto", "bitcoin", 0.25),
    ("investment_crypto", "crypto", 0.2), ("investment_crypto", "usdt", 0.3), ("investment_crypto", "ethereum", 0.25),
    ("investment_crypto", "forex", 0.3), ("investment_crypto", "trading platform", 0.35),
    ("investment_crypto", "trading group", 0.3), ("investment_crypto", "investment platform", 0.35),
    ("investment_crypto", "investment", 0.2), ("investment_crypto", "guaranteed returns", 0.4),
    ("investment_crypto", "guaranteed profit", 0.4), ("investment_crypto", "double your money", 0.4),
    ("investment_crypto", "mining pool", 0.3), ("investment_crypto", "signal group", 0.3),
    ("investment_crypto", "wallet address", 0.25), ("investment_crypto", "seed phrase", 0.45),
    # Advance-fee fraud (overlaps financial and money_transfer)
    ("advance_fee", "advance fee", 0.45), ("advance_fee", "upfront fee", 0.35),
    ("advance_fee", "processing fee", 0.3), ("advance_fee", "release fee", 0.4),
    ("advance_fee", "clearance fee", 0.4), ("advance_fee", "customs fee", 0.4),
    ("advance_fee", "delivery fee", 0.3), ("advance_fee", "activation fee", 0.35),
    ("advance_fee", "transfer fee", 0.3), ("advance_fee", "small fee", 0.3),
    ("advance_fee", "pay the fee", 0.4), ("advance_fee", "pay to receive", 0.4),
    ("advance_fee", "inheritance", 0.3), ("advance_fee", "beneficiary", 0.25),
    ("advance_fee", "lottery", 0.3), ("advance_fee", "prize fee", 0.4),
    ("advance_fee", "claim your prize", 0.3), ("advance_fee", "overdue payment", 0.25),
    ("advance_fee", "tax payment", 0.3), ("advance_fee", "taxes before", 0.35),
    # Technical support (overlaps impersonation and phishing)
    ("tech_support", "tech support", 0.4), ("tech_support", "microsoft support", 0.4),
    ("tech_support", "apple support", 0.35), ("tech_support", "remote access", 0.4),
    ("tech_support", "teamviewer", 0.4), ("tech_support", "anydesk", 0.4),
    ("tech_support", "remote desktop", 0.35), ("tech_support", "your computer is infected", 0.45),
    ("tech_support", "computer has a virus", 0.45), ("tech_support", "virus alert", 0.4),
    ("tech_support", "security alert", 0.3), ("tech_support", "windows support", 0.4),
    ("tech_support", "install this software", 0.25), ("tech_support", "allow remote access", 0.4),
]

# Phrases that argue against a category. Recorded as contradictory evidence; they never delete history.
CONTRADICTORY_PHRASES = [
    ("financial", "not an investment", 0.25), ("financial", "no investment", 0.25),
    ("financial", "no guaranteed returns", 0.25), ("financial", "i am not a financial advisor", 0.2),
    ("investment_crypto", "no crypto", 0.25), ("investment_crypto", "not a cryptocurrency", 0.25),
    ("investment_crypto", "no wallet", 0.2), ("investment_crypto", "i do not trade", 0.2),
    ("advance_fee", "no fee", 0.3), ("advance_fee", "no fees", 0.3), ("advance_fee", "free of charge", 0.25),
    ("advance_fee", "no payment required", 0.3), ("advance_fee", "i do not need money", 0.25),
    ("advance_fee", "i will not ask for money", 0.3),
    ("tech_support", "i do not work for microsoft", 0.25), ("tech_support", "no remote access", 0.25),
    ("tech_support", "your computer is fine", 0.25), ("tech_support", "no virus", 0.2),
    ("romance", "i am not looking for a relationship", 0.25), ("romance", "just friends", 0.2),
    ("money_transfer", "no money", 0.25), ("money_transfer", "i did not send money", 0.2),
    ("phishing", "do not share your password", 0.25), ("phishing", "never share your code", 0.25),
    ("employment", "no fee to apply", 0.25), ("employment", "we never charge", 0.25),
    ("charity_emergency", "no donation needed", 0.25), ("charity_emergency", "not asking for money", 0.25),
]

GENERIC_PHRASES = [
    ("act now", 0.1), ("urgent", 0.08), ("do not tell anyone", 0.2), ("don't tell anyone", 0.2),
    ("keep this between us", 0.15), ("confidential", 0.08), ("kindly", 0.08), ("congratulations", 0.1),
    ("you have won", 0.2), ("claim your prize", 0.2), ("final notice", 0.12), ("limited time", 0.08),
    ("whatsapp me", 0.08), ("telegram", 0.08), ("send your full name", 0.12), ("send your address", 0.15),
    ("date of birth", 0.12), ("gift card", 0.15),
]

_WORD_PHRASE_RE = re.compile(r"^[a-z0-9\s\-']+$")


def _matches(phrase: str, text: str) -> bool:
    if _WORD_PHRASE_RE.match(phrase):
        return re.search(r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])", text) is not None
    return phrase in text


def label_for(confidence: float, has_category: bool, message_count: int, generic_strength: float = 0.0) -> str:
    if message_count == 0:
        return "unclassified"
    if not has_category:
        if generic_strength >= 0.2:
            return "suspicious"
        return "insufficient_evidence"
    if confidence >= 0.75:
        return "strong_indicators_of_fraud"
    if confidence >= 0.55:
        return "probable_scam"
    if confidence >= 0.3:
        return "potential_scam"
    return "suspicious"


def _contradictions(category: str, texts: list[tuple[int, str]]) -> list[dict]:
    found: list[dict] = []
    for cat, phrase, weight in CONTRADICTORY_PHRASES:
        if cat != category:
            continue
        hits = [(mid, txt) for mid, txt in texts if _matches(phrase, txt)]
        if hits:
            for mid, txt in hits:
                found.append({
                    "phrase": phrase, "weight": weight, "category": category,
                    "message_id": mid, "quote": txt[:180],
                })
    return found


def classify_texts(messages: list[tuple[int, str]]) -> dict:
    """Classify a list of (message_id, inbound_text). Returns multi-label assessment.

    Confidence is heuristic rule strength, not a calibrated statistical probability.
    """
    texts = [(mid, (txt or "").lower()) for mid, txt in messages if txt]
    if not texts:
        return {
            "primary_category": "other_unknown", "primary_label": "Unclassified",
            "secondary_categories": [], "confidence": 0.0, "label": "unclassified",
            "categories": {}, "generic_evidence": [], "message_count": 0,
            "confidence_type": "heuristic", "calibrated_probability": None,
            "evidence_details": {}, "contradictory_evidence": [], "category_scores": {},
        }
    hits: dict[str, dict] = {}
    for category, phrase, weight in PHRASES:
        found = [ (mid, txt) for mid, txt in texts if _matches(phrase, txt)]
        if not found:
            continue
        entry = hits.setdefault(category, {"weight": 0.0, "evidence": [], "message_ids": [], "details": []})
        entry["weight"] += weight
        entry["evidence"].append(phrase)
        for mid, txt in found:
            if mid not in entry["message_ids"]:
                entry["message_ids"].append(mid)
            entry["details"].append({
                "phrase": phrase, "weight": weight, "message_id": mid, "quote": txt[:180],
            })
    generic_evidence = []
    generic_strength = 0.0
    for phrase, weight in GENERIC_PHRASES:
        if any(_matches(phrase, txt) for _, txt in texts):
            generic_strength += weight
            generic_evidence.append(phrase)

    categories: dict[str, dict] = {}
    evidence_details: dict[str, list[dict]] = {}
    contradictory_evidence: list[dict] = []
    for category, entry in hits.items():
        raw_confidence = round(min(1.0, 0.12 + entry["weight"]), 3)
        contradictions = _contradictions(category, texts)
        # Contradictions lower confidence modestly and are recorded, but a single denial must not
        # erase direct evidence that is still present in the message history.
        penalty = round(min(0.12, sum(c["weight"] for c in contradictions)), 3) if contradictions else 0.0
        confidence = round(max(0.0, raw_confidence - penalty), 3)
        contradictory_evidence.extend(contradictions)
        evidence_details[category] = entry["details"][:20]
        categories[category] = {
            "category": category,
            "display_name": CATEGORIES.get(category, category),
            "confidence": confidence,
            "confidence_type": "heuristic",
            "calibrated_probability": None,
            "confidence_before_contradictions": raw_confidence,
            "contradiction_score": penalty,
            "evidence": entry["evidence"][:12],
            "evidence_details": entry["details"][:20],
            "supporting_message_ids": entry["message_ids"][-20:],
            "contradictory_evidence": contradictions[:12],
        }
    ordered = sorted(categories.values(), key=lambda c: c["confidence"], reverse=True)
    # Only keep categories with real support (weight >= 0.2 -> confidence >= 0.32)
    strong = [c for c in ordered if c["confidence"] >= 0.3]
    if strong:
        primary = strong[0]
        secondary = [c["category"] for c in strong[1:] if c["confidence"] >= 0.3]
        label = label_for(primary["confidence"], True, len(texts), generic_strength)
        return {
            "primary_category": primary["category"],
            "primary_label": CATEGORIES.get(primary["category"], primary["category"]),
            "secondary_categories": secondary,
            "confidence": primary["confidence"],
            "confidence_type": "heuristic",
            "calibrated_probability": None,
            "label": label,
            "categories": categories,
            "evidence_details": evidence_details,
            "contradictory_evidence": contradictory_evidence,
            "category_scores": {c["category"]: c for c in ordered},
            "generic_evidence": generic_evidence,
            "message_count": len(texts),
        }
    # No category reached the threshold: do not force one.
    generic_conf = round(min(0.29, 0.1 + generic_strength), 3) if generic_strength else 0.0
    label = label_for(generic_conf, False, len(texts), generic_strength)
    return {
        "primary_category": "other_unknown" if generic_strength >= 0.2 else "unclassified",
        "primary_label": CATEGORIES["other_unknown"] if generic_strength >= 0.2 else "Unclassified",
        "secondary_categories": [], "confidence": generic_conf, "label": label,
        "confidence_type": "heuristic", "calibrated_probability": None,
        "categories": categories, "evidence_details": evidence_details,
        "contradictory_evidence": contradictory_evidence,
        "category_scores": {c["category"]: c for c in ordered},
        "generic_evidence": generic_evidence, "message_count": len(texts),
    }


def _signature(result: dict) -> str:
    return "|".join(sorted([result["primary_category"]] + [c for c in result.get("secondary_categories", [])])) + ":" + result["label"]


def classify_contact(db: Session, contact: Contact, commit: bool = True) -> dict:
    """Recompute classification from all inbound messages of this contact only."""
    contact_convs = _contact_conversations(db, contact)
    conv_ids = [c.id for c in contact_convs]
    rows = []
    if conv_ids:
        rows = (
            db.query(ConversationMessage)
            .filter(ConversationMessage.conversation_id.in_(conv_ids), ConversationMessage.direction == "inbound")
            .order_by(ConversationMessage.id.asc())
            .all()
        )
    result = classify_texts([(m.id, m.text or "") for m in rows])

    current = db.query(ScamClassification).filter_by(contact_id=contact.id, is_current=True).all()
    old_sig = _signature({
        "primary_category": next((r.category for r in current if r.is_primary), "unclassified"),
        "secondary_categories": [r.category for r in current if not r.is_primary],
        "label": current[0].label if current else "unclassified",
    }) if current else None
    new_sig = _signature(result)
    if old_sig != new_sig:
        for row in current:
            row.is_current = False
            row.updated_at = datetime.now(timezone.utc)
        now = datetime.now(timezone.utc)
        entries = [(result["primary_category"], result["confidence"], result["label"], True)]
        cats = result.get("categories", {})
        for cat in result.get("secondary_categories", []):
            entries.append((cat, cats.get(cat, {}).get("confidence", 0.0), result["label"], False))
        stored = []
        for cat, conf, label, is_primary in entries:
            if cat == "unclassified" and not result.get("categories"):
                continue
            info = cats.get(cat, {})
            row = ScamClassification(
                contact_id=contact.id, category=cat, confidence=conf,
                supporting_message_ids=info.get("supporting_message_ids", []),
                is_primary=is_primary, is_current=True, label=label, created_at=now, updated_at=now,
            )
            db.add(row)
            stored.append(row)
        # Always keep a history marker when the label changes but no category row exists
        if not stored and result["label"] in ("suspicious", "unclassified", "insufficient_evidence"):
            row = ScamClassification(
                contact_id=contact.id, category="other_unknown", confidence=result["confidence"],
                supporting_message_ids=[m.id for m in rows][-10:], is_primary=True, is_current=True,
                label=result["label"], created_at=now, updated_at=now,
            )
            db.add(row)
    meta = dict(contact.metadata_json or {})
    previous_review = ((meta.get("classification") or {}).get("operator_review") or {})
    now_iso = datetime.now(timezone.utc).isoformat()
    snapshot = {
        "primary_category": result["primary_category"],
        "primary_label": result["primary_label"],
        "secondary_categories": result["secondary_categories"],
        "confidence": result["confidence"],
        "confidence_type": "heuristic",
        "calibrated_probability": None,
        "label": result["label"],
        "evidence_details": result.get("evidence_details", {}),
        "contradictory_evidence": result.get("contradictory_evidence", []),
        "message_count": result.get("message_count", 0),
        "updated_at": now_iso,
    }
    history = list(meta.get("classification_history") or [])
    if old_sig != new_sig:
        history.append(snapshot)
        history = history[-25:]
    meta["classification_history"] = history
    meta["classification"] = {
        **snapshot,
        "operator_review": previous_review or {
            "status": "unreviewed", "reviewed_by": None, "note": None, "reviewed_at": None,
        },
    }
    contact.metadata_json = meta
    if commit:
        db.commit()
    return result


def set_operator_review(
    db: Session, contact_id: int, review_status: str = "reviewed", reviewer: Optional[str] = None,
    note: Optional[str] = None, commit: bool = True,
) -> Optional[dict]:
    """Record an operator's review without changing the evidence-based heuristic score."""
    contact = db.query(Contact).filter_by(id=contact_id).first()
    if contact is None:
        return None
    meta = dict(contact.metadata_json or {})
    classification = dict(meta.get("classification") or {})
    review = {
        "status": (review_status or "reviewed").strip()[:40],
        "reviewed_by": (reviewer or "operator")[:120],
        "note": (note or "")[:1000] or None,
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
    }
    classification["operator_review"] = review
    meta["classification"] = classification
    contact.metadata_json = meta
    if commit:
        db.commit()
    return review


def _contact_conversations(db: Session, contact: Contact) -> list[Conversation]:
    """All conversations linked to this contact inside its own project boundary."""
    try:
        from ..memory.contact_memory import contact_conversations
        return contact_conversations(db, contact)
    except Exception:
        rows = db.query(Conversation).all()
        return [conv for conv in rows if (conv.metadata_json or {}).get("contact_id") == contact.id]


def current_classification(db: Session, contact_id: int) -> dict:
    rows = (
        db.query(ScamClassification)
        .filter_by(contact_id=contact_id, is_current=True)
        .order_by(ScamClassification.is_primary.desc(), ScamClassification.confidence.desc())
        .all()
    )
    primary = next((r for r in rows if r.is_primary), None)
    contact = db.query(Contact).filter_by(id=contact_id).first()
    meta_cls = ((contact.metadata_json or {}).get("classification") if contact else None) or {}
    base = {
        "confidence_type": "heuristic",
        "calibrated_probability": None,
        "evidence_details": meta_cls.get("evidence_details") or {},
        "contradictory_evidence": meta_cls.get("contradictory_evidence") or [],
        "operator_review": meta_cls.get("operator_review") or {
            "status": "unreviewed", "reviewed_by": None, "note": None, "reviewed_at": None,
        },
    }
    if not primary:
        return {
            "primary_category": None, "primary_label": None, "secondary_categories": [],
            "confidence": 0.0, "label": "unclassified", "first_detected_at": None,
            "last_classified_at": None, **base,
        }
    return {
        "primary_category": primary.category,
        "primary_label": CATEGORIES.get(primary.category, primary.category),
        "secondary_categories": [r.category for r in rows if not r.is_primary],
        "secondary_labels": [CATEGORIES.get(r.category, r.category) for r in rows if not r.is_primary],
        "confidence": primary.confidence,
        "label": LABELS.get(primary.label, primary.label),
        "status": primary.label,
        "first_detected_at": primary.created_at.isoformat() if primary.created_at else None,
        "last_classified_at": primary.updated_at.isoformat() if primary.updated_at else None,
        **base,
    }


def classification_history(db: Session, contact_id: int) -> list[dict]:
    rows = (
        db.query(ScamClassification)
        .filter_by(contact_id=contact_id)
        .order_by(ScamClassification.id.desc())
        .limit(100)
        .all()
    )
    return [{
        "id": r.id, "category": r.category, "display_name": CATEGORIES.get(r.category, r.category),
        "confidence": r.confidence, "confidence_type": "heuristic", "calibrated_probability": None,
        "label": LABELS.get(r.label, r.label), "status": r.label,
        "is_primary": bool(r.is_primary), "is_current": bool(r.is_current),
        "supporting_message_ids": r.supporting_message_ids or [],
        "created_at": r.created_at.isoformat() if r.created_at else None,
    } for r in rows]


def classification_snapshots(db: Session, contact_id: int) -> list[dict]:
    """Evidence/contradiction snapshots captured when the classification changed."""
    contact = db.query(Contact).filter_by(id=contact_id).first()
    rows = ((contact.metadata_json or {}).get("classification_history") if contact else None) or []
    return [s for s in rows if isinstance(s, dict)]
