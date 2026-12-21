"""Lead scoring for Honeypot Distribution Center opportunities (0-100, explainable).

Safety and platform rules always win: when a platform does not permit an external
research phone number, the score is capped regardless of potential scam volume.
"""

FACTORS = [
    ("relevance", "Relevance to scam research", 0.20),
    ("volume_likelihood", "Likelihood of suspicious unsolicited contacts", 0.15),
    ("legitimacy", "Legitimacy of publication", 0.18),
    ("audience_quality", "Audience quality", 0.12),
    ("reputation", "Platform reputation", 0.10),
    ("privacy_safety", "Privacy safety (higher = safer)", 0.09),
    ("false_positive_resistance", "False-positive resistance (higher = safer)", 0.08),
    ("cost_efficiency", "Publication cost efficiency (higher = cheaper)", 0.05),
    ("ease", "Ease of implementation", 0.03),
]

RATINGS = [
    (80, "Excellent"),
    (65, "Good"),
    (50, "Moderate"),
    (35, "Poor"),
    (0, "Not recommended"),
]

RATING_ACTIONS = {
    "Excellent": "Good candidate: publish from the admin account after a final policy check, then record the placement in the Distribution Tracker.",
    "Good": "Suitable if the platform rules still allow it: review the terms, publish manually, and record the placement.",
    "Moderate": "Use only after manual review: verify the policy and source before publishing anything.",
    "Poor": "Low value or high friction: keep as a backup, or use only for a direct partnership inquiry.",
    "Not recommended": "Do not publish the honeypot number here. Platform rules or evidence requirements do not allow it (or the policy is not verified).",
}

DEFAULT_FACTORS = {
    "relevance": 5.0, "volume_likelihood": 3.0, "legitimacy": 3.0, "audience_quality": 3.0,
    "reputation": 4.0, "privacy_safety": 3.0, "false_positive_resistance": 3.0,
    "cost_efficiency": 8.0, "ease": 5.0,
}


def _clamp(value, lo=0.0, hi=10.0) -> float:
    try:
        return max(lo, min(hi, float(value)))
    except (TypeError, ValueError):
        return lo


def normalize_factors(factors=None) -> dict:
    out = {}
    for key, _, _ in FACTORS:
        out[key] = _clamp((factors or {}).get(key, DEFAULT_FACTORS.get(key, 0)))
    return out


def rating_for(score: float) -> str:
    for threshold, label in RATINGS:
        if score >= threshold:
            return label
    return "Not recommended"


def score_opportunity(opportunity, factors=None) -> dict:
    """Return score, rating, factor breakdown, why/disadvantages and recommended action.

    Works on a dict or a model object (reads attributes).
    """
    def get(name, default=None):
        if isinstance(opportunity, dict):
            return opportunity.get(name, default)
        return getattr(opportunity, name, default)

    f = normalize_factors(factors if factors is not None else get("score_factors"))
    raw = sum(f[key] * weight for key, _, weight in FACTORS) * 10.0
    score = round(max(0.0, min(100.0, raw)), 1)

    why: list[str] = []
    disadvantages: list[str] = []

    permitted = get("phone_numbers_permitted")
    verification = (get("verification_status") or "").lower()
    category = (get("category") or "").lower()
    outreach_only = "partnership" in category

    strong = [label for key, label, _ in FACTORS if f[key] >= 7.5]
    weak = [label for key, label, _ in FACTORS if f[key] <= 3.5]
    if strong:
        why.append("Strong on: " + ", ".join(strong[:4]) + ".")
    if weak:
        disadvantages.append("Weak on: " + ", ".join(weak[:4]) + ".")

    policy_note = (get("tos_considerations") or "").strip()
    if permitted is True and verification in ("verified", "verified_policy"):
        why.append("Verified source shows external research contact numbers are allowed.")
        for text in _split_notes(policy_note)[:2]:
            why.append(text)
    elif permitted is False:
        disadvantages.append("External research/honeypot phone numbers are NOT permitted as a public listing here (or the policy is not verified).")
        if outreach_only:
            disadvantages.append("This channel is for a direct partnership inquiry only, not for publishing the number.")
        for text in _split_notes(policy_note)[:3]:
            disadvantages.append(text)
    else:
        disadvantages.append("Policy on external research phone numbers is not verified.")

    if verification not in ("verified", "verified_policy"):
        disadvantages.append("Verification is incomplete: policy and source must be reviewed by an administrator.")

    raw_rating = rating_for(score)
    if permitted is not True or verification not in ("verified", "verified_policy"):
        # Hard safety cap: potential volume can never override rules or unverified policy.
        score = min(score, 25.0)
        rating = "Not recommended"
        why_inserted = False
    else:
        rating = raw_rating
        why_inserted = True

    if not why_inserted:
        why.append("Safety cap applied: platform permission and verified source are required before a lead can be recommended.")

    action = RATING_ACTIONS[rating]
    if permitted is not True and outreach_only:
        action = "Do not publish the honeypot number here. You may send the research collaboration email to ask whether a partnership is possible."
    elif permitted is not True and verification not in ("verified", "verified_policy"):
        action = "Research this platform manually first. Do not publish the number until a source confirms it is allowed."

    if not why:
        why.append("General suitability factors are balanced; no strong advantage was recorded.")
    if not disadvantages:
        disadvantages.append("No major disadvantage found, but check the platform rules again before publishing and keep the listing current.")

    return {
        "score": round(score, 1),
        "raw_score": round(raw, 1),
        "rating": rating,
        "factors": f,
        "why_recommended": " ".join(why)[:1500],
        "disadvantages": " ".join(dict.fromkeys(disadvantages))[:1500],
        "recommended_action": action,
        "safety_cap_applied": not why_inserted,
    }


def _split_notes(text: str) -> list[str]:
    parts = [p.strip(" -;") for p in str(text or "").replace("\n", " ").split("|")]
    return [p for p in parts if p]
