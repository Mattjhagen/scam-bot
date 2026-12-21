"""Synthetic Persona Manager: generates and stores fictional test identities.

All records are labeled SYNTHETIC. They are stored in separate tables
(synthetic_personas, synthetic_test_sessions) and are never linked to Contact,
Conversation, Evidence or Case records. Fictional background and conversation
style come from local pools; address data is requested from the optional
FakeAddressGenerator.com adapter and is stored only when the provider returns it.
"""

import random
import secrets
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import SyntheticPersona, SyntheticTestSession
from ..integrations import fakeaddressgenerator as fag

SYNTHETIC_LABEL = "SYNTHETIC - NOT REAL DATA"
SESSION_LABEL = "SYNTHETIC TEST CONVERSATION"
ALLOWED_USES = ["development", "qa_testing", "demo", "testing_conversational_memory", "testing_persona_consistency"]
FORBIDDEN_USES = [
    "financial_applications", "kyc", "account_registration", "official_identity_verification",
    "impersonating_a_real_person", "contacting_real_people",
]

FIRST_NAMES = ["Margaret", "Walter", "Doris", "Harold", "Evelyn", "Frank", "Betty", "Arthur", "Gloria", "Stanley"]
LAST_NAMES = ["Synthetic", "Testerson", "Sampleton", "Placeholder", "Mockley", "Demofield", "Fictitious", "Trialwood"]
BACKGROUNDS = [
    "Retired school bus driver who enjoys talking about grandchildren and gardening. Fictional test profile.",
    "Former librarian who likes crossword puzzles, tea and long phone calls with old friends. Fictional test profile.",
    "Retired postal worker who spends weekends fishing and repairing old radios. Fictional test profile.",
    "Part-time volunteer at a community garden who loves baking and chatting about the weather. Fictional test profile.",
    "Retired tailor who collects stamps and tells long stories about the old neighborhood. Fictional test profile.",
]
INTERESTS_POOL = [
    ["gardening", "baking", "crossword puzzles"],
    ["fishing", "old radio shows", "woodworking"],
    ["stamps", "bird watching", "knitting"],
    ["cooking", "family photo albums", "walking in the park"],
    ["jigsaw puzzles", "tea", "community volunteering"],
]
STYLES = [
    "Polite, slightly hard of hearing, short sentences, asks for repeats, never confrontational.",
    "Warm and chatty, a little confused by technology, asks simple clarifying questions.",
    "Slow and careful, repeats details back to confirm, easily distracted by daily routines.",
    "Friendly and trusting, uses plain words, asks for things to be written out clearly.",
    "Soft-spoken and cautious with money, asks a relative for advice before deciding.",
]
TEST_TITLES = ["QA memory test", "Demo conversation", "Persistency check", "Persona style test"]


class SyntheticPersonaError(ValueError):
    pass


def _new_uid(prefix: str) -> str:
    return f"{prefix}-" + secrets.token_hex(5).upper()


def _rand(rng: random.Random, items):
    return items[rng.randrange(len(items))]


def _profile_rng(uid: str, seed: Optional[int]) -> random.Random:
    return random.Random(seed if seed is not None else uid)


def _build_profile(uid: str, country: str, seed: Optional[int], provider_result: dict) -> dict:
    rng = _profile_rng(uid, seed)
    fields = (provider_result or {}).get("fields") or {}
    display_name = fields.get("display_name")
    if not display_name or len(display_name.strip()) < 2:
        display_name = f"{_rand(rng, FIRST_NAMES)} {_rand(rng, LAST_NAMES)}"
    background = _rand(rng, BACKGROUNDS)
    interests = list(_rand(rng, INTERESTS_POOL))
    style = _rand(rng, STYLES)
    status = (provider_result or {}).get("status", "unavailable")
    address = None
    if provider_result and provider_result.get("ok"):
        address = {
            "street": fields.get("street"),
            "city": fields.get("city"),
            "state": fields.get("state"),
            "zip": fields.get("zip"),
            "country": fields.get("country") or country,
            "is_synthetic": True,
            "label": SYNTHETIC_LABEL,
            "note": "Synthetic test address from provider. Not a verified residential address.",
            "provider": fag.PROVIDER_NAME,
            "provider_endpoint": provider_result.get("endpoint"),
            "fetched_at": provider_result.get("fetched_at"),
            "cached": bool(provider_result.get("cached")),
            "missing_fields": provider_result.get("missing_fields", []),
        }
    config = {
        "synthetic": True,
        "label": SYNTHETIC_LABEL,
        "provider": fag.PROVIDER_NAME,
        "provider_status": status,
        "provider_note": (provider_result or {}).get("note", ""),
        "response_schema_verified": False,
        "allowed_uses": ALLOWED_USES,
        "forbidden_uses": FORBIDDEN_USES,
        "never_use_for": "KYC, financial applications, account registration or official identity verification",
        "address_is_verified_residential": False,
        "conversation_style": style,
    }
    return {
        "display_name": display_name[:200],
        "background": background,
        "interests": interests,
        "conversation_style": style[:240],
        "config": config,
        "address": address,
    }


def _apply_provider_address(address: Optional[dict], provider_result: dict) -> Optional[dict]:
    """Keep only provider fields (already labeled synthetic)."""
    if address is None:
        return None
    if not provider_result.get("ok"):
        return None
    return address


def create_persona(db: Session, country: str = "United States", seed: Optional[int] = None, provider_result: Optional[dict] = None) -> SyntheticPersona:
    country = (country or "United States").strip()[:80]
    provider_result = provider_result if provider_result is not None else fag.generate_synthetic_address(country)
    uid = _new_uid("SYN")
    profile = _build_profile(uid, country, seed, provider_result)
    row = SyntheticPersona(
        persona_uid=uid,
        display_name=profile["display_name"],
        country=country,
        address_json=profile["address"] or {},
        background=profile["background"],
        interests_json=profile["interests"],
        conversation_style=profile["conversation_style"],
        config_json=profile["config"],
        provider=fag.PROVIDER_NAME,
        provider_status=(provider_result or {}).get("status", "unavailable"),
        provider_raw_json=(provider_result or {}).get("raw") or {},
        synthetic_label=SYNTHETIC_LABEL,
        is_synthetic=True,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def reset_persona(db: Session, persona: SyntheticPersona, country: Optional[str] = None, seed: Optional[int] = None, provider_result: Optional[dict] = None) -> SyntheticPersona:
    """Regenerate fictional details while keeping the same persona_uid; clears test session messages."""
    country = (country or persona.country or "United States").strip()[:80]
    provider_result = provider_result if provider_result is not None else fag.generate_synthetic_address(country)
    profile = _build_profile(persona.persona_uid, country, seed, provider_result)
    persona.display_name = profile["display_name"]
    persona.country = country
    persona.address_json = profile["address"] or {}
    persona.background = profile["background"]
    persona.interests_json = profile["interests"]
    persona.conversation_style = profile["conversation_style"]
    persona.config_json = profile["config"]
    persona.provider_status = (provider_result or {}).get("status", "unavailable")
    persona.provider_raw_json = (provider_result or {}).get("raw") or {}
    persona.synthetic_label = SYNTHETIC_LABEL
    persona.is_synthetic = True
    persona.updated_at = datetime.now(timezone.utc)
    for session in db.query(SyntheticTestSession).filter_by(persona_id=persona.id).all():
        session.messages_json = []
        session.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(persona)
    return persona


def delete_persona(db: Session, persona: SyntheticPersona) -> None:
    db.query(SyntheticTestSession).filter_by(persona_id=persona.id).delete()
    db.delete(persona)
    db.commit()


def assign_to_session(db: Session, persona: SyntheticPersona, title: Optional[str] = None, session_id: Optional[int] = None) -> SyntheticTestSession:
    """Attach this synthetic persona to a separate test conversation (never a real Conversation record)."""
    session = None
    if session_id is not None:
        session = db.query(SyntheticTestSession).filter_by(id=session_id).first()
        if not session:
            raise SyntheticPersonaError("Test session not found")
        session.persona_id = persona.id
        session.updated_at = datetime.now(timezone.utc)
    else:
        clean_title = (title or "").strip()[:200] or TEST_TITLES[persona.id % len(TEST_TITLES)]
        session = SyntheticTestSession(
            session_uid=_new_uid("SYNTS"),
            persona_id=persona.id,
            title=clean_title,
            messages_json=[],
            synthetic_label=SESSION_LABEL,
        )
        db.add(session)
    db.commit()
    db.refresh(session)
    return session


def serialize_persona(db: Session, row: SyntheticPersona) -> dict:
    sessions = db.query(SyntheticTestSession).filter_by(persona_id=row.id).order_by(SyntheticTestSession.id.desc()).all()
    return {
        "id": row.id,
        "persona_uid": row.persona_uid,
        "display_name": row.display_name,
        "country": row.country,
        "address": row.address_json or None,
        "background": row.background,
        "interests": row.interests_json or [],
        "conversation_style": row.conversation_style,
        "config": row.config_json or {},
        "provider": row.provider,
        "provider_status": row.provider_status,
        "provider_raw": row.provider_raw_json or None,
        "is_synthetic": True,
        "synthetic": True,
        "label": SYNTHETIC_LABEL,
        "synthetic_label": row.synthetic_label or SYNTHETIC_LABEL,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "sessions": [serialize_session(s) for s in sessions],
    }


def serialize_session(session: SyntheticTestSession) -> dict:
    return {
        "id": session.id,
        "session_uid": session.session_uid,
        "persona_id": session.persona_id,
        "title": session.title,
        "messages": session.messages_json or [],
        "is_synthetic": True,
        "label": SESSION_LABEL,
        "synthetic_label": session.synthetic_label or SESSION_LABEL,
        "created_at": session.created_at.isoformat() if session.created_at else None,
        "updated_at": session.updated_at.isoformat() if session.updated_at else None,
    }


def list_personas(db: Session, limit: int = 100, offset: int = 0) -> list[dict]:
    rows = db.query(SyntheticPersona).order_by(SyntheticPersona.id.desc()).offset(offset).limit(limit).all()
    return [serialize_persona(db, r) for r in rows]


def list_sessions(db: Session, limit: int = 100) -> list[dict]:
    rows = db.query(SyntheticTestSession).order_by(SyntheticTestSession.id.desc()).limit(limit).all()
    return [serialize_session(s) for s in rows]
