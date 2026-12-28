"""Human-in-the-loop voice operator console service (synthetic prototype).

This module stores operator-console call state in existing CallRecord metadata
(no schema migration), builds pre-call briefings from project-scoped contacts,
and updates existing persistent memory + evidence records after a call.

Live Twilio browser audio/forwarding is intentionally gated off by settings.
All synthetic calls are clearly marked and never touch external providers.
"""

from __future__ import annotations

import copy
import hashlib
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Optional

import jwt as pyjwt
from sqlalchemy.orm import Session

from ..cases import case_manager
from ..config import settings
from ..core import scam_database
from ..core.models import (
    CallRecord,
    CallStatus,
    Case,
    CaseConversation,
    Contact,
    EvidenceItem,
    MemoryFact,
)
from ..core.security import log_event
from ..evidence import vault
from ..intelligence import scam_classifier
from ..memory import contact_memory, retrieval

TOKEN_AUDIENCE = "packieai-voice-console"
TOKEN_ISSUER = "packieai"
TOKEN_TYPE = "voice_console"
READ_SCOPE = "voice_console:read"
CONTROL_SCOPE = "voice_console:control"
DEFAULT_SCOPES = (READ_SCOPE, CONTROL_SCOPE)
VALID_ACTIONS = ("answer", "decline", "mute", "unmute", "end")
VALID_SPEAKERS = ("caller", "operator", "system")
CONSENT_BASES = ("pending", "none", "not_confirmed", "notice_and_continue", "caller_affirmative", "operator_confirmed", "consent_recorded")

RISK_CUES = {
    "gift card": "gift-card payment request",
    "wire transfer": "wire-transfer request",
    "bank account": "bank-account request",
    "routing number": "banking-detail request",
    "social security": "government/identity request",
    "irs": "government impersonation cue",
    "arrest warrant": "threat/urgency cue",
    "password": "credential request",
    "remote access": "remote-access request",
    "crypto": "crypto payment cue",
    "bitcoin": "crypto payment cue",
    "urgent": "urgency cue",
    "once in a lifetime": "pressure cue",
    "verify your": "verification/credential cue",
    "payment": "payment request cue",
    "keep this confidential": "secrecy request cue",
}


class VoiceConsoleError(Exception):
    def __init__(self, message: str, status_code: int = 400, reason: str = "voice_console_error"):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.reason = reason


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def default_project_id() -> str:
    return str(getattr(settings, "PHOTON_PROJECT_ID", "") or "default").strip() or "default"


def console_enabled() -> bool:
    return bool(getattr(settings, "VOICE_CONSOLE_ENABLED", True))


def synthetic_allowed() -> bool:
    return getattr(settings, "ENV", "") != "production" or bool(
        getattr(settings, "VOICE_CONSOLE_SYNTHETIC_ENABLED", False)
    )


def _voice_config():
    return (
        str(getattr(settings, "TWILIO_ACCOUNT_SID", "") or "").strip(),
        str(getattr(settings, "TWILIO_API_KEY_SID", "") or "").strip(),
        str(getattr(settings, "TWILIO_API_KEY_SECRET", "") or "").strip(),
        str(getattr(settings, "TWILIO_TWIML_APP_SID", "") or "").strip(),
    )


def live_audio_enabled() -> bool:
    return bool(
        getattr(settings, "VOICE_CONSOLE_LIVE_ANSWER_ENABLED", False)
        and all(_voice_config())
    )


def forwarding_enabled() -> bool:
    return bool(
        live_audio_enabled()
        and getattr(settings, "VOICE_FORWARDING_ENABLED", False)
    )


def voice_identity(operator: str) -> str:
    """Stable Twilio-safe identity for the browser Voice SDK operator."""
    cleaned = re.sub(r"[^a-zA-Z0-9_]", "_", str(operator or "operator")).strip("_")[:18] or "operator"
    digest = hashlib.sha256(str(operator or "operator").encode("utf-8")).hexdigest()[:10]
    return f"op_{cleaned}_{digest}"


def _token_secret() -> str:
    secret = str(getattr(settings, "SETTINGS_SECRET_KEY", "") or getattr(settings, "API_KEY", "") or "").strip()
    if not secret:
        raise VoiceConsoleError("Voice console signing secret is not configured", 503, "voice_console_token_unavailable")
    return secret


def _token_ttl(requested: Optional[int] = None) -> int:
    raw = requested if requested is not None else getattr(settings, "VOICE_CONSOLE_TOKEN_TTL_SECONDS", 300)
    try:
        ttl = int(raw)
    except (TypeError, ValueError):
        ttl = 300
    return max(30, min(ttl, 900))


def mint_console_token(
    operator: str,
    project_id: Optional[str] = None,
    scopes: Optional[list[str]] = None,
    ttl: Optional[int] = None,
) -> dict:
    """Mint a short-lived, operator- and project-scoped console bearer token."""
    secret = _token_secret()
    project = str(project_id if project_id is not None else default_project_id()).strip()
    if not project:
        project = default_project_id()
    scope_list = [s for s in (scopes or list(DEFAULT_SCOPES)) if s in DEFAULT_SCOPES]
    if not scope_list:
        scope_list = list(DEFAULT_SCOPES)
    ttl_seconds = _token_ttl(ttl)
    now = int(time.time())
    jti = secrets.token_urlsafe(16)
    payload = {
        "sub": str(operator or "operator")[:200],
        "scope": " ".join(scope_list),
        "project_id": project,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": jti,
        "aud": TOKEN_AUDIENCE,
        "iss": TOKEN_ISSUER,
        "token_type": TOKEN_TYPE,
    }
    token = pyjwt.encode(payload, secret, algorithm="HS256")
    return {
        "token": token,
        "token_type": "Bearer",
        "expires_in": ttl_seconds,
        "expires_at": datetime.fromtimestamp(now + ttl_seconds, timezone.utc).isoformat(),
        "scopes": scope_list,
        "project_id": project,
        "operator": payload["sub"],
        "jti": jti,
        "audience": TOKEN_AUDIENCE,
        "issuer": TOKEN_ISSUER,
    }


def decode_console_token(token: str) -> Optional[dict]:
    secret = ""
    try:
        secret = _token_secret()
    except VoiceConsoleError:
        return None
    if not token:
        return None
    try:
        claims = pyjwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=TOKEN_AUDIENCE,
            issuer=TOKEN_ISSUER,
            options={
                "require": ["sub", "scope", "project_id", "iat", "nbf", "exp", "aud", "iss", "jti"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except Exception:
        return None
    if claims.get("token_type") != TOKEN_TYPE:
        return None
    if not claims.get("sub") or not claims.get("project_id"):
        return None
    claims["scopes"] = [s for s in str(claims.get("scope") or "").split() if s in DEFAULT_SCOPES]
    return claims


def has_scope(claims: dict, scope: str) -> bool:
    return scope in (claims.get("scopes") or [])


def mint_twilio_voice_token(operator: str, ttl: Optional[int] = None) -> Optional[str]:
    """Mint a short-lived Twilio Voice SDK AccessToken server-side; never expose auth token."""
    if not getattr(settings, "VOICE_CONSOLE_LIVE_ANSWER_ENABLED", False):
        return None
    account_sid, key_sid, key_secret, app_sid = _voice_config()
    if not all((account_sid, key_sid, key_secret, app_sid)):
        raise VoiceConsoleError(
            "Live browser answering is enabled but Twilio Voice SDK credentials are incomplete",
            503,
            "voice_console_live_config_incomplete",
        )
    try:
        from twilio.jwt.access_token import AccessToken
        from twilio.jwt.access_token.grants import VoiceGrant

        token = AccessToken(
            account_sid,
            key_sid,
            key_secret,
            identity=voice_identity(operator),
            ttl=_token_ttl(ttl),
        )
        token.add_grant(VoiceGrant(outgoing_application_sid=app_sid, incoming_allow=True))
        return token.to_jwt()
    except VoiceConsoleError:
        raise
    except Exception as exc:
        raise VoiceConsoleError(
            f"Could not mint Twilio browser voice token: {type(exc).__name__}",
            503,
            "voice_console_live_token_failed",
        )


def console_status() -> dict:
    return {
        "enabled": console_enabled(),
        "synthetic_enabled": synthetic_allowed(),
        "live_audio_enabled": live_audio_enabled(),
        "forwarding_enabled": forwarding_enabled(),
        "mode": "twilio_voice" if live_audio_enabled() else "synthetic",
        "operator_identity": getattr(settings, "VOICE_CONSOLE_OPERATOR_ID", "operator"),
        "token_ttl_seconds": _token_ttl(),
        "note": "Synthetic prototype. Live browser audio and Photon-to-Twilio forwarding are off unless explicitly enabled.",
    }


def _console(meta: Optional[dict]) -> Optional[dict]:
    if not isinstance(meta, dict):
        return None
    console = meta.get("operator_console")
    return console if isinstance(console, dict) else None


def _get_record(db: Session, call_sid: str) -> Optional[CallRecord]:
    return db.query(CallRecord).filter_by(call_sid=str(call_sid or "")).first()


def _record_project(record: CallRecord) -> str:
    console = _console(record.metadata_json) or {}
    return str(console.get("project_id") or (record.metadata_json or {}).get("project_id") or "").strip()


def _require_record(db: Session, call_sid: str, project_id: str) -> CallRecord:
    record = _get_record(db, call_sid)
    if record is None or _console(record.metadata_json) is None:
        raise VoiceConsoleError("Voice console call not found", 404, "voice_console_call_not_found")
    if _record_project(record) != str(project_id or "").strip():
        # Do not reveal whether a call exists in another project.
        raise VoiceConsoleError("Voice console call not found", 404, "voice_console_call_not_found")
    return record


def _normalize_project(project_id: Optional[str]) -> str:
    return str(project_id if project_id is not None else default_project_id()).strip() or default_project_id()


def resolve_contact(db: Session, phone: str, project_id: str) -> tuple[Contact, str]:
    """Resolve only project-scoped contacts. Never attach another project's contact/memory."""
    project = str(project_id or "").strip()
    normalized = contact_memory.normalize_handle(phone or "")
    candidates = (
        db.query(Contact)
        .filter_by(normalized_phone=normalized)
        .order_by(Contact.id.asc())
        .all()
        if normalized
        else []
    )
    matches = [c for c in candidates if contact_memory.recorded_project(c.metadata_json) == project]
    if matches:
        contact = matches[0]
        if contact.last_seen_at is None:
            contact.last_seen_at = _now()
        resolution = "existing_project_contact" if len(matches) == 1 else "existing_project_contact_multiple_matches"
        return contact, resolution

    # No matching contact in this project. Create a project-isolated contact/case.
    contact = contact_memory.get_or_create_contact(
        db,
        "voice",
        phone or normalized or "unknown",
        project_id=project,
        commit=False,
    )
    resolution = "new_contact_other_projects_excluded" if candidates else "new_contact"
    return contact, resolution


def _known_inconsistencies(db: Session, contact: Contact, classification: dict) -> list[dict]:
    items: list[dict] = []
    seen = set()

    def add(source: str, detail, kind: str = "inconsistency"):
        if isinstance(detail, dict):
            text = detail.get("quote") or detail.get("detail") or detail.get("text") or detail.get("note") or ""
            meta = {k: v for k, v in detail.items() if k not in ("quote", "detail", "text", "note")}
        else:
            text = str(detail or "")
            meta = {}
        text = " ".join(str(text).split())[:300]
        if not text:
            return
        key = (source, text.lower())
        if key in seen:
            return
        seen.add(key)
        items.append({"source": source, "kind": kind, "detail": text, **meta})

    for entry in classification.get("contradictory_evidence") or []:
        add("classification", entry, "contradictory_evidence")
    meta = contact.metadata_json or {}
    for entry in meta.get("known_inconsistencies") or meta.get("inconsistencies") or []:
        add("contact_metadata", entry, "operator_flag")
    cls_meta = (meta.get("classification") or {}) if isinstance(meta.get("classification"), dict) else {}
    for entry in cls_meta.get("inconsistencies") or []:
        add("classification_metadata", entry, "operator_flag")
    facts = (
        db.query(MemoryFact)
        .filter_by(contact_id=contact.id)
        .order_by(MemoryFact.updated_at.desc(), MemoryFact.id.desc())
        .limit(100)
        .all()
    )
    for fact in facts:
        if fact.fact_type == "unverified_claim":
            add("memory_unverified_claim", fact.fact, "unverified_claim")
    review = classification.get("operator_review") or {}
    if review.get("status") == "needs_more_evidence":
        add("operator_review", review.get("note") or "Operator marked needs_more_evidence", "operator_review")
    return items[:12]


def _case_briefs(db: Session, contact: Contact) -> tuple[list[dict], list[dict]]:
    convs = contact_memory.contact_conversations(db, contact)
    conv_ids = [c.id for c in convs]
    case_ids = []
    if contact.case_id:
        case_ids.append(contact.case_id)
    if conv_ids:
        for link in db.query(CaseConversation).filter(CaseConversation.conversation_id.in_(conv_ids)).all():
            if link.case_id not in case_ids:
                case_ids.append(link.case_id)
    cases = []
    evidence_by_key = {}
    for case_id in case_ids[:5]:
        case = db.query(Case).filter_by(id=case_id).first()
        if case is None:
            continue
        try:
            detail = case_manager.get_case_detail(db, case)
        except Exception:
            detail = {"conversations": [], "evidence": [], "notes": [], "reports": []}
        for ev in detail.get("evidence") or []:
            key = ev.get("evidence_uid") or ev.get("id")
            evidence_by_key[key] = ev
        cases.append({
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "status": case.status,
            "priority": case.priority,
            "updated_at": _iso(case.updated_at),
            "conversation_count": len(detail.get("conversations") or []),
            "evidence_count": len(detail.get("evidence") or []),
            "note_count": len(detail.get("notes") or []),
            "report_count": len(detail.get("reports") or []),
        })
    if contact.normalized_phone:
        extra = (
            db.query(EvidenceItem)
            .filter(EvidenceItem.phone == contact.normalized_phone)
            .order_by(EvidenceItem.collected_at.desc())
            .limit(20)
            .all()
        )
        for item in extra:
            evidence_by_key[item.evidence_uid] = vault.serialize_evidence(item)
    evidence = sorted(
        evidence_by_key.values(),
        key=lambda e: e.get("collected_at") or "",
        reverse=True,
    )[:12]
    evidence = [
        {
            "id": e.get("id"), "evidence_uid": e.get("evidence_uid"),
            "evidence_type": e.get("evidence_type"), "source": e.get("source"),
            "channel": e.get("channel"), "collected_at": e.get("collected_at"),
            "verification_status": e.get("verification_status"),
            "content_preview": (e.get("content_preview") or e.get("content_text") or "")[:240],
            "case_id": e.get("case_id"),
        }
        for e in evidence
    ]
    return cases, evidence


def build_briefing(db: Session, contact: Contact, project_id: str, call_sid: str) -> dict:
    """Build a concise pre-call briefing from project-scoped contact intelligence."""
    convs = contact_memory.contact_conversations(db, contact)
    latest_conv = convs[-1] if convs else None
    context = retrieval.retrieve_context(
        db, contact, latest_conv, "", now=_now(),
    )
    memory = contact_memory.get_memory(db, contact)
    classification = scam_classifier.current_classification(db, contact.id)
    cls_meta = ((contact.metadata_json or {}).get("classification") or {})
    risk = {
        "primary_category": classification.get("primary_category"),
        "primary_label": classification.get("primary_label"),
        "secondary_categories": classification.get("secondary_categories") or [],
        "secondary_labels": classification.get("secondary_labels") or [],
        "label": classification.get("label"),
        "status": classification.get("status"),
        "confidence": classification.get("confidence", 0.0),
        "confidence_type": "heuristic",
        "calibrated_probability": None,
        "operator_review": classification.get("operator_review"),
        "contradictory_evidence": classification.get("contradictory_evidence") or [],
    }
    cases, evidence = _case_briefs(db, contact)
    inconsistencies = _known_inconsistencies(db, contact, classification)
    facts = (
        db.query(MemoryFact)
        .filter_by(contact_id=contact.id)
        .order_by(MemoryFact.updated_at.desc(), MemoryFact.id.desc())
        .limit(12)
        .all()
    )
    persistent_memory = {
        "long_term_summary": memory.long_term_summary,
        "established_facts": context.get("established_facts") or {},
        "unresolved_topics": context.get("unresolved_topics") or [],
        "recent_facts": [
            {"fact": f.fact, "fact_type": f.fact_type, "confidence": f.confidence,
             "updated_at": _iso(f.updated_at)}
            for f in facts
        ],
    }
    history = []
    for msg in (context.get("recent_messages") or [])[-10:]:
        history.append({
            "direction": msg.get("direction"), "text": msg.get("text"),
            "created_at": msg.get("created_at"),
        })
    caller = {
        "contact_id": contact.id,
        "contact_uid": contact.contact_uid,
        "display_name": contact.display_name,
        "phone_number": contact.phone_number,
        "normalized_phone": contact.normalized_phone,
        "platform": contact.platform,
        "project_id": contact_memory.recorded_project(contact.metadata_json),
        "first_seen_at": _iso(contact.first_seen_at),
        "last_seen_at": _iso(contact.last_seen_at),
        "conversation_count": len(convs),
        "message_count": sum((c.message_count or 0) for c in convs),
        "returning": bool(context.get("returning")),
        "gap_days": context.get("gap_days", 0.0),
        "prior_inbound_count": context.get("prior_inbound_count", 0),
        "resolution": "existing_project_contact",
    }
    summary_parts = []
    if caller["message_count"] or convs:
        summary_parts.append(
            f"{contact.display_name or contact.normalized_phone} is a returning caller with "
            f"{len(convs)} conversation(s) and {caller['message_count']} stored message(s) in project {project_id}."
        )
    else:
        summary_parts.append(
            f"No prior text history was found in project {project_id} for {contact.normalized_phone}; treat as a new caller."
        )
    if risk.get("label") and risk.get("label") not in ("Unclassified", "unclassified", None):
        summary_parts.append(
            f"Risk: {risk.get('label')} / {risk.get('primary_label') or 'unclassified'} "
            f"(heuristic confidence {float(risk.get('confidence') or 0):.2f}; not a calibrated probability)."
        )
    else:
        summary_parts.append("Risk classification is unclassified or has insufficient evidence.")
    if cases:
        summary_parts.append("Cases: " + "; ".join(f"{c['case_number']} ({c['status']}, {c['priority']})" for c in cases[:3]) + ".")
    if evidence:
        summary_parts.append(f"{len(evidence)} evidence item(s) are linked to this caller/case.")
    top_facts = (persistent_memory["established_facts"]["contact_statements"] or [])[-2:]
    if top_facts:
        summary_parts.append("Stored caller statements: " + " | ".join(str(x)[:160] for x in top_facts) + ".")
    if inconsistencies:
        summary_parts.append("Known inconsistencies: " + "; ".join(i["detail"][:140] for i in inconsistencies[:2]) + ".")
    briefing = {
        "call_sid": call_sid,
        "project_id": project_id,
        "generated_at": _now().isoformat(),
        "private_to_operator": True,
        "disclaimer": "Private AI-assisted pre-call briefing. Verify before use; do not read internal notes to the caller.",
        "summary": " ".join(summary_parts)[:1400],
        "caller": caller,
        "recent_text_history": history,
        "persistent_memory": persistent_memory,
        "risk_classification": risk,
        "cases": cases,
        "evidence": evidence,
        "known_inconsistencies": inconsistencies,
        "consent_requirements": {
            "ai_notice_required": True,
            "transcription_requires_consent": True,
            "recording_requires_consent": True,
            "note": "Do not record or transcribe unless legally permitted and caller consent is confirmed.",
        },
    }
    return briefing


def _append_timeline(console: dict, event: str, actor: Optional[str] = None, **extra):
    timeline = list(console.get("timeline") or [])
    timeline.append({"at": _now().isoformat(), "event": event, "actor": actor, **extra})
    console["timeline"] = timeline[-100:]


def create_incoming_call(
    db: Session,
    *,
    from_number: str,
    to_number: Optional[str] = None,
    project_id: Optional[str] = None,
    call_sid: Optional[str] = None,
    provider: str = "synthetic",
    actor: str = "system",
) -> tuple[CallRecord, bool]:
    """Create an incoming operator-console call + briefing. Idempotent by call_sid."""
    if not console_enabled():
        raise VoiceConsoleError("Voice console is disabled", 403, "voice_console_disabled")
    if provider == "synthetic" and not synthetic_allowed():
        raise VoiceConsoleError("Synthetic calls are disabled in this environment", 403, "synthetic_calls_disabled")
    project = _normalize_project(project_id)
    call_sid = str(call_sid or f"CA_SYN_{secrets.token_hex(8).upper()}").strip()
    existing = _get_record(db, call_sid)
    if existing is not None and _console(existing.metadata_json) is not None:
        return existing, False

    contact, resolution = resolve_contact(db, from_number, project)
    record = existing or scam_database.create_or_update_call_record(
        db, call_sid, from_number, to_number,
    )
    record.from_number = from_number
    if to_number:
        record.to_number = to_number
    if record.status in (CallStatus.COMPLETED, CallStatus.FAILED):
        record.status = CallStatus.INCOMING
    briefing = build_briefing(db, contact, project, call_sid)
    briefing["caller"]["resolution"] = resolution
    now = _now()
    console = {
        "call_sid": call_sid,
        "provider": provider,
        "synthetic": provider == "synthetic",
        "direction": "inbound",
        "project_id": project,
        "contact_id": contact.id,
        "contact_uid": contact.contact_uid,
        "resolution": resolution,
        "state": "ringing",
        "assigned_operator": None,
        "muted": False,
        "consent": {
            "ai_notice_acknowledged": False,
            "recording_consent": False,
            "transcription_consent": False,
            "basis": "pending",
            "updated_at": now.isoformat(),
            "updated_by": None,
        },
        "briefing": briefing,
        "transcript": [],
        "private_analysis": [],
        "actions": [],
        "summary": None,
        "evidence_uid": None,
        "created_at": now.isoformat(),
        "answered_at": None,
        "ended_at": None,
        "timeline": [],
    }
    _append_timeline(console, "incoming_call_created", actor, provider=provider)
    meta = dict(record.metadata_json or {})
    meta.update({
        "operator_console": console,
        "project_id": project,
        "contact_id": contact.id,
        "voice_console": True,
        "synthetic_call": provider == "synthetic",
    })
    record.metadata_json = meta
    db.commit()
    db.refresh(record)
    log_event(
        "voice_console_incoming_call", "info", actor=actor,
        detail=f"call_sid={call_sid} project={project} provider={provider} resolution={resolution}",
    )
    return record, True


def list_console_calls(
    db: Session,
    project_id: str,
    state: Optional[str] = None,
    include_ended: bool = False,
    limit: int = 100,
) -> list[dict]:
    project = str(project_id or "").strip()
    rows = db.query(CallRecord).order_by(CallRecord.id.desc()).limit(1000).all()
    out = []
    for row in rows:
        console = _console(row.metadata_json)
        if not console or str(console.get("project_id") or "") != project:
            continue
        state_val = console.get("state")
        if state and state_val != state:
            continue
        if not include_ended and state_val in ("ended", "declined"):
            continue
        out.append(serialize_call(row))
        if len(out) >= limit:
            break
    return out


def _ensure_action_authorized(console: dict, operator: str):
    assigned = console.get("assigned_operator")
    if assigned and assigned != operator:
        raise VoiceConsoleError("Call is assigned to another operator", 403, "operator_not_assigned")


def serialize_call(record: CallRecord, include_briefing: bool = True) -> dict:
    console = dict(_console(record.metadata_json) or {})
    briefing = console.get("briefing") or {}
    data = {
        "call_sid": record.call_sid,
        "from_number": record.from_number,
        "to_number": record.to_number,
        "status": record.status.value if record.status else None,
        "started_at": _iso(record.started_at),
        "ended_at": _iso(record.ended_at),
        "provider": console.get("provider"),
        "synthetic": bool(console.get("synthetic")),
        "project_id": console.get("project_id"),
        "contact_id": console.get("contact_id"),
        "resolution": console.get("resolution"),
        "state": console.get("state"),
        "assigned_operator": console.get("assigned_operator"),
        "muted": bool(console.get("muted")),
        "consent": console.get("consent"),
        "transcript": console.get("transcript") or [],
        "private_analysis": console.get("private_analysis") or [],
        "actions": console.get("actions") or [],
        "summary": console.get("summary"),
        "evidence_uid": console.get("evidence_uid"),
        "timeline": console.get("timeline") or [],
        "created_at": console.get("created_at"),
        "answered_at": console.get("answered_at"),
        "ended_at_console": console.get("ended_at"),
        "briefing_summary": briefing.get("summary"),
    }
    if include_briefing:
        data["briefing"] = briefing
    return data


def get_console_call(db: Session, call_sid: str, project_id: str, include_briefing: bool = True) -> dict:
    record = _require_record(db, call_sid, project_id)
    return serialize_call(record, include_briefing=include_briefing)


def _merge_consent(console: dict, consent: Optional[dict], operator: str) -> dict:
    current = dict(console.get("consent") or {})
    if isinstance(consent, dict):
        for key in ("ai_notice_acknowledged", "recording_consent", "transcription_consent"):
            if key in consent:
                current[key] = bool(consent.get(key))
        if "basis" in consent:
            basis = str(consent.get("basis") or "pending").strip()[:60]
            current["basis"] = basis if basis in CONSENT_BASES else "operator_confirmed"
    if (
        current.get("basis") in (None, "", "pending", "none", "not_confirmed")
        and (current.get("recording_consent") or current.get("transcription_consent"))
    ):
        current["basis"] = "consent_recorded"
    current["updated_at"] = _now().isoformat()
    current["updated_by"] = operator
    console["consent"] = current
    return current


def _transcription_consent_ok(console: dict) -> bool:
    consent = console.get("consent") or {}
    return bool(
        consent.get("transcription_consent") is True
        and str(consent.get("basis") or "").strip() not in ("", "pending", "none", "not_confirmed")
    )


def update_call_consent(
    db: Session,
    call_sid: str,
    project_id: str,
    consent: dict,
    operator: str,
) -> dict:
    record = _require_record(db, call_sid, project_id)
    console = copy.deepcopy(_console(record.metadata_json) or {})
    if console.get("state") in ("ended", "declined"):
        raise VoiceConsoleError("Call has already ended", 409, "call_ended")
    _ensure_action_authorized(console, operator)
    updated = _merge_consent(console, consent or {}, operator)
    _append_timeline(console, "consent_updated", operator, transcription_consent=updated.get("transcription_consent"))
    meta = dict(record.metadata_json or {})
    meta["operator_console"] = console
    record.metadata_json = meta
    db.commit()
    db.refresh(record)
    log_event(
        "voice_console_consent_updated", "info", actor=operator,
        detail=f"call_sid={call_sid} basis={updated.get('basis')} transcription={updated.get('transcription_consent')}",
    )
    return serialize_call(record)


def apply_call_action(
    db: Session,
    call_sid: str,
    project_id: str,
    action: str,
    operator: str,
    payload: Optional[dict] = None,
) -> tuple[CallRecord, dict]:
    payload = payload or {}
    action = str(action or "").strip().lower()
    if action not in VALID_ACTIONS:
        raise VoiceConsoleError("Unsupported call action", 422, "invalid_call_action")
    record = _require_record(db, call_sid, project_id)
    console = copy.deepcopy(_console(record.metadata_json) or {})
    state = console.get("state")
    _ensure_action_authorized(console, operator)
    now = _now()

    if action == "answer":
        if state != "ringing":
            raise VoiceConsoleError("Only ringing calls can be answered", 409, "invalid_call_state")
        console["assigned_operator"] = operator
        console["state"] = "answered"
        console["answered_at"] = now.isoformat()
        console["muted"] = False
        record.status = CallStatus.HANDLED
        if isinstance(payload.get("consent"), dict):
            _merge_consent(console, payload["consent"], operator)
    elif action == "decline":
        if state != "ringing":
            raise VoiceConsoleError("Only ringing calls can be declined", 409, "invalid_call_state")
        console["assigned_operator"] = operator
        console["state"] = "declined"
        console["ended_at"] = now.isoformat()
        record.status = CallStatus.COMPLETED
        record.ended_at = now
        console["summary"] = {
            "text": "Call declined by operator before answer.",
            "generated_at": now.isoformat(),
            "synthetic_summary": True,
        }
    elif action == "mute":
        if state != "answered":
            raise VoiceConsoleError("Only answered calls can be muted", 409, "invalid_call_state")
        console["muted"] = True
    elif action == "unmute":
        if state != "answered":
            raise VoiceConsoleError("Only answered calls can be muted or unmuted", 409, "invalid_call_state")
        console["muted"] = False
    elif action == "end":
        if state not in ("answered", "ringing"):
            raise VoiceConsoleError("Call has already ended", 409, "invalid_call_state")
        if not console.get("assigned_operator"):
            console["assigned_operator"] = operator
        console["state"] = "ended"
        console["muted"] = False
        console["ended_at"] = now.isoformat()
        record.status = CallStatus.COMPLETED
        record.ended_at = now
        if payload.get("notes"):
            console["operator_notes"] = str(payload.get("notes"))[:2000]
        _finalize_call(db, record, console, operator)

    console.setdefault("actions", []).append({
        "action": action, "operator": operator, "at": now.isoformat(),
        "muted": bool(console.get("muted")),
    })
    _append_timeline(console, f"operator_{action}", operator, state=console.get("state"))
    meta = dict(record.metadata_json or {})
    meta["operator_console"] = console
    record.metadata_json = meta
    db.commit()
    db.refresh(record)
    log_event(
        "voice_console_call_action", "info", actor=operator,
        detail=f"call_sid={call_sid} action={action} state={console.get('state')}",
    )
    return record, serialize_call(record)


def append_transcript(record: CallRecord, payload: dict, operator: str) -> dict:
    """Append a transcript segment only when caller transcription consent is recorded."""
    console = copy.deepcopy(_console(record.metadata_json) or {})
    _ensure_action_authorized(console, operator)
    if console.get("state") != "answered":
        raise VoiceConsoleError("Transcript can only be added during an answered call", 409, "invalid_call_state")
    if not _transcription_consent_ok(console):
        raise VoiceConsoleError(
            "Transcription consent has not been recorded for this call",
            409,
            "transcription_consent_required",
        )
    speaker = str(payload.get("speaker") or "").strip().lower()
    if speaker not in VALID_SPEAKERS:
        raise VoiceConsoleError("speaker must be caller, operator or system", 422, "invalid_speaker")
    text = " ".join(str(payload.get("text") or "").split())[:4000]
    if not text:
        raise VoiceConsoleError("Transcript text is required", 422, "empty_transcript")
    at = str(payload.get("timestamp") or _now().isoformat())[:80]
    segment = {
        "id": secrets.token_hex(6),
        "speaker": speaker,
        "text": text,
        "at": at,
        "final": bool(payload.get("final", True)),
        "source": str(payload.get("source") or "operator_console")[:40],
    }
    console.setdefault("transcript", []).append(segment)
    console["transcript"] = console["transcript"][-500:]
    prefix = "Caller" if speaker == "caller" else ("Operator" if speaker == "operator" else "System")
    record.transcript = ((record.transcript or "").rstrip() + f"\n{prefix}: {text}").strip()
    _append_timeline(console, "transcript_segment", operator, speaker=speaker, segment_id=segment["id"])
    meta = dict(record.metadata_json or {})
    meta["operator_console"] = console
    record.metadata_json = meta
    return segment


def save_transcript_segment(db: Session, call_sid: str, project_id: str, payload: dict, operator: str) -> dict:
    record = _require_record(db, call_sid, project_id)
    segment = append_transcript(record, payload, operator)
    db.commit()
    db.refresh(record)
    log_event(
        "voice_console_transcript_segment", "info", actor=operator,
        detail=f"call_sid={call_sid} speaker={segment['speaker']} segment_id={segment['id']}",
    )
    return serialize_call(record)


def private_analysis_for_call(record: CallRecord, operator: str, question: Optional[str] = None) -> dict:
    console = _console(record.metadata_json) or {}
    _ensure_action_authorized(console, operator)
    if console.get("state") in ("ended", "declined"):
        raise VoiceConsoleError("Call has already ended", 409, "call_ended")
    briefing = console.get("briefing") or {}
    transcript = [s for s in (console.get("transcript") or []) if s.get("speaker") in ("caller", "operator")]
    caller_text = " ".join(s.get("text", "") for s in transcript if s.get("speaker") == "caller")
    lowered = caller_text.lower()
    cues = []
    for phrase, label in RISK_CUES.items():
        if phrase in lowered:
            cues.append({"cue": label, "phrase": phrase})
    suggested = []
    if cues:
        suggested.append("Ask the caller to repeat the payment or credential request in their own words.")
        suggested.append("Confirm the institution name and callback number independently; do not use caller-provided numbers.")
    if briefing.get("known_inconsistencies"):
        suggested.append("Clarify the known inconsistency with a neutral, open question.")
    if not transcript:
        suggested.append("Ask an open question about why the caller is contacting PackieAI.")
    if not suggested:
        suggested.append("Ask what outcome the caller wants and what deadline they mentioned.")
    analysis = {
        "id": secrets.token_hex(6),
        "at": _now().isoformat(),
        "operator": operator,
        "private_to_operator": True,
        "disclaimer": "Private AI-assisted analysis for the operator. Do not read verbatim to the caller. Verify all claims.",
        "question": str(question or "")[:500] or None,
        "transcript_segments_reviewed": len(transcript),
        "risk_cues": cues[:10],
        "known_inconsistencies": briefing.get("known_inconsistencies") or [],
        "suggested_questions": suggested[:5],
        "pre_call_risk": (briefing.get("risk_classification") or {}).get("label"),
        "summary": (
            f"Reviewed {len(transcript)} transcript segment(s). "
            + (f"Observed cues: {', '.join(c['cue'] for c in cues[:4])}. " if cues else "No strong payment/credential cue found yet. ")
            + "Internal briefing only; verify facts before acting."
        )[:800],
    }
    return analysis


def run_private_analysis(db: Session, call_sid: str, project_id: str, operator: str, question: Optional[str] = None) -> dict:
    record = _require_record(db, call_sid, project_id)
    analysis = private_analysis_for_call(record, operator, question)
    console = copy.deepcopy(_console(record.metadata_json) or {})
    console.setdefault("private_analysis", []).append(analysis)
    console["private_analysis"] = console["private_analysis"][-50:]
    _append_timeline(console, "private_analysis", operator, analysis_id=analysis["id"])
    meta = dict(record.metadata_json or {})
    meta["operator_console"] = console
    record.metadata_json = meta
    db.commit()
    db.refresh(record)
    log_event(
        "voice_console_private_analysis", "info", actor=operator,
        detail=f"call_sid={call_sid} analysis_id={analysis['id']} segments={analysis['transcript_segments_reviewed']}",
    )
    return analysis


def _finalize_call(db: Session, record: CallRecord, console: dict, operator: str):
    """Create post-call summary, transcript evidence and persistent memory updates."""
    now = _now()
    transcript = list(console.get("transcript") or [])
    caller_lines = [s["text"] for s in transcript if s.get("speaker") == "caller" and s.get("text")]
    operator_lines = [s["text"] for s in transcript if s.get("speaker") == "operator" and s.get("text")]
    briefing = console.get("briefing") or {}
    summary_parts = [
        f"Operator call {record.call_sid} with {record.from_number} ended by {operator}.",
        f"Transcript segments: {len(transcript)} ({len(caller_lines)} caller, {len(operator_lines)} operator); "
        f"consent basis: {(console.get('consent') or {}).get('basis', 'pending')}.",
    ]
    if caller_lines:
        summary_parts.append("Caller statements: " + " | ".join(caller_lines[:3])[:700] + ".")
    if operator_lines:
        summary_parts.append("Operator responses recorded: " + " | ".join(operator_lines[:2])[:400] + ".")
    if console.get("operator_notes"):
        summary_parts.append("Operator notes: " + str(console.get("operator_notes"))[:400] + ".")
    risk = briefing.get("risk_classification") or {}
    if risk.get("label"):
        summary_parts.append(
            f"Pre-call risk: {risk.get('label')} / {risk.get('primary_label') or 'unclassified'} "
            "(heuristic; verify)."
        )
    summary_text = " ".join(summary_parts)[:1800]
    console["summary"] = {
        "text": summary_text,
        "generated_at": now.isoformat(),
        "synthetic_summary": True,
        "deterministic": True,
        "transcript_segments": len(transcript),
        "memory_updated": False,
        "evidence_uid": None,
    }
    contact_id = console.get("contact_id")
    contact = db.query(Contact).filter_by(id=contact_id).first() if contact_id else None
    project = str(console.get("project_id") or "")
    if contact is not None and contact_memory.recorded_project(contact.metadata_json) != project:
        # Fail closed on project mismatch; never leak memory across projects.
        contact = None
    if contact is not None:
        memory = contact_memory.get_memory(db, contact)
        existing_facts = {
            (f.fact or "").strip().lower()
            for f in db.query(MemoryFact).filter_by(contact_id=contact.id).all()
        }
        added = 0
        from ..messaging import intel
        for text_line in caller_lines:
            for sentence in contact_memory.extract_statements(text_line, limit=3):
                key = sentence.strip().lower()
                if key and key not in existing_facts:
                    db.add(MemoryFact(
                        contact_id=contact.id, fact=sentence[:600],
                        fact_type="contact_statement", source_type="voice_call", confidence=0.65,
                    ))
                    existing_facts.add(key)
                    added += 1
            for item in intel.extract_intel(text_line):
                if item["kind"] in contact_memory.SHARED_FACT_KINDS:
                    fact_text = f"{item['kind']}: {item['value']}"
                    key = fact_text.lower()
                    if key not in existing_facts:
                        db.add(MemoryFact(
                            contact_id=contact.id, fact=fact_text[:600],
                            fact_type="shared_indicator", source_type="voice_call", confidence=0.85,
                        ))
                        existing_facts.add(key)
                        added += 1
        summary_fact = f"Voice call {record.call_sid} summary: {summary_text}"
        if summary_fact.lower() not in existing_facts:
            db.add(MemoryFact(
                contact_id=contact.id, fact=summary_fact[:1000],
                fact_type="ai_summary", source_type="voice_call", confidence=0.8,
            ))
        db.flush()
        try:
            contact_memory.rebuild_summary(db, contact, memory)
        except Exception:
            pass
        previous = (memory.long_term_summary or "").rstrip()
        call_line = f"Voice call {record.call_sid} ({now.isoformat()}): {summary_text}"
        memory.long_term_summary = (previous + "\n" + call_line).strip()[:8000]
        memory.last_updated = now
        contact.last_seen_at = now
        if not contact.case_id:
            try:
                contact_memory.ensure_investigation_case(db, contact)
            except Exception:
                pass
        transcript_text = "\n".join(
            f"{(s.get('speaker') or 'system').title()}: {s.get('text')}" for s in transcript
        ).strip()
        existing_evidence = (
            db.query(EvidenceItem)
            .filter_by(provider_message_id=record.call_sid, evidence_type="transcript")
            .first()
        )
        if existing_evidence is None:
            item = vault.add_evidence(
                db,
                evidence_type="transcript",
                source="operator_console",
                channel="voice",
                case_id=contact.case_id,
                content_text=transcript_text or "No transcript captured during call.",
                original_timestamp=record.started_at,
                provider_message_id=record.call_sid,
                phone=contact.normalized_phone,
                ai_analysis=summary_text,
                confidence=1.0 if transcript else 0.6,
                verification_status="verified_observation" if transcript else "ai_assessment",
                meta={
                    "call_sid": record.call_sid,
                    "project_id": project,
                    "synthetic": bool(console.get("synthetic")),
                    "operator": operator,
                    "consent": console.get("consent") or {},
                    "operator_console": True,
                },
                actor=operator,
                commit=False,
            )
            console["summary"]["evidence_uid"] = item.evidence_uid
            console["evidence_uid"] = item.evidence_uid
        else:
            console["summary"]["evidence_uid"] = existing_evidence.evidence_uid
            console["evidence_uid"] = existing_evidence.evidence_uid
        console["summary"]["memory_updated"] = True
        console["summary"]["facts_added"] = added
    _append_timeline(console, "call_finalized", operator, evidence_uid=console["summary"].get("evidence_uid"))


def synthetic_events_route_event(event: str, record: CallRecord) -> dict:
    data = serialize_call(record)
    return {"event": event, "call": data, "project_id": data.get("project_id")}
