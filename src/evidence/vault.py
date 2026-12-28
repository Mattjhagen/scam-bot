"""Evidence Vault: preserve original evidence with SHA-256 hashes and custody log.

Files are written once under EVIDENCE_DIR by hash and never overwritten. Every
change or access is recorded in chain_of_custody_events / evidence_access_logs.
"""

import logging
import mimetypes
import os
import secrets
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    ChainOfCustodyEvent,
    Conversation,
    ConversationMessage,
    EvidenceAccessLog,
    EvidenceItem,
)
from .hashing import sha256_bytes, sha256_file
from ..core.file_safety import safe_extension, sanitize_filename

logger = logging.getLogger("scambot.evidence")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def evidence_dir() -> str:
    path = settings.EVIDENCE_DIR or os.path.join(settings.BASE_DIR, "data", "evidence")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def new_evidence_uid() -> str:
    return "EV-" + secrets.token_hex(6).upper()


def _store_file(data: bytes, ext: str) -> tuple[str, str]:
    """Store original bytes once under their SHA-256. Returns (path, sha256). Never in the web root."""
    digest = sha256_bytes(data)
    base = evidence_dir()
    sub = os.path.join(base, digest[:2])
    os.makedirs(sub, mode=0o700, exist_ok=True)
    safe_ext = safe_extension("file" + (ext if str(ext).startswith(".") else "." + str(ext)))
    if not safe_ext:
        safe_ext = ".bin"
    path = os.path.join(sub, digest + safe_ext)
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path, digest


def _custody(db: Session, item: EvidenceItem, event_type: str, description: str = "", actor: str = "system") -> None:
    db.add(ChainOfCustodyEvent(
        evidence_id=item.id, event_type=event_type, description=description, actor=actor,
    ))


def add_evidence(
    db: Session,
    *,
    evidence_type: str,
    source: str = "honeypot",
    channel: Optional[str] = None,
    conversation_id: Optional[int] = None,
    case_id: Optional[int] = None,
    content_text: Optional[str] = None,
    file_bytes: Optional[bytes] = None,
    file_name: Optional[str] = None,
    file_type: Optional[str] = None,
    original_timestamp: Optional[datetime] = None,
    provider_message_id: Optional[str] = None,
    phone: Optional[str] = None,
    url: Optional[str] = None,
    wallet: Optional[str] = None,
    email: Optional[str] = None,
    payment_id: Optional[str] = None,
    ai_analysis: Optional[str] = None,
    confidence: float = 1.0,
    verification_status: str = "verified_observation",
    meta: Optional[dict] = None,
    actor: str = "system",
    commit: bool = True,
) -> EvidenceItem:
    """Create an evidence record, preserving the original content or file."""
    file_path = None
    digest = None
    size = None
    if file_bytes is not None:
        ext = os.path.splitext(file_name or "")[1].lower()
        if not ext:
            ext = mimetypes.guess_extension(file_type or "") or ".bin"
        file_path, digest = _store_file(file_bytes, ext)
        size = len(file_bytes)
        if not file_type:
            file_type = mimetypes.guess_type(file_name or "")[0] or "application/octet-stream"
    elif content_text is not None:
        sanitize_filename(file_name or "evidence.txt")
        digest = sha256_bytes(content_text.encode("utf-8"))
        size = len(content_text.encode("utf-8"))

    item = EvidenceItem(
        evidence_uid=new_evidence_uid(),
        case_id=case_id,
        conversation_id=conversation_id,
        evidence_type=evidence_type,
        source=source,
        channel=channel,
        original_timestamp=original_timestamp,
        collected_at=_utcnow(),
        provider_message_id=provider_message_id,
        content_text=content_text,
        file_path=file_path,
        file_type=file_type,
        file_size=size,
        sha256=digest,
        phone=phone,
        url=url,
        wallet=wallet,
        email=email,
        payment_id=payment_id,
        ai_analysis=ai_analysis,
        confidence=confidence,
        verification_status=verification_status,
        is_original=True,
        meta_json=dict(meta or {}),
    )
    db.add(item)
    db.flush()
    _custody(db, item, "collected", f"Collected {evidence_type} from {source}", actor)
    if commit:
        db.commit()
    return item


def record_message_evidence(db: Session, conversation: Conversation, message: ConversationMessage) -> EvidenceItem:
    """Preserve one conversation message as evidence (fail-soft helper)."""
    inbound = message.direction == "inbound"
    content_text = message.text or ""
    try:
        # Verification codes must not be preserved in evidence text either.
        from ..messaging.verification import redact_free_text
        content_text = redact_free_text(content_text)
    except Exception:
        pass
    return add_evidence(
        db,
        evidence_type="text_message",
        source="photon" if conversation.channel != "call" else "twilio",
        channel=conversation.channel,
        conversation_id=conversation.id,
        content_text=content_text,
        original_timestamp=message.created_at,
        provider_message_id=message.external_id,
        phone=conversation.peer_handle if str(conversation.peer_handle or "").startswith("+") else None,
        verification_status="verified_observation" if inbound else "ai_assessment",
        confidence=1.0,
        meta={"direction": message.direction, "content_type": message.content_type},
        actor="honeypot",
        commit=False,
    )


def log_access(db: Session, item: EvidenceItem, action: str, actor: str = "api", detail: str = "") -> None:
    db.add(EvidenceAccessLog(evidence_id=item.id, action=action, actor=actor, detail=detail))
    if action in ("downloaded", "exported", "verified"):
        _custody(db, item, "exported" if action == "exported" else action, detail, actor)
    db.commit()


def verify_evidence(db: Session, item: EvidenceItem, actor: str = "api") -> dict:
    """Recompute the hash from the stored original bytes and compare."""
    actual = None
    ok = False
    if item.file_path and os.path.isfile(item.file_path):
        actual = sha256_file(item.file_path)
        ok = actual == item.sha256
    elif item.content_text is not None:
        actual = sha256_bytes(item.content_text.encode("utf-8"))
        ok = actual == item.sha256
    db.add(EvidenceAccessLog(evidence_id=item.id, action="verified", actor=actor, detail="hash check"))
    _custody(db, item, "verified", "SHA-256 recomputed: " + ("match" if ok else "MISMATCH"), actor)
    db.commit()
    return {
        "evidence_id": item.id,
        "evidence_uid": item.evidence_uid,
        "stored_sha256": item.sha256,
        "computed_sha256": actual,
        "verified": ok,
        "note": "A hash shows the file is unchanged since collection. It does not prove who created it.",
    }


def serialize_evidence(item: EvidenceItem, include_content: bool = False) -> dict:
    data = {
        "id": item.id,
        "evidence_uid": item.evidence_uid,
        "case_id": item.case_id,
        "conversation_id": item.conversation_id,
        "evidence_type": item.evidence_type,
        "source": item.source,
        "channel": item.channel,
        "original_timestamp": item.original_timestamp.isoformat() if item.original_timestamp else None,
        "collected_at": item.collected_at.isoformat() if item.collected_at else None,
        "provider_message_id": item.provider_message_id,
        "file_path": item.file_path,
        "file_type": item.file_type,
        "file_size": item.file_size,
        "sha256": item.sha256,
        "phone": item.phone,
        "url": item.url,
        "wallet": item.wallet,
        "email": item.email,
        "payment_id": item.payment_id,
        "ai_analysis": item.ai_analysis,
        "confidence": item.confidence,
        "verification_status": item.verification_status,
        "is_original": item.is_original,
        "meta": item.meta_json or {},
    }
    if include_content:
        data["content_text"] = item.content_text
    return data


def serialize_access_log(row: EvidenceAccessLog) -> dict:
    return {
        "id": row.id,
        "action": row.action,
        "actor": row.actor,
        "detail": row.detail,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def serialize_custody(row: ChainOfCustodyEvent) -> dict:
    return {
        "id": row.id,
        "event_type": row.event_type,
        "description": row.description,
        "actor": row.actor,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
