"""Security dashboard API: status overview and recent application security events (admin only)."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..core.models import SecurityEvent
from ..core.security import security_overview
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


def _serialize_event(row: SecurityEvent) -> dict:
    return {
        "id": row.id,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "kind": row.kind,
        "severity": row.severity,
        "ip": row.ip,
        "method": row.method,
        "path": row.path,
        "status_code": row.status_code,
        "actor": row.actor,
        "detail": row.detail,
    }


@router.get("/api/security/overview", dependencies=[Depends(_auth)])
def get_security_overview(db: Session = Depends(get_db)):
    return security_overview(db)


@router.get("/api/security/events", dependencies=[Depends(_auth)])
def list_security_events(
    kind: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityEvent)
    if kind:
        query = query.filter(SecurityEvent.kind == kind)
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    total = query.count()
    rows = query.order_by(SecurityEvent.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_serialize_event(r) for r in rows],
        "note": "Security events never include API keys, passwords or message bodies.",
    }
