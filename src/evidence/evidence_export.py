"""Evidence bundle export with a SHA-256 manifest."""

import io
import json
import os
import zipfile
from datetime import datetime, timezone
from typing import Iterable

from sqlalchemy.orm import Session

from ..core.models import ChainOfCustodyEvent, EvidenceItem
from .vault import log_access, serialize_evidence


def build_manifest(db: Session, items: Iterable[EvidenceItem]) -> dict:
    items = list(items)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "item_count": len(items),
        "hash_algorithm": "SHA-256",
        "note": "Hashes show files are unchanged since collection. They do not prove authorship.",
        "items": [
            {
                "evidence_uid": i.evidence_uid,
                "evidence_type": i.evidence_type,
                "collected_at": i.collected_at.isoformat() if i.collected_at else None,
                "sha256": i.sha256,
                "file_path": os.path.basename(i.file_path) if i.file_path else None,
            }
            for i in items
        ],
    }


def export_evidence_bundle(db: Session, items: Iterable[EvidenceItem], actor: str = "api", prefix: str = "evidence") -> bytes:
    items = list(items)
    manifest = build_manifest(db, items)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        for item in items:
            zf.writestr(f"records/{item.evidence_uid}.json", json.dumps(serialize_evidence(item, include_content=True), indent=2, default=str))
            if item.file_path and os.path.isfile(item.file_path):
                arc = f"files/{item.evidence_uid}{os.path.splitext(item.file_path)[1]}"
                zf.write(item.file_path, arc)
        custody = []
        for item in items:
            rows = db.query(ChainOfCustodyEvent).filter_by(evidence_id=item.id).order_by(ChainOfCustodyEvent.id.asc()).all()
            for row in rows:
                custody.append({
                    "evidence_uid": item.evidence_uid,
                    "event_type": row.event_type,
                    "description": row.description,
                    "actor": row.actor,
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                })
        zf.writestr("chain_of_custody.json", json.dumps(custody, indent=2))
    for item in items:
        log_access(db, item, "exported", actor=actor, detail=f"bundle:{prefix}")
    return buffer.getvalue()
