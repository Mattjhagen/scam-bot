"""Regression tests for concurrent phone-intelligence row creation (RC3)."""

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import event

from src.config import settings
from src.core.database import SessionLocal, engine
from src.core.models import (
    Conversation,
    ConversationMessage,
    IntelEntity,
    PhoneIntel,
    ScamNumber,
    SecurityEvent,
)
from src.intelligence import phone_intel
from src.main import app

HEADERS = {"X-API-Key": settings.API_KEY or "test-api-key"}


def _phone():
    return f"+1402555{int(uuid.uuid4().int % 10000):04d}"


def _run_two(worker):
    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(worker, range(2)))


def _insert_barrier():
    """Hold both writers just before their phone_intel INSERT.

    Both sessions have already run their existence query at this point, so the
    missing-row race is deterministic instead of timing-dependent.
    """
    barrier = threading.Barrier(2)

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().upper().startswith("INSERT INTO PHONE_INTEL"):
            try:
                barrier.wait(timeout=10)
            except threading.BrokenBarrierError:
                pass

    event.listen(engine, "before_cursor_execute", before_cursor_execute)
    return before_cursor_execute


def test_concurrent_phone_sync_creates_one_row_without_unique_error():
    phone = _phone()
    db = SessionLocal()
    try:
        conv = Conversation(
            channel="imessage",
            space_id=f"spc-phone-race-{uuid.uuid4().hex[:8]}",
            peer_handle=phone,
            metadata_json={"project_id": "proj_phone_race"},
        )
        db.add(conv)
        db.flush()
        db.add(IntelEntity(conversation_id=conv.id, kind="phone", value=phone))
        db.commit()
    finally:
        db.close()

    listener = _insert_barrier()

    def worker(_):
        session = SessionLocal()
        try:
            row = phone_intel.sync_phone(session, phone)
            phone_id = row.id
            session.commit()
            persisted = session.query(PhoneIntel).filter_by(phone_number=phone).one()
            return {
                "ok": True,
                "id": phone_id,
                "persisted_id": persisted.id,
                "conversation_count": persisted.conversation_count,
            }
        except Exception as exc:
            session.rollback()
            return {"ok": False, "error": type(exc).__name__, "message": str(exc)[:200]}
        finally:
            session.close()

    try:
        results = _run_two(worker)
    finally:
        event.remove(engine, "before_cursor_execute", listener)

    assert all(item["ok"] for item in results), results
    assert results[0]["id"] == results[1]["id"]
    assert all(item["persisted_id"] == results[0]["id"] for item in results)
    assert all(item["conversation_count"] == 1 for item in results)

    db = SessionLocal()
    try:
        rows = db.query(PhoneIntel).filter_by(phone_number=phone).all()
        assert len(rows) == 1
        assert rows[0].conversation_count == 1
    finally:
        db.close()


def test_concurrent_phone_sync_preserves_existing_record():
    phone = _phone()
    looked_up_at = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    project_id = f"proj_phone_keep_{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        existing = PhoneIntel(
            phone_number=phone,
            e164=phone,
            country_code="1",
            region_hint="US",
            carrier="Synthetic Carrier",
            number_type="mobile",
            provider="synthetic-provider",
            looked_up_at=looked_up_at,
            meta_json={"existing_note": "keep me"},
        )
        db.add(existing)
        conv = Conversation(
            channel="imessage",
            space_id=f"spc-phone-keep-{uuid.uuid4().hex[:8]}",
            peer_handle=phone,
            metadata_json={"project_id": project_id},
        )
        db.add(conv)
        db.flush()
        db.add_all([
            ConversationMessage(conversation_id=conv.id, direction="inbound", text="synthetic one"),
            ConversationMessage(conversation_id=conv.id, direction="outbound", text="synthetic two"),
        ])
        db.add(ScamNumber(phone_number=phone, report_count=2))
        db.commit()
        existing_id = existing.id
        conv_id = conv.id
    finally:
        db.close()

    start = threading.Barrier(2)

    def worker(_):
        session = SessionLocal()
        try:
            start.wait(timeout=10)
            row = phone_intel.sync_phone(session, phone)
            phone_id = row.id
            session.commit()
            return {"ok": True, "id": phone_id}
        except Exception as exc:
            session.rollback()
            return {"ok": False, "error": type(exc).__name__, "message": str(exc)[:200]}
        finally:
            session.close()

    results = _run_two(worker)
    assert all(item["ok"] for item in results), results
    assert all(item["id"] == existing_id for item in results)

    db = SessionLocal()
    try:
        rows = db.query(PhoneIntel).filter_by(phone_number=phone).all()
        assert len(rows) == 1
        row = rows[0]
        assert row.id == existing_id
        assert row.carrier == "Synthetic Carrier"
        assert row.number_type == "mobile"
        assert row.provider == "synthetic-provider"
        assert row.looked_up_at is not None
        assert row.looked_up_at.replace(tzinfo=timezone.utc) == looked_up_at
        assert (row.meta_json or {}).get("existing_note") == "keep me"
        assert row.conversation_count == 1
        assert row.message_count == 2
        assert row.report_count == 2
        conv = db.query(Conversation).filter_by(id=conv_id).one()
        assert (conv.metadata_json or {}).get("project_id") == project_id
    finally:
        db.close()


def test_phone_sync_collision_uses_savepoint_and_leaves_session_usable():
    phone = _phone()
    statements = []
    listener = _insert_barrier()

    def record_statement(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", record_statement)

    def worker(index):
        session = SessionLocal()
        try:
            row = phone_intel.sync_phone(session, phone)
            phone_id = row.id
            # A failed insert must not leave the session needing a full rollback.
            # This pending row is added after the collision and must still commit.
            session.add(SecurityEvent(
                kind="phone_sync_probe",
                severity="info",
                detail=f"synthetic-{index}-{phone}",
            ))
            session.commit()
            still_usable = session.query(PhoneIntel).filter_by(phone_number=phone).count()
            return {"ok": True, "id": phone_id, "still_usable": still_usable}
        except Exception as exc:
            session.rollback()
            return {"ok": False, "error": type(exc).__name__, "message": str(exc)[:200]}
        finally:
            session.close()

    try:
        results = _run_two(worker)
    finally:
        event.remove(engine, "before_cursor_execute", listener)
        event.remove(engine, "before_cursor_execute", record_statement)

    assert all(item["ok"] for item in results), results
    assert all(item["still_usable"] == 1 for item in results)
    upper = [statement.upper() for statement in statements]
    assert any(statement.startswith("SAVEPOINT") for statement in upper)
    assert any("ROLLBACK TO SAVEPOINT" in statement for statement in upper)

    db = SessionLocal()
    try:
        assert db.query(PhoneIntel).filter_by(phone_number=phone).count() == 1
        probe_rows = db.query(SecurityEvent).filter(
            SecurityEvent.kind == "phone_sync_probe",
            SecurityEvent.detail.like(f"synthetic-%-{phone}"),
        ).count()
        assert probe_rows == 2
    finally:
        db.close()


def test_phones_endpoint_requires_auth_and_has_no_duplicates():
    phone = _phone()
    db = SessionLocal()
    try:
        db.add(PhoneIntel(phone_number=phone, e164=phone))
        db.commit()
    finally:
        db.close()

    with TestClient(app) as client:
        assert client.get("/api/intel/phones").status_code == 403
        assert client.get("/api/intel/phones", headers={"X-API-Key": "wrong"}).status_code == 403
        response = client.get("/api/intel/phones", params={"q": phone}, headers=HEADERS)
        assert response.status_code == 200, response.text
        items = [item for item in response.json()["items"] if item["phone_number"] == phone]
        assert len(items) == 1
