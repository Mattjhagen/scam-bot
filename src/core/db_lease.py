"""Database-backed leases and distributed locks for SQLite deployment.

The application can run more than one API process. In-process asyncio locks do not
protect across processes, so coordination uses the database:

* ``conversation_lock`` is a leased lock used by outbox dispatch, Manual mode switches,
  manual sends, scheduled follow-ups and generation handoff.
* ``worker_leader`` elects one live process to run background worker loops. Other
  processes keep serving API requests but do not run dispatch loops.

Limits (documented, not hidden): SQLite serializes writes, and a lease is only as good as
the wall clock and database availability. A process that loses DB access can still be
running; every send also uses the provider idempotency key and the outbox state machine.
"""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
import socket
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.exc import IntegrityError

from .database import SessionLocal
from .models import RuntimeLease

logger = logging.getLogger("scambot.db_lease")

INSTANCE_ID = f"{socket.gethostname()[:40]}:{os.getpid()}:{secrets.token_hex(4)}"
LEADER_LEASE = "worker_leader"
DEFAULT_LEADER_TTL = 30.0


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def acquire_lease(name: str, owner: str, ttl_seconds: float = 60.0) -> bool:
    """Atomically acquire or renew a lease if it is free, expired or already ours."""
    db = SessionLocal()
    try:
        now = _utcnow()
        expires = now + timedelta(seconds=max(1.0, float(ttl_seconds)))
        updated = (
            db.query(RuntimeLease)
            .filter(
                RuntimeLease.name == name,
                (RuntimeLease.owner == owner) | (RuntimeLease.expires_at <= now),
            )
            .update(
                {RuntimeLease.owner: owner, RuntimeLease.expires_at: expires, RuntimeLease.updated_at: now},
                synchronize_session=False,
            )
        )
        if updated:
            db.commit()
            return True
        existing = db.query(RuntimeLease).filter_by(name=name).first()
        if existing is not None:
            return False
        db.add(RuntimeLease(name=name, owner=owner, expires_at=expires, updated_at=now))
        try:
            db.commit()
            return True
        except IntegrityError:
            db.rollback()
            return False
    except Exception as exc:
        try:
            db.rollback()
        except Exception:
            pass
        logger.warning("[LEASE] acquire %s failed: %s", name, type(exc).__name__)
        return False
    finally:
        db.close()


def renew_lease(name: str, owner: str, ttl_seconds: float = 60.0) -> bool:
    """Renew only if this owner still holds an unexpired lease."""
    db = SessionLocal()
    try:
        now = _utcnow()
        expires = now + timedelta(seconds=max(1.0, float(ttl_seconds)))
        updated = (
            db.query(RuntimeLease)
            .filter(
                RuntimeLease.name == name,
                RuntimeLease.owner == owner,
                RuntimeLease.expires_at > now,
            )
            .update(
                {RuntimeLease.expires_at: expires, RuntimeLease.updated_at: now},
                synchronize_session=False,
            )
        )
        db.commit()
        return bool(updated)
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        return False
    finally:
        db.close()


def release_lease(name: str, owner: str) -> None:
    db = SessionLocal()
    try:
        db.query(RuntimeLease).filter_by(name=name, owner=owner).delete(synchronize_session=False)
        db.commit()
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        db.close()


def lease_held_by_other(name: str) -> Optional[str]:
    """Return the owner token if a live (unexpired) lease exists and is not ours."""
    db = SessionLocal()
    try:
        now = _utcnow()
        row = (
            db.query(RuntimeLease)
            .filter(RuntimeLease.name == name, RuntimeLease.expires_at > now)
            .first()
        )
        if row is None or row.owner == INSTANCE_ID:
            return None
        return "other_live_instance"
    except Exception:
        return None
    finally:
        db.close()


def conversation_lock_name(scope: str, conversation_id) -> str:
    return f"{scope}:conversation:{conversation_id if conversation_id is not None else 'none'}"


@asynccontextmanager
async def distributed_lock(
    name: str,
    *,
    ttl_seconds: float = 120.0,
    wait_seconds: float = 30.0,
    poll_seconds: float = 0.05,
):
    """Async database lease lock. Waits for a live holder up to wait_seconds."""
    token = f"{INSTANCE_ID}:{secrets.token_hex(4)}"
    deadline = asyncio.get_running_loop().time() + max(0.0, float(wait_seconds))
    acquired = False
    while True:
        if await asyncio.to_thread(acquire_lease, name, token, ttl_seconds):
            acquired = True
            break
        if asyncio.get_running_loop().time() >= deadline:
            break
        await asyncio.sleep(poll_seconds)
    if not acquired:
        raise TimeoutError(f"Could not acquire database lock {name}")

    async def _renew():
        interval = max(1.0, float(ttl_seconds) / 3.0)
        while True:
            await asyncio.sleep(interval)
            ok = await asyncio.to_thread(renew_lease, name, token, ttl_seconds)
            if not ok:
                logger.warning("[LEASE] Lock renewal failed for %s", name)
                return

    renew_task = asyncio.create_task(_renew())
    try:
        yield token
    finally:
        renew_task.cancel()
        try:
            await renew_task
        except (asyncio.CancelledError, Exception):
            pass
        await asyncio.to_thread(release_lease, name, token)


def conversation_lock(scope: str, conversation_id, *, ttl_seconds: float = 180.0, wait_seconds: float = 30.0):
    return distributed_lock(
        conversation_lock_name(scope, conversation_id),
        ttl_seconds=ttl_seconds,
        wait_seconds=wait_seconds,
    )


# --- Worker leadership guard -----------------------------------------------------------------

def claim_worker_leader(ttl_seconds: float = DEFAULT_LEADER_TTL) -> bool:
    return acquire_lease(LEADER_LEASE, INSTANCE_ID, ttl_seconds)


def renew_worker_leader(ttl_seconds: float = DEFAULT_LEADER_TTL) -> bool:
    return renew_lease(LEADER_LEASE, INSTANCE_ID, ttl_seconds)


def is_worker_leader() -> bool:
    db = SessionLocal()
    try:
        now = _utcnow()
        row = db.query(RuntimeLease).filter_by(name=LEADER_LEASE, owner=INSTANCE_ID).first()
        return bool(row is not None and _aware(row.expires_at) > datetime.now(timezone.utc))
    except Exception:
        return False
    finally:
        db.close()


async def leader_heartbeat_loop(interval: float = 10.0) -> None:
    """Keep this process's leader lease alive while it runs. No-op in testing."""
    from ..config import settings

    if str(getattr(settings, "ENV", "")).lower() in ("testing", "test"):
        return
    while True:
        try:
            renew_worker_leader()
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(interval)
