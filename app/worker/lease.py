"""DB-backed leader lease: guarantees one active scheduler across processes, with failover on expiry."""

from datetime import datetime, timedelta

from sqlalchemy import case, delete, or_, update
from sqlalchemy.orm import Session

from app.core.sql import dialect_insert
from app.models import WorkerLease


def acquire_lease(db: Session, name: str, holder: str, now: datetime, ttl_s: int) -> bool:
    """Acquire or renew atomically. Returns True if `holder` owns the lease afterwards."""
    expires = now + timedelta(seconds=ttl_s)
    insert = dialect_insert(db)
    if insert is not None:
        db.execute(
            insert(WorkerLease)
            .values(name=name, holder=holder, acquired_at=now, expires_at=expires)
            .on_conflict_do_nothing(index_elements=["name"])
        )
    elif db.get(WorkerLease, name) is None:  # pragma: no cover - generic fallback
        db.add(WorkerLease(name=name, holder=holder, acquired_at=now, expires_at=expires))
        db.flush()
    result = db.execute(
        update(WorkerLease)
        .where(WorkerLease.name == name, or_(WorkerLease.holder == holder, WorkerLease.expires_at < now))
        .values(
            holder=holder,
            expires_at=expires,
            acquired_at=case((WorkerLease.holder == holder, WorkerLease.acquired_at), else_=now),
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return result.rowcount == 1


def release_lease(db: Session, name: str, holder: str) -> None:
    db.execute(delete(WorkerLease).where(WorkerLease.name == name, WorkerLease.holder == holder))
    db.commit()
