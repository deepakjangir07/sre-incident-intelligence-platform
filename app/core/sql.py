"""Small SQL helpers shared across packages."""

from typing import Any, Callable, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError


def dialect_insert(db: Session) -> Optional[Callable]:
    """Dialect-specific INSERT supporting ON CONFLICT (SQLite and Postgres), else None."""
    name = db.get_bind().dialect.name
    if name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert

        return insert
    if name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert

        return insert
    return None


def get_or_404(db: Session, model: Any, ident: Any, label: str) -> Any:
    obj = db.get(model, ident)
    if obj is None:
        raise NotFoundError(f"{label} {ident} not found.")
    return obj


def commit_or_conflict(db: Session, message: str) -> None:
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise ConflictError(message)


def apply_patch(obj: Any, changes: dict) -> None:
    for key, value in changes.items():
        setattr(obj, key, value)
