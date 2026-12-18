"""FastAPI dependencies: settings, DB session, API-key scopes (ADR-006).

Scopes: ``admin`` (SW_API_KEYS) > ``ingest`` (SW_INGEST_KEYS) ; reads are open unless
SW_REQUIRE_AUTH_FOR_READS=true, in which case any valid key may read.
"""

import hmac
from typing import Iterable, Iterator, Optional

from fastapi import Depends, Request, Security
from fastapi.security import APIKeyHeader
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.exceptions import AuthenticationError, PermissionDeniedError
from app.db import Database

api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="API key. Admin keys: SW_API_KEYS. Ingest-only keys: SW_INGEST_KEYS.",
)


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_database(request: Request) -> Database:
    return request.app.state.db


def get_container(request: Request):
    """The composition root (app.container.Container) for this app instance."""
    return request.app.state.container


def get_db(request: Request) -> Iterator[Session]:
    session = request.app.state.db.session()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def _matches(key: Optional[str], candidates: Iterable[str]) -> bool:
    if not key:
        return False
    encoded = key.encode("utf-8")
    return any(hmac.compare_digest(encoded, c.encode("utf-8")) for c in candidates)


def require_ingest(
    key: Optional[str] = Security(api_key_header), settings: Settings = Depends(get_settings)
) -> str:
    if _matches(key, settings.admin_key_set) or _matches(key, settings.ingest_key_set):
        return "ingest"
    raise AuthenticationError()


def require_admin(key: Optional[str] = Security(api_key_header), settings: Settings = Depends(get_settings)) -> str:
    if _matches(key, settings.admin_key_set):
        return "admin"
    if _matches(key, settings.ingest_key_set):
        raise PermissionDeniedError("Ingest keys cannot change configuration; use an admin key.")
    raise AuthenticationError()


def require_read(key: Optional[str] = Security(api_key_header), settings: Settings = Depends(get_settings)) -> None:
    if not settings.require_auth_for_reads:
        return
    if not (_matches(key, settings.admin_key_set) or _matches(key, settings.ingest_key_set)):
        raise AuthenticationError()
