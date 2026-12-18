"""Liveness/readiness probes and self-telemetry."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from app import __version__
from app.config import Settings
from app.core.telemetry import counters
from app.core.timeutil import iso_z, utcnow
from app.contracts.telemetry import HealthOut, ReadyOut
from app.deps import get_container, get_settings
from app.models import WorkerLease

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthOut, summary="Liveness probe")
def health(settings: Settings = Depends(get_settings)) -> HealthOut:
    return HealthOut(status="ok", app=settings.app_name, version=__version__, time=utcnow())


@router.get(
    "/ready", response_model=ReadyOut, summary="Readiness probe (checks the database)", responses={503: {"model": ReadyOut}}
)
def ready(request: Request):
    container = request.app.state.container
    try:
        container.db.ping()
    except Exception as exc:  # pragma: no cover - only when the DB is down
        return JSONResponse(status_code=503, content={"status": "unavailable", "database": str(exc)[:200]})
    return ReadyOut(
        status="ready", database="ok", schema_revision=container.schema_revision, ml=container.detection.ml_state
    )


@router.get("/internal/stats", summary="Self-telemetry: counters, scheduler and lease state")
def internal_stats(container=Depends(get_container)) -> dict:
    with container.db.session_scope() as db:
        lease = db.get(WorkerLease, "scheduler")
        lease_info = (
            {"holder": lease.holder, "acquired_at": iso_z(lease.acquired_at), "expires_at": iso_z(lease.expires_at)}
            if lease
            else None
        )
    return {
        "version": __version__,
        "counters": counters.snapshot(),
        "scheduler": container.scheduler.status() if container.scheduler else None,
        "lease": lease_info,
    }
