"""Synthetic monitors (watchdog probes)."""

from typing import List

from fastapi import APIRouter, Depends, Query, Response, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.monitoring import CheckResultOut, MonitorIn, MonitorOut, MonitorPatch, target_problem
from app.core.exceptions import ValidationFailedError
from app.core.sql import apply_patch, commit_or_conflict, get_or_404
from app.core.timeutil import utcnow
from app.deps import get_container, get_db, require_admin, require_read
from app.models import CheckResult, Monitor
from app.monitoring.prober import MonitorSpec, record_outcome

router = APIRouter(prefix="/api/v1/monitors", tags=["monitors"], dependencies=[Depends(require_read)])


@router.get("", response_model=List[MonitorOut], summary="List monitors")
def list_monitors(service: str = None, db: Session = Depends(get_db)) -> List[Monitor]:
    stmt = select(Monitor).order_by(Monitor.id)
    if service:
        stmt = stmt.where(Monitor.service == service)
    return list(db.scalars(stmt))


@router.post(
    "", response_model=MonitorOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)], summary="Create"
)
def create_monitor(body: MonitorIn, db: Session = Depends(get_db)) -> Monitor:
    monitor = Monitor(**body.model_dump(), consecutive_failures=0)
    db.add(monitor)
    commit_or_conflict(db, f"Monitor '{body.name}' already exists.")
    return monitor


@router.get("/{monitor_id}", response_model=MonitorOut, summary="Get monitor")
def get_monitor(monitor_id: int, db: Session = Depends(get_db)) -> Monitor:
    return get_or_404(db, Monitor, monitor_id, "Monitor")


@router.patch("/{monitor_id}", response_model=MonitorOut, dependencies=[Depends(require_admin)], summary="Update")
def patch_monitor(monitor_id: int, patch: MonitorPatch, db: Session = Depends(get_db)) -> Monitor:
    monitor = get_or_404(db, Monitor, monitor_id, "Monitor")
    changes = patch.model_dump(exclude_unset=True)
    problem = target_problem(changes.get("kind", monitor.kind), changes.get("target", monitor.target))
    if problem:
        raise ValidationFailedError(problem)
    apply_patch(monitor, changes)
    commit_or_conflict(db, f"Monitor '{changes.get('name')}' already exists.")
    return monitor


@router.delete("/{monitor_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def delete_monitor(monitor_id: int, db: Session = Depends(get_db)) -> Response:
    db.delete(get_or_404(db, Monitor, monitor_id, "Monitor"))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{monitor_id}/results", response_model=List[CheckResultOut], summary="Recent check results")
def monitor_results(monitor_id: int, limit: int = Query(100, ge=1, le=1000), db: Session = Depends(get_db)) -> List[CheckResult]:
    get_or_404(db, Monitor, monitor_id, "Monitor")
    stmt = select(CheckResult).where(CheckResult.monitor_id == monitor_id).order_by(CheckResult.ts.desc()).limit(limit)
    return list(db.scalars(stmt))


@router.post(
    "/{monitor_id}/run", response_model=CheckResultOut, dependencies=[Depends(require_admin)], summary="Run a check now"
)
async def run_monitor(monitor_id: int, db: Session = Depends(get_db), container=Depends(get_container)) -> CheckResult:
    monitor = await run_in_threadpool(get_or_404, db, Monitor, monitor_id, "Monitor")
    outcome = await container.prober.check(MonitorSpec.of(monitor))

    def save() -> CheckResult:
        result = record_outcome(db, monitor_id, outcome, utcnow())
        db.commit()
        return result

    return await run_in_threadpool(save)
