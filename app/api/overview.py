"""Dashboard overview and on-demand job execution."""

import time

from fastapi import APIRouter, Depends, Path, Query
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.catalog.service import overview as build_overview
from app.contracts.detection import JobRunOut
from app.contracts.incidents import IncidentOut
from app.contracts.overview import OverviewOut
from app.core.timeutil import utcnow
from app.deps import get_container, get_db, require_admin, require_read

router = APIRouter(prefix="/api/v1", tags=["overview"])


@router.get("/overview", response_model=OverviewOut, dependencies=[Depends(require_read)], summary="Dashboard KPIs")
def overview(db: Session = Depends(get_db)) -> OverviewOut:
    data = build_overview(db, utcnow())
    data["recent_incidents"] = [IncidentOut.model_validate(i) for i in data["recent_incidents"]]
    return OverviewOut(**data)


@router.post(
    "/jobs/{name}/run",
    response_model=JobRunOut,
    dependencies=[Depends(require_admin)],
    summary="Run a worker job now (analyze | notify | train | retention | probe | rollup)",
)
async def run_job(
    name: str = Path(..., pattern="^(analyze|notify|train|retention|probe|rollup)$"),
    lookback_minutes: int = Query(5, ge=1, le=10_080, description="rollup only: minutes to recompute"),
    container=Depends(get_container),
) -> JobRunOut:
    started = time.perf_counter()
    now = utcnow()
    if name == "probe":
        result = await container.run_probes(now)
    elif name == "rollup":
        result = await run_in_threadpool(container.run_rollup, now, lookback_minutes)
    else:
        result = await run_in_threadpool(container.sync_jobs()[name], now)
    return JobRunOut(job=name, duration_ms=round((time.perf_counter() - started) * 1000, 2), result=result)
