"""Dashboard aggregations: windowed summary and bucketed time series."""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.api.query import TIME_HELP, time_param
from app.catalog import stats
from app.contracts.stats import AnomalySeriesOut, EventSeriesOut, ServiceSeriesOut, SummaryOut
from app.core.exceptions import ValidationFailedError
from app.core.timeutil import utcnow
from app.deps import get_db, require_read

router = APIRouter(prefix="/api/v1/stats", tags=["stats"], dependencies=[Depends(require_read)])


def _window(since: str, until: Optional[str]):
    start = time_param(since, "since")
    end = time_param(until, "until") or utcnow()
    if start is None or start >= end:
        raise ValidationFailedError("'since' must be before 'until'.")
    if (end - start).days > 31:
        raise ValidationFailedError("Window is limited to 31 days.")
    return start, end


@router.get("/summary", response_model=SummaryOut, summary="System health, event, anomaly, incident and alert totals for a window")
async def summary(
    since: str = Query("1h", description=TIME_HELP),
    until: Optional[str] = Query(None, description=TIME_HELP),
    service: Optional[str] = None,
    db: Session = Depends(get_db),
) -> SummaryOut:
    start, end = _window(since, until)
    return SummaryOut(**await run_in_threadpool(stats.summary, db, start, end, service))


@router.get("/events", response_model=EventSeriesOut, summary="Event counts by level and error rate per time bucket")
async def event_series(
    since: str = Query("6h", description=TIME_HELP),
    until: Optional[str] = Query(None, description=TIME_HELP),
    bucket_s: Optional[int] = Query(None, ge=60, le=86_400),
    service: Optional[str] = None,
    db: Session = Depends(get_db),
) -> EventSeriesOut:
    start, end = _window(since, until)
    size = bucket_s or stats.choose_bucket((end - start).total_seconds())
    points = await run_in_threadpool(stats.event_series, db, start, end, size, service)
    return EventSeriesOut(since=start, until=end, bucket_s=size, points=points)


@router.get("/services", response_model=ServiceSeriesOut, summary="Per-service events, errors, warnings and error rate per bucket")
async def service_series(
    since: str = Query("6h", description=TIME_HELP),
    until: Optional[str] = Query(None, description=TIME_HELP),
    bucket_s: Optional[int] = Query(None, ge=60, le=86_400),
    service: Optional[str] = Query(None, description="Comma-separated service names; all if omitted"),
    db: Session = Depends(get_db),
) -> ServiceSeriesOut:
    start, end = _window(since, until)
    size = bucket_s or stats.choose_bucket((end - start).total_seconds())
    names = [s.strip() for s in service.split(",") if s.strip()] if service else None
    points = await run_in_threadpool(stats.service_series, db, start, end, size, names)
    return ServiceSeriesOut(since=start, until=end, bucket_s=size, points=points)


@router.get("/anomalies", response_model=AnomalySeriesOut, summary="Anomaly counts and scores by category and severity per bucket")
async def anomaly_series(
    since: str = Query("24h", description=TIME_HELP),
    until: Optional[str] = Query(None, description=TIME_HELP),
    bucket_s: Optional[int] = Query(None, ge=60, le=86_400),
    service: Optional[str] = None,
    db: Session = Depends(get_db),
) -> AnomalySeriesOut:
    start, end = _window(since, until)
    size = bucket_s or stats.choose_bucket((end - start).total_seconds())
    points = await run_in_threadpool(stats.anomaly_series, db, start, end, size, service)
    return AnomalySeriesOut(since=start, until=end, bucket_s=size, points=points)
