"""Read side of telemetry: events, log patterns, metrics."""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.contracts.common import Level
from app.contracts.telemetry import (
    EventOut,
    EventPage,
    MetricNameOut,
    PatternCatalogOut,
    PatternOut,
    PatternPatch,
    SeriesOut,
)
from app.core.exceptions import ValidationFailedError
from app.core.levels import levels_at_or_above
from app.core.series import auto_bucket, bucketize
from app.core.sql import get_or_404
from app.core.timeutil import parse_time, utcnow
from app.deps import get_db, require_admin, require_read
from app.models import Event, LogPattern, MetricPoint

router = APIRouter(prefix="/api/v1", tags=["query"], dependencies=[Depends(require_read)])

TIME_HELP = "ISO-8601 (2026-12-18T10:00:00Z) or relative (15m, 2h, 7d)"
MAX_SERIES_POINTS = 200_000


def time_param(value: Optional[str], name: str) -> Optional[datetime]:
    try:
        return parse_time(value)
    except ValueError as exc:
        raise ValidationFailedError(f"{name}: {exc}")


@router.get("/events", response_model=EventPage, summary="Search events (newest first)")
def list_events(
    service: Optional[str] = None,
    level: Optional[Level] = Query(None, description="Exact level"),
    min_level: Optional[Level] = Query(None, description="This level or more severe"),
    q: Optional[str] = Query(None, max_length=256, description="Case-insensitive substring match on message"),
    fingerprint: Optional[str] = None,
    trace_id: Optional[str] = None,
    host: Optional[str] = None,
    since: Optional[str] = Query(None, description=TIME_HELP),
    until: Optional[str] = Query(None, description=TIME_HELP),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> EventPage:
    stmt = select(Event)
    if service:
        stmt = stmt.where(Event.service == service)
    if level:
        stmt = stmt.where(Event.level == level)
    if min_level:
        stmt = stmt.where(Event.level.in_(levels_at_or_above(min_level)))
    if q:
        stmt = stmt.where(func.lower(Event.message).contains(q.lower(), autoescape=True))
    if fingerprint:
        stmt = stmt.where(Event.fingerprint == fingerprint)
    if trace_id:
        stmt = stmt.where(Event.trace_id == trace_id)
    if host:
        stmt = stmt.where(Event.host == host)
    start, end = time_param(since, "since"), time_param(until, "until")
    if start:
        stmt = stmt.where(Event.ts >= start)
    if end:
        stmt = stmt.where(Event.ts <= end)
    stmt = stmt.order_by(Event.ts.desc(), Event.id.desc()).limit(limit).offset(offset)
    items = [EventOut.model_validate(e) for e in db.scalars(stmt)]
    return EventPage(items=items, count=len(items), limit=limit, offset=offset)


@router.get("/events/patterns", response_model=List[PatternOut], summary="Log clusters in a time window")
def event_patterns(
    service: Optional[str] = None,
    min_level: Optional[Level] = None,
    since: str = Query("24h", description=TIME_HELP),
    limit: int = Query(50, ge=1, le=500),
    db: Session = Depends(get_db),
) -> List[PatternOut]:
    is_error = case((Event.level.in_(("error", "critical")), 1), else_=0)
    stmt = (
        select(
            Event.fingerprint,
            Event.service,
            func.max(Event.template),
            func.count(Event.id),
            func.sum(is_error),
            func.min(Event.ts),
            func.max(Event.ts),
        )
        .where(Event.ts >= time_param(since, "since"))
        .group_by(Event.fingerprint, Event.service)
        .order_by(func.count(Event.id).desc())
        .limit(limit)
    )
    if service:
        stmt = stmt.where(Event.service == service)
    if min_level:
        stmt = stmt.where(Event.level.in_(levels_at_or_above(min_level)))
    return [
        PatternOut(
            fingerprint=fp, service=svc, template=tpl, count=cnt, error_count=int(errs or 0), first_seen=first, last_seen=last
        )
        for fp, svc, tpl, cnt, errs, first, last in db.execute(stmt)
    ]


@router.get("/events/{event_id}", response_model=EventOut, summary="Get one event")
def get_event(event_id: int, db: Session = Depends(get_db)) -> Event:
    return get_or_404(db, Event, event_id, "Event")


@router.get("/patterns", response_model=List[PatternCatalogOut], summary="Persistent log-pattern catalog")
def list_patterns(
    service: Optional[str] = None,
    state: Optional[str] = Query(None, pattern="^(new|known|muted)$"),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> List[LogPattern]:
    stmt = select(LogPattern).order_by(LogPattern.last_seen.desc()).limit(limit)
    if service:
        stmt = stmt.where(LogPattern.service == service)
    if state:
        stmt = stmt.where(LogPattern.state == state)
    return list(db.scalars(stmt))


@router.patch(
    "/patterns/{pattern_id}",
    response_model=PatternCatalogOut,
    summary="Mark a pattern known or muted (muted patterns never alert)",
    dependencies=[Depends(require_admin)],
)
def patch_pattern(pattern_id: int, patch: PatternPatch, db: Session = Depends(get_db)) -> LogPattern:
    pattern = get_or_404(db, LogPattern, pattern_id, "Pattern")
    pattern.state = patch.state
    db.commit()
    return pattern


@router.get("/metrics", response_model=List[MetricNameOut], summary="Metric catalog")
def list_metrics(
    service: Optional[str] = None,
    since: str = Query("24h", description=TIME_HELP),
    db: Session = Depends(get_db),
) -> List[MetricNameOut]:
    stmt = (
        select(MetricPoint.service, MetricPoint.name, func.count(MetricPoint.id), func.max(MetricPoint.ts))
        .where(MetricPoint.ts >= time_param(since, "since"))
        .group_by(MetricPoint.service, MetricPoint.name)
        .order_by(MetricPoint.service, MetricPoint.name)
    )
    if service:
        stmt = stmt.where(MetricPoint.service == service)
    return [MetricNameOut(service=s, name=n, points=c, last_ts=t) for s, n, c, t in db.execute(stmt)]


@router.get("/metrics/series", response_model=SeriesOut, summary="Bucketed time series (avg/min/max/count)")
def metric_series(
    service: str,
    name: str,
    since: str = Query("1h", description=TIME_HELP),
    until: Optional[str] = Query(None, description=TIME_HELP),
    bucket_s: Optional[int] = Query(None, ge=1, le=86400, description="Bucket size; auto if omitted"),
    db: Session = Depends(get_db),
) -> SeriesOut:
    start = time_param(since, "since")
    end = time_param(until, "until") or utcnow()
    if start is None or start >= end:
        raise ValidationFailedError("'since' must be before 'until'.")
    size = bucket_s or auto_bucket((end - start).total_seconds())
    rows = db.execute(
        select(MetricPoint.ts, MetricPoint.value)
        .where(MetricPoint.service == service, MetricPoint.name == name, MetricPoint.ts >= start, MetricPoint.ts <= end)
        .order_by(MetricPoint.ts)
        .limit(MAX_SERIES_POINTS)
    ).all()
    return SeriesOut(service=service, name=name, bucket_s=size, points=bucketize(rows, size))
