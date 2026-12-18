"""Per-service 1-minute rollups (the feature store for statistical and ML detection)."""

from datetime import datetime, timedelta
from typing import Dict, Tuple

from sqlalchemy import Integer, case, distinct, func, or_, select
from sqlalchemy.orm import Session

from app.models import CheckResult, Event, LogPattern, Monitor, Service, ServiceStat1m


def floor_minute(dt: datetime) -> datetime:
    return dt.replace(second=0, microsecond=0)


def _minute(db: Session, column):
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        return func.strftime("%Y-%m-%d %H:%M:00", column)
    if dialect == "postgresql":
        return func.date_trunc("minute", column)
    raise NotImplementedError(f"minute bucketing not implemented for {dialect}")


def _as_dt(value) -> datetime:
    if isinstance(value, str):
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    return value.replace(tzinfo=None)


def rollup(db: Session, now: datetime, lookback_minutes: int = 5, active_window_minutes: int = 60) -> int:
    """Recompute the last `lookback_minutes` completed minutes (tolerates late events). Flushes only."""
    end = floor_minute(now)
    start = end - timedelta(minutes=lookback_minutes)
    stats: Dict[Tuple[str, datetime], Dict[str, float]] = {}

    def row(service: str, bucket: datetime) -> Dict[str, float]:
        return stats.setdefault(
            (service, bucket),
            {
                "event_count": 0,
                "warn_count": 0,
                "error_count": 0,
                "critical_count": 0,
                "distinct_patterns": 0,
                "new_patterns": 0,
                "probe_checks": 0,
                "probe_failures": 0,
                "probe_latency_avg": None,
            },
        )

    bucket = _minute(db, Event.ts)
    q_events = (
        select(
            Event.service,
            bucket,
            func.count(Event.id),
            func.sum(case((Event.level == "warning", 1), else_=0)),
            func.sum(case((Event.level == "error", 1), else_=0)),
            func.sum(case((Event.level == "critical", 1), else_=0)),
            func.count(distinct(Event.fingerprint)),
        )
        .where(Event.ts >= start, Event.ts < end)
        .group_by(Event.service, bucket)
    )
    for svc, b, total, warn, err, crit, patterns in db.execute(q_events):
        r = row(svc, _as_dt(b))
        r.update(
            event_count=total,
            warn_count=int(warn or 0),
            error_count=int(err or 0),
            critical_count=int(crit or 0),
            distinct_patterns=patterns,
        )

    p_bucket = _minute(db, LogPattern.first_seen)
    q_patterns = (
        select(LogPattern.service, p_bucket, func.count(LogPattern.id))
        .where(LogPattern.first_seen >= start, LogPattern.first_seen < end)
        .group_by(LogPattern.service, p_bucket)
    )
    for svc, b, count in db.execute(q_patterns):
        row(svc, _as_dt(b))["new_patterns"] = count

    c_bucket = _minute(db, CheckResult.ts)
    q_checks = (
        select(
            Monitor.service,
            c_bucket,
            func.count(CheckResult.id),
            func.sum(case((CheckResult.ok.is_(False), 1), else_=0).cast(Integer)),
            func.avg(CheckResult.latency_ms),
        )
        .join(Monitor, Monitor.id == CheckResult.monitor_id)
        .where(CheckResult.ts >= start, CheckResult.ts < end)
        .group_by(Monitor.service, c_bucket)
    )
    for svc, b, checks, failures, latency in db.execute(q_checks):
        r = row(svc, _as_dt(b))
        r.update(probe_checks=checks, probe_failures=int(failures or 0), probe_latency_avg=latency)

    # Zero-fill minutes for active services so traffic drops are visible.
    active = set(
        db.scalars(
            select(Service.name).where(
                or_(Service.last_seen_at >= end - timedelta(minutes=active_window_minutes), Service.last_seen_at.is_(None))
            )
        )
    ) | set(db.scalars(select(Monitor.service).where(Monitor.enabled.is_(True))))
    minutes = [start + timedelta(minutes=i) for i in range(lookback_minutes)]
    for svc in active:
        for minute in minutes:
            row(svc, minute)

    # Replace the window atomically with Core statements (no ORM identity-map conflicts on the composite PK).
    table = ServiceStat1m.__table__
    db.execute(table.delete().where(table.c.bucket_start >= start, table.c.bucket_start < end))
    rows = []
    for (svc, minute), values in stats.items():
        total = values["event_count"]
        bad = values["error_count"] + values["critical_count"]
        rows.append({"service": svc, "bucket_start": minute, "error_rate": (bad / total) if total else 0.0, **values})
    if rows:
        db.execute(table.insert(), rows)
    db.expire_all()
    return len(rows)
