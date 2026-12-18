"""Aggregations for dashboards: windowed summary and bucketed time series (computed from raw events,
so they are correct even for history the worker never rolled up)."""

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import Integer, case, cast, func, select
from sqlalchemy.orm import Session

from app.catalog.service import compute_health
from app.core.levels import LEVEL_RANK, LEVELS
from app.core.series import auto_bucket
from app.core.timeutil import epoch_seconds, from_epoch_seconds
from app.models import Anomaly, Event, Incident, Notification

ACTIVE = ("open", "acknowledged")


def choose_bucket(span_s: float) -> int:
    return max(60, auto_bucket(span_s, target_points=90))


def epoch_bucket(db: Session, column, bucket_s: int):
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        epoch = cast(func.strftime("%s", column), Integer)
    elif dialect == "postgresql":
        epoch = func.floor(func.extract("epoch", column))
    else:  # pragma: no cover
        raise NotImplementedError(dialect)
    return (epoch // bucket_s) * bucket_s


def _bucket_starts(since: datetime, until: datetime, bucket_s: int) -> List[int]:
    first = int(epoch_seconds(since) // bucket_s) * bucket_s
    last = int(epoch_seconds(until) // bucket_s) * bucket_s
    return list(range(first, last + 1, bucket_s))


def event_series(db: Session, since: datetime, until: datetime, bucket_s: int, service: Optional[str] = None) -> List[Dict]:
    b = epoch_bucket(db, Event.ts, bucket_s).label("b")
    stmt = select(b, Event.level, func.count(Event.id)).where(Event.ts >= since, Event.ts <= until).group_by(b, Event.level)
    if service:
        stmt = stmt.where(Event.service == service)
    grid: Dict[int, Dict[str, int]] = {start: {lv: 0 for lv in LEVELS} for start in _bucket_starts(since, until, bucket_s)}
    for bucket, level, count in db.execute(stmt):
        grid.setdefault(int(bucket), {lv: 0 for lv in LEVELS})[level] = count
    out = []
    for start in sorted(grid):
        row = grid[start]
        total = sum(row.values())
        bad = row["error"] + row["critical"]
        out.append({"ts": from_epoch_seconds(start), "total": total, **row, "error_rate": round(bad / total, 4) if total else 0.0})
    return out


def service_series(db: Session, since: datetime, until: datetime, bucket_s: int, services: Optional[List[str]] = None) -> List[Dict]:
    b = epoch_bucket(db, Event.ts, bucket_s).label("b")
    errors = func.sum(case((Event.severity_num >= LEVEL_RANK["error"], 1), else_=0))
    warnings = func.sum(case((Event.level == "warning", 1), else_=0))
    stmt = (
        select(b, Event.service, func.count(Event.id), errors, warnings)
        .where(Event.ts >= since, Event.ts <= until)
        .group_by(b, Event.service)
    )
    if services:
        stmt = stmt.where(Event.service.in_(services))
    found: Dict[str, Dict[int, tuple]] = defaultdict(dict)
    for bucket, svc, total, errs, warns in db.execute(stmt):
        found[svc][int(bucket)] = (total, int(errs or 0), int(warns or 0))
    starts = _bucket_starts(since, until, bucket_s)
    out = []
    for svc in sorted(found):
        for start in starts:
            total, errs, warns = found[svc].get(start, (0, 0, 0))
            out.append(
                {
                    "ts": from_epoch_seconds(start),
                    "service": svc,
                    "total": total,
                    "errors": errs,
                    "warnings": warns,
                    "error_rate": round(errs / total, 4) if total else None,
                }
            )
    return out


def anomaly_series(db: Session, since: datetime, until: datetime, bucket_s: int, service: Optional[str] = None) -> List[Dict]:
    b = epoch_bucket(db, Anomaly.ts, bucket_s).label("b")
    stmt = (
        select(b, Anomaly.category, Anomaly.severity, func.count(Anomaly.id), func.max(Anomaly.anomaly_score), func.avg(Anomaly.anomaly_score))
        .where(Anomaly.ts >= since, Anomaly.ts <= until)
        .group_by(b, Anomaly.category, Anomaly.severity)
        .order_by(b)
    )
    if service:
        stmt = stmt.where(Anomaly.service == service)
    return [
        {
            "ts": from_epoch_seconds(int(bucket)),
            "category": category,
            "severity": severity,
            "count": count,
            "max_score": round(mx, 1) if mx is not None else None,
            "avg_score": round(avg, 1) if avg is not None else None,
        }
        for bucket, category, severity, count, mx, avg in db.execute(stmt)
    ]


def _level_counts(db: Session, since: datetime, until: datetime, service: Optional[str]) -> Dict[str, int]:
    stmt = select(Event.level, func.count(Event.id)).where(Event.ts >= since, Event.ts <= until).group_by(Event.level)
    if service:
        stmt = stmt.where(Event.service == service)
    counts = {lv: 0 for lv in LEVELS}
    counts.update({lv: c for lv, c in db.execute(stmt)})
    return counts


def _event_block(counts: Dict[str, int], minutes: float) -> Dict[str, Any]:
    total = sum(counts.values())
    errors = counts["error"] + counts["critical"]
    return {
        "total": total,
        "errors": errors,
        "warnings": counts["warning"],
        "by_level": counts,
        "error_rate": round(errors / total, 4) if total else 0.0,
        "per_min": round(total / minutes, 2) if minutes else 0.0,
    }


def system_health(health: Dict[str, dict], active: List[Incident]) -> Dict[str, Any]:
    statuses = Counter(h["status"] for h in health.values())
    reasons = []
    down = [n for n, h in health.items() if h["status"] == "down"]
    sev1 = [i for i in active if i.severity == "sev1"]
    if down:
        reasons.append(f"{len(down)} service(s) down: {', '.join(down[:5])}")
    if sev1:
        reasons.append(f"{len(sev1)} active SEV1 incident(s)")
    if reasons:
        status = "critical"
    else:
        degraded = [n for n, h in health.items() if h["status"] == "degraded"]
        if degraded:
            reasons.append(f"{len(degraded)} service(s) degraded: {', '.join(degraded[:5])}")
        if active:
            reasons.append(f"{len(active)} active incident(s)")
        status = "degraded" if reasons else ("healthy" if health else "unknown")
    if status == "healthy":
        reasons.append("all services healthy, no active incidents")
    measured = [h for h in health.values() if h["status"] != "unknown"]
    healthy_ratio = round(sum(h["status"] == "healthy" for h in measured) / len(measured), 4) if measured else None
    return {"status": status, "reasons": reasons, "services_by_status": dict(statuses), "healthy_ratio": healthy_ratio}


def summary(db: Session, since: datetime, until: datetime, service: Optional[str] = None) -> Dict[str, Any]:
    minutes = max((until - since).total_seconds() / 60, 1 / 60)
    previous_since = since - (until - since)
    current = _event_block(_level_counts(db, since, until, service), minutes)
    previous = _event_block(_level_counts(db, previous_since, since, service), minutes)

    a_stmt = select(Anomaly.severity, Anomaly.category, Anomaly.anomaly_score).where(Anomaly.ts >= since, Anomaly.ts <= until)
    if service:
        a_stmt = a_stmt.where(Anomaly.service == service)
    anomalies = db.execute(a_stmt).all()
    scores = [s for _, _, s in anomalies if s is not None]

    active_stmt = select(Incident).where(Incident.status.in_(ACTIVE))
    if service:
        active_stmt = active_stmt.where((Incident.service == service) | (Incident.root_cause_service == service))
    active = db.scalars(active_stmt).all()
    window_incidents = db.scalars(select(Incident).where(Incident.opened_at >= since, Incident.opened_at <= until)).all()
    ack = [(i.acknowledged_at - i.opened_at).total_seconds() for i in window_incidents if i.acknowledged_at]
    res = [(i.resolved_at - i.opened_at).total_seconds() for i in window_incidents if i.resolved_at]

    alerts = Counter(
        status for (status,) in db.execute(select(Notification.status).where(Notification.created_at >= since, Notification.created_at <= until))
    )
    health = compute_health(db, until)
    if service:
        health = {k: v for k, v in health.items() if k == service}
    return {
        "window": {"since": since, "until": until, "minutes": round(minutes, 1)},
        "health": system_health(health, active),
        "events": current,
        "previous": previous,
        "anomalies": {
            "total": len(anomalies),
            "by_severity": dict(Counter(sev for sev, _, _ in anomalies)),
            "by_category": dict(Counter(cat for _, cat, _ in anomalies)),
            "max_score": round(max(scores), 1) if scores else None,
        },
        "incidents": {
            "active": len(active),
            "active_by_severity": dict(Counter(i.severity for i in active)),
            "opened": len(window_incidents),
            "resolved": sum(1 for i in window_incidents if i.resolved_at),
            "mtta_s": round(sum(ack) / len(ack), 1) if ack else None,
            "mttr_s": round(sum(res) / len(res), 1) if res else None,
        },
        "alerts": {"total": sum(alerts.values()), "by_status": dict(alerts)},
    }
