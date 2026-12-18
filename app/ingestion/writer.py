"""Persistence for canonical telemetry. Functions flush but never commit (caller owns the unit of work)."""

from datetime import datetime
from typing import Dict, Iterable, List, Sequence, Set, Tuple

from sqlalchemy import case, select, update
from sqlalchemy.orm import Session

from app.core.fingerprint import fingerprint
from app.core.sql import dialect_insert
from app.core.levels import severity_num
from app.core.timeutil import to_utc_naive
from app.ingestion.normalizer import CanonicalEvent
from app.models import Event, LogPattern, MetricPoint, Service

_CHUNK = 400


def _chunks(rows: List[dict], size: int = _CHUNK) -> Iterable[List[dict]]:
    for i in range(0, len(rows), size):
        yield rows[i : i + size]


def upsert_services(db: Session, names: Set[str], now: datetime) -> None:
    """Insert unknown services (race-safe) and bump last_seen_at."""
    if not names:
        return
    rows = [{"name": n, "created_at": now, "last_seen_at": now, "criticality": 2} for n in sorted(names)]
    insert = dialect_insert(db)
    if insert is not None:
        for chunk in _chunks(rows):
            db.execute(insert(Service).values(chunk).on_conflict_do_nothing(index_elements=["name"]))
    else:  # pragma: no cover - generic fallback
        existing = set(db.scalars(select(Service.name).where(Service.name.in_(names))))
        db.add_all(Service(**r) for r in rows if r["name"] not in existing)
        db.flush()
    db.execute(update(Service).where(Service.name.in_(names)).values(last_seen_at=now))


def upsert_patterns(db: Session, aggregates: Dict[Tuple[str, str], dict], now: datetime) -> None:
    if not aggregates:
        return
    rows = [
        {
            "service": svc,
            "fingerprint": fp,
            "template": agg["template"],
            # event time (capped at now): backfilled history is not "new", and replays can only move first_seen earlier
            "first_seen": min(agg.get("first_ts", now), now),
            "last_seen": min(agg.get("last_ts", now), now),
            "total_count": agg["count"],
            "max_severity_num": agg["max_sev"],
            "state": "new",
        }
        for (svc, fp), agg in aggregates.items()
    ]
    insert = dialect_insert(db)
    if insert is not None:
        for chunk in _chunks(rows):
            stmt = insert(LogPattern).values(chunk)
            stmt = stmt.on_conflict_do_update(
                index_elements=["service", "fingerprint"],
                set_={
                    "first_seen": case(
                        (stmt.excluded.first_seen < LogPattern.first_seen, stmt.excluded.first_seen),
                        else_=LogPattern.first_seen,
                    ),
                    "last_seen": case(
                        (stmt.excluded.last_seen > LogPattern.last_seen, stmt.excluded.last_seen),
                        else_=LogPattern.last_seen,
                    ),
                    "total_count": LogPattern.total_count + stmt.excluded.total_count,
                    "max_severity_num": case(
                        (stmt.excluded.max_severity_num > LogPattern.max_severity_num, stmt.excluded.max_severity_num),
                        else_=LogPattern.max_severity_num,
                    ),
                },
            )
            db.execute(stmt)
        return
    for row in rows:  # pragma: no cover - generic fallback
        existing = db.scalar(
            select(LogPattern).where(LogPattern.service == row["service"], LogPattern.fingerprint == row["fingerprint"])
        )
        if existing is None:
            db.add(LogPattern(**row))
        else:
            existing.first_seen = min(existing.first_seen, row["first_seen"])
            existing.last_seen = max(existing.last_seen, row["last_seen"])
            existing.total_count += row["total_count"]
            existing.max_severity_num = max(existing.max_severity_num, row["max_severity_num"])
    db.flush()


def write_events(db: Session, events: Sequence[CanonicalEvent], now: datetime) -> List[Event]:
    rows: List[Event] = []
    patterns: Dict[Tuple[str, str], dict] = {}
    for ev in events:
        template, fp = fingerprint(ev.service, ev.message)
        sev = severity_num(ev.level)
        rows.append(
            Event(
                ts=to_utc_naive(ev.ts),
                received_at=now,
                service=ev.service,
                level=ev.level,
                severity_num=sev,
                message=ev.message,
                template=template,
                fingerprint=fp,
                source=ev.source,
                host=ev.host,
                trace_id=ev.trace_id,
                span_id=ev.span_id,
                attributes=ev.attributes,
            )
        )
        ts = to_utc_naive(ev.ts)
        agg = patterns.setdefault((ev.service, fp), {"template": template, "count": 0, "max_sev": sev, "first_ts": ts, "last_ts": ts})
        agg["count"] += 1
        agg["max_sev"] = max(agg["max_sev"], sev)
        agg["first_ts"] = min(agg["first_ts"], ts)
        agg["last_ts"] = max(agg["last_ts"], ts)
    upsert_services(db, {r.service for r in rows}, now)
    upsert_patterns(db, patterns, now)
    db.add_all(rows)
    db.flush()
    return rows


def write_metric_points(db: Session, points: Sequence[MetricPoint], now: datetime, touch_services: bool = True) -> None:
    if touch_services:
        upsert_services(db, {p.service for p in points}, now)
    db.add_all(points)
    db.flush()
