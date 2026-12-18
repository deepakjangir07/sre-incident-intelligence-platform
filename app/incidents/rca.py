"""Deterministic root-cause hints and incident summary."""

from datetime import datetime, timedelta
from typing import Dict, List, Sequence, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.levels import LEVEL_RANK
from app.incidents.topology import Graph, most_upstream
from app.models import Anomaly, Event, Incident, LogPattern, Monitor


def _top_patterns(db: Session, services: Sequence[str], start: datetime, now: datetime, limit: int = 3) -> List[dict]:
    window_min = max((now - start).total_seconds() / 60, 1.0)
    rows = db.execute(
        select(Event.service, Event.fingerprint, func.max(Event.template), func.count(Event.id))
        .where(Event.service.in_(services), Event.ts >= start, Event.ts <= now, Event.severity_num >= LEVEL_RANK["warning"])
        .group_by(Event.service, Event.fingerprint)
        .order_by(func.count(Event.id).desc())
        .limit(20)
    ).all()
    out = []
    for svc, fp, template, count in rows:
        baseline = db.scalar(
            select(func.count(Event.id)).where(
                Event.service == svc, Event.fingerprint == fp, Event.ts >= start - timedelta(days=1), Event.ts < start
            )
        ) or 0
        first_seen = db.scalar(select(LogPattern.first_seen).where(LogPattern.service == svc, LogPattern.fingerprint == fp))
        is_new = first_seen is not None and first_seen >= start
        lift = (count / window_min) / max(baseline / 1440.0, 1 / 1440.0)
        if count >= 3 or is_new:
            out.append(
                {"service": svc, "template": template, "count": count, "new": is_new, "lift": round(lift, 1), "fingerprint": fp}
            )
    out.sort(key=lambda p: (not p["new"], -p["lift"], -p["count"]))
    return out[:limit]


def build_rca(db: Session, incident: Incident, signals: Sequence[Anomaly], graph: Graph, now: datetime) -> Tuple[str, Dict]:
    ordered = sorted(signals, key=lambda a: (a.ts, a.id or 0))
    if not ordered:
        return incident.title, {}
    first = ordered[0]
    first_seen: Dict[str, datetime] = {}
    for a in ordered:
        first_seen.setdefault(a.service, a.ts)
    services = sorted(first_seen)
    root = most_upstream(graph, services, first_seen)

    down = db.scalars(
        select(Monitor).where(
            Monitor.service.in_(services),
            Monitor.enabled.is_(True),
            Monitor.consecutive_failures >= Monitor.failure_threshold,
        )
    ).all()
    patterns = _top_patterns(db, services, incident.opened_at - timedelta(minutes=5), now)
    contributors = next((a.details.get("contributors") for a in reversed(ordered) if a.detector == "iforest"), None)

    lines = [f"Started {first.ts:%H:%M}Z on {first.service}: {first.title}."]
    if root:
        why = []
        if len(services) > 1:
            why.append("most upstream affected service")
        if any(m.service == root for m in down):
            why.append("monitor down")
        lines.append(f"Likely root cause: {root}" + (f" ({', '.join(why)})." if why else "."))
    if down:
        lines.append("Monitors down: " + ", ".join(f"{m.name} ({m.service})" for m in down) + ".")
    if patterns:
        lines.append(
            "Top error patterns: "
            + "; ".join(f"[{p['service']}] {p['template'][:90]} ×{p['count']}{' (new)' if p['new'] else ''}" for p in patterns)
            + "."
        )
    if contributors:
        lines.append("ML contributors: " + ", ".join(f"{c['feature']} {c['z']:+.1f}σ" for c in contributors) + ".")
    if len(services) > 1:
        lines.append(f"Affected services: {', '.join(services)}.")

    details = {
        "root_cause_service": root,
        "first_signal": {"id": first.id, "ts": first.ts.isoformat() + "Z", "title": first.title, "service": first.service},
        "affected_services": services,
        "monitors_down": [{"name": m.name, "service": m.service, "target": m.target} for m in down],
        "top_patterns": patterns,
        "ml_contributors": contributors or [],
    }
    return " ".join(lines), details
