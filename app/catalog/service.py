"""Service catalog use cases: metadata, dependencies, health status, overview KPIs."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Dict, List

from sqlalchemy import case, delete, func, select
from sqlalchemy.orm import Session

from app.contracts.monitoring import MonitorOut
from app.contracts.telemetry import DependenciesOut, ServicePatch
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.core.levels import LEVEL_RANK
from app.incidents.severity import sev_rank
from app.models import Event, Incident, Monitor, Service, ServiceDependency

ACTIVE = ("open", "acknowledged")


def get_service(db: Session, name: str) -> Service:
    svc = db.scalar(select(Service).where(Service.name == name))
    if svc is None:
        raise NotFoundError(f"Service '{name}' not found.")
    return svc


def patch_service(db: Session, name: str, patch: ServicePatch) -> Service:
    svc = get_service(db, name)
    for key, value in patch.model_dump(exclude_unset=True).items():
        setattr(svc, key, value)
    db.commit()
    return svc


def get_dependencies(db: Session, name: str) -> DependenciesOut:
    get_service(db, name)
    depends_on = db.scalars(select(ServiceDependency.depends_on).where(ServiceDependency.service == name)).all()
    dependents = db.scalars(select(ServiceDependency.service).where(ServiceDependency.depends_on == name)).all()
    return DependenciesOut(service=name, depends_on=sorted(depends_on), dependents=sorted(dependents))


def set_dependencies(db: Session, name: str, depends_on: List[str]) -> DependenciesOut:
    get_service(db, name)
    if name in depends_on:
        raise ValidationFailedError("A service cannot depend on itself.")
    cycle = _find_cycle(db, name, depends_on)
    if cycle:
        raise ConflictError(
            f"This would create a dependency cycle: {' -> '.join(cycle)}. Root-cause analysis needs an acyclic graph "
            "(edge a -> b means 'a calls b'); remove one edge of the cycle first."
        )
    db.execute(delete(ServiceDependency).where(ServiceDependency.service == name))
    db.add_all(ServiceDependency(service=name, depends_on=d) for d in depends_on)
    db.commit()
    return get_dependencies(db, name)


def _find_cycle(db: Session, name: str, depends_on: List[str]) -> List[str]:
    """Path name -> ... -> name that the proposed edges would close, or [] if the graph stays acyclic."""
    graph: Dict[str, set] = defaultdict(set)
    for svc, dep in db.execute(select(ServiceDependency.service, ServiceDependency.depends_on)):
        if svc != name:  # the service's current edges are being replaced
            graph[svc].add(dep)
    graph[name] = set(depends_on)
    stack = [(dep, [name, dep]) for dep in sorted(depends_on)]
    seen = set()
    while stack:
        node, path = stack.pop()
        if node == name:
            return path
        if node in seen:
            continue
        seen.add(node)
        stack.extend((nxt, path + [nxt]) for nxt in sorted(graph.get(node, ())))
    return []


def compute_health(db: Session, now: datetime) -> Dict[str, dict]:
    since = now - timedelta(minutes=15)
    services = db.scalars(select(Service).order_by(Service.name)).all()
    bad = func.sum(case((Event.severity_num >= LEVEL_RANK["error"], 1), else_=0))
    traffic = {
        svc: (total, int(errors or 0))
        for svc, total, errors in db.execute(
            select(Event.service, func.count(Event.id), bad).where(Event.ts >= since).group_by(Event.service)
        )
    }
    incidents = defaultdict(list)
    for inc in db.scalars(select(Incident).where(Incident.status.in_(ACTIVE))).all():
        for name in {inc.service, inc.root_cause_service} - {None}:
            incidents[name].append(inc)
    monitors = defaultdict(list)
    for m in db.scalars(select(Monitor)).all():
        monitors[m.service].append(MonitorOut.model_validate(m))

    health: Dict[str, dict] = {}
    for svc in services:
        total, errors = traffic.get(svc.name, (0, 0))
        rate = errors / total if total else 0.0
        mons = monitors.get(svc.name, [])
        incs = incidents.get(svc.name, [])
        reasons: List[str] = []
        down = [m.name for m in mons if m.status == "down"]
        if down:
            reasons.append(f"monitor down: {', '.join(down)}")
        if any(i.severity == "sev1" for i in incs):
            reasons.append("open SEV1 incident")
        if reasons:
            status = "down"
        else:
            if incs:
                worst = min((i.severity for i in incs), key=sev_rank)
                reasons.append(f"{len(incs)} open incident(s), worst {worst}")
            degraded = [m.name for m in mons if m.status == "degraded"]
            if degraded:
                reasons.append(f"monitor failing: {', '.join(degraded)}")
            if total >= 20 and rate >= 0.05:
                reasons.append(f"error rate {rate:.1%} in last 15 min")
            if reasons:
                status = "degraded"
            elif total == 0 and not any(m.last_ok for m in mons) and (
                svc.last_seen_at is None or svc.last_seen_at < since
            ):
                status, reasons = "unknown", ["no telemetry in the last 15 min"]
            else:
                status = "healthy"
        health[svc.name] = {
            "service": svc,
            "status": status,
            "reasons": reasons,
            "open_incidents": len(incs),
            "events_15m": total,
            "error_rate_15m": round(rate, 4),
            "monitors": [
                {"id": m.id, "name": m.name, "status": m.status, "last_latency_ms": m.last_latency_ms} for m in mons
            ],
        }
    return health


def overview(db: Session, now: datetime) -> dict:
    health = compute_health(db, now)
    active = db.scalars(select(Incident).where(Incident.status.in_(ACTIVE))).all()
    total_events = sum(h["events_15m"] for h in health.values())
    total_errors = db.scalar(
        select(func.count(Event.id)).where(Event.ts >= now - timedelta(minutes=15), Event.severity_num >= LEVEL_RANK["error"])
    ) or 0
    week = db.scalars(select(Incident).where(Incident.opened_at >= now - timedelta(days=7))).all()
    ack = [(i.acknowledged_at - i.opened_at).total_seconds() for i in week if i.acknowledged_at]
    res = [(i.resolved_at - i.opened_at).total_seconds() for i in week if i.resolved_at]
    recent = db.scalars(select(Incident).order_by(Incident.opened_at.desc()).limit(10)).all()
    return {
        "generated_at": now,
        "services_total": len(health),
        "services_by_status": dict(Counter(h["status"] for h in health.values())),
        "open_incidents": len(active),
        "open_incidents_by_severity": dict(Counter(i.severity for i in active)),
        "events_per_min_15m": round(total_events / 15.0, 2),
        "error_rate_15m": round(total_errors / total_events, 4) if total_events else 0.0,
        "mtta_s_7d": round(sum(ack) / len(ack), 1) if ack else None,
        "mttr_s_7d": round(sum(res) / len(res), 1) if res else None,
        "services": [
            {
                "name": name,
                "status": h["status"],
                "open_incidents": h["open_incidents"],
                "events_15m": h["events_15m"],
                "error_rate_15m": h["error_rate_15m"],
            }
            for name, h in health.items()
        ],
        "recent_incidents": recent,
    }
