"""Correlated incidents: explain how anomalies relate across services.

Runs after the correlator has grouped signals into incidents.

* cascade        one incident spans several services: order of first anomalies, declared dependency
                 path to the root cause, and failing request traces that cross services.
* co_occurrence  separate incidents on unrelated services that started within a few minutes of each
                 other: linked as related, with confidence from shared traces and hosts (not just timing).

Scores are additive and itemised ("points"), so the reason shows exactly where the score comes from.
"""

from collections import defaultdict
from datetime import datetime, timedelta
from itertools import combinations
from typing import Dict, List, Optional, Sequence, Set

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.levels import LEVEL_RANK
from app.detection.explain import Explainer
from app.detection.remediation import aggregate
from app.detection.scoring import points_breakdown, severity_from_score
from app.detection.signals import Signal, to_anomaly
from app.incidents.correlator import merge_details
from app.incidents.timeline import add_timeline
from app.incidents.topology import Graph, load_graph, reachable
from app.models import Anomaly, Event, Incident

ACTIVE = ("open", "acknowledged")


def failing_traces(db: Session, services: Set[str], start: datetime, end: datetime) -> Dict[str, Set[str]]:
    """trace_id -> services that logged warning+ events for it in the window."""
    traces: Dict[str, Set[str]] = defaultdict(set)
    rows = db.execute(
        select(Event.trace_id, Event.service)
        .where(
            Event.trace_id.is_not(None),
            Event.service.in_(services),
            Event.ts >= start,
            Event.ts <= end,
            Event.severity_num >= LEVEL_RANK["warning"],
        )
        .distinct()
        .limit(5000)
    )
    for trace_id, service in rows:
        traces[trace_id].add(service)
    return traces


def error_hosts(db: Session, services: Set[str], start: datetime, end: datetime) -> Set[str]:
    return set(
        db.scalars(
            select(Event.host)
            .where(Event.host.is_not(None), Event.service.in_(services), Event.ts >= start, Event.ts <= end,
                   Event.severity_num >= LEVEL_RANK["error"])
            .distinct()
        )
    )


class CorrelationAnalyzer:
    def __init__(self, settings: Settings, explainer: Explainer) -> None:
        self.settings = settings
        self.explainer = explainer

    def analyze(self, db: Session, incidents: Sequence[Incident], now: datetime) -> List[Anomaly]:
        if not incidents:
            return []
        graph = load_graph(db)
        created: List[Anomaly] = []
        for inc in incidents:
            if inc.status in ACTIVE:
                created += self._cascade(db, inc, graph, now)
        created += self._co_occurrence(db, incidents, graph, now)
        db.flush()
        return created

    # ---- helpers ------------------------------------------------------------------------------------

    @staticmethod
    def _exists(db: Session, dedup_key: str) -> bool:
        return db.scalar(select(Anomaly.id).where(Anomaly.dedup_key == dedup_key).limit(1)) is not None

    def _persist(self, db: Session, sig: Signal, inc: Incident, now: datetime) -> Optional[Anomaly]:
        if self._exists(db, sig.dedup_key):
            return None
        sig = self.explainer.enrich(db, sig, now)
        anomaly = to_anomaly(sig, now, incident_id=inc.id)
        db.add(anomaly)
        db.flush()
        add_timeline(db, inc, "correlation", sig.reason, now, data={"anomaly_id": anomaly.id, "score": sig.anomaly_score})
        signals = db.scalars(select(Anomaly).where(Anomaly.incident_id == inc.id)).all()
        recs = aggregate(signals)
        merge_details(inc, remediation=recs, correlation={**(inc.details or {}).get("correlation", {}), sig.signal: sig.details})
        return anomaly

    # ---- cascades inside one incident ------------------------------------------------------------------

    def _cascade(self, db: Session, inc: Incident, graph: Graph, now: datetime) -> List[Anomaly]:
        signals = db.scalars(
            select(Anomaly).where(Anomaly.incident_id == inc.id, Anomaly.category != "correlated").order_by(Anomaly.ts, Anomaly.id)
        ).all()
        first_seen: Dict[str, datetime] = {}
        for a in signals:
            first_seen.setdefault(a.service, a.ts)
        if len(first_seen) < 2:
            return []
        services = set(first_seen)
        root = inc.root_cause_service or min(first_seen, key=first_seen.get)
        downstream = sorted(services - {root})
        window_start = inc.opened_at - timedelta(minutes=10)
        for svc, first_error in db.execute(
            select(Event.service, func.min(Event.ts))
            .where(Event.service.in_(services), Event.ts >= window_start, Event.ts <= now,
                   Event.severity_num >= LEVEL_RANK["error"])
            .group_by(Event.service)
        ):
            first_seen[svc] = min(first_seen[svc], first_error)
        via_dependency = [svc for svc in downstream if root in reachable(graph, svc)]
        start = inc.opened_at - timedelta(minutes=5)
        traces = {t: s for t, s in failing_traces(db, services, start, now).items() if len(s) >= 2}
        score, points = points_breakdown(
            {
                "multi_service_incident": 50.0,
                "extra_services": min(10.0 * (len(services) - 2), 20.0),
                "dependency_confirmed": 20.0 if via_dependency and len(via_dependency) == len(downstream) else (10.0 if via_dependency else 0.0),
                "shared_failing_traces": min(5.0 * len(traces), 15.0),
            }
        )
        order = sorted(first_seen.items(), key=lambda kv: (kv[1], kv[0] != root, kv[0]))
        order_text = " -> ".join(f"{svc} ({ts:%H:%M:%S}Z)" for svc, ts in order)
        dep_text = (
            f"{', '.join(via_dependency)} depend{'s' if len(via_dependency) == 1 else ''} on {root} (declared dependency)"
            if via_dependency
            else "no declared dependency links them, so the order of events is the only evidence"
        )
        trace_text = f"{len(traces)} failing request trace(s) span multiple services" if traces else "no failing traces span services"
        sig = Signal(
            service=root,
            detector="correlation",
            signal=f"cascade:{inc.id}:{len(services)}",
            category="correlated",
            title=f"Cascade across {len(services)} services from {root}",
            severity=severity_from_score(score),
            value=float(len(services)),
            score=score,
            anomaly_score=score,
            reason=(
                f"Incident #{inc.id} spans {len(services)} services. Order of first errors: {order_text}. {dep_text}; "
                f"{trace_text}. Root-cause candidate: {root}. Score {score:.0f} = "
                + " + ".join(f"{k.replace('_', ' ')} {v:g}" for k, v in points.items())
                + "."
            ),
            details={
                "kind": "cascade",
                "incident_id": inc.id,
                "root_cause_service": root,
                "downstream": downstream,
                "order": [{"service": s, "first_anomaly": f"{t.isoformat()}Z"} for s, t in order],
                "dependency_confirmed": via_dependency,
                "shared_traces": {t: sorted(s) for t, s in list(traces.items())[:10]},
                "points": points,
            },
            evidence=[{"kind": "order", "summary": f"First errors: {order_text}"}],
            evidence_hint={
                "services": sorted(services),
                "levels": ["error", "critical"],
                "window_s": int((now - start).total_seconds()),
                "trace_ids": list(traces)[:3],
                "patterns": True,
            },
        )
        anomaly = self._persist(db, sig, inc, now)
        return [anomaly] if anomaly else []

    # ---- separate incidents that started together ----------------------------------------------------------

    def _co_occurrence(self, db: Session, touched: Sequence[Incident], graph: Graph, now: datetime) -> List[Anomaly]:
        window = timedelta(seconds=self.settings.co_occurrence_window_s)
        active = db.scalars(
            select(Incident).where(Incident.status.in_(ACTIVE), Incident.opened_at >= now - timedelta(hours=1))
        ).all()
        touched_ids = {i.id for i in touched}
        created: List[Anomaly] = []
        for a, b in combinations(sorted(active, key=lambda i: i.id), 2):
            if a.id not in touched_ids and b.id not in touched_ids:
                continue
            if abs((a.opened_at - b.opened_at).total_seconds()) > window.total_seconds():
                continue
            svc_a = set((a.details or {}).get("services", [a.service]))
            svc_b = set((b.details or {}).get("services", [b.service]))
            if svc_a & svc_b:
                continue
            linked = any(x in reachable(graph, y) or y in reachable(graph, x) for x in svc_a for y in svc_b)
            start = min(a.opened_at, b.opened_at) - timedelta(minutes=5)
            traces = {
                t: s for t, s in failing_traces(db, svc_a | svc_b, start, now).items() if s & svc_a and s & svc_b
            }
            hosts = error_hosts(db, svc_a, start, now) & error_hosts(db, svc_b, start, now)
            gap = abs((a.opened_at - b.opened_at).total_seconds())
            score, points = points_breakdown(
                {
                    "started_together": 35.0,
                    "shared_failing_traces": min(15.0 * len(traces), 45.0),
                    "shared_hosts": 15.0 if hosts else 0.0,
                    "dependency_link": 15.0 if linked else 0.0,
                }
            )
            confidence = "strong" if traces else ("moderate" if hosts or linked else "weak (timing only)")
            for inc, other, mine, theirs in ((a, b, svc_a, svc_b), (b, a, svc_b, svc_a)):
                sig = Signal(
                    service=inc.service or sorted(mine)[0],
                    detector="correlation",
                    signal=f"co:{min(a.id, b.id)}-{max(a.id, b.id)}",
                    category="correlated",
                    title=f"Incident #{inc.id} co-occurs with #{other.id} ({', '.join(sorted(theirs))})",
                    severity=severity_from_score(score),
                    score=score,
                    anomaly_score=score,
                    value=float(len(traces)),
                    reason=(
                        f"Incident #{inc.id} ({', '.join(sorted(mine))}) and #{other.id} ({', '.join(sorted(theirs))}) opened "
                        f"{gap:.0f}s apart. Evidence of a shared cause is {confidence}: {len(traces)} failing trace(s) and "
                        f"{len(hosts)} host(s) in common{', plus a declared dependency' if linked else ''}. Score {score:.0f} = "
                        + " + ".join(f"{k.replace('_', ' ')} {v:g}" for k, v in points.items())
                        + "."
                    ),
                    details={
                        "kind": "co_occurrence",
                        "related_incident": other.id,
                        "confidence": confidence,
                        "gap_s": gap,
                        "shared_traces": {t: sorted(s) for t, s in list(traces.items())[:10]},
                        "shared_hosts": sorted(hosts)[:10],
                        "points": points,
                    },
                    evidence_hint={
                        "services": sorted(mine | theirs),
                        "levels": ["error", "critical"],
                        "window_s": int((now - start).total_seconds()),
                        "trace_ids": list(traces)[:3],
                    },
                )
                sig.signal = f"{sig.signal}:{inc.id}"
                anomaly = self._persist(db, sig, inc, now)
                if anomaly:
                    related = sorted(set((inc.details or {}).get("related_incidents", [])) | {other.id})
                    merge_details(inc, related_incidents=related)
                    created.append(anomaly)
        return created
