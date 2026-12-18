"""Signal -> incident correlation.

For each new signal, in order:
  1. dedup       open incident with the same dedup_key
  2. service     open incident on the same service active within the correlation window
  3. upstream    open incident on a service this one depends on (downstream impact joins it)
  4. downstream  open incident on a service that depends on this one (this signal re-roots it)
  5. reopen      incident with the same dedup_key resolved within the reopen window
  6. otherwise   open a new incident
Then severity is (re)classified and the RCA summary rebuilt for every touched incident.
"""

from datetime import datetime, timedelta
from typing import Dict, List, Optional, Sequence, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.logging import get_logger
from app.detection.remediation import aggregate
from app.detection.signals import SIGNAL_RANK
from app.incidents.rca import build_rca
from app.incidents.severity import classify, sev_rank, worse
from app.incidents.timeline import add_timeline
from app.incidents.topology import Graph, dependents, load_graph, reachable
from app.models import Anomaly, Incident, Service
from app.notifications.outbox import Outbox

log = get_logger("sentinelwatch.correlator")
ACTIVE = ("open", "acknowledged")


def merge_details(incident: Incident, **values) -> None:
    """JSON columns are not mutation-tracked: always assign a new dict."""
    incident.details = {**(incident.details or {}), **values}


class Correlator:
    def __init__(self, settings: Settings, outbox: Outbox) -> None:
        self.settings = settings
        self.outbox = outbox

    # ---- matching -------------------------------------------------------------------------------------

    def _active(self, db: Session, now: datetime):
        recent = now - timedelta(seconds=self.settings.correlation_window_s)
        return select(Incident).where(Incident.status.in_(ACTIVE)), recent

    def _match(self, db: Session, a: Anomaly, graph: Graph, now: datetime) -> Tuple[Optional[Incident], str]:
        base, recent = self._active(db, now)
        newest = Incident.last_seen_at.desc()
        inc = db.scalar(base.where(Incident.dedup_key == a.dedup_key).order_by(newest).limit(1))
        if inc:
            return inc, "dedup"
        inc = db.scalar(base.where(Incident.service == a.service, Incident.last_seen_at >= recent).order_by(newest).limit(1))
        if inc:
            return inc, "service"
        upstream = reachable(graph, a.service)
        if upstream:
            inc = db.scalar(
                base.where(Incident.service.in_(upstream), Incident.last_seen_at >= recent).order_by(newest).limit(1)
            )
            if inc:
                return inc, "upstream"
        downstream = dependents(graph, a.service)
        if downstream:
            inc = db.scalar(
                base.where(Incident.service.in_(downstream), Incident.last_seen_at >= recent).order_by(newest).limit(1)
            )
            if inc:
                return inc, "downstream"
        return None, "new"

    def _reopenable(self, db: Session, a: Anomaly, now: datetime) -> Optional[Incident]:
        cutoff = now - timedelta(seconds=self.settings.reopen_window_s)
        return db.scalar(
            select(Incident)
            .where(Incident.dedup_key == a.dedup_key, Incident.status == "resolved", Incident.resolved_at >= cutoff)
            .order_by(Incident.resolved_at.desc())
            .limit(1)
        )

    # ---- mutations ---------------------------------------------------------------------------------------

    def _attach(self, db: Session, inc: Incident, a: Anomaly, how: str, now: datetime) -> None:
        a.incident_id = inc.id
        inc.last_seen_at = now
        inc.occurrences += 1
        keys: Set[str] = set((inc.details or {}).get("dedup_keys", []))
        services: Set[str] = set((inc.details or {}).get("services", []))
        is_new_key = a.dedup_key not in keys
        keys.add(a.dedup_key)
        services.add(a.service)
        inc.signal_count = len(keys)
        merge_details(inc, dedup_keys=sorted(keys), services=sorted(services))
        if is_new_key:
            add_timeline(
                db, inc, "signal", f"[{a.severity}] {a.title}", now, data={"anomaly_id": a.id, "match": how, "service": a.service}
            )

    def _open(self, db: Session, a: Anomaly, now: datetime) -> Incident:
        inc = Incident(
            dedup_key=a.dedup_key,
            rule_id=a.rule_id,
            service=a.service,
            root_cause_service=a.service,
            title=a.title[:256],
            severity="sev4",
            status="open",
            opened_at=now,
            last_seen_at=now,
            occurrences=1,
            signal_count=1,
            reopened_count=0,
            details={"dedup_keys": [a.dedup_key], "services": [a.service]},
        )
        db.add(inc)
        db.flush()
        a.incident_id = inc.id
        add_timeline(db, inc, "opened", f"Opened from signal: [{a.severity}] {a.title}", now, data={"anomaly_id": a.id})
        return inc

    def _reopen(self, db: Session, inc: Incident, a: Anomaly, now: datetime) -> None:
        inc.status = "open"
        inc.resolved_at = None
        inc.acknowledged_at = None
        inc.escalated_at = None
        inc.reopened_count += 1
        add_timeline(db, inc, "reopened", f"Reopened: [{a.severity}] {a.title}", now, data={"anomaly_id": a.id})
        self._attach(db, inc, a, "reopen", now)

    def _refresh(self, db: Session, inc: Incident, graph: Graph, now: datetime, is_new: bool) -> bool:
        """Reclassify severity and rebuild RCA. Returns True if severity got worse on an existing incident."""
        signals = db.scalars(select(Anomaly).where(Anomaly.incident_id == inc.id)).all()
        if not signals:
            return False
        max_signal = max((a.severity for a in signals), key=lambda s: SIGNAL_RANK.get(s, 0))
        services = sorted({a.service for a in signals})
        summary, rca = build_rca(db, inc, signals, graph, now)
        root = rca.get("root_cause_service") or inc.service
        criticality = min(
            (c for c in db.scalars(select(Service.criticality).where(Service.name.in_(services + [root])))), default=2
        )
        cls = classify(max_signal, criticality, len(services), (now - inc.opened_at).total_seconds())
        previous = inc.severity
        inc.severity = cls.severity if is_new else worse(previous, cls.severity)
        reasons = cls.reasons
        if inc.severity != cls.severity:  # severity never lowers while active: keep the reasons that justified the peak
            kept = [r for r in (inc.details or {}).get("severity_reasons", []) if not r.startswith("held at ")]
            reasons = (kept or cls.reasons) + [f"held at {inc.severity}: severity never lowers while the incident is active "
                                               f"(current evidence alone would be {cls.severity})"]
        inc.root_cause_service = root
        remediation = aggregate(signals)
        if remediation:
            summary = f"{summary} Recommended first step: {remediation[0]['action']}"
        inc.summary = summary
        merge_details(inc, rca=rca, severity_reasons=reasons, max_signal_severity=max_signal, remediation=remediation)
        escalated = not is_new and sev_rank(inc.severity) < sev_rank(previous)
        if escalated:
            add_timeline(
                db, inc, "severity", f"Severity raised {previous} -> {inc.severity}: {'; '.join(cls.reasons)}", now
            )
        return escalated

    # ---- entry point ------------------------------------------------------------------------------------

    def process(self, db: Session, anomalies: Sequence[Anomaly], now: datetime) -> List[Incident]:
        if not anomalies:
            return []
        graph = load_graph(db)
        touched: Dict[int, Incident] = {}
        triggers: Dict[int, str] = {}
        for a in sorted(anomalies, key=lambda x: (x.ts, x.id or 0)):
            inc, how = self._match(db, a, graph, now)
            if inc is not None:
                self._attach(db, inc, a, how, now)
            else:
                inc = self._reopenable(db, a, now)
                if inc is not None:
                    self._reopen(db, inc, a, now)
                    triggers[inc.id] = "reopened"
                else:
                    inc = self._open(db, a, now)
                    triggers[inc.id] = "opened"
            touched[inc.id] = inc
        db.flush()
        for inc_id, inc in touched.items():
            is_new = triggers.get(inc_id) == "opened"
            escalated = self._refresh(db, inc, graph, now, is_new)
            trigger = triggers.get(inc_id) or ("escalated" if escalated else None)
            if trigger:
                self.outbox.enqueue(db, inc, trigger, now)
                log.info(
                    f"incident.{trigger}",
                    extra={"incident_id": inc.id, "severity": inc.severity, "service": inc.service, "root": inc.root_cause_service},
                )
        db.flush()
        return list(touched.values())
