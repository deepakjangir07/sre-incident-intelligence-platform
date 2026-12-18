"""The Signal value object shared by every detector, and its persistence with cooldown.

A Signal carries everything needed to explain itself:
  category        what kind of problem (error_spike, error_rate, behaviour, repeated_failure, correlated, ...)
  anomaly_score   calibrated 0-100 (see scoring.py)
  severity        info | warning | critical
  reason          one human-readable sentence with the numbers and the test that fired
  details         structured explanation (method, observed, expected, thresholds, statistics)
  evidence        supporting log lines, patterns, probe checks, metrics, traces
  remediation     recommended actions, each with the evidence that triggered it
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Anomaly

SIGNAL_RANK = {"info": 0, "warning": 1, "critical": 2}


@dataclass
class Signal:
    service: str
    detector: str
    signal: str
    title: str
    severity: str
    value: Optional[float] = None
    expected: Optional[float] = None
    score: Optional[float] = None
    details: Dict[str, Any] = field(default_factory=dict)
    rule_id: Optional[int] = None
    category: str = "other"
    anomaly_score: Optional[float] = None
    reason: str = ""
    evidence_hint: Dict[str, Any] = field(default_factory=dict)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    remediation: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def dedup_key(self) -> str:
        return f"{self.service}|{self.detector}|{self.signal}"[:256]


def to_anomaly(sig: Signal, now: datetime, incident_id: Optional[int] = None) -> Anomaly:
    return Anomaly(
        ts=now,
        service=sig.service,
        detector=sig.detector,
        category=sig.category,
        signal=sig.signal[:128],
        title=sig.title[:256],
        value=sig.value,
        expected=sig.expected,
        score=sig.score,
        anomaly_score=round(sig.anomaly_score, 1) if sig.anomaly_score is not None else None,
        severity=sig.severity,
        reason=sig.reason or sig.title,
        evidence=sig.evidence,
        remediation=sig.remediation,
        dedup_key=sig.dedup_key,
        rule_id=sig.rule_id,
        incident_id=incident_id,
        details=sig.details,
    )


def emit_signals(
    db: Session,
    signals: Iterable[Signal],
    now: datetime,
    cooldown_s: int,
    enrich: Optional[Callable[[Signal], Signal]] = None,
) -> List[Anomaly]:
    """Persist signals as anomalies, dropping repeats of the same dedup_key inside the cooldown unless the
    severity got worse. `enrich` (evidence + remediation) runs only for signals that are actually emitted.
    Flushes; the caller commits."""
    emitted: List[Anomaly] = []
    seen = set()
    for sig in signals:
        key = sig.dedup_key
        if key in seen:
            continue
        seen.add(key)
        last = db.scalar(select(Anomaly).where(Anomaly.dedup_key == key).order_by(Anomaly.ts.desc()).limit(1))
        if last is not None:
            age = (now - last.ts).total_seconds()
            if age < cooldown_s and SIGNAL_RANK[sig.severity] <= SIGNAL_RANK.get(last.severity, 0):
                continue
        if enrich is not None:
            sig = enrich(sig)
        anomaly = to_anomaly(sig, now)
        db.add(anomaly)
        emitted.append(anomaly)
    db.flush()
    return emitted
