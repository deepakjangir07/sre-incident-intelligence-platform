"""Explainer: completes every signal with a calibrated score, evidence and remediation before it is stored."""

from datetime import datetime

from sqlalchemy.orm import Session

from app.detection.evidence import EvidenceCollector
from app.detection.remediation import recommend
from app.detection.signals import Signal

DEFAULT_SCORE = {"critical": 90.0, "warning": 65.0, "info": 40.0}
MAX_EVIDENCE = 12


class Explainer:
    def __init__(self, collector: EvidenceCollector = None) -> None:
        self.collector = collector or EvidenceCollector()

    def enrich(self, db: Session, sig: Signal, now: datetime) -> Signal:
        if sig.anomaly_score is None:
            sig.anomaly_score = DEFAULT_SCORE.get(sig.severity, 50.0)
        if not sig.reason:
            sig.reason = sig.title
        collected = self.collector.collect(db, sig, now)
        sig.evidence = (list(sig.evidence) + collected)[:MAX_EVIDENCE]
        if not sig.evidence:
            sig.evidence = [{"kind": "note", "summary": "No matching log lines in the evidence window."}]
        sig.remediation = recommend(sig, sig.evidence)
        return sig
