"""Detection engine: runs every detector in isolation, explains each signal, persists the results.

Detectors (see docs/ARCHITECTURE.md, section 5 and ADR-013):
  rule            user-defined thresholds
  monitor         synthetic probes down (availability)
  new_pattern     never-seen error messages
  statistical     error spikes (Poisson), error-rate increases (two-proportion z), traffic, latency, metrics
  pattern_shift   log-mix shift (Jensen-Shannon divergence)
  repeated        recurring error patterns, flapping monitors, reopening incidents
  iforest         multivariate behaviour (IsolationForest + feature-range guard)
Correlated incidents are analysed after correlation (app/detection/correlation.py).
"""

from datetime import datetime
from typing import Any, Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.logging import get_logger
from app.core.telemetry import counters
from app.detection.behaviour import PatternShiftDetector
from app.detection.explain import Explainer
from app.detection.features import floor_minute
from app.detection.ml import FIX_HINT, SCORE_METRIC, IsolationForestDetector, ml_status
from app.detection.repeated import RepeatedFailureDetector
from app.detection.rules import MonitorDetector, NewPatternDetector, RuleDetector
from app.detection.signals import Signal, emit_signals
from app.detection.statistical import StatisticalDetector
from app.models import Anomaly, MetricPoint, MLModel, ServiceStat1m

log = get_logger("sentinelwatch.detection")


class DetectionEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.explainer = Explainer()
        self.iforest = IsolationForestDetector(settings)
        self.detectors = [
            RuleDetector(),
            MonitorDetector(),
            NewPatternDetector(settings),
            PatternShiftDetector(settings),
            RepeatedFailureDetector(settings),
        ]
        if settings.stat_enabled:
            self.detectors.append(StatisticalDetector(settings))
        self.ml_available, self.ml_error = ml_status()
        if settings.ml_enabled and self.ml_available:
            self.detectors.append(self.iforest)
        elif settings.ml_enabled:
            log.error("ml.unavailable", extra={"error": self.ml_error, "fix": FIX_HINT})

    @property
    def ml_state(self) -> str:
        if not self.settings.ml_enabled:
            return "disabled"
        return "ok" if self.ml_available else f"unavailable: {self.ml_error}"

    def collect(self, db: Session, now: datetime) -> List[Signal]:
        signals: List[Signal] = []
        for detector in self.detectors:
            try:
                found = detector.detect(db, now)
                signals.extend(found)
                counters.incr(f"detection.{detector.name}.signals", len(found))
            except Exception:
                db.rollback()
                counters.incr(f"detection.{detector.name}.failures")
                log.exception("detector.failed", extra={"detector": detector.name})
        return signals

    def run(self, db: Session, now: datetime) -> List[Anomaly]:
        anomalies = emit_signals(
            db,
            self.collect(db, now),
            now,
            self.settings.signal_cooldown_s,
            enrich=lambda sig: self.explainer.enrich(db, sig, now),
        )
        db.commit()
        for a in anomalies:
            log.info(
                "anomaly.detected",
                extra={"service": a.service, "category": a.category, "detector": a.detector, "score": a.anomaly_score,
                       "severity": a.severity, "reason": (a.reason or "")[:300]},
            )
        return anomalies

    # ---- explainability: "why is (or isn't) this service flagged right now?" ----------------------------

    def diagnose(self, db: Session, service: str, now: datetime) -> Dict[str, Any]:
        """Dry run of every detector for one service (nothing is persisted), plus the current baselines."""
        findings = [self.explainer.enrich(db, s, now) for s in self.collect(db, now) if s.service == service]
        findings.sort(key=lambda s: -(s.anomaly_score or 0))
        s = self.settings
        end = floor_minute(now)
        rows = db.scalars(
            select(ServiceStat1m)
            .where(ServiceStat1m.service == service, ServiceStat1m.bucket_start < end)
            .order_by(ServiceStat1m.bucket_start.desc())
            .limit(s.stat_baseline_points + s.error_rate_window_min)
        ).all()[::-1]
        k = s.error_rate_window_min
        recent, base = rows[-k:], rows[:-k]

        def rate(rs) -> float:
            n = sum(r.event_count for r in rs)
            return round(sum(r.error_count + r.critical_count for r in rs) / n, 4) if n else 0.0

        baseline = {
            "minutes": len(base),
            "events_per_min": round(sum(r.event_count for r in base) / len(base), 2) if base else None,
            "errors_per_min": round(sum(r.error_count + r.critical_count for r in base) / len(base), 3) if base else None,
            "error_rate": rate(base) if base else None,
        }
        current = {
            "minutes": len(recent),
            "events_last_min": recent[-1].event_count if recent else None,
            "errors_last_min": (recent[-1].error_count + recent[-1].critical_count) if recent else None,
            "error_rate": rate(recent) if recent else None,
        }
        model = db.scalar(select(MLModel).where(MLModel.service == service, MLModel.active.is_(True)))
        latest_score = db.scalar(
            select(MetricPoint.value).where(MetricPoint.service == service, MetricPoint.name == SCORE_METRIC)
            .order_by(MetricPoint.ts.desc()).limit(1)
        )
        ml = {
            "state": self.ml_state,
            "model_version": model.version if model else None,
            "threshold": round(model.threshold, 4) if model else None,
            "latest_score": round(latest_score, 4) if latest_score is not None else None,
            "note": None if model else f"no model yet: needs {s.ml_min_samples} minutes of history",
        }
        if len(base) < s.stat_min_points:
            status = "insufficient_data"
        else:
            status = "anomalous" if findings else "normal"
        thresholds = {
            "error_spike": f"p <= {s.error_spike_p_value:g}, >= {s.error_spike_min_count} errors/min and >= {s.error_spike_min_ratio:g}x baseline",
            "error_rate": f"two-proportion z >= {s.error_rate_z:g}, +{s.error_rate_min_increase:.0%} and >= 2x baseline over {k} min",
            "traffic_latency_metrics": f"robust |z| >= {s.stat_z_threshold:g} for {s.stat_consecutive} consecutive minutes",
            "log_mix": f"Jensen-Shannon divergence >= {s.pattern_shift_jsd:g}",
            "repeated": f">= {s.repeat_min_count} errors of one pattern across >= {s.repeat_min_minutes} minutes in {s.repeat_window_s // 60} min",
            "iforest": f"score > model threshold or any feature >= {s.ml_guard_z:g}σ outside training range",
        }
        return {
            "service": service,
            "generated_at": now,
            "status": status,
            "baseline": baseline,
            "current": current,
            "ml": ml,
            "thresholds": thresholds,
            "findings": findings,
        }
