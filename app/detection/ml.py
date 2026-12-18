"""Layer C: multivariate anomaly detection with scikit-learn IsolationForest (one model per service).

* Features come from ``service_stats_1m``.
* Training excludes minutes that overlap past incidents, so outages are never learned as normal.
* Thresholds are percentiles of the training anomaly scores (warning / critical).
* Every alert names its top contributing features (standardised deviation from the training median).
* Feature-range guard: trees cannot split on a feature that never varied in training (e.g. error_rate
  that was always 0), so a minute is also anomalous when any feature leaves its learned range by
  >= SW_ML_GUARD_Z robust standard deviations (with a per-feature minimum scale).

Model artifacts are written by this process only (joblib/pickle). Never load artifacts from untrusted sources.

If the scientific stack cannot be imported (e.g. an old scikit-learn next to NumPy 2), this layer is
switched off and the rest of SentinelWatch keeps running; see ``ml_status()``.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.logging import get_logger
from app.detection.features import floor_minute
from app.detection.scoring import calibrate, severity_from_score
from app.detection.signals import Signal
from app.models import Incident, MetricPoint, MLModel, ServiceStat1m

log = get_logger("sentinelwatch.ml")

FIX_HINT = (
    "Activate the project virtualenv and run `python -m pip install -U -r requirements.txt` "
    "(scikit-learn >= 1.5 is required with NumPy 2)."
)
_IMPORT_ERROR: Optional[str] = None
try:  # binary mismatches raise ValueError/AttributeError, not only ImportError
    import joblib
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
except Exception as exc:  # pragma: no cover - exercised via ml_status() monkeypatch in tests
    _IMPORT_ERROR = f"{type(exc).__name__}: {exc}"[:300]
    joblib = np = IsolationForest = Pipeline = StandardScaler = None  # type: ignore[assignment]


def ml_status() -> Tuple[bool, Optional[str]]:
    """(available, error) for the scikit-learn stack."""
    return _IMPORT_ERROR is None, _IMPORT_ERROR

FEATURES = [
    "log_event_count",
    "error_rate",
    "log_warn_count",
    "distinct_patterns",
    "new_patterns",
    "probe_latency_avg",
    "probe_fail_ratio",
    "error_rate_5m",
]
# Minimum scale per feature (same order as FEATURES): keeps z-scores meaningful when the
# training data had (near-)zero variance on a feature.
FEATURE_FLOORS = [0.1, 0.02, 0.5, 1.0, 1.0, 10.0, 0.1, 0.02]
SCORE_METRIC = "ml.anomaly_score"
FEATURE_LABELS = {
    "log_event_count": "events/min",
    "error_rate": "error rate",
    "log_warn_count": "warnings/min",
    "distinct_patterns": "distinct log patterns/min",
    "new_patterns": "new log patterns/min",
    "probe_latency_avg": "probe latency (ms)",
    "probe_fail_ratio": "probe failure ratio",
    "error_rate_5m": "5-min avg error rate",
}


def _display(feature: str, value: float) -> str:
    """Human units for a (possibly log-transformed) feature value."""
    if feature in ("log_event_count", "log_warn_count"):
        return f"{math.expm1(value):.0f}"
    if feature in ("error_rate", "error_rate_5m", "probe_fail_ratio"):
        return f"{value:.1%}"
    if feature == "probe_latency_avg":
        return f"{value:.0f}"
    return f"{value:.1f}"


@dataclass
class TrainOutcome:
    service: str
    status: str  # trained | skipped
    reason: Optional[str] = None
    model: Optional[MLModel] = None


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-]", "_", name)


def feature_matrix(rows: Sequence[ServiceStat1m], latency_fill: Optional[float] = None) -> Tuple[np.ndarray, float]:
    """Build the feature matrix. Returns (X, latency_fill used for missing probe latency)."""
    latencies = [r.probe_latency_avg for r in rows if r.probe_latency_avg is not None]
    fill = latency_fill if latency_fill is not None else (float(np.median(latencies)) if latencies else 0.0)
    matrix = []
    recent_rates: List[float] = []
    for r in rows:
        recent_rates.append(r.error_rate)
        window = recent_rates[-5:]
        matrix.append(
            [
                float(np.log1p(r.event_count)),
                float(r.error_rate),
                float(np.log1p(r.warn_count)),
                float(r.distinct_patterns),
                float(r.new_patterns),
                float(r.probe_latency_avg if r.probe_latency_avg is not None else fill),
                float(r.probe_failures / r.probe_checks) if r.probe_checks else 0.0,
                float(sum(window) / len(window)),
            ]
        )
    return np.asarray(matrix, dtype=float), fill


class IsolationForestDetector:
    name = "iforest"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._cache: Dict[str, Pipeline] = {}

    # ---- training ---------------------------------------------------------------------------------

    def _training_rows(self, db: Session, service: str, now: datetime) -> List[ServiceStat1m]:
        start = now - timedelta(days=self.settings.ml_train_days)
        rows = db.scalars(
            select(ServiceStat1m)
            .where(ServiceStat1m.service == service, ServiceStat1m.bucket_start >= start)
            .order_by(ServiceStat1m.bucket_start)
        ).all()
        incidents = db.execute(
            select(Incident.opened_at, Incident.resolved_at).where(
                or_(Incident.service == service, Incident.root_cause_service == service),
                Incident.opened_at <= now,
                or_(Incident.resolved_at.is_(None), Incident.resolved_at >= start),
            )
        ).all()
        pad = timedelta(minutes=5)
        windows = [(opened - pad, (resolved or now) + pad) for opened, resolved in incidents]
        return [r for r in rows if not any(a <= r.bucket_start <= b for a, b in windows)]

    def train(self, db: Session, service: str, now: datetime) -> TrainOutcome:
        rows = self._training_rows(db, service, now)
        if len(rows) < self.settings.ml_min_samples:
            return TrainOutcome(service, "skipped", f"{len(rows)} clean samples < {self.settings.ml_min_samples}")
        active = sum(1 for r in rows if r.event_count > 0 or r.probe_checks > 0)
        if active < self.settings.ml_min_samples // 2:
            return TrainOutcome(service, "skipped", f"only {active} active minutes (service mostly silent)")

        X, fill = feature_matrix(rows)
        params = {"n_estimators": 200, "contamination": "auto", "random_state": 42}
        pipeline = Pipeline([("scale", StandardScaler()), ("iforest", IsolationForest(n_jobs=1, **params))])
        pipeline.fit(X)
        scores = -pipeline.score_samples(X)
        warn = float(np.percentile(scores, self.settings.ml_warn_percentile))
        crit = max(float(np.percentile(scores, self.settings.ml_crit_percentile)), warn + 1e-6)
        q75, q25 = np.percentile(X, [75, 25], axis=0)
        scale = np.maximum(np.maximum((q75 - q25) / 1.349, X.std(axis=0)), np.asarray(FEATURE_FLOORS))

        version = (db.scalar(select(func.max(MLModel.version)).where(MLModel.service == service)) or 0) + 1
        path = Path(self.settings.model_dir) / _slug(service) / f"iforest_v{version}.joblib"
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(pipeline, path)
        self._cache[str(path)] = pipeline

        db.execute(update(MLModel).where(MLModel.service == service, MLModel.active.is_(True)).values(active=False))
        model = MLModel(
            service=service,
            kind="iforest",
            version=version,
            trained_at=now,
            n_samples=len(rows),
            features=list(FEATURES),
            params=params,
            stats={"median": np.median(X, axis=0).tolist(), "scale": scale.tolist(), "latency_fill": fill},
            threshold=warn,
            threshold_critical=crit,
            artifact_path=str(path),
            active=True,
        )
        db.add(model)
        db.flush()
        log.info("ml.model_trained", extra={"service": service, "version": version, "samples": len(rows)})
        return TrainOutcome(service, "trained", model=model)

    def services_due(self, db: Session, now: datetime) -> List[str]:
        candidates = set(
            db.scalars(
                select(ServiceStat1m.service)
                .where(ServiceStat1m.bucket_start >= now - timedelta(days=self.settings.ml_train_days))
                .group_by(ServiceStat1m.service)
                .having(func.count() >= self.settings.ml_min_samples)
                .having(
                    func.sum(case(((ServiceStat1m.event_count > 0) | (ServiceStat1m.probe_checks > 0), 1), else_=0))
                    >= self.settings.ml_min_samples // 2
                )
            )
        )
        cutoff = now - timedelta(seconds=self.settings.ml_retrain_interval_s)
        fresh = set(
            db.scalars(select(MLModel.service).where(MLModel.active.is_(True), MLModel.trained_at >= cutoff))
        )
        return sorted(candidates - fresh)

    def train_due(self, db: Session, now: datetime) -> List[TrainOutcome]:
        outcomes = []
        for service in self.services_due(db, now):
            outcomes.append(self.train(db, service, now))
            db.commit()
        return outcomes

    # ---- scoring --------------------------------------------------------------------------------------

    def _load(self, path: str) -> Optional[Pipeline]:
        if path not in self._cache:
            if not Path(path).exists():
                log.warning("ml.artifact_missing", extra={"path": path})
                return None
            self._cache[path] = joblib.load(path)
        return self._cache[path]

    def detect(self, db: Session, now: datetime) -> List[Signal]:
        end = floor_minute(now)
        last_minute = end - timedelta(minutes=1)
        signals: List[Signal] = []
        for model in db.scalars(select(MLModel).where(MLModel.active.is_(True), MLModel.kind == "iforest")).all():
            rows = db.scalars(
                select(ServiceStat1m)
                .where(ServiceStat1m.service == model.service, ServiceStat1m.bucket_start >= end - timedelta(minutes=8))
                .where(ServiceStat1m.bucket_start < end)
                .order_by(ServiceStat1m.bucket_start)
            ).all()
            if len(rows) < 3 or rows[-1].bucket_start != last_minute:
                continue
            pipeline = self._load(model.artifact_path)
            if pipeline is None:
                continue
            X, _ = feature_matrix(rows, model.stats.get("latency_fill"))
            recent = X[-3:]
            scores = (-pipeline.score_samples(recent)).tolist()
            guard = [float(np.max(np.abs(self._zscores(model, x)))) for x in recent]
            self._record_score(db, model, last_minute, scores[-1])
            guard_z = self.settings.ml_guard_z
            flags = [sc > model.threshold or gz >= guard_z for sc, gz in zip(scores, guard)]
            if sum(flags) < 2 or not flags[-1]:
                continue
            contributors = self._contributors(model, X[-1])
            names = ", ".join(f"{c['label']} {c['value']} vs typical {c['typical']} ({c['z']:+.1f}σ)" for c in contributors)
            trigger = "isolation_score" if scores[-1] > model.threshold else "feature_range"
            score_if = calibrate(scores[-1], model.threshold, model.threshold_critical)
            score_guard = calibrate(guard[-1], guard_z, 2 * guard_z)
            anomaly_score = max(score_if, score_guard)
            flagged = sum(flags)
            if trigger == "isolation_score":
                why = (
                    f"IsolationForest score {scores[-1]:.3f} exceeds the model threshold {model.threshold:.3f} "
                    f"(the {self.settings.ml_warn_percentile:g}th percentile of {model.n_samples} training minutes)"
                )
            else:
                why = (
                    f"IsolationForest score {scores[-1]:.3f} is under its threshold {model.threshold:.3f}, but a feature is "
                    f"{guard[-1]:.0f}σ outside its training range (guard {guard_z:g}σ; trees cannot split on features that "
                    f"never varied in training)"
                )
            signals.append(
                Signal(
                    service=model.service,
                    detector=self.name,
                    signal="multivariate",
                    category="behaviour",
                    title=f"Unusual behaviour on {model.service}: {contributors[0]['label']} {contributors[0]['value']} "
                    f"(typical {contributors[0]['typical']})",
                    severity=severity_from_score(anomaly_score),
                    value=scores[-1],
                    expected=model.threshold,
                    score=scores[-1],
                    anomaly_score=anomaly_score,
                    reason=f"{why}, in {flagged} of the last 3 minutes. Biggest deviations: {names}.",
                    details={
                        "contributors": contributors,
                        "model_version": model.version,
                        "recent_scores": [round(x, 4) for x in scores],
                        "max_feature_z": round(guard[-1], 2),
                        "trigger": trigger,
                        "explanation": {
                            "method": "IsolationForest (StandardScaler + 200 trees) + feature-range guard",
                            "isolation_score": round(scores[-1], 4),
                            "threshold": round(model.threshold, 4),
                            "threshold_critical": round(model.threshold_critical, 4),
                            "guard_z": guard_z,
                            "training_minutes": model.n_samples,
                            "score_parts": {"isolation": round(score_if, 1), "feature_range": round(score_guard, 1)},
                        },
                    },
                    evidence=[
                        {"kind": "feature", "summary": f"{c['label']}: {c['value']} vs typical {c['typical']} ({c['z']:+.1f}σ)", **c}
                        for c in contributors
                    ],
                    evidence_hint={"levels": ["warning", "error", "critical"], "window_s": 180},
                )
            )
        db.commit()
        return signals

    @staticmethod
    def _zscores(model: MLModel, x: np.ndarray) -> np.ndarray:
        median = np.asarray(model.stats["median"], dtype=float)
        scale = np.maximum(np.asarray(model.stats["scale"], dtype=float), np.asarray(FEATURE_FLOORS))
        return (x - median) / scale

    @classmethod
    def _contributors(cls, model: MLModel, x: np.ndarray, top: int = 3) -> List[dict]:
        z = cls._zscores(model, x)
        median = model.stats["median"]
        order = [i for i in np.argsort(-np.abs(z))[:top] if abs(z[i]) >= 1.0] or [int(np.argmax(np.abs(z)))]
        return [
            {
                "feature": FEATURES[i],
                "label": FEATURE_LABELS[FEATURES[i]],
                "value": _display(FEATURES[i], float(x[i])),
                "typical": _display(FEATURES[i], float(median[i])),
                "z": round(float(z[i]), 2),
                "direction": "higher" if z[i] > 0 else "lower",
            }
            for i in order
        ]

    @staticmethod
    def _record_score(db: Session, model: MLModel, minute: datetime, score: float) -> None:
        exists = db.scalar(
            select(MetricPoint.id).where(
                MetricPoint.service == model.service, MetricPoint.name == SCORE_METRIC, MetricPoint.ts == minute
            )
        )
        if exists is None:
            db.add(
                MetricPoint(
                    ts=minute,
                    service=model.service,
                    name=SCORE_METRIC,
                    value=float(score),
                    tags={"model_version": str(model.version), "threshold": f"{model.threshold:.4f}"},
                )
            )
