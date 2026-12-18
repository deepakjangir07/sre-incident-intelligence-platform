import math
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from app.detection.features import rollup
from app.detection.ml import SCORE_METRIC, IsolationForestDetector
from app.detection.rules import MonitorDetector, NewPatternDetector, RuleDetector
from app.detection.signals import Signal, emit_signals
from app.detection.statistical import StatisticalDetector, evaluate_series, robust_z
from app.ingestion.normalizer import CanonicalEvent
from app.models import AlertRule, Incident, LogPattern, MetricPoint, MLModel, Monitor, ServiceStat1m
from tests.helpers import T0, add_stats, events_for, stat_rows

# ---------- robust statistics (pure) ----------


def test_robust_z_basics():
    z, med, scale = robust_z([10, 11, 9, 10, 12, 10, 9, 11], 30)
    assert med == 10 and scale > 0 and z > 10
    z, med, scale = robust_z([5, 5, 5, 5], 5)
    assert (z, med) == (0.0, 5)
    z, _, _ = robust_z([0, 0, 0, 0], 3)
    assert math.isinf(z) and z > 0


def _eval(values, direction="both", min_delta=lambda m: 0.0, consecutive=2):
    return evaluate_series(
        values, z_threshold=3.5, consecutive=consecutive, min_points=10, baseline_points=60, direction=direction, min_delta=min_delta
    )


def test_evaluate_series_requires_consecutive_points():
    base = [100.0, 102, 98, 101, 99, 100, 103, 97, 100, 101, 99, 100]
    assert _eval(base + [300, 310])["value"] == 310
    assert _eval(base + [100, 310]) is None  # only one anomalous point
    assert _eval(base + [300]) is None  # needs k=2 anomalous points
    assert _eval(base + [300], consecutive=1)["value"] == 300


def test_evaluate_series_direction_and_min_delta():
    base = [0.01] * 6 + [0.012] * 6
    assert _eval(base + [0.0, 0.0], direction="up") is None  # drop ignored for "up"
    flat = [0.0] * 12
    assert _eval(flat + [1.0, 1.0], min_delta=lambda m: 5) is None  # 0 -> 1 is not meaningful
    assert _eval(flat + [9.0, 9.0], min_delta=lambda m: 5) is not None
    assert _eval([1.0] * 5) is None  # not enough history


# ---------- rollup ----------


def test_rollup_counts_and_zero_fill(db, container):
    start = T0 - timedelta(minutes=5)
    container.ingestion.store_canonical(db, events_for("api", start, 3, per_minute=10, error_ratio=0.3), now=start)
    container.ingestion.store_canonical(db, events_for("quiet", start, 1, per_minute=2), now=T0 - timedelta(minutes=1))
    assert rollup(db, T0) > 0
    db.commit()
    rows = {(r.service, r.bucket_start): r for r in db.scalars(select(ServiceStat1m))}
    first = rows[("api", start)]
    assert (first.event_count, first.error_count, first.distinct_patterns) == (10, 3, 2)
    assert first.error_rate == pytest.approx(0.3)
    assert rows[("api", T0 - timedelta(minutes=1))].event_count == 0  # zero-filled minute
    assert rows[("quiet", T0 - timedelta(minutes=2))].event_count == 0
    # idempotent: re-running replaces instead of duplicating
    rollup(db, T0)
    db.commit()
    assert db.query(ServiceStat1m).filter_by(service="api").count() == 5


# ---------- statistical detector ----------


def test_statistical_detector_spike_drop_and_error_rate(db, settings):
    add_stats(db, stat_rows("spiky", T0, 62, event_count=100))
    rows = db.scalars(select(ServiceStat1m).where(ServiceStat1m.service == "spiky").order_by(ServiceStat1m.bucket_start)).all()
    for r in rows[-2:]:
        r.event_count = 400
    add_stats(db, stat_rows("dropping", T0, 62, event_count=100, seed=4))
    for r in db.scalars(select(ServiceStat1m).where(ServiceStat1m.service == "dropping")).all()[-2:]:
        r.event_count = 0
    add_stats(db, stat_rows("erroring", T0, 62, event_count=100, error_rate=0.01, seed=5))
    for r in db.scalars(select(ServiceStat1m).where(ServiceStat1m.service == "erroring")).all()[-3:]:
        r.error_count, r.error_rate = int(r.event_count * 0.4), 0.4
    add_stats(db, stat_rows("steady", T0, 62, event_count=100, seed=6))
    db.commit()

    signals = {(s.service, s.signal): s for s in StatisticalDetector(settings).detect(db, T0)}
    assert ("spiky", "event_volume") in signals and "spike" in signals[("spiky", "event_volume")].title
    drop = signals[("dropping", "event_volume")]
    assert drop.severity == "critical" and "drop" in drop.title
    err = signals[("erroring", "error_rate")]
    assert err.severity == "critical" and err.category == "error_rate" and err.anomaly_score >= 85
    assert "Two-proportion z" in err.reason and err.details["explanation"]["recent"]["rate"] == pytest.approx(0.4, abs=0.01)
    assert not any(svc == "steady" for svc, _ in signals)


def test_statistical_detector_custom_metrics(db, settings):
    for i in range(62, 0, -1):
        value = 200.0 + (i % 5) if i > 2 else 900.0
        db.add(MetricPoint(ts=T0 - timedelta(minutes=i) + timedelta(seconds=10), service="api", name="latency_ms", value=value, tags={}))
        db.add(MetricPoint(ts=T0 - timedelta(minutes=i) + timedelta(seconds=10), service="api", name="ml.anomaly_score", value=9.9, tags={}))
    db.commit()
    signals = StatisticalDetector(settings).detect(db, T0)
    assert [s.signal for s in signals] == ["metric:latency_ms"]  # ml.* metrics are skipped


# ---------- rules ----------


def test_rule_detector_kinds(db, container):
    now = T0
    container.ingestion.store_canonical(db, events_for("pay", now - timedelta(minutes=4), 3, per_minute=20, error_ratio=0.5), now=now)
    db.add_all(
        [
            AlertRule(name="err rate", kind="error_rate", threshold=0.2, window_s=300, severity="critical", params={"min_events": 20}, enabled=True),
            AlertRule(name="burst", kind="event_rate", threshold=10, min_level="error", window_s=300, severity="warning", params={}, enabled=True),
            AlertRule(name="lat", kind="metric_threshold", metric="latency_ms", operator=">", threshold=500, window_s=300, severity="warning", params={}, enabled=True),
            AlertRule(name="hb", kind="heartbeat", service="old-svc", window_s=600, severity="warning", params={}, enabled=True),
            AlertRule(name="off", kind="event_rate", threshold=0, window_s=300, severity="info", params={}, enabled=False),
        ]
    )
    db.add(MetricPoint(ts=now - timedelta(minutes=1), service="pay", name="latency_ms", value=800, tags={}))
    container.ingestion.store_canonical(db, [CanonicalEvent(ts=now - timedelta(hours=2), service="old-svc", level="info", message="hi")], now=now - timedelta(hours=2))
    db.commit()
    signals = {s.details["rule"]: s for s in RuleDetector().detect(db, now)}
    assert set(signals) == {"err rate", "burst", "lat", "hb"}
    assert signals["err rate"].value == pytest.approx(0.5) and signals["err rate"].severity == "critical"
    assert signals["burst"].value == 30
    assert signals["hb"].service == "old-svc" and "no telemetry" in signals["hb"].title


def test_monitor_and_new_pattern_detectors(db, container, settings):
    db.add(Monitor(name="db-probe", service="db", kind="tcp", target="db:5432", interval_s=30, timeout_s=1, expected_status=200,
                   failure_threshold=3, enabled=True, consecutive_failures=3, last_ok=False))
    db.commit()
    assert [s.signal for s in MonitorDetector().detect(db, T0)] == ["monitor:1"]

    # history first (established service), then a brand-new error pattern
    container.ingestion.store_canonical(db, events_for("api", T0 - timedelta(hours=3), 1, 5), now=T0 - timedelta(hours=3))
    container.ingestion.store_canonical(
        db, [CanonicalEvent(ts=T0, service="api", level="error", message="Deadlock detected on table orders")], now=T0 - timedelta(minutes=1)
    )
    container.ingestion.store_canonical(
        db, [CanonicalEvent(ts=T0, service="brand-new", level="error", message="Something odd")], now=T0 - timedelta(minutes=1)
    )
    signals = NewPatternDetector(settings).detect(db, T0)
    assert [s.service for s in signals] == ["api"]  # brand-new service has no history -> no noise
    assert "Deadlock detected" in signals[0].title
    pattern = db.scalar(select(LogPattern).where(LogPattern.service == "api", LogPattern.template.like("Deadlock%")))
    pattern.state = "muted"
    db.commit()
    assert NewPatternDetector(settings).detect(db, T0) == []


# ---------- signals ----------


def test_emit_signals_cooldown_and_escalation(db):
    sig = Signal(service="a", detector="robust_z", signal="error_rate", title="t", severity="warning")
    assert len(emit_signals(db, [sig, sig], T0, cooldown_s=300)) == 1  # in-batch dedup
    db.commit()
    assert emit_signals(db, [sig], T0 + timedelta(minutes=2), 300) == []  # cooldown
    worse = Signal(service="a", detector="robust_z", signal="error_rate", title="t", severity="critical")
    assert len(emit_signals(db, [worse], T0 + timedelta(minutes=3), 300)) == 1  # escalation bypasses cooldown
    db.commit()
    assert len(emit_signals(db, [sig], T0 + timedelta(minutes=10), 300)) == 1  # cooldown over


# ---------- IsolationForest (scikit-learn) ----------


def test_iforest_train_detect_and_registry(db, settings):
    add_stats(db, stat_rows("checkout", T0 - timedelta(minutes=3), 120, event_count=100, error_rate=0.01, latency=80))
    det = IsolationForestDetector(settings)
    outcome = det.train(db, "checkout", T0)
    db.commit()
    assert outcome.status == "trained" and outcome.model.version == 1 and outcome.model.n_samples == 120
    assert Path(outcome.model.artifact_path).exists()
    assert outcome.model.threshold_critical > outcome.model.threshold

    # three abnormal minutes: error spike + new patterns + slow probes
    for i in (3, 2, 1):
        db.add(ServiceStat1m(service="checkout", bucket_start=T0 - timedelta(minutes=i), event_count=40, warn_count=10, error_count=24,
                             critical_count=0, error_rate=0.6, distinct_patterns=14, new_patterns=4, probe_checks=2, probe_failures=2,
                             probe_latency_avg=900.0))
    db.commit()
    signals = det.detect(db, T0)
    assert len(signals) == 1
    sig = signals[0]
    assert sig.detector == "iforest" and sig.score > outcome.model.threshold
    features = [c["feature"] for c in sig.details["contributors"]]
    assert 1 <= len(features) <= 3 and all(abs(c["z"]) >= 1 for c in sig.details["contributors"])
    assert set(features) & {"error_rate", "error_rate_5m", "probe_latency_avg", "new_patterns", "probe_fail_ratio"}
    assert db.scalar(select(MetricPoint).where(MetricPoint.name == SCORE_METRIC)) is not None

    det.train(db, "checkout", T0 + timedelta(hours=7))
    db.commit()
    versions = db.execute(select(MLModel.version, MLModel.active).order_by(MLModel.version)).all()
    assert versions == [(1, False), (2, True)]


def test_iforest_skips_without_data_and_excludes_incidents(db, settings):
    det = IsolationForestDetector(settings)
    add_stats(db, stat_rows("small", T0, 30))
    assert det.train(db, "small", T0).status == "skipped"
    add_stats(db, stat_rows("silent", T0, 100, event_count=0))
    outcome = det.train(db, "silent", T0)
    assert outcome.status == "skipped" and "silent" in outcome.reason

    add_stats(db, stat_rows("svc", T0, 100))
    db.add(Incident(dedup_key="k", service="svc", title="old outage", severity="sev2", status="resolved",
                    opened_at=T0 - timedelta(minutes=60), resolved_at=T0 - timedelta(minutes=40), last_seen_at=T0 - timedelta(minutes=40)))
    db.commit()
    outcome = det.train(db, "svc", T0)
    assert outcome.status == "trained" and outcome.model.n_samples < 100 - 20  # incident window (+pad) excluded
    assert det.services_due(db, T0) == []  # small: too few rows; silent: no activity; svc: fresh model
