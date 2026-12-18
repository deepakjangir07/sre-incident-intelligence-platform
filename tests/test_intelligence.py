"""Intelligent anomaly detection: one block per requirement, plus explainability guarantees."""

import math
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.detection.behaviour import PatternShiftDetector
from app.detection.correlation import CorrelationAnalyzer
from app.detection.explain import Explainer
from app.detection.remediation import recommend
from app.detection.repeated import RepeatedFailureDetector
from app.detection.scoring import calibrate, jensen_shannon, poisson_sf, severity_from_score, two_proportion_z
from app.detection.signals import Signal, emit_signals
from app.detection.statistical import StatisticalDetector
from app.ingestion.normalizer import CanonicalEvent
from app.core.timeutil import utcnow
from app.models import CheckResult, Incident, Monitor, Service, ServiceDependency, ServiceStat1m
from tests.helpers import T0, add_stats, events_for, stat_rows

# ---------------------------------------------------------------------------------------------------------
# Scoring and statistics
# ---------------------------------------------------------------------------------------------------------


def test_calibrated_score_anchors():
    assert calibrate(3.5, 3.5, 7) == 50 and calibrate(7, 3.5, 7) == 85
    assert 85 < calibrate(20, 3.5, 7) <= 100 and calibrate(math.inf, 1, 2) == 100
    assert calibrate(1.75, 3.5, 7) == 25 and calibrate(None, 1, 2) == 0
    assert [severity_from_score(x) for x in (40, 50, 84.9, 85)] == ["info", "warning", "warning", "critical"]


def test_statistics():
    assert poisson_sf(1, 1.0) == pytest.approx(1 - math.exp(-1))
    assert poisson_sf(3, 1.0) == pytest.approx(1 - math.exp(-1) * 2.5)
    assert 0 < poisson_sf(60, 0.05) < 1e-100  # far tail stays positive, no underflow to garbage
    assert two_proportion_z(54, 90, 0, 1800) > 20 and two_proportion_z(1, 100, 10, 1000) < 0.5
    assert jensen_shannon({"a": 5}, {"a": 9}) == 0 and jensen_shannon({"a": 1}, {"b": 1}) == pytest.approx(1.0)


# ---------------------------------------------------------------------------------------------------------
# 1. Sudden spikes in ERROR events
# ---------------------------------------------------------------------------------------------------------


def _set_errors(db, service, values):
    rows = db.scalars(select(ServiceStat1m).where(ServiceStat1m.service == service).order_by(ServiceStat1m.bucket_start)).all()
    for row, errors in zip(rows[-len(values):], values):
        row.error_count, row.critical_count = errors, 0
        row.error_rate = errors / row.event_count if row.event_count else 0
    db.commit()


def test_error_spike_detected_with_poisson_evidence(db, settings):
    add_stats(db, stat_rows("api", T0, 66, event_count=200, error_rate=0.002))
    _set_errors(db, "api", [25])
    sig = next(s for s in StatisticalDetector(settings).detect(db, T0) if s.category == "error_spike")
    exp = sig.details["explanation"]
    assert sig.value == 25 and exp["p_value"] < 1e-10 and exp["z"] >= 3.5
    assert sig.anomaly_score >= 85 and sig.severity == "critical"
    assert "Poisson tail p =" in sig.reason and "dispersion-adjusted z" in sig.reason


def test_error_spike_ignores_bursty_baseline_and_tiny_counts(db, settings):
    add_stats(db, stat_rows("bursty", T0, 66, event_count=200))
    _set_errors(db, "bursty", [0, 30] * 31 + [0, 30, 0, 35])  # naturally spiky service
    add_stats(db, stat_rows("tiny", T0, 66, event_count=200, seed=9))
    _set_errors(db, "tiny", [0] * 65 + [3])  # 3 errors: significant but below min count
    found = {(s.service, s.category) for s in StatisticalDetector(settings).detect(db, T0)}
    assert ("bursty", "error_spike") not in found and ("tiny", "error_spike") not in found


# ---------------------------------------------------------------------------------------------------------
# 2. Abnormal error-rate increases
# ---------------------------------------------------------------------------------------------------------


def test_error_rate_needs_significance_and_magnitude(db, settings):
    add_stats(db, stat_rows("big", T0, 66, event_count=1000, error_rate=0.005, seed=11))
    _set_errors(db, "big", [20, 20, 20])  # 0.5% -> 2%: significant but only +1.5 points
    add_stats(db, stat_rows("small", T0, 66, event_count=5, error_rate=0.0, seed=12))
    _set_errors(db, "small", [3, 3, 3])  # 60% but only 15 events in the window
    add_stats(db, stat_rows("real", T0, 66, event_count=200, error_rate=0.01, seed=13))
    _set_errors(db, "real", [50, 50, 50])  # 1% -> 25%
    found = {s.service: s for s in StatisticalDetector(settings).detect(db, T0) if s.category == "error_rate"}
    assert set(found) == {"real"}
    sig = found["real"]
    exp = sig.details["explanation"]
    assert exp["recent"]["errors"] == 150 and exp["recent"]["events"] >= 570 and exp["z"] > 10
    assert set(exp["score_parts"]) == {"certainty", "magnitude"}
    assert sig.anomaly_score == pytest.approx(min(exp["score_parts"].values()), abs=0.1)


# ---------------------------------------------------------------------------------------------------------
# 3. Unusual service behaviour (log-mix shift; IsolationForest is covered in test_detection / e2e)
# ---------------------------------------------------------------------------------------------------------


def test_pattern_shift_explains_which_messages_changed(db, container, settings):
    store = container.ingestion.store_canonical
    store(db, events_for("cart", T0 - timedelta(minutes=60), 55, per_minute=4, seed=1), now=T0 - timedelta(minutes=60))
    recent = events_for("cart", T0 - timedelta(minutes=4), 4, per_minute=12, error_ratio=0.6,
                        error_message="Inventory lookup failed: upstream 503", seed=2)
    store(db, recent, now=T0 - timedelta(minutes=4))
    store(db, events_for("calm", T0 - timedelta(minutes=60), 60, per_minute=4, seed=3), now=T0 - timedelta(minutes=60))
    signals = PatternShiftDetector(settings).detect(db, T0)
    assert [s.service for s in signals] == ["cart"]
    sig = signals[0]
    assert sig.details["explanation"]["jsd"] >= settings.pattern_shift_jsd
    rose = sig.details["shifts"][0]
    assert rose["template"].startswith("Inventory lookup failed") or sig.details["shifts"][1]["template"].startswith("Inventory")
    assert "rose from 0% to" in sig.reason


# ---------------------------------------------------------------------------------------------------------
# 4a. Repeated failures
# ---------------------------------------------------------------------------------------------------------


def _errors(service, message, minutes, per_minute, start, host="h1"):
    return [
        CanonicalEvent(ts=start + timedelta(minutes=m, seconds=5 * i), service=service, level="error", message=message, host=host)
        for m in minutes
        for i in range(per_minute)
    ]


def test_recurring_failure_vs_one_off_burst_vs_chronic(db, container, settings):
    store = container.ingestion.store_canonical
    start = T0 - timedelta(minutes=15)
    store(db, _errors("worker", "Job 42 failed: poison message in queue orders", range(0, 15, 2), 2, start), now=start)
    store(db, _errors("burst", "Cache stampede on key home", [3], 30, start), now=start)
    day_ago = T0 - timedelta(hours=24)
    chronic = _errors("legacy", "Deprecated API call failed for tenant 7", range(0, 1410, 30), 20, day_ago)  # ~0.67/min all day
    store(db, chronic, now=day_ago)
    store(db, _errors("legacy", "Deprecated API call failed for tenant 7", range(0, 15, 3), 2, start), now=start)
    found = {s.service: s for s in RepeatedFailureDetector(settings).detect(db, T0)}
    assert "burst" not in found  # 30 errors in one minute is a spike, not a recurrence
    rec = found["worker"]
    assert rec.category == "repeated_failure" and rec.details["explanation"]["distinct_minutes"] == 8
    assert "persistent, recurring failure" in rec.reason and rec.severity in ("warning", "critical")
    assert found["legacy"].details["chronic"] is True and found["legacy"].severity == "info"


def test_flapping_monitor_and_reopening_incident(db, settings):
    db.add(Monitor(name="api-health", service="api", kind="http", target="https://api/health", interval_s=30, timeout_s=1,
                   expected_status=200, failure_threshold=3, enabled=True, consecutive_failures=0))
    db.commit()
    for i, ok in enumerate([True, False, True, False, True, False, True]):
        db.add(CheckResult(monitor_id=1, ts=T0 - timedelta(minutes=14 - 2 * i), ok=ok, latency_ms=10 if ok else None,
                           error=None if ok else "timeout"))
    db.add(Incident(dedup_key="api|x|y", service="api", title="API errors", severity="sev3", status="open", opened_at=T0,
                    last_seen_at=T0, reopened_count=2, details={}))
    db.commit()
    kinds = {s.details["kind"]: s for s in RepeatedFailureDetector(settings).detect(db, T0)}
    assert kinds["flapping"].details["explanation"]["transitions"] == 6
    assert "switched between up and down 6 times" in kinds["flapping"].reason
    assert kinds["reopened"].value == 2 and "reopened 2 times" in kinds["reopened"].reason


# ---------------------------------------------------------------------------------------------------------
# 4b. Correlated incidents
# ---------------------------------------------------------------------------------------------------------


def _signal(db, container, service, signal="error_rate", severity="critical"):
    sig = Signal(service, "error_rate", signal, f"{signal} on {service}", severity, category="error_rate", anomaly_score=90)
    anomalies = emit_signals(db, [sig], T0, 0, enrich=lambda s: container.detection.explainer.enrich(db, s, T0))
    return container.correlator.process(db, anomalies, T0)


def test_cascade_with_dependency_and_shared_traces(db, container, settings):
    db.add_all([Service(name="web", criticality=2), Service(name="auth", criticality=2)])
    db.add(ServiceDependency(service="web", depends_on="auth"))
    db.commit()
    store = container.ingestion.store_canonical
    traced = []
    for i in range(4):
        ts = T0 - timedelta(minutes=2, seconds=-i)
        traced.append(CanonicalEvent(ts=ts, service="auth", level="error", message="Token signing key unavailable", trace_id=f"t{i}"))
        traced.append(CanonicalEvent(ts=ts + timedelta(seconds=1), service="web", level="error", message="Login failed: auth 500", trace_id=f"t{i}"))
    store(db, traced, now=T0)
    [inc] = _signal(db, container, "web")
    _signal(db, container, "auth")
    db.commit()
    created = CorrelationAnalyzer(settings, container.detection.explainer).analyze(db, [inc], T0)
    db.commit()
    assert len(created) == 1
    cascade = created[0]
    assert cascade.category == "correlated" and cascade.incident_id == inc.id
    assert cascade.details["root_cause_service"] == "auth" and cascade.details["dependency_confirmed"] == ["web"]
    assert cascade.details["points"] == {"multi_service_incident": 50.0, "dependency_confirmed": 20.0, "shared_failing_traces": 15.0}
    assert cascade.anomaly_score == 85 and cascade.severity == "critical"
    assert "4 failing request trace(s) span multiple services" in cascade.reason
    assert any(e["kind"] == "trace" and set(e["services"]) == {"auth", "web"} for e in cascade.evidence)
    assert cascade.remediation[0]["action"].startswith("Fix the root-cause service auth first")
    assert CorrelationAnalyzer(settings, container.detection.explainer).analyze(db, [inc], T0) == []  # idempotent


def test_co_occurring_incidents_linked_by_shared_traces(db, container, settings):
    store = container.ingestion.store_canonical
    events = []
    for i in range(3):
        events.append(CanonicalEvent(ts=T0 - timedelta(seconds=30 + i), service="search", level="error", message="Index shard timeout", trace_id=f"x{i}", host="node-9"))
        events.append(CanonicalEvent(ts=T0 - timedelta(seconds=29 + i), service="billing", level="error", message="Invoice render timeout", trace_id=f"x{i}", host="node-9"))
    store(db, events, now=T0)
    [a] = _signal(db, container, "search")
    [b] = _signal(db, container, "billing")
    db.commit()
    assert a.id != b.id  # unrelated services -> separate incidents
    created = CorrelationAnalyzer(settings, container.detection.explainer).analyze(db, [a, b], T0)
    db.commit()
    assert {c.incident_id for c in created} == {a.id, b.id}
    link = created[0]
    assert link.details["kind"] == "co_occurrence" and link.details["confidence"] == "strong"
    assert link.details["points"]["shared_failing_traces"] == 45.0 and link.details["shared_hosts"] == ["node-9"]
    db.refresh(a)
    assert a.details["related_incidents"] == [b.id]
    assert "Evidence of a shared cause is strong" in link.reason


# ---------------------------------------------------------------------------------------------------------
# Explainability: evidence + remediation
# ---------------------------------------------------------------------------------------------------------


def test_explainer_attaches_log_evidence_and_keyword_remediation(db, container):
    container.ingestion.store_canonical(
        db,
        [CanonicalEvent(ts=T0 - timedelta(seconds=20), service="img", level="critical",
                        message="java.lang.OutOfMemoryError: Java heap space for user bob@example.com", host="img-2")],
        now=T0,
    )
    sig = Signal("img", "error_spike", "error_count", "spike", "critical", category="error_spike", anomaly_score=90,
                 evidence_hint={"levels": ["error", "critical"], "window_s": 60})
    sig = Explainer().enrich(db, sig, T0)
    log = next(e for e in sig.evidence if e["kind"] == "log")
    assert "<REDACTED:email>" in log["message"] and log["host"] == "img-2"
    assert sig.remediation[0]["priority"] == 1 and "Memory pressure" in sig.remediation[0]["action"]
    assert "matched 'OutOfMemory'" in sig.remediation[0]["why"]
    assert any(r["source"] == "category:error_spike" for r in sig.remediation)


def test_remediation_from_ml_contributors_and_traffic_direction():
    behaviour = Signal("api", "iforest", "multivariate", "t", "warning", category="behaviour",
                       details={"contributors": [{"feature": "probe_latency_avg", "label": "probe latency (ms)", "z": 9.0},
                                                 {"feature": "log_event_count", "label": "events/min", "z": -7.0}]})
    actions = " ".join(r["action"] for r in recommend(behaviour, []))
    assert "saturation" in actions and "still receiving traffic" in actions
    drop = Signal("api", "robust_z", "event_volume", "t", "critical", category="traffic", details={"direction": "down"})
    assert recommend(drop, [])[0]["source"] == "category:traffic_down"


# ---------------------------------------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------------------------------------


def test_anomaly_api_exposes_explanations(client, auth, container):
    with container.db.session_scope() as db:
        add_stats(db, stat_rows("pay", T0, 66, event_count=200, error_rate=0.002))
        _set_errors(db, "pay", [0, 0, 40])
        signals = container.detection.collect(db, T0)
        emit_signals(db, signals, T0, 0, enrich=lambda s: container.detection.explainer.enrich(db, s, T0))
        db.commit()
    items = client.get("/api/v1/anomalies", params={"since": "30d", "order": "score", "min_score": 50}).json()
    assert items and all(i["anomaly_score"] >= 50 for i in items)
    assert [i["anomaly_score"] for i in items] == sorted((i["anomaly_score"] for i in items), reverse=True)
    spike = client.get("/api/v1/anomalies", params={"since": "30d", "category": "error_spike"}).json()[0]
    detail = client.get(f"/api/v1/anomalies/{spike['id']}").json()
    for key in ("anomaly_score", "severity", "reason", "evidence", "remediation", "category"):
        assert detail[key], key
    assert client.get("/api/v1/anomalies/99999").status_code == 404


def test_service_diagnosis_endpoint(client, auth, container):
    now = utcnow().replace(second=0, microsecond=0)
    with container.db.session_scope() as db:
        db.add_all([Service(name="steady"), Service(name="spiky")])
        db.commit()
        add_stats(db, stat_rows("steady", now, 66, event_count=100))
        add_stats(db, stat_rows("spiky", now, 66, event_count=200, error_rate=0.002, seed=5))
        _set_errors(db, "spiky", [40])
    steady = client.get("/api/v1/services/steady/diagnosis").json()
    assert steady["status"] == "normal" and steady["findings"] == []
    assert 90 <= steady["baseline"]["events_per_min"] <= 110 and steady["baseline"]["minutes"] == 60
    spiky = client.get("/api/v1/services/spiky/diagnosis").json()
    assert spiky["status"] == "anomalous" and spiky["current"]["errors_last_min"] == 40
    top = spiky["findings"][0]
    assert top["category"] == "error_spike" and top["anomaly_score"] >= 85
    assert top["reason"] and top["remediation"] and top["evidence"]
    assert client.get("/api/v1/anomalies", params={"service": "spiky"}).json() == []  # dry run: nothing persisted
    client.post("/api/v1/events", json={"service": "fresh", "message": "hello"}, headers=auth)
    fresh = client.get("/api/v1/services/fresh/diagnosis").json()
    assert fresh["status"] == "insufficient_data" and fresh["ml"]["note"].startswith("no model yet")
    assert set(fresh["thresholds"]) >= {"error_spike", "error_rate", "iforest", "log_mix", "repeated"}
    assert client.get("/api/v1/services/ghost/diagnosis").status_code == 404
