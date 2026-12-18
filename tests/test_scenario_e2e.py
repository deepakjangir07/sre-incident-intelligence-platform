"""End-to-end: baseline traffic -> dependency outage -> one correlated SEV1 incident with the right
root cause -> webhook alert -> recovery -> auto-resolve -> resolved alert.

Drives the real analysis cycle (rollup -> detectors -> correlator -> lifecycle) with a fixed clock.
"""

from datetime import timedelta

from sqlalchemy import select

from app.detection.features import rollup
from app.models import Incident, Monitor, NotificationChannel, Service, ServiceDependency, WebhookDelivery
from app.monitoring.prober import CheckOutcome, record_outcome
from tests.helpers import T0, events_for


def _setup(db, container):
    db.add_all([Service(name="checkout", criticality=1), Service(name="payments-db", criticality=2)])
    db.add(ServiceDependency(service="checkout", depends_on="payments-db"))
    db.add(NotificationChannel(name="sim", kind="simulated", min_severity="sev3", enabled=True, config={}))
    db.add(Monitor(name="pg-primary", service="payments-db", kind="tcp", target="pg:5432", interval_s=30, timeout_s=2,
                   expected_status=200, failure_threshold=3, enabled=True, consecutive_failures=0))
    db.commit()
    start = T0 - timedelta(minutes=183)
    ingest = container.ingestion.store_canonical
    ingest(db, events_for("checkout", start, 180, per_minute=30, seed=1), now=start)
    ingest(db, events_for("payments-db", start, 180, per_minute=10, info_message="query ok in {ms}ms id={n}", seed=2), now=start)
    for minute in range(180):
        record_outcome(db, 1, CheckOutcome(True, None, 4.0 + (minute % 3), None), start + timedelta(minutes=minute, seconds=30))
    db.commit()
    rollup(db, T0 - timedelta(minutes=3), lookback_minutes=180)
    db.commit()
    for service in ("checkout", "payments-db"):
        assert container.detection.iforest.train(db, service, T0 - timedelta(minutes=3)).status == "trained"
    db.commit()


def test_dependency_outage_becomes_one_sev1_incident_then_auto_resolves(db, container):
    _setup(db, container)
    outage = T0 - timedelta(minutes=3)
    ingest = container.ingestion.store_canonical
    ingest(
        db,
        events_for("checkout", outage, 3, per_minute=30, error_ratio=0.6,
                   error_message="Connection refused to 10.0.4.12:5432 while charging order", seed=9),
        now=outage,
    )
    ingest(db, events_for("payments-db", outage, 3, per_minute=10, error_ratio=1.0,
                          error_message="FATAL: remaining connection slots are reserved"), now=outage)
    for minute in range(3):
        record_outcome(db, 1, CheckOutcome(False, None, None, "ConnectionRefusedError"), outage + timedelta(minutes=minute, seconds=30))
    db.commit()

    result = container.analyzer.run(db, T0)
    assert result["signals"] >= 3

    incidents = db.scalars(select(Incident)).all()
    assert len(incidents) == 1, [i.title for i in incidents]  # everything correlated into one incident
    inc = incidents[0]
    assert inc.root_cause_service == "payments-db"
    assert inc.severity == "sev1"  # critical signal on a business-critical path
    assert inc.signal_count >= 3
    assert set(inc.details["services"]) == {"checkout", "payments-db"}
    assert "Likely root cause: payments-db" in inc.summary
    assert "pg-primary" in inc.summary  # monitor down called out
    assert "Connection refused" in inc.summary  # top error pattern surfaced
    detectors = {s.split("|")[1] for s in inc.details["dedup_keys"]}
    assert {"monitor", "error_spike", "error_rate", "new_pattern", "pattern_shift", "iforest"} <= detectors
    assert "ML contributors: error_rate" in inc.summary
    # every anomaly is explained: score, severity, reason, evidence, remediation
    from app.models import Anomaly
    anomalies = db.scalars(select(Anomaly).where(Anomaly.incident_id == inc.id)).all()
    for a in anomalies:
        assert 0 <= a.anomaly_score <= 100 and a.severity in ("info", "warning", "critical")
        assert a.reason and a.evidence and a.remediation, a.detector
    cascade = next(a for a in anomalies if a.category == "correlated")
    assert cascade.details["root_cause_service"] == "payments-db" and cascade.details["dependency_confirmed"] == ["checkout"]
    assert inc.details["remediation"][0]["action"].startswith("Database connection pool exhaustion")
    assert any(r["action"].startswith("Fix the root-cause service payments-db") for r in inc.details["remediation"])
    assert "Recommended first step" in inc.summary

    sent = container.dispatcher.dispatch_due(db, T0)
    assert sent["sent"] == 1
    alert = db.scalar(select(WebhookDelivery))
    assert alert.payload["sentinelwatch"]["severity"] == "sev1"
    assert alert.payload["text"].startswith("[SEV1] OPENED")
    assert alert.payload["sentinelwatch"]["remediation"] and alert.payload["blocks"][2]["text"]["text"].startswith("*Recommended actions*")

    # Recovery: traffic back to normal, probe healthy again.
    ingest(db, events_for("checkout", T0, 15, per_minute=30, seed=11), now=T0)
    ingest(db, events_for("payments-db", T0, 15, per_minute=10, info_message="query ok in {ms}ms id={n}", seed=12), now=T0)
    record_outcome(db, 1, CheckOutcome(True, None, 4.0, None), T0 + timedelta(minutes=1))
    db.commit()
    later = T0 + timedelta(minutes=15)
    result = container.analyzer.run(db, later)
    assert result["auto_resolved"] == 1
    db.refresh(inc)
    assert inc.status == "resolved" and inc.resolved_at == later
    container.dispatcher.dispatch_due(db, later)
    texts = [d.payload["text"] for d in db.scalars(select(WebhookDelivery).order_by(WebhookDelivery.id))]
    assert texts[-1].startswith("[SEV1] RESOLVED")


def test_clean_baseline_raises_no_incidents(db, container):
    _setup(db, container)
    ingest = container.ingestion.store_canonical
    ingest(db, events_for("checkout", T0 - timedelta(minutes=3), 3, per_minute=30, seed=21), now=T0 - timedelta(minutes=3))
    ingest(db, events_for("payments-db", T0 - timedelta(minutes=3), 3, per_minute=10, info_message="query ok in {ms}ms id={n}", seed=22),
           now=T0 - timedelta(minutes=3))
    for minute in range(3):
        record_outcome(db, 1, CheckOutcome(True, None, 5.0, None), T0 - timedelta(minutes=3 - minute))
    db.commit()
    result = container.analyzer.run(db, T0)
    assert result["incidents_touched"] == []
    assert db.scalar(select(Incident)) is None
