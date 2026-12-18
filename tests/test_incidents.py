from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.exceptions import InvalidStateError, NotFoundError
from app.detection.signals import Signal, emit_signals
from app.incidents.severity import classify, sev_rank, worse
from app.incidents.topology import dependents, most_upstream, reachable
from app.models import Incident, IncidentTimeline, Notification, NotificationChannel, Service, ServiceDependency
from tests.helpers import T0


@pytest.mark.parametrize(
    "signal,criticality,services,duration,expected",
    [
        ("critical", 2, 1, 0, "sev2"),
        ("warning", 2, 1, 0, "sev3"),
        ("info", 2, 1, 0, "sev4"),
        ("critical", 1, 1, 0, "sev1"),
        ("warning", 3, 1, 0, "sev4"),
        ("warning", 2, 3, 0, "sev2"),
        ("warning", 2, 1, 1800, "sev2"),
        ("critical", 1, 4, 3600, "sev1"),  # clamped
        ("info", 3, 1, 0, "sev4"),  # clamped
    ],
)
def test_severity_classification(signal, criticality, services, duration, expected):
    result = classify(signal, criticality, services, duration)
    assert result.severity == expected
    assert result.reasons[0].startswith(f"strongest signal is {signal}")


def test_severity_helpers():
    assert sev_rank("sev1") < sev_rank("sev4") and worse("sev3", "sev2") == "sev2"


def test_topology_helpers():
    graph = {"web": {"checkout"}, "checkout": {"payments", "inventory"}, "payments": {"db"}}
    assert reachable(graph, "web") == {"checkout", "payments", "inventory", "db"}
    assert dependents(graph, "db") == {"payments", "checkout", "web"}
    first = {"web": T0, "checkout": T0, "db": T0 + timedelta(minutes=1)}
    assert most_upstream(graph, ["web", "checkout", "db"], first) == "db"


def _signal(db, service, detector="robust_z", signal="error_rate", severity="warning", at=T0, title=None):
    anomalies = emit_signals(db, [Signal(service, detector, signal, title or f"{signal} on {service}", severity)], at, 0)
    db.flush()
    return anomalies


def _channel(db, min_severity="sev4"):
    db.add(NotificationChannel(name="sim", kind="simulated", min_severity=min_severity, enabled=True, config={}))
    db.commit()


def test_correlator_dedup_same_service_and_new(db, container):
    _channel(db)
    c = container.correlator
    [inc] = c.process(db, _signal(db, "api"), T0)
    db.commit()
    assert inc.status == "open" and inc.severity == "sev3" and inc.signal_count == 1
    # same dedup key -> same incident (occurrences grows, signal_count does not)
    [same] = c.process(db, _signal(db, "api", at=T0 + timedelta(minutes=6)), T0 + timedelta(minutes=6))
    assert same.id == inc.id and same.occurrences == 2 and same.signal_count == 1
    # different detector, same service, inside window -> same incident
    [same2] = c.process(db, _signal(db, "api", detector="iforest", signal="multivariate", severity="critical"), T0 + timedelta(minutes=7))
    assert same2.id == inc.id and same2.signal_count == 2 and same2.severity == "sev2"  # escalated
    db.commit()
    triggers = [n.trigger for n in db.scalars(select(Notification).order_by(Notification.id))]
    assert triggers == ["opened", "escalated"]
    # another service with no relation -> separate incident
    [other] = c.process(db, _signal(db, "billing"), T0 + timedelta(minutes=8))
    assert other.id != inc.id


def test_correlator_topology_upstream_and_downstream(db, container):
    db.add_all([Service(name="checkout", criticality=1), Service(name="payments-db", criticality=2)])
    db.add(ServiceDependency(service="checkout", depends_on="payments-db"))
    db.commit()
    c = container.correlator
    # downstream symptom first, upstream cause second -> one incident, re-rooted to the upstream service
    [inc] = c.process(db, _signal(db, "checkout", title="Error rate 40% on checkout"), T0)
    [same] = c.process(
        db, _signal(db, "payments-db", detector="monitor", signal="monitor:1", severity="critical", title="Monitor 'pg' is down"), T0 + timedelta(minutes=1)
    )
    db.commit()
    assert same.id == inc.id
    assert same.root_cause_service == "payments-db"
    assert same.severity == "sev1"  # critical signal + business-critical service
    assert "Likely root cause: payments-db" in same.summary
    assert db.scalar(select(Incident).where(Incident.id != inc.id)) is None


def test_correlator_reopens_recently_resolved(db, container):
    c, svc = container.correlator, container.incidents
    [inc] = c.process(db, _signal(db, "api"), T0)
    db.commit()
    svc.resolve(db, inc.id, "alice", now=T0 + timedelta(minutes=5))
    [again] = c.process(db, _signal(db, "api", at=T0 + timedelta(minutes=20)), T0 + timedelta(minutes=20))
    db.commit()
    assert again.id == inc.id and again.status == "open" and again.reopened_count == 1 and again.resolved_at is None
    kinds = [t.kind for t in db.scalars(select(IncidentTimeline).where(IncidentTimeline.incident_id == inc.id))]
    assert kinds[:3] == ["opened", "resolved", "reopened"]


def test_lifecycle_ack_resolve_notes(db, container):
    _channel(db, min_severity="sev3")
    c, svc = container.correlator, container.incidents
    [inc] = c.process(db, _signal(db, "api"), T0)
    db.commit()
    acked = svc.acknowledge(db, inc.id, "bob", "looking", now=T0 + timedelta(minutes=1))
    assert acked.status == "acknowledged" and acked.acknowledged_at == T0 + timedelta(minutes=1)
    assert svc.acknowledge(db, inc.id, "bob").status == "acknowledged"  # idempotent
    svc.add_note(db, inc.id, "bob", "restarted pods")
    svc.resolve(db, inc.id, "bob", "fixed")
    with pytest.raises(InvalidStateError):
        svc.resolve(db, inc.id, "bob")
    with pytest.raises(InvalidStateError):
        svc.acknowledge(db, inc.id, "bob")
    with pytest.raises(NotFoundError):
        svc.get(db, 999)
    timeline = [(t.kind, t.actor) for t in db.scalars(select(IncidentTimeline).where(IncidentTimeline.incident_id == inc.id))]
    assert ("acknowledged", "bob") in timeline and ("note", "bob") in timeline and ("resolved", "bob") in timeline
    assert [n.trigger for n in db.scalars(select(Notification))] == ["opened", "resolved"]


def test_maintain_auto_resolves_and_escalates(db, container, settings):
    _channel(db)
    c, svc = container.correlator, container.incidents
    [quiet] = c.process(db, _signal(db, "quiet-svc"), T0)
    [loud] = c.process(db, _signal(db, "loud-svc", detector="monitor", signal="monitor:9", severity="critical"), T0)
    db.commit()
    # keep "loud" alive with a fresh signal; let "quiet" go silent
    later = T0 + timedelta(seconds=settings.escalate_after_s + 60)
    c.process(db, _signal(db, "loud-svc", detector="monitor", signal="monitor:9", severity="critical", at=later - timedelta(minutes=1)), later - timedelta(minutes=1))
    result = svc.maintain(db, later)
    db.commit()
    assert result == {"auto_resolved": 1, "escalated": 1}
    db.refresh(quiet)
    db.refresh(loud)
    assert quiet.status == "resolved" and loud.escalated_at == later
    triggers = sorted((n.incident_id, n.trigger) for n in db.scalars(select(Notification)))
    assert (quiet.id, "resolved") in triggers and (loud.id, "escalated") in triggers
    assert svc.maintain(db, later)["escalated"] == 0  # escalates only once


def test_incident_api(client, auth, container):
    with container.db.session_scope() as db:
        [inc] = container.correlator.process(db, _signal(db, "api"), T0)
        db.commit()
        inc_id = inc.id
    page = client.get("/api/v1/incidents", params={"status": "active"}).json()
    assert page["count"] == 1 and page["items"][0]["severity"] == "sev3"
    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert len(detail["signals"]) == 1 and detail["timeline"][0]["kind"] == "opened"
    assert detail["details"]["severity_reasons"]
    assert client.post(f"/api/v1/incidents/{inc_id}/ack", json={"actor": "oncall"}).status_code == 401
    r = client.post(f"/api/v1/incidents/{inc_id}/ack", json={"actor": "oncall", "note": "on it"}, headers=auth)
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    r = client.post(f"/api/v1/incidents/{inc_id}/notes", json={"actor": "oncall", "message": "rolled back"}, headers=auth)
    assert r.json()["timeline"][-1]["message"] == "rolled back"
    assert client.post(f"/api/v1/incidents/{inc_id}/resolve", headers=auth).json()["status"] == "resolved"
    r = client.post(f"/api/v1/incidents/{inc_id}/resolve", headers=auth)
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_state"
    assert client.get("/api/v1/incidents", params={"severity": "sev9"}).status_code == 422
