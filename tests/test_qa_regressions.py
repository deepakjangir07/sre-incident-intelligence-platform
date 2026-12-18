"""Regression tests for the defects in docs/QA_REPORT.md (QA-1..QA-3), verified behaviours, and the severity matrix."""

import itertools
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core.timeutil import utcnow
from app.incidents.severity import SEVERITIES, classify, sev_rank
from app.incidents.topology import load_graph
from app.models import Incident, IncidentTimeline, Service
from tests.test_dashboard_api import _incident, _ingest

# ---- QA-1: dependency cycles are rejected (root-cause analysis needs an acyclic graph) -------------------------


def _deps(client, auth, service, depends_on):
    return client.put(f"/api/v1/services/{service}/dependencies", json={"depends_on": depends_on}, headers=auth)


@pytest.fixture
def chain(client, auth):
    for svc in ("web", "api", "db", "cache"):
        _ingest(client, auth, 1, svc, "info", "hello")
    assert _deps(client, auth, "web", ["api"]).status_code == 200
    assert _deps(client, auth, "api", ["db"]).status_code == 200


def test_dependency_cycle_is_rejected_with_the_cycle_named(client, auth, chain):
    r = _deps(client, auth, "db", ["web"])
    assert r.status_code == 409
    assert "db -> web -> api -> db" in r.json()["error"]["message"]
    assert client.get("/api/v1/services/db/dependencies").json()["depends_on"] == []  # nothing was written


def test_acyclic_shapes_are_still_accepted(client, auth, chain):
    assert _deps(client, auth, "web", ["api", "cache"]).status_code == 200  # diamond-ish fan-out
    assert _deps(client, auth, "api", ["db", "cache"]).status_code == 200  # shared dependency, no cycle
    assert _deps(client, auth, "api", ["cache"]).status_code == 200  # replacing a service's own edges
    assert _deps(client, auth, "db", ["api"]).status_code == 200  # api no longer reaches db, so this is fine now
    r = _deps(client, auth, "api", ["db"])  # ...and closing it again is caught
    assert r.status_code == 409 and "api -> db -> api" in r.json()["error"]["message"]


def test_self_dependency_and_duplicates(client, auth, chain):
    assert _deps(client, auth, "db", ["db"]).status_code == 422
    r = _deps(client, auth, "cache", ["db", "db"])
    assert r.status_code == 200 and r.json()["depends_on"] == ["db"]


# ---- QA-3: severity is held at its peak and the stored reasons keep explaining it --------------------------------


def test_held_severity_keeps_the_reasons_that_justified_it(container, client, auth):
    inc_id = _incident(container, service="checkout", severity="critical")
    with container.db.session_scope() as db:
        inc = db.get(Incident, inc_id)
        inc.severity = "sev1"
        inc.details = {**(inc.details or {}), "severity_reasons": ["strongest signal is critical (base sev2)",
                                                                     "blast radius: 3 services affected"]}
        db.commit()
    with container.db.session_scope() as db:  # checkout becomes low criticality -> fresh evidence alone says sev3
        db.scalar(select(Service).where(Service.name == "checkout")) or db.add(Service(name="checkout"))
        db.flush()
        db.scalar(select(Service).where(Service.name == "checkout")).criticality = 3
        inc = db.get(Incident, inc_id)
        for _ in range(2):  # refreshing twice must not stack the note
            container.correlator._refresh(db, inc, load_graph(db), utcnow(), is_new=False)
        db.commit()
        reasons = inc.details["severity_reasons"]
        assert inc.severity == "sev1"
        assert "blast radius: 3 services affected" in reasons
        assert sum(r.startswith("held at sev1") for r in reasons) == 1
        assert "current evidence alone would be sev3" in reasons[-1]


# ---- verified behaviour: idempotent acknowledge, strict resolve ---------------------------------------------------------------


def test_double_ack_is_idempotent_and_recorded_once(container, client, auth):
    inc_id = _incident(container)
    first = client.post(f"/api/v1/incidents/{inc_id}/ack", json={"actor": "a"}, headers=auth).json()
    second = client.post(f"/api/v1/incidents/{inc_id}/ack", json={"actor": "b"}, headers=auth)
    assert second.status_code == 200 and second.json()["acknowledged_at"] == first["acknowledged_at"]
    with container.db.session_scope() as db:
        kinds = db.scalars(select(IncidentTimeline.kind).where(IncidentTimeline.incident_id == inc_id)).all()
    assert kinds.count("acknowledged") == 1
    assert client.post(f"/api/v1/incidents/{inc_id}/resolve", json={"actor": "a"}, headers=auth).status_code == 200
    assert client.post(f"/api/v1/incidents/{inc_id}/resolve", json={"actor": "a"}, headers=auth).status_code == 409
    assert client.post(f"/api/v1/incidents/{inc_id}/ack", json={"actor": "a"}, headers=auth).status_code == 409


# ---- verified behaviour: free-text search treats SQL wildcards literally ------------------------------------------------------


def test_search_wildcards_are_literal(client, auth):
    _ingest(client, auth, 1, "svc", "info", "100% done")
    _ingest(client, auth, 1, "svc", "info", "order_42 ok")
    _ingest(client, auth, 1, "svc", "info", "plain message")
    found = lambda q: [e["message"] for e in client.get("/api/v1/events", params={"service": "svc", "q": q}).json()["items"]]  # noqa: E731
    assert found("%") == ["100% done"]
    assert found("_") == ["order_42 ok"]
    assert found("' OR 1=1 --") == []


# ---- severity classification matrix ---------------------------------------------------------------------------

CASES = [
    # signal, criticality, services, duration_s -> expected
    ("critical", 2, 1, 0, "sev2"),
    ("warning", 2, 1, 0, "sev3"),
    ("info", 2, 1, 0, "sev4"),
    ("critical", 1, 1, 0, "sev1"),  # business-critical service
    ("critical", 2, 3, 0, "sev1"),  # blast radius
    ("critical", 1, 3, 3600, "sev1"),  # clamped at sev1
    ("warning", 3, 1, 0, "sev4"),  # low criticality
    ("info", 3, 1, 0, "sev4"),  # clamped at sev4
    ("warning", 2, 3, 1800, "sev1"),  # blast radius + 30 min
    ("warning", 2, 1, 1799, "sev3"),  # just under 30 min
    ("warning", 2, 2, 0, "sev3"),  # two services is not a blast radius
    ("unknown", 2, 1, 0, "sev3"),  # unknown signal severity is treated as warning
]


@pytest.mark.parametrize("signal,criticality,services,duration,expected", CASES)
def test_severity_table(signal, criticality, services, duration, expected):
    result = classify(signal, criticality, services, duration)
    assert result.severity == expected
    assert result.reasons[0].startswith(f"strongest signal is {signal}")


def test_severity_is_monotonic_in_every_input():
    """A worse input never yields a milder incident: the property responders rely on."""
    signals, crits, spans, durations = ["info", "warning", "critical"], [3, 2, 1], [1, 2, 3, 8], [0, 1799, 1800, 7200]
    for s, c, n, d in itertools.product(range(3), range(3), range(4), range(4)):
        base = sev_rank(classify(signals[s], crits[c], spans[n], durations[d]).severity)
        assert 1 <= base <= 4
        for ds, dc, dn, dd in ((1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 1)):
            if s + ds < 3 and c + dc < 3 and n + dn < 4 and d + dd < 4:
                worse = sev_rank(classify(signals[s + ds], crits[c + dc], spans[n + dn], durations[d + dd]).severity)
                assert worse <= base, (signals[s], crits[c], spans[n], durations[d], ds, dc, dn, dd)


def test_every_modifier_is_explained():
    r = classify("critical", 1, 4, 7200)
    text = " | ".join(r.reasons)
    assert "criticality 1" in text and "blast radius: 4" in text and "30+ minutes" in text
    assert r.severity in SEVERITIES


def test_long_running_incident_escalates_unacknowledged(container, client, auth):
    inc_id = _incident(container)
    later = utcnow() + timedelta(seconds=container.settings.escalate_after_s + 5)
    with container.db.session_scope() as db:
        db.get(Incident, inc_id).last_seen_at = later  # still active
        db.commit()
        result = container.incidents.maintain(db, later)
        db.commit()
    assert result["escalated"] == 1
    detail = client.get(f"/api/v1/incidents/{inc_id}").json()
    assert detail["escalated_at"] and "escalated" in [e["kind"] for e in detail["timeline"]]


# ---- QA-2: multipart CSV uploads release their temp files and enforce the size limit early -----------------------


def test_multipart_upload_limits_and_cleanup(client, auth, container, monkeypatch):
    import starlette.datastructures as ds

    closed = []
    original = ds.UploadFile.close

    async def tracking_close(self):
        closed.append(self.filename)
        await original(self)

    monkeypatch.setattr(ds.UploadFile, "close", tracking_close)
    ok = client.post("/api/v1/ingest/csv", headers=auth, files={"file": ("a.csv", b"service,message\nsvc,hello\n", "text/csv")})
    assert ok.status_code == 201 and ok.json()["accepted"] == 1
    assert closed == ["a.csv"]  # temp file released when the request ends

    two = client.post("/api/v1/ingest/csv", headers=auth, files=[("file", ("a.csv", b"service,message\n", "text/csv")),
                                                                  ("file", ("b.csv", b"service,message\n", "text/csv"))])
    assert two.status_code == 400  # one file per request

    monkeypatch.setattr(container.settings, "max_upload_bytes", 1000)
    big = client.post("/api/v1/ingest/csv", headers=auth,
                      files={"file": ("big.csv", b"service,message\n" + b"svc,x\n" * 20000, "text/csv")})
    assert big.status_code == 413 and big.json()["error"]["code"] == "payload_too_large"
    small_but_over = client.post("/api/v1/ingest/csv", headers=auth,
                                 files={"file": ("over.csv", b"service,message\n" + b"svc,x\n" * 200, "text/csv")})
    assert small_but_over.status_code == 413  # under the Content-Length slack, caught by the bounded read
