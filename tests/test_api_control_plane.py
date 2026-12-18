from datetime import timedelta

from app.core.timeutil import iso_z, utcnow
from tests.helpers import add_stats, stat_rows


def _event(client, auth, service, level="info", message="hello"):
    assert client.post("/api/v1/events", json={"service": service, "level": level, "message": message}, headers=auth).status_code == 201


def test_services_health_patch_and_dependencies(client, auth):
    _event(client, auth, "checkout")
    _event(client, auth, "payments-db")
    detail = client.get("/api/v1/services/checkout").json()
    assert detail["status"] == "healthy" and detail["events_15m"] == 1 and detail["service"]["criticality"] == 2
    r = client.patch("/api/v1/services/checkout", json={"criticality": 1, "owner": "team-pay"}, headers=auth)
    assert r.json()["criticality"] == 1 and r.json()["owner"] == "team-pay"
    assert client.patch("/api/v1/services/checkout", json={"criticality": 5}, headers=auth).status_code == 422
    r = client.put("/api/v1/services/checkout/dependencies", json={"depends_on": ["payments-db", "payments-db"]}, headers=auth)
    assert r.json() == {"service": "checkout", "depends_on": ["payments-db"], "dependents": []}
    assert client.get("/api/v1/services/payments-db/dependencies").json()["dependents"] == ["checkout"]
    assert client.put("/api/v1/services/checkout/dependencies", json={"depends_on": ["checkout"]}, headers=auth).status_code == 422
    assert client.get("/api/v1/services/ghost").status_code == 404


def test_service_degraded_by_error_rate(client, auth):
    for i in range(20):
        _event(client, auth, "flaky", level="error" if i % 2 else "info", message=f"req {i}")
    detail = client.get("/api/v1/services/flaky").json()
    assert detail["status"] == "degraded" and "error rate" in detail["reasons"][0]


def test_rules_api_validation_and_crud(client, auth):
    assert client.post("/api/v1/rules", json={"name": "r", "kind": "metric_threshold"}, headers=auth).status_code == 422
    assert client.post("/api/v1/rules", json={"name": "r", "kind": "error_rate", "threshold": 5}, headers=auth).status_code == 422
    r = client.post("/api/v1/rules", json={"name": "burst", "kind": "event_rate", "threshold": 10}, headers=auth)
    assert r.status_code == 201 and r.json()["min_level"] == "error"
    rid = r.json()["id"]
    assert client.post("/api/v1/rules", json={"name": "burst", "kind": "heartbeat"}, headers=auth).status_code == 409
    assert client.patch(f"/api/v1/rules/{rid}", json={"threshold": None}, headers=auth).status_code == 422
    assert client.patch(f"/api/v1/rules/{rid}", json={"enabled": False}, headers=auth).json()["enabled"] is False
    assert [x["name"] for x in client.get("/api/v1/rules").json()] == ["burst"]
    assert client.delete(f"/api/v1/rules/{rid}", headers=auth).status_code == 204
    assert client.get(f"/api/v1/rules/{rid}").status_code == 404


def test_jobs_analyze_creates_incident_and_overview(client, auth):
    client.post("/api/v1/channels", json={"name": "sim", "kind": "simulated", "min_severity": "sev4"}, headers=auth)
    client.post("/api/v1/rules", json={"name": "errors", "kind": "event_rate", "threshold": 3, "severity": "critical"}, headers=auth)
    for i in range(5):
        _event(client, auth, "orders", level="error", message=f"order {i} failed")
    run = client.post("/api/v1/jobs/analyze/run", headers=auth).json()
    assert run["job"] == "analyze" and run["result"]["signals"] >= 1 and run["result"]["incidents_touched"]
    assert client.post("/api/v1/jobs/notify/run", headers=auth).json()["result"]["sent"] == 1
    assert client.post("/api/v1/jobs/unknown/run", headers=auth).status_code == 422
    anomalies = client.get("/api/v1/anomalies", params={"service": "orders", "min_severity": "critical"}).json()
    assert anomalies[0]["detector"] == "rule" and anomalies[0]["incident_id"] is not None

    ov = client.get("/api/v1/overview").json()
    assert ov["open_incidents"] == 1 and ov["open_incidents_by_severity"] == {"sev2": 1}
    assert ov["services_by_status"]["degraded"] == 1
    assert ov["recent_incidents"][0]["service"] == "orders"
    inc_id = ov["recent_incidents"][0]["id"]
    client.post(f"/api/v1/incidents/{inc_id}/ack", headers=auth)
    client.post(f"/api/v1/incidents/{inc_id}/resolve", headers=auth)
    ov = client.get("/api/v1/overview").json()
    assert ov["open_incidents"] == 0 and ov["mtta_s_7d"] is not None and ov["mttr_s_7d"] is not None
    notifications = client.get("/api/v1/notifications", params={"incident_id": inc_id}).json()
    assert {n["trigger"] for n in notifications} == {"opened", "resolved"}


def test_ml_api_train_and_list(client, auth, container):
    with container.db.session_scope() as db:
        add_stats(db, stat_rows("search", utcnow().replace(second=0, microsecond=0), 90))
    assert client.post("/api/v1/ml/train", params={"service": "nope"}, headers=auth).json()["status"] == "skipped"
    r = client.post("/api/v1/ml/train", params={"service": "search"}, headers=auth).json()
    assert r["status"] == "trained" and r["model"]["features"][1] == "error_rate"
    models = client.get("/api/v1/ml/models").json()
    assert [(m["service"], m["version"], m["active"]) for m in models] == [("search", 1, True)]
    assert client.post("/api/v1/jobs/train/run", headers=auth).json()["result"] == {}  # model is fresh


def test_metric_series_with_explicit_window(client, auth):
    base = utcnow().replace(second=0, microsecond=0) - timedelta(minutes=5)
    points = [{"service": "api", "name": "rps", "value": v, "ts": iso_z(base + timedelta(seconds=10 * i))} for i, v in enumerate([1, 3])]
    client.post("/api/v1/metrics/batch", json={"metrics": points}, headers=auth)
    s = client.get("/api/v1/metrics/series", params={"service": "api", "name": "rps", "since": "10m", "bucket_s": 300}).json()
    assert s["points"][0]["avg"] == 2.0
