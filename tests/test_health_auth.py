import json
import logging

from fastapi.testclient import TestClient

from app.config import Settings
from app.core.logging import JsonFormatter, request_id_ctx
from app.main import create_app


def test_health_and_ready(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["time"].endswith("Z") and body["version"] == "0.4.1"
    assert "X-Response-Time-ms" in r.headers and "X-Request-ID" in r.headers
    r = client.get("/ready")
    assert r.status_code == 200 and r.json()["status"] == "ready"


def test_openapi_published(client):
    spec = client.get("/openapi.json").json()
    for path in ("/api/v1/events", "/api/v1/ingest/csv", "/api/v1/incidents/{incident_id}/ack", "/api/v1/simulator/webhook"):
        assert path in spec["paths"]


def test_write_requires_api_key(client):
    event = {"service": "svc", "message": "hello"}
    r = client.post("/api/v1/events", json=event)
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"
    assert r.headers["WWW-Authenticate"] == "APIKey"
    assert client.post("/api/v1/events", json=event, headers={"X-API-Key": "nope"}).status_code == 401
    assert client.post("/api/v1/events", json=event, headers={"X-API-Key": "test-key"}).status_code == 201
    assert client.post("/api/v1/events", json=event, headers={"X-API-Key": "second-key"}).status_code == 201


def test_scopes_ingest_key_cannot_configure(client, ingest_auth):
    assert client.post("/api/v1/events", json={"service": "s", "message": "m"}, headers=ingest_auth).status_code == 201
    r = client.post("/api/v1/rules", json={"name": "r", "kind": "heartbeat"}, headers=ingest_auth)
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    assert client.get("/api/v1/channels", headers=ingest_auth).status_code == 403


def test_reads_open_by_default(client):
    assert client.get("/api/v1/events").status_code == 200


def test_reads_can_be_locked(tmp_path):
    s = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'l.db'}",
        api_keys="k",
        require_auth_for_reads=True,
        auto_migrate=False,
        embedded_worker=False,
        seed_defaults=False,
        log_level="WARNING",
    )
    with TestClient(create_app(s)) as c:
        assert c.get("/api/v1/events").status_code == 401
        assert c.get("/api/v1/events", headers={"X-API-Key": "k"}).status_code == 200
        assert c.get("/health").status_code == 200


def test_error_envelope_and_request_id_propagation(client):
    r = client.get("/api/v1/incidents/999", headers={"X-Request-ID": "trace-abc-123"})
    assert r.status_code == 404
    body = r.json()
    assert body["error"]["code"] == "not_found" and "999" in body["error"]["message"]
    assert body["request_id"] == "trace-abc-123" == r.headers["X-Request-ID"]
    r = client.get("/api/v1/events", params={"limit": 0})
    assert r.status_code == 422 and r.json()["error"]["code"] == "request_validation"
    assert r.json()["error"]["details"][0]["loc"] == ["query", "limit"]
    assert client.get("/nope").json()["error"]["code"] == "not_found"


def test_unhandled_exception_becomes_500_envelope(container):
    app = create_app(container=container)

    @app.get("/boom")
    def boom():
        raise RuntimeError("kaboom")

    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.get("/boom")
    assert r.status_code == 500
    body = r.json()
    assert body["error"]["code"] == "internal_error"
    assert body["request_id"] in body["error"]["message"]
    assert "kaboom" not in r.text  # internals never leak


def test_json_log_format_includes_request_id_and_extras():
    token = request_id_ctx.set("rid-1")
    try:
        record = logging.LogRecord("sentinelwatch.test", logging.INFO, __file__, 1, "incident.opened", None, None)
        record.incident_id = 7
        line = json.loads(JsonFormatter().format(record))
    finally:
        request_id_ctx.reset(token)
    assert line["msg"] == "incident.opened" and line["level"] == "info"
    assert line["request_id"] == "rid-1" and line["incident_id"] == 7 and line["ts"].endswith("Z")


def test_internal_stats(client, auth):
    client.post("/api/v1/events", json={"service": "s", "message": "m"}, headers=auth)
    stats = client.get("/internal/stats").json()
    assert stats["counters"]["ingest.events_accepted"] >= 1
    assert stats["scheduler"] is None  # embedded worker disabled in tests


def test_ready_reports_ml_ok(client):
    assert client.get("/ready").json()["ml"] == "ok"


def test_app_degrades_gracefully_when_scikit_learn_is_broken(monkeypatch, settings):
    """An old scikit-learn next to NumPy 2 must not take down ingestion and alerting."""
    import app.detection.ml as ml
    from app.container import Container

    monkeypatch.setattr(ml, "_IMPORT_ERROR", "ImportError: cannot import name 'ComplexWarning' from 'numpy.core.numeric'")
    container = Container(settings)
    assert all(d.name != "iforest" for d in container.detection.detectors)
    admin = {"X-API-Key": "test-key"}
    with TestClient(create_app(container=container)) as c:
        ready = c.get("/ready").json()
        assert ready["status"] == "ready" and ready["ml"].startswith("unavailable: ImportError")
        r = c.post("/api/v1/ml/train", params={"service": "x"}, headers=admin)
        assert r.status_code == 503 and r.json()["error"]["code"] == "dependency_unavailable"
        assert "pip install -U -r requirements.txt" in r.json()["error"]["details"]["fix"]
        assert c.post("/api/v1/jobs/train/run", headers=admin).json()["result"]["skipped"].startswith("ML layer unavailable")
        assert c.post("/api/v1/events", json={"service": "s", "message": "still ingesting"}, headers=admin).status_code == 201
        assert c.post("/api/v1/jobs/analyze/run", headers=admin).status_code == 200
