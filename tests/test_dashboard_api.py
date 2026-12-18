"""APIs that feed the dashboard: stats, incident logs, AI summaries, alert history."""

import json
from datetime import timedelta

import httpx
from fastapi.testclient import TestClient

from app.container import Container
from app.core.timeutil import iso_z, utcnow
from app.detection.signals import Signal, emit_signals
from app.main import create_app


def _ingest(client, auth, minutes_ago, service, level, message, n=1, trace=None):
    ts = utcnow() - timedelta(minutes=minutes_ago)
    events = [{"service": service, "level": level, "message": message, "ts": iso_z(ts), **({"trace_id": trace} if trace else {})}] * n
    assert client.post("/api/v1/events/batch", json={"events": events}, headers=auth).status_code == 201


def _incident(container, service="checkout", severity="critical"):
    with container.db.session_scope() as db:
        now = utcnow()
        sig = Signal(service, "error_rate", "error_rate", f"Error rate 60% on {service}", severity, category="error_rate",
                     anomaly_score=92, reason=f"Error rate on {service} is 60.0% over the last 3 min. Two-proportion z = 20.")
        anomalies = emit_signals(db, [sig], now, 0, enrich=lambda s: container.detection.explainer.enrich(db, s, now))
        [inc] = container.correlator.process(db, anomalies, now)
        db.commit()
        return inc.id


def test_stats_summary_and_series(client, auth):
    _ingest(client, auth, 30, "api", "info", "GET / 200", n=8)
    _ingest(client, auth, 5, "api", "error", "DB timeout", n=3)
    _ingest(client, auth, 5, "api", "warning", "slow query", n=2)
    _ingest(client, auth, 90, "api", "info", "old event", n=4)  # previous window

    s = client.get("/api/v1/stats/summary", params={"since": "1h"}).json()
    assert s["events"]["total"] == 13 and s["events"]["errors"] == 3 and s["events"]["warnings"] == 2
    assert s["events"]["error_rate"] == round(3 / 13, 4) and s["previous"]["total"] == 4
    assert s["health"]["status"] in ("healthy", "degraded") and s["health"]["reasons"]

    series = client.get("/api/v1/stats/events", params={"since": "1h"}).json()
    assert series["bucket_s"] == 60 and len(series["points"]) >= 60  # zero-filled
    assert sum(p["error"] for p in series["points"]) == 3 and sum(p["total"] for p in series["points"]) == 13
    per_service = client.get("/api/v1/stats/services", params={"since": "1h", "service": "api"}).json()
    assert {p["service"] for p in per_service["points"]} == {"api"}
    assert max(p["error_rate"] or 0 for p in per_service["points"]) > 0.5
    assert client.get("/api/v1/stats/events", params={"since": "60d"}).status_code == 422


def test_anomaly_series(client, container):
    _incident(container)
    pts = client.get("/api/v1/stats/anomalies", params={"since": "1h"}).json()["points"]
    assert pts and pts[0]["category"] == "error_rate" and pts[0]["max_score"] == 92


def test_incident_logs_and_ai_summary(client, auth, container):
    _ingest(client, auth, 2, "checkout", "error", "Connection refused to 10.0.0.5:5432", n=4)
    _ingest(client, auth, 2, "checkout", "info", "GET /cart 200", n=6)
    inc_id = _incident(container)
    logs = client.get(f"/api/v1/incidents/{inc_id}/logs").json()
    assert logs["count"] == 4 and all(e["level"] == "error" for e in logs["items"])
    assert logs["patterns"][0]["template"] == "Connection refused to <IP>" and logs["window"]["services"] == ["checkout"]
    assert client.get(f"/api/v1/incidents/{inc_id}/logs", params={"min_level": "info"}).json()["count"] == 10

    brief = client.get(f"/api/v1/incidents/{inc_id}/summary").json()
    assert brief["generator"] == "narrative-engine" and brief["headline"].startswith("SEV2 error surge on checkout")
    assert "checkout (40% errors)" in brief["summary"] and "Connection refused" in brief["likely_cause"]
    assert brief["confidence"] == "medium" and brief["next_steps"] and brief["timeline"][0]["kind"] == "opened"
    again = client.get(f"/api/v1/incidents/{inc_id}/summary").json()
    assert again["generated_at"] == brief["generated_at"]  # cached
    client.post(f"/api/v1/incidents/{inc_id}/ack", json={"actor": "dana"}, headers=auth)
    after_ack = client.get(f"/api/v1/incidents/{inc_id}/summary").json()
    assert "acknowledged" in after_ack["summary"]  # state change invalidates the cache
    assert client.get("/api/v1/incidents/999/summary").status_code == 404


def _llm_container(settings, handler):
    settings.llm_provider, settings.llm_api_key = "anthropic", "sk-test"
    return Container(settings, llm_transport=httpx.MockTransport(handler))


def test_ai_summary_with_claude(settings):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["headers"], seen["body"] = str(request.url), request.headers, json.loads(request.content)
        return httpx.Response(200, json={"content": [{"type": "text", "text": "Checkout is failing because the database refuses connections."}]})

    container = _llm_container(settings, handler)
    with TestClient(create_app(container=container)) as c:
        inc_id = _incident(container)
        brief = c.get(f"/api/v1/incidents/{inc_id}/summary").json()
    assert brief["generator"] == "llm" and brief["model"] == "claude-haiku-5-5"
    assert brief["summary"].startswith("Checkout is failing") and brief["llm_error"] is None
    assert seen["url"] == "https://api.anthropic.com/v1/messages" and seen["headers"]["x-api-key"] == "sk-test"
    assert seen["body"]["model"] == "claude-haiku-5-5" and "never invent" in seen["body"]["system"]
    facts = json.loads(seen["body"]["messages"][0]["content"])
    assert facts["incident"]["root_cause_candidate"] == "checkout" and facts["recommended_next_steps"]


def test_ai_summary_falls_back_when_llm_fails(settings):
    container = _llm_container(settings, lambda request: httpx.Response(529, json={"error": "overloaded"}))
    with TestClient(create_app(container=container)) as c:
        inc_id = _incident(container)
        brief = c.get(f"/api/v1/incidents/{inc_id}/summary").json()
    assert brief["generator"] == "narrative-engine" and "529" in brief["llm_error"]
    assert brief["summary"].startswith("Since ")  # deterministic text kept


def test_alert_history_is_enriched(client, auth, container):
    client.post("/api/v1/channels", json={"name": "sim", "kind": "simulated", "min_severity": "sev4"}, headers=auth)
    inc_id = _incident(container)
    client.post("/api/v1/jobs/notify/run", headers=auth)
    [n] = client.get("/api/v1/notifications", params={"since": "1h"}).json()
    assert (n["incident_id"], n["status"], n["channel_name"], n["channel_kind"]) == (inc_id, "sent", "sim", "simulated")
    assert n["incident_severity"] == "sev2" and n["incident_service"] == "checkout" and n["incident_title"]
