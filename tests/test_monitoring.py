import asyncio
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from app.models import CheckResult, MetricPoint, Monitor
from app.monitoring.prober import CheckOutcome, MonitorSpec, Prober, check_tcp, record_outcome
from tests.helpers import T0


def _spec(**kw):
    values = dict(id=1, name="m", service="svc", kind="http", target="https://svc.local/health", method="GET",
                  timeout_s=1.0, expected_status=200, keyword=None)
    values.update(kw)
    return MonitorSpec(**values)


def test_http_checks(container, probe_routes):
    probe_routes["https://svc.local/health"] = httpx.Response(200, text="status: ok")
    probe_routes["https://svc.local/broken"] = httpx.Response(503, text="down")
    prober: Prober = container.prober
    ok = asyncio.run(prober.check(_spec()))
    assert ok.ok and ok.status_code == 200 and ok.latency_ms is not None
    assert asyncio.run(prober.check(_spec(keyword="status: ok"))).ok
    kw = asyncio.run(prober.check(_spec(keyword="healthy")))
    assert not kw.ok and "keyword" in kw.error
    bad = asyncio.run(prober.check(_spec(target="https://svc.local/broken")))
    assert not bad.ok and bad.status_code == 503 and "expected HTTP 200" in bad.error
    refused = asyncio.run(prober.check(_spec(target="https://unknown.local/")))
    assert not refused.ok and "ConnectError" in refused.error


def test_tcp_check_open_and_closed_port():
    async def scenario():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        open_result = await check_tcp(_spec(kind="tcp", target=f"127.0.0.1:{port}"))
        server.close()
        await server.wait_closed()
        closed_result = await check_tcp(_spec(kind="tcp", target=f"127.0.0.1:{port}"))
        return open_result, closed_result

    opened, closed = asyncio.run(scenario())
    assert opened.ok and opened.latency_ms is not None
    assert not closed.ok and closed.error


def test_record_outcome_tracks_state_and_metrics(db):
    db.add(Monitor(name="api", service="api", kind="http", target="https://a/x", interval_s=30, timeout_s=1,
                   expected_status=200, failure_threshold=2, enabled=True, consecutive_failures=0))
    db.commit()
    record_outcome(db, 1, CheckOutcome(False, 500, 12.0, "boom"), T0)
    record_outcome(db, 1, CheckOutcome(False, None, None, "timeout"), T0 + timedelta(seconds=30))
    db.commit()
    m = db.get(Monitor, 1)
    assert m.consecutive_failures == 2 and m.last_ok is False
    record_outcome(db, 1, CheckOutcome(True, 200, 10.0, None), T0 + timedelta(seconds=60))
    db.commit()
    assert db.get(Monitor, 1).consecutive_failures == 0
    names = sorted({p.name for p in db.scalars(select(MetricPoint))})
    assert names == ["probe.latency_ms", "probe.up"]
    assert db.query(CheckResult).count() == 3


def test_due_monitors_and_run_due(db, container, probe_routes):
    probe_routes["https://a.local/"] = httpx.Response(200)
    db.add_all([
        Monitor(name="due", service="a", kind="http", target="https://a.local/", interval_s=30, timeout_s=1, expected_status=200,
                failure_threshold=3, enabled=True, consecutive_failures=0),
        Monitor(name="fresh", service="a", kind="http", target="https://a.local/", interval_s=300, timeout_s=1, expected_status=200,
                failure_threshold=3, enabled=True, consecutive_failures=0, last_checked_at=T0 - timedelta(seconds=10)),
        Monitor(name="paused", service="a", kind="http", target="https://a.local/", interval_s=30, timeout_s=1, expected_status=200,
                failure_threshold=3, enabled=False, consecutive_failures=0),
    ])
    db.commit()
    assert [s.name for s in Prober.due(db, T0)] == ["due"]
    assert asyncio.run(container.prober.run_due(container.db, T0)) == 1


def test_monitor_api_crud_and_run(client, auth, probe_routes):
    probe_routes["https://shop.local/health"] = httpx.Response(200, text="ok")
    bad = client.post("/api/v1/monitors", json={"name": "x", "service": "shop", "kind": "tcp", "target": "no-port"}, headers=auth)
    assert bad.status_code == 422
    r = client.post("/api/v1/monitors", json={"name": "shop", "service": "shop", "target": "https://shop.local/health"}, headers=auth)
    assert r.status_code == 201 and r.json()["status"] == "unknown"
    mid = r.json()["id"]
    assert client.post("/api/v1/monitors", json={"name": "shop", "service": "s", "target": "https://x.io"}, headers=auth).status_code == 409
    run = client.post(f"/api/v1/monitors/{mid}/run", headers=auth).json()
    assert run["ok"] is True and run["status_code"] == 200
    assert client.get(f"/api/v1/monitors/{mid}").json()["status"] == "up"
    assert len(client.get(f"/api/v1/monitors/{mid}/results").json()) == 1
    assert client.patch(f"/api/v1/monitors/{mid}", json={"kind": "tcp"}, headers=auth).status_code == 422  # URL is not host:port
    assert client.patch(f"/api/v1/monitors/{mid}", json={"interval_s": 60}, headers=auth).json()["interval_s"] == 60
    assert client.delete(f"/api/v1/monitors/{mid}", headers=auth).status_code == 204
    assert client.get(f"/api/v1/monitors/{mid}").status_code == 404


@pytest.mark.parametrize("payload", [{"interval_s": 1}, {"timeout_s": 0}, {"expected_status": 99}])
def test_monitor_validation(client, auth, payload):
    body = {"name": "m", "service": "s", "target": "https://x.io", **payload}
    assert client.post("/api/v1/monitors", json=body, headers=auth).status_code == 422
