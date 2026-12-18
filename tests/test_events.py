def _post(client, auth, **event):
    r = client.post("/api/v1/events", json=event, headers=auth)
    assert r.status_code == 201, r.text
    return r.json()["ids"][0]


def test_ingest_single_event_roundtrip(client, auth):
    eid = _post(
        client,
        auth,
        service="checkout-api",
        level="ERROR",
        message="Payment timeout after 5000ms",
        ts="2026-12-18T10:00:00+05:30",
        trace_id="t-1",
        region="ap-south-1",  # unknown field -> attributes (ADR-008)
    )
    items = client.get("/api/v1/events", params={"service": "checkout-api"}).json()["items"]
    assert len(items) == 1
    e = items[0]
    assert e["id"] == eid
    assert e["level"] == "error"  # normalised
    assert e["ts"] == "2026-12-18T04:30:00.000Z"  # converted to UTC
    assert e["template"] == "Payment timeout after <NUM>"
    assert e["attributes"] == {"region": "ap-south-1"}
    assert len(e["fingerprint"]) == 16


def test_level_aliases_and_validation(client, auth):
    _post(client, auth, service="svc", level="warn", message="disk 91% full")
    assert client.get("/api/v1/events", params={"level": "warning"}).json()["count"] == 1
    bad = client.post("/api/v1/events", json={"service": "svc", "level": "loud", "message": "x"}, headers=auth)
    assert bad.status_code == 422
    bad = client.post("/api/v1/events", json={"service": "bad service!", "message": "x"}, headers=auth)
    assert bad.status_code == 422
    bad = client.post("/api/v1/events", json={"service": "svc", "message": ""}, headers=auth)
    assert bad.status_code == 422


def test_batch_ingest_and_limits(client, auth):
    events = [{"service": "api", "level": "info", "message": f"request {i} ok"} for i in range(20)]
    r = client.post("/api/v1/events/batch", json={"events": events}, headers=auth)
    assert r.status_code == 201 and r.json()["accepted"] == 20
    too_many = [{"service": "api", "message": "x"}] * 51  # max_batch_size=50 in tests
    r = client.post("/api/v1/events/batch", json={"events": too_many}, headers=auth)
    assert r.status_code == 413
    r = client.post("/api/v1/events/batch", json={"events": []}, headers=auth)
    assert r.status_code == 422


def test_event_filters(client, auth):
    _post(client, auth, service="a", level="info", message="user login ok", ts="2026-01-01T00:00:00Z")
    _post(client, auth, service="a", level="error", message="DB connection refused 100%_sure")
    _post(client, auth, service="b", level="critical", message="Out of memory")
    _post(client, auth, service="b", level="debug", message="cache miss", trace_id="tr-9")

    get = lambda **p: client.get("/api/v1/events", params=p).json()  # noqa: E731
    assert get(service="a")["count"] == 2
    assert {e["level"] for e in get(min_level="error")["items"]} == {"error", "critical"}
    assert get(q="CONNECTION")["count"] == 1  # case-insensitive
    assert get(q="100%_")["count"] == 1  # LIKE wildcards escaped
    assert get(q="%")["count"] == 1
    assert get(trace_id="tr-9")["items"][0]["message"] == "cache miss"
    assert get(since="1h")["count"] == 3  # the 2026-01-01 event is older
    assert get(until="2026-01-02T00:00:00Z")["count"] == 1
    assert client.get("/api/v1/events", params={"since": "yesterday"}).status_code == 422
    page = get(limit=2, offset=0)
    assert page["count"] == 2 and page["limit"] == 2
    assert get(limit=2, offset=2)["count"] == 2


def test_services_auto_registered(client, auth):
    _post(client, auth, service="payments", message="x")
    _post(client, auth, service="payments", message="y")
    client.post("/api/v1/metrics", json={"service": "search", "name": "qps", "value": 3}, headers=auth)
    names = [s["name"] for s in client.get("/api/v1/services").json()]
    assert names == ["payments", "search"]


def test_patterns_cluster_similar_logs(client, auth):
    for uid, ip in [(42, "10.0.0.1"), (77, "10.0.0.9"), (5, "192.168.1.20")]:
        _post(client, auth, service="auth", level="error", message=f"User {uid} failed login from {ip}")
    _post(client, auth, service="auth", level="info", message="Token refreshed for user 42")
    patterns = client.get("/api/v1/events/patterns", params={"service": "auth"}).json()
    assert len(patterns) == 2
    top = patterns[0]
    assert top["count"] == 3 and top["error_count"] == 3
    assert top["template"] == "User <NUM> failed login from <IP>"
    fp = top["fingerprint"]
    assert client.get("/api/v1/events", params={"fingerprint": fp}).json()["count"] == 3
