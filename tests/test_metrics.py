from datetime import timedelta

from app.core.series import auto_bucket, bucketize
from app.core.timeutil import iso_z, utcnow


def test_metric_ingest_and_series(client, auth):
    base = utcnow().replace(second=0, microsecond=0) - timedelta(minutes=10)
    points = [
        {"service": "api", "name": "latency_ms", "value": v, "ts": iso_z(base + timedelta(seconds=s))}
        for s, v in [(0, 100), (10, 200), (20, 300), (60, 50), (70, 150)]
    ]
    r = client.post("/api/v1/metrics/batch", json={"metrics": points}, headers=auth)
    assert r.status_code == 201 and r.json()["accepted"] == 5

    series = client.get(
        "/api/v1/metrics/series", params={"service": "api", "name": "latency_ms", "since": "1h", "bucket_s": 60}
    ).json()
    assert series["bucket_s"] == 60
    assert [(p["avg"], p["min"], p["max"], p["count"]) for p in series["points"]] == [
        (200.0, 100.0, 300.0, 3),
        (100.0, 50.0, 150.0, 2),
    ]
    assert series["points"][0]["ts"] == iso_z(base)

    catalog = client.get("/api/v1/metrics").json()
    assert catalog == [{"service": "api", "name": "latency_ms", "points": 5, "last_ts": catalog[0]["last_ts"]}]


def test_metric_validation(client, auth):
    bad_name = {"service": "api", "name": "1bad name", "value": 1}
    assert client.post("/api/v1/metrics", json=bad_name, headers=auth).status_code == 422
    not_number = {"service": "api", "name": "cpu", "value": "high"}
    assert client.post("/api/v1/metrics", json=not_number, headers=auth).status_code == 422
    nan = '{"service": "api", "name": "cpu", "value": NaN}'
    r = client.post("/api/v1/metrics", content=nan, headers={**auth, "Content-Type": "application/json"})
    assert r.status_code == 422


def test_series_window_validation(client):
    r = client.get("/api/v1/metrics/series", params={"service": "a", "name": "b", "since": "1h", "until": "2h"})
    assert r.status_code == 422


def test_auto_bucket_and_bucketize():
    assert auto_bucket(3600) == 15  # 1h -> 240 points
    assert auto_bucket(86400) == 600  # 24h -> 144 points
    assert auto_bucket(10**9) == 86400
    base = utcnow().replace(second=0, microsecond=0)
    out = bucketize([(base, 1.0), (base + timedelta(seconds=5), 3.0)], 10)
    assert out == [{"ts": base, "avg": 2.0, "min": 1.0, "max": 3.0, "count": 2}]
