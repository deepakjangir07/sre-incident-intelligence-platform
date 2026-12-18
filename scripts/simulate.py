"""Traffic simulator with fault injection, driving a running SentinelWatch through its public API.

    python scripts/simulate.py --fault outage            # backfill 4h, inject, analyse, show incident
    python scripts/simulate.py --fault none              # just backfill baseline traffic
    python scripts/simulate.py --fault latency --backfill-minutes 0   # inject into existing history

Faults (injected into the last 3 minutes so results appear in seconds):
  error-burst    checkout returns 60% errors (new "Connection refused" pattern)
  outage         error-burst + payments-db errors + its TCP monitor fails (root cause = payments-db)
  latency        checkout latency_ms metric jumps 6x
  new-exception  checkout starts logging a never-seen exception type
  traffic-drop   checkout stops sending events
  recurring      search hits the same poison-message error a few times a minute for 12 minutes

Each detected anomaly is printed with its score, severity, reason, first evidence item and first remediation.
"""

import argparse
import random
import sys
from datetime import datetime, timedelta, timezone

import httpx

SERVICES = {"checkout": 30, "payments-db": 10, "search": 20}  # events per minute
FAULT_WINDOW = 3
FAULT_MINUTES = {"recurring": 12}


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def minute_events(service: str, minute: datetime, count: int, rng: random.Random, fault: str) -> list:
    events = []
    for i in range(count):
        ts = minute + timedelta(seconds=(i * 59) // max(count, 1))
        level, msg = "info", f"GET /api/{service}/{rng.randint(1, 9999)} 200 in {rng.randint(5, 90)}ms"
        if rng.random() < 0.02:
            level, msg = "warning", f"Slow query on {service} took {rng.randint(300, 900)}ms"
        trace = None
        if service == "checkout" and fault in ("error-burst", "outage") and i < count * 0.6:
            level, msg = "error", f"Connection refused to 10.0.4.12:5432 while charging order {rng.randint(1, 99999)}"
            trace = f"tr-{minute:%H%M}-{i}" if fault == "outage" else None
        if service == "payments-db" and fault == "outage":
            level, msg = "critical", "FATAL: remaining connection slots are reserved for superuser connections"
            trace = f"tr-{minute:%H%M}-{i}"  # the same failing requests, seen from the database side
        if service == "search" and fault == "recurring" and i < 3:
            level, msg = "error", "Consumer failed to process message 7731 from queue reindex: poison message, retrying"
        if service == "checkout" and fault == "new-exception" and i < 8:
            level, msg = "error", f"KeyError: 'currency' in PriceCalculator.apply_discount (cart {rng.randint(1, 999)})"
        event = {"service": service, "level": level, "message": msg, "ts": iso(ts), "host": f"{service}-{i % 3}"}
        if trace:
            event["trace_id"] = trace
        events.append(event)
    return events


def post_batches(client: httpx.Client, events: list) -> None:
    for i in range(0, len(events), 1000):
        client.post("/api/v1/events/batch", json={"events": events[i : i + 1000]}).raise_for_status()


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default="http://127.0.0.1:8000")
    p.add_argument("--key", default="dev-key-change-me", help="admin API key")
    p.add_argument("--backfill-minutes", type=int, default=240)
    p.add_argument("--fault", default="outage",
                   choices=["none", "error-burst", "outage", "latency", "new-exception", "traffic-drop", "recurring"])
    p.add_argument("--seed", type=int, default=42)
    args = p.parse_args()
    rng = random.Random(args.seed)
    client = httpx.Client(base_url=args.url, headers={"X-API-Key": args.key}, timeout=60)

    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    window = FAULT_MINUTES.get(args.fault, FAULT_WINDOW)
    start = now - timedelta(minutes=args.backfill_minutes + window)
    print(f"Backfilling {args.backfill_minutes} min of baseline traffic for {', '.join(SERVICES)} ...")
    events, metrics = [], []
    for m in range(args.backfill_minutes):
        minute = start + timedelta(minutes=m)
        for svc, per_min in SERVICES.items():
            events.extend(minute_events(svc, minute, per_min, rng, "none"))
        metrics.append({"service": "checkout", "name": "latency_ms", "value": rng.gauss(120, 8), "ts": iso(minute + timedelta(seconds=30))})
    post_batches(client, events)
    for i in range(0, len(metrics), 1000):
        client.post("/api/v1/metrics/batch", json={"metrics": metrics[i : i + 1000]}).raise_for_status()

    client.patch("/api/v1/services/checkout", json={"criticality": 1, "owner": "team-payments"})
    client.put("/api/v1/services/checkout/dependencies", json={"depends_on": ["payments-db"]})
    monitors = {m["name"]: m for m in client.get("/api/v1/monitors").json()}
    if "payments-db-tcp" not in monitors:
        target = "127.0.0.1:1" if args.fault == "outage" else "127.0.0.1:8000"
        monitors["payments-db-tcp"] = client.post(
            "/api/v1/monitors", json={"name": "payments-db-tcp", "service": "payments-db", "kind": "tcp", "target": target, "interval_s": 30}
        ).json()

    if args.backfill_minutes:
        print(client.post("/api/v1/jobs/rollup/run", params={"lookback_minutes": args.backfill_minutes + window}).json()["result"])
        print("Training IsolationForest models:", client.post("/api/v1/jobs/train/run").json()["result"])

    print(f"Injecting fault '{args.fault}' into the last {window} minutes ...")
    fault_events, fault_metrics = [], []
    for m in range(window):
        minute = now - timedelta(minutes=window - m)
        for svc, per_min in SERVICES.items():
            if svc == "checkout" and args.fault == "traffic-drop":
                continue
            fault_events.extend(minute_events(svc, minute, per_min, rng, args.fault))
        latency = rng.gauss(120, 8) * (6 if args.fault == "latency" else 1)
        fault_metrics.append({"service": "checkout", "name": "latency_ms", "value": latency, "ts": iso(minute + timedelta(seconds=30))})
    post_batches(client, fault_events)
    client.post("/api/v1/metrics/batch", json={"metrics": fault_metrics}).raise_for_status()
    if args.fault == "outage":
        for _ in range(3):
            client.post(f"/api/v1/monitors/{monitors['payments-db-tcp']['id']}/run")

    analysis = client.post("/api/v1/jobs/analyze/run").json()["result"]
    client.post("/api/v1/jobs/notify/run")
    print(f"Analysis: {analysis['signals']} signals, {analysis.get('correlations', 0)} correlation(s), "
          f"incidents touched {analysis['incidents_touched']}")
    anomalies = client.get("/api/v1/anomalies", params={"since": "10m", "order": "score", "limit": 6}).json()
    for a in anomalies:
        print(f"\n  [{a['anomaly_score']:5.1f} {a['severity']:<8}] {a['category']:<16} {a['service']}: {a['title'][:90]}")
        print(f"     reason:   {a['reason'][:260]}")
        if a["evidence"]:
            print(f"     evidence: {a['evidence'][0]['summary'][:160]}")
        if a["remediation"]:
            print(f"     fix:      {a['remediation'][0]['action'][:160]}")
    for inc_id in analysis["incidents_touched"]:
        inc = client.get(f"/api/v1/incidents/{inc_id}").json()
        print(f"\n#{inc['id']} [{inc['severity'].upper()}] {inc['title']}")
        print(f"  root cause: {inc['root_cause_service']}   status: {inc['status']}   signals: {inc['signal_count']}")
        print(f"  summary: {inc['summary']}")
    deliveries = client.get("/api/v1/simulator/webhook/deliveries", params={"limit": 5}).json()
    print(f"\nSimulated webhook received {len(deliveries)} recent alert(s):")
    for d in deliveries:
        print(f"  {d['received_at']}  {d['payload'].get('text', '')[:110]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
