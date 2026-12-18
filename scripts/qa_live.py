"""Black-box validation of SentinelWatch over real HTTP (QA / SRE acceptance run).

    python scripts/qa_live.py                 # starts its own API on a temp database, runs everything, stops it
    python scripts/qa_live.py --keep          # leave the temp database and server log for inspection
    python scripts/qa_live.py --dashboard     # also render every dashboard page against the live API

Never touches your own database. Exit code 0 only if every check passes.

Phases
  1. contract and security : every route, auth scopes, validation, garbage ids, limits, injection, oversize
  2. ingestion             : JSON object/array/wrapper/NDJSON, CSV (BOM, quotes, delimiters, upload), redaction
  3. normal datasets       : 4.5 h of steady, growing, cron-bursty and sparse traffic -> must raise nothing
  4. abnormal datasets     : dependency outage, latency regression, new exception, traffic drop -> each detected
  5. severity              : outage is SEV1 with the right root cause; single-service faults are milder
  6. webhook alerts        : HMAC signatures, severity floors, silences, retries with backoff, failures, resolve
  7. incident workflow     : summary, supporting logs, ack, notes, resolve, invalid transitions
  8. persistence           : graceful restart and kill -9 keep every committed row; schema at head
  9. coverage              : every OpenAPI operation was exercised, and the server never answered 5xx
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

ROOT = Path(__file__).resolve().parent.parent
ADMIN, INGEST, SECRET = "qa-admin-key", "qa-ingest-key", "qa-webhook-secret"
CHAIN = ("qa-web", "qa-api", "qa-db")  # qa-web -> qa-api -> qa-db
NORMAL = CHAIN + ("qa-search", "qa-ramp", "qa-batch", "qa-sparse")
HISTORY_MIN = 270
SEED = 0  # --seed shifts every dataset; run several seeds to estimate false-positive rate and recall


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, db_path: Path, log_path: Path) -> None:
        self.db_path, self.log_path, self.port, self.proc = db_path, log_path, free_port(), None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        env = dict(os.environ, SW_DATABASE_URL=f"sqlite:///{self.db_path}", SW_API_KEYS=ADMIN, SW_INGEST_KEYS=INGEST,
                   SW_EMBEDDED_WORKER="false", SW_WEBHOOK_SECRET=SECRET, SW_NOTIFY_MAX_ATTEMPTS="3",
                   SW_NOTIFY_BACKOFF_BASE_S="1", SW_LOG_LEVEL="INFO", SW_MODEL_DIR=str(self.db_path.parent / "models"))
        log = open(self.log_path, "a")
        self.proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(self.port)],
                                     cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                if httpx.get(self.url + "/health", timeout=2).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.3)
        raise RuntimeError(f"API did not start; see {self.log_path}")

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(timeout=30)
        self.proc = None


class QA:
    def __init__(self, server: Server) -> None:
        self.server = server
        self.http = httpx.Client(base_url=server.url, timeout=60)
        self.results: List[Tuple[str, str, bool, str]] = []
        self.group = "setup"
        self.server_errors: List[str] = []
        spec = self.http.get("/openapi.json").json()
        self.ops = {(m.upper(), p) for p, item in spec["paths"].items() for m in item if m in ("get", "post", "put", "patch", "delete")}
        self.patterns = [(m, p, re.compile("^" + re.sub(r"\{[^/]+\}", "[^/]+", p) + "$")) for m, p in self.ops]
        self.seen: set = set()

    # ---- plumbing -------------------------------------------------------------------------------------------

    def call(self, method: str, path: str, key: Optional[str] = ADMIN, **kw) -> httpx.Response:
        headers = dict(kw.pop("headers", {}))
        if key:
            headers["X-API-Key"] = key
        r = self.http.request(method, path, headers=headers, **kw)
        bare = path.split("?")[0]
        for m, p, rx in self.patterns:
            if m == method.upper() and rx.match(bare):
                self.seen.add((m, p))
        if r.status_code >= 500:
            self.server_errors.append(f"{method} {path} -> {r.status_code} {r.text[:200]}")
        return r

    def check(self, name: str, ok: bool, detail: Any = "") -> bool:
        self.results.append((self.group, name, bool(ok), "" if ok else str(detail)[:400]))
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f"  ->  {str(detail)[:300]}"))
        return bool(ok)

    def expect(self, name: str, r: httpx.Response, status: int) -> httpx.Response:
        self.check(name, r.status_code == status, f"HTTP {r.status_code} (wanted {status}): {r.text[:250]}")
        return r

    @contextmanager
    def phase(self, title: str):
        self.group = title
        print(f"\n== {title} ==")
        yield

    def job(self, name: str, **params) -> Dict:
        r = self.call("POST", f"/api/v1/jobs/{name}/run", params=params)
        if r.status_code != 200:
            self.check(f"job {name} runs", False, r.text)
            return {}
        return r.json()["result"]

    def ingest(self, events: List[Dict], key: str = INGEST) -> int:
        total = 0
        for i in range(0, len(events), 1000):
            r = self.call("POST", "/api/v1/events/batch", key=key, json={"events": events[i:i + 1000]})
            if r.status_code != 201 and r.status_code != 200:
                self.check("bulk ingest", False, r.text)
                return total
            total += r.json()["accepted"]
        return total

    def metrics(self, points: List[Dict]) -> None:
        for i in range(0, len(points), 1000):
            r = self.call("POST", "/api/v1/metrics/batch", key=INGEST, json={"metrics": points[i:i + 1000]})
            if r.status_code not in (200, 201):
                self.check("bulk metrics", False, r.text)


# ---- datasets ---------------------------------------------------------------------------------------------------

INFO = ["GET /api/items/{n} 200 in {ms}ms", "user {n} logged in", "cache refreshed: {n} keys", "POST /api/orders 201 in {ms}ms",
        "health check ok", "worker processed job {n} in {ms}ms"]
WARN = ["slow response {ms}ms for /search", "retrying request to downstream (attempt 2)"]
KNOWN_ERROR = "upstream timeout after 5000ms calling {dep}"


def _line(rng: random.Random, template: str, **extra) -> str:
    return template.format(n=rng.randint(1, 99999), ms=rng.randint(5, 400), **extra)


def normal_traffic(service: str, seed: int, now: datetime, minutes: int = HISTORY_MIN, shape: str = "steady",
                   stop_before_min: int = 0) -> Tuple[List[Dict], List[Dict]]:
    """Realistic healthy traffic: Poisson volume, ~3% warnings, rare known errors, latency metric with noise."""
    rng = random.Random(seed)
    events, metrics = [], []
    base = {"steady": 24, "ramp": 12, "bursty": 10, "sparse": 2}[shape]
    for m in range(minutes, stop_before_min, -1):
        start = now - timedelta(minutes=m)
        rate = base
        if shape == "ramp":
            rate = base * (1 + (minutes - m) / minutes)  # doubles over the window
        if shape == "bursty" and m % 15 == 1:
            rate = base * 5  # cron batch every 15 minutes, the most recent one in the last complete minute
        count = max(0, int(rng.gauss(rate, rate ** 0.5)))
        for _ in range(count):
            ts = start + timedelta(seconds=rng.uniform(0, 59.9))
            roll = rng.random()
            if shape == "sparse" and m % 37 == 0 and _ == 0:
                level, msg = "error", _line(rng, KNOWN_ERROR, dep="payments")
            elif roll < 0.002:
                level, msg = "error", _line(rng, KNOWN_ERROR, dep="inventory")
            elif roll < 0.03:
                level, msg = "warning", _line(rng, rng.choice(WARN))
            else:
                level, msg = "info", _line(rng, rng.choice(INFO))
            events.append({"service": service, "level": level, "message": msg, "ts": iso(ts), "host": f"{service}-{rng.randint(1, 3)}"})
        metrics.append({"service": service, "name": "latency_ms", "value": round(max(5.0, rng.gauss(120, 12)), 1),
                        "ts": iso(start + timedelta(seconds=30))})
    return events, metrics


# ---- phases -----------------------------------------------------------------------------------------------------


def contract_and_security(qa: QA) -> None:
    with qa.phase("1. contract and security"):
        qa.expect("GET /health", qa.call("GET", "/health", key=None), 200)
        ready = qa.expect("GET /ready", qa.call("GET", "/ready", key=None), 200).json()
        qa.check("ready reports database and migrations ok", ready.get("status") == "ready", ready)
        qa.expect("GET /internal/stats", qa.call("GET", "/internal/stats", key=None), 200)
        r = qa.call("GET", "/api/v1/services", key=None, headers={"X-Request-ID": "qa-trace-1"})
        qa.check("request id echoed and response time header present",
                 r.headers.get("x-request-id") == "qa-trace-1" and "x-response-time-ms" in r.headers, dict(r.headers))

        ev = {"service": "qa-auth", "message": "hello"}
        qa.expect("write without key -> 401", qa.call("POST", "/api/v1/events", key=None, json=ev), 401)
        qa.expect("write with wrong key -> 401", qa.call("POST", "/api/v1/events", key="nope", json=ev), 401)
        qa.expect("ingest key can write telemetry", qa.call("POST", "/api/v1/events", key=INGEST, json=ev), 201)
        qa.expect("ingest key on admin route -> 403", qa.call("POST", "/api/v1/rules", key=INGEST,
                                                               json={"name": "x", "kind": "event_rate"}), 403)
        qa.expect("channel listing is admin-only (targets may embed secrets)", qa.call("GET", "/api/v1/channels", key=None), 401)

        # every state-changing operation must refuse anonymous callers (the webhook receiver verifies HMAC instead)
        open_by_design = {("POST", "/api/v1/simulator/webhook")}
        unguarded = []
        for m, p in sorted(qa.ops):
            if m == "GET" or (m, p) in open_by_design:
                continue
            path = re.sub(r"\{[^/]+\}", "1", p).replace("/jobs/1/", "/jobs/analyze/")
            r = qa.call(m, path, key=None, json={})
            if r.status_code not in (401, 403):
                unguarded.append(f"{m} {p} -> {r.status_code}")
        qa.check("every write operation requires a key", not unguarded, unguarded)

        # garbage identifiers and parameters never produce a 5xx
        bad = []
        for m, p in sorted(qa.ops):
            if "{" not in p or m != "GET":
                continue
            for value in ("0", "-1", "999999999", "abc", "%20", "a" * 300):
                r = qa.call("GET", re.sub(r"\{[^/]+\}", value, p))
                if r.status_code >= 500 or r.status_code == 200 and value in ("0", "-1", "999999999", "abc"):
                    if not p.startswith("/api/v1/services/") and not p.startswith("/api/v1/patterns"):
                        bad.append(f"GET {p} [{value}] -> {r.status_code}")
        qa.check("unknown or malformed ids -> 4xx", not bad, bad)
        for path, params in [("/api/v1/events", {"limit": -1}), ("/api/v1/events", {"limit": 10 ** 9}),
                             ("/api/v1/events", {"since": "yesterday-ish"}), ("/api/v1/events", {"since": "-5m"}),
                             ("/api/v1/incidents", {"severity": "sev9"}), ("/api/v1/stats/summary", {"since": "400d"}),
                             ("/api/v1/stats/events", {"bucket_s": 0}), ("/api/v1/anomalies", {"min_score": 500}),
                             ("/api/v1/metrics/series", {"service": "x"})]:
            r = qa.call("GET", path, params=params)
            qa.check(f"GET {path} {params} -> 4xx", 400 <= r.status_code < 500, f"HTTP {r.status_code}: {r.text[:200]}")
        r = qa.call("POST", "/api/v1/jobs/destroy/run")
        qa.check("unknown job name -> 4xx", 400 <= r.status_code < 500, r.status_code)

        # injection and wildcard safety in free-text search
        qa.call("POST", "/api/v1/events", key=INGEST, json={"service": "qa-search-test", "message": "order 42 failed"})
        qa.call("POST", "/api/v1/events", key=INGEST, json={"service": "qa-search-test", "message": "100% done"})
        r = qa.call("GET", "/api/v1/events", params={"service": "qa-search-test", "q": "' OR 1=1 --"})
        qa.check("SQL-like text is treated as data", r.status_code == 200 and r.json()["count"] == 0, r.text[:200])
        r = qa.call("GET", "/api/v1/events", params={"service": "qa-search-test", "q": "%"})
        msgs = [e["message"] for e in r.json().get("items", [])] if r.status_code == 200 else r.text
        qa.check("'%' in a search is literal, not a wildcard", msgs == ["100% done"], msgs)
        r = qa.call("GET", "/api/v1/events", params={"service": "qa-search-test", "q": "_"})
        qa.check("'_' in a search is literal, not a wildcard", r.status_code == 200 and r.json()["count"] == 0, r.text[:200])

        big = {"events": [{"service": "qa-big", "message": "x"}] * 1001}
        qa.expect("batch above SW_MAX_BATCH_SIZE -> 413", qa.call("POST", "/api/v1/events/batch", key=INGEST, json=big), 413)
        r = qa.call("POST", "/api/v1/ingest/json", key=INGEST, content=b"[" + b'{"service":"a","message":"x"},' * 260_000 + b"{}]",
                    headers={"Content-Type": "application/json"})
        qa.check("body above SW_MAX_UPLOAD_BYTES -> 413", r.status_code == 413, f"HTTP {r.status_code}: {r.text[:150]}")
        r = qa.call("POST", "/api/v1/ingest/csv", key=INGEST,
                    files={"file": ("huge.csv", b"service,message\n" + b"qa-big,x\n" * 1_400_000, "text/csv")})
        qa.check("multipart upload above SW_MAX_UPLOAD_BYTES -> 413", r.status_code == 413, f"HTTP {r.status_code}: {r.text[:150]}")
        r = qa.call("POST", "/api/v1/events", key=INGEST, content=b"{not json", headers={"Content-Type": "application/json"})
        qa.check("malformed JSON body -> 422 envelope", r.status_code == 422 and "error" in r.json(), r.text[:200])
        r = qa.call("POST", "/api/v1/events", key=INGEST, json={"service": "Bad Service!", "message": "x"})
        qa.check("invalid service name -> 422", r.status_code == 422, r.status_code)
        r = qa.call("POST", "/api/v1/metrics", key=INGEST, json={"service": "qa-m", "name": "x", "value": "NaN"})
        qa.check("non-finite metric value rejected", r.status_code == 422, f"HTTP {r.status_code}: {r.text[:150]}")


def ingestion(qa: QA) -> None:
    with qa.phase("2. ingestion (JSON and CSV)"):
        t = datetime.now(timezone.utc) - timedelta(minutes=2)
        r = qa.call("POST", "/api/v1/ingest/json", key=INGEST, json=[
            {"service": "qa-ingest", "level": "ERR", "msg": "payment failed for jane@example.com card 4111 1111 1111 1111",
             "timestamp": iso(t)},
            {"svc": "qa-ingest", "severity": "warn", "message": "disk 91% full", "time": int(t.timestamp() * 1000)},
            {"service": "qa-ingest", "level": "info", "message": "Authorization: Bearer abc.def.ghi password=hunter2", "ts": t.timestamp()},
            {"service": "qa-ingest", "message": "unicode ✓ 日本語 🚀", "traceId": "t-1", "extra": {"nested": {"deep": 1}}},
            {"level": "info", "message": "no service"},
        ])
        rep = r.json() if r.status_code < 300 else {}
        qa.check("JSON array: aliases + timestamps (ISO, epoch ms, epoch s) accepted", rep.get("accepted") == 4, r.text[:300])
        qa.check("JSON array: record without a service rejected with a reason", rep.get("rejected") == 1 and rep.get("errors"), rep)
        got = qa.call("GET", "/api/v1/events", params={"service": "qa-ingest", "limit": 10}).json()["items"]
        text = " ".join(e["message"] for e in got)
        qa.check("PII and secrets redacted before storage",
                 "jane@example.com" not in text and "4111 1111" not in text and "hunter2" not in text and "abc.def.ghi" not in text, text)
        qa.check("levels normalised (ERR->error, warn->warning)", {"error", "warning"} <= {e["level"] for e in got}, [e["level"] for e in got])
        qa.check("unicode preserved", any("日本語 🚀" in e["message"] for e in got), text)
        qa.check("trace alias lifted to trace_id", any(e.get("trace_id") == "t-1" for e in got), got)
        one = got[0]["id"]
        qa.expect("GET /events/{id}", qa.call("GET", f"/api/v1/events/{one}"), 200)

        r = qa.call("POST", "/api/v1/ingest/json", key=INGEST, json={"events": [{"service": "qa-ingest", "message": "wrapped"}]})
        qa.check("JSON wrapper object accepted", r.status_code in (200, 201) and r.json()["accepted"] == 1, r.text[:200])
        nd = "\n".join(json.dumps({"service": "qa-ingest", "message": f"nd {i}"}) for i in range(3)) + "\n{broken\n"
        r = qa.call("POST", "/api/v1/ingest/json", key=INGEST, content=nd, headers={"Content-Type": "application/x-ndjson"})
        qa.check("NDJSON: good lines kept, broken line reported", r.status_code in (200, 201) and r.json()["accepted"] == 3
                 and r.json()["rejected"] == 1, r.text[:300])
        r = qa.call("POST", "/api/v1/ingest/json", key=INGEST, params={"service": "qa-default"}, json=[{"message": "uses default"}])
        qa.check("?service= supplies a default service", r.status_code in (200, 201) and r.json()["accepted"] == 1, r.text[:200])
        r = qa.call("POST", "/api/v1/ingest/json", key=INGEST, content=b"", headers={"Content-Type": "application/json"})
        qa.check("empty JSON body -> 4xx", 400 <= r.status_code < 500, f"HTTP {r.status_code}: {r.text[:150]}")

        csv_text = ("\ufefftimestamp,service,level,message,host\n"
                    f'{iso(t)},qa-csv,error,"refused, connection to db",h1\n'
                    f'{iso(t)},qa-csv,WARNING,"multi\nline message",h2\n'
                    f",qa-csv,info,no timestamp uses now,h3\n"
                    f"{iso(t)},,info,missing service,h4\n")
        r = qa.call("POST", "/api/v1/ingest/csv", key=INGEST, content=csv_text.encode(), headers={"Content-Type": "text/csv"})
        rep = r.json() if r.status_code < 300 else {}
        qa.check("CSV: BOM, quoted comma, quoted newline handled", rep.get("accepted") == 3, r.text[:300])
        qa.check("CSV: row without service rejected with line number", rep.get("rejected") == 1 and rep.get("errors"), rep)
        csv_semi = f"ts;svc;severity;msg\n{iso(t)};qa-csv;error;semicolon row\n"
        r = qa.call("POST", "/api/v1/ingest/csv", key=INGEST, params={"delimiter": ";"}, content=csv_semi.encode(),
                    headers={"Content-Type": "text/csv"})
        qa.check("CSV: custom delimiter and header aliases", r.status_code in (200, 201) and r.json()["accepted"] == 1, r.text[:200])
        r = qa.call("POST", "/api/v1/ingest/csv", key=INGEST, files={"file": ("logs.csv", b"service,message\nqa-csv,uploaded\n", "text/csv")})
        qa.check("CSV: multipart file upload", r.status_code in (200, 201) and r.json()["accepted"] == 1, r.text[:200])
        r = qa.call("POST", "/api/v1/ingest/csv", key=INGEST, content=b"service,message\n", headers={"Content-Type": "text/csv"})
        qa.check("CSV: header only -> 0 accepted or 4xx, never 5xx", r.status_code < 500, r.status_code)
        r = qa.call("POST", "/api/v1/ingest/csv", key=INGEST, content=b"level,host\ninfo,h\n", headers={"Content-Type": "text/csv"})
        qa.check("CSV: no message column -> 4xx", 400 <= r.status_code < 500, f"HTTP {r.status_code}: {r.text[:200]}")

        qa.expect("POST /metrics", qa.call("POST", "/api/v1/metrics", key=INGEST,
                                           json={"service": "qa-ingest", "name": "queue_depth", "value": 7}), 201)
        qa.expect("GET /metrics", qa.call("GET", "/api/v1/metrics", params={"service": "qa-ingest"}), 200)
        qa.expect("GET /metrics/series", qa.call("GET", "/api/v1/metrics/series", params={"service": "qa-ingest", "name": "queue_depth"}), 200)
        pats = qa.expect("GET /events/patterns", qa.call("GET", "/api/v1/events/patterns", params={"service": "qa-ingest"}), 200).json()
        catalog = qa.expect("GET /patterns", qa.call("GET", "/api/v1/patterns", params={"service": "qa-ingest"}), 200).json()
        qa.check("pattern catalog populated", bool(pats) and bool(catalog), (pats, catalog))
        if catalog:
            pid = catalog[0]["id"]
            r = qa.expect("PATCH /patterns/{id} mute", qa.call("PATCH", f"/api/v1/patterns/{pid}", json={"state": "muted"}), 200)
            qa.check("pattern state persisted", r.json().get("state") == "muted", r.text[:200])
            qa.expect("PATCH /patterns/{id} invalid state -> 422", qa.call("PATCH", f"/api/v1/patterns/{pid}", json={"state": "gone"}), 422)


def build_normal(qa: QA, now: datetime) -> None:
    shapes = {"qa-web": "steady", "qa-api": "steady", "qa-db": "steady", "qa-search": "steady", "qa-ramp": "ramp",
              "qa-batch": "bursty", "qa-sparse": "sparse"}
    events, metrics = [], []
    for i, svc in enumerate(NORMAL):
        e, m = normal_traffic(svc, seed=100 + i + 1000 * SEED, now=now, shape=shapes[svc])
        events += e
        metrics += m
    events.sort(key=lambda e: e["ts"])
    t0 = time.time()
    accepted = qa.ingest(events)
    qa.metrics(metrics)
    rate = accepted / max(time.time() - t0, 1e-6)
    qa.check(f"ingested {accepted} historical events ({rate:,.0f} events/s)", accepted == len(events), (accepted, len(events)))
    for svc, deps in (("qa-web", ["qa-api"]), ("qa-api", ["qa-db"])):
        qa.expect(f"PUT dependencies {svc}", qa.call("PUT", f"/api/v1/services/{svc}/dependencies", json={"depends_on": deps}), 200)
    qa.expect("PATCH service owner/criticality", qa.call("PATCH", "/api/v1/services/qa-web",
                                                          json={"owner": "team-checkout", "criticality": 1}), 200)


def normal_datasets(qa: QA) -> None:
    with qa.phase("3. normal datasets (must raise nothing)"):
        now = datetime.now(timezone.utc)
        build_normal(qa, now)
        qa.job("rollup", lookback_minutes=HISTORY_MIN + 5)
        trained = qa.job("train")
        qa.check("IsolationForest models trained for every normal service",
                 all(trained.get(svc) == "trained" for svc in NORMAL), trained)
        models = qa.expect("GET /ml/models", qa.call("GET", "/api/v1/ml/models"), 200).json()
        qa.check("model registry lists active models", len(models) >= 4, len(models))
        qa.expect("POST /ml/train?service=", qa.call("POST", "/api/v1/ml/train", params={"service": "qa-web"}), 200)
        result = qa.job("analyze")
        anomalies = qa.call("GET", "/api/v1/anomalies", params={"since": "6h", "limit": 500}).json()
        loud = [f"{a['service']}:{a['category']}:{a['severity']}:{a['title']}" for a in anomalies
                if a["severity"] in ("warning", "critical") and a["service"] in NORMAL]
        qa.check("no warning/critical anomalies on healthy traffic (steady, ramp, cron-bursty, sparse)", not loud, loud)
        incidents = qa.call("GET", "/api/v1/incidents", params={"status": "open"}).json()["items"]
        mine = [i["title"] for i in incidents if i["service"] in NORMAL]
        qa.check("no incidents opened on healthy traffic", not mine, mine)
        for svc in NORMAL:
            d = qa.call("GET", f"/api/v1/services/{svc}/diagnosis").json()
            qa.check(f"diagnosis of {svc} is normal", d.get("status") == "normal",
                     [(f["category"], f["severity"], f["title"]) for f in d.get("findings", [])] or d.get("status"))
        qa.check("analyze job reports its work", isinstance(result, dict) and result, result)


def abnormal_datasets(qa: QA) -> Dict[str, Any]:
    with qa.phase("4. abnormal datasets (each must be detected)"):
        now = datetime.now(timezone.utc)
        rng = random.Random(7 + SEED)
        events, metrics = [], []
        # (a) dependency outage: qa-db refuses connections; qa-api and qa-web fail on the same traces
        for m in range(3, 0, -1):
            for k in range(25):
                ts = now - timedelta(minutes=m) + timedelta(seconds=rng.uniform(0, 59))
                trace = f"trace-{m}-{k}"
                events.append({"service": "qa-db", "level": "error", "message": "connection refused: too many clients (max 100)",
                               "ts": iso(ts), "trace_id": trace, "host": "qa-db-1"})
                events.append({"service": "qa-api", "level": "error", "message": f"query failed: db unavailable for order {k}",
                               "ts": iso(ts + timedelta(milliseconds=40)), "trace_id": trace, "host": "qa-api-2"})
                events.append({"service": "qa-web", "level": "error", "message": "502 Bad Gateway from qa-api",
                               "ts": iso(ts + timedelta(milliseconds=90)), "trace_id": trace, "host": "qa-web-1"})
        # (b) latency regression on qa-search, no errors
        for m in range(4, 0, -1):
            metrics.append({"service": "qa-search", "name": "latency_ms", "value": 950 + rng.uniform(-30, 30),
                            "ts": iso(now - timedelta(minutes=m) + timedelta(seconds=30))})
        # (c) brand-new exception on qa-sparse
        for k in range(8):
            events.append({"service": "qa-sparse", "level": "error",
                           "message": f"NullPointerException at PaymentMapper.map(PaymentMapper.java:{88}) for invoice {k}",
                           "ts": iso(now - timedelta(seconds=200 - 20 * k))})
        # (d) traffic drop: qa-drop has 4.5 h of steady history and goes almost silent for the last 6 minutes
        e, mtr = normal_traffic("qa-drop", seed=999 + 1000 * SEED, now=now, shape="steady", stop_before_min=6)
        events += e + [{"service": "qa-drop", "level": "info", "message": "health check ok", "ts": iso(now - timedelta(minutes=3))}]
        metrics += mtr
        qa.ingest(sorted(events, key=lambda x: x["ts"]))
        qa.metrics(metrics)
        qa.job("rollup", lookback_minutes=HISTORY_MIN + 5)
        qa.job("analyze")
        anomalies = qa.call("GET", "/api/v1/anomalies", params={"since": "15m", "limit": 1000}).json()
        by_service: Dict[str, set] = {}
        for a in anomalies:
            by_service.setdefault(a["service"], set()).add(a["category"])
        def has(svc, *cats):
            return bool(by_service.get(svc, set()) & set(cats))
        qa.check("outage: error spike / error rate on qa-db", has("qa-db", "error_spike", "error_rate"), by_service.get("qa-db"))
        qa.check("outage: downstream qa-api and qa-web flagged", has("qa-api", "error_spike", "error_rate")
                 and has("qa-web", "error_spike", "error_rate"), (by_service.get("qa-api"), by_service.get("qa-web")))
        qa.check("outage: cascade recognised as correlated", any("correlated" in c for c in by_service.values()), by_service)
        qa.check("latency regression on qa-search detected", has("qa-search", "latency", "metric", "behaviour"), by_service.get("qa-search"))
        qa.check("new exception on qa-sparse detected", has("qa-sparse", "new_pattern"), by_service.get("qa-sparse"))
        qa.check("traffic drop on qa-drop detected", has("qa-drop", "traffic", "behaviour"), by_service.get("qa-drop"))
        qa.check("cron bursts on qa-batch still quiet", not [a for a in anomalies if a["service"] == "qa-batch"
                                                              and a["severity"] != "info"], by_service.get("qa-batch"))
        incomplete = [a["id"] for a in anomalies if a.get("anomaly_score") is None or not a.get("reason")
                      or not a.get("evidence") or not a.get("remediation")]
        qa.check("every anomaly has score, reason, evidence and remediation", not incomplete, incomplete[:10])
        if anomalies:
            qa.expect("GET /anomalies/{id}", qa.call("GET", f"/api/v1/anomalies/{anomalies[0]['id']}"), 200)
        for params in ({"category": "error_rate"}, {"min_score": 85}, {"min_severity": "critical"}, {"order": "score"}):
            r = qa.call("GET", "/api/v1/anomalies", params={"since": "15m", **params})
            qa.check(f"anomaly filter {params}", r.status_code == 200, r.text[:200])
        return {"anomalies": anomalies}


def severity(qa: QA) -> Dict[str, Dict]:
    with qa.phase("5. incident severity classification"):
        items = qa.call("GET", "/api/v1/incidents", params={"limit": 100}).json()["items"]
        by_root = {}
        for inc in items:
            by_root.setdefault(inc["root_cause_service"] or inc["service"], inc)
        chain = [i for i in items if i["service"] in CHAIN or i["root_cause_service"] in CHAIN]
        qa.check("outage across 3 services -> exactly one incident", len(chain) == 1, [(i["id"], i["service"], i["title"]) for i in chain])
        out = chain[0] if chain else {}
        qa.check("outage incident is SEV1", out.get("severity") == "sev1", out.get("severity"))
        qa.check("root cause is qa-db (the upstream dependency)", out.get("root_cause_service") == "qa-db", out.get("root_cause_service"))
        detail = qa.call("GET", f"/api/v1/incidents/{out['id']}").json() if out else {}
        reasons = (detail.get("details") or {}).get("severity_reasons", [])
        qa.check("severity reasons explain the SEV1 (blast radius / criticality)", any("blast radius" in r or "criticality 1" in r for r in reasons), reasons)
        services = set((detail.get("details") or {}).get("services", []))
        qa.check("incident lists all three affected services", set(CHAIN) <= services, services)
        for svc in ("qa-search", "qa-sparse", "qa-drop"):
            inc = by_root.get(svc)
            qa.check(f"{svc} incident exists and is milder than SEV1", inc is not None and inc["severity"] != "sev1",
                     inc and inc["severity"])
        return {"outage": out, "by_root": by_root}


def webhooks(qa: QA, incidents: Dict[str, Dict]) -> None:
    with qa.phase("6. simulated webhook alerts"):
        hook = f"{qa.server.url}/api/v1/simulator/webhook"
        qa.expect("DELETE simulator deliveries", qa.call("DELETE", "/api/v1/simulator/webhook/deliveries"), 204)
        def channel(name, target, sev="sev4", kind="webhook"):
            r = qa.call("POST", "/api/v1/channels", json={"name": name, "kind": kind, "target": target, "min_severity": sev})
            qa.check(f"create channel {name}", r.status_code == 201, r.text[:200])
            return r.json().get("id")
        ok_id = channel("qa-ok", f"{hook}?channel=qa-ok")
        sev1_id = channel("qa-sev1-only", f"{hook}?channel=qa-sev1", sev="sev1")
        flaky_id = channel("qa-flaky", f"{hook}?channel=qa-flaky&fail_rate=1")
        dead_id = channel("qa-dead", "http://127.0.0.1:9/nothing-listens-here")
        qa.expect("duplicate channel name -> 409", qa.call("POST", "/api/v1/channels", json={"name": "qa-ok", "kind": "webhook",
                                                                                             "target": hook}), 409)
        qa.expect("webhook without target -> 422", qa.call("POST", "/api/v1/channels", json={"name": "x", "kind": "webhook"}), 422)
        listed = qa.expect("GET /channels", qa.call("GET", "/api/v1/channels"), 200).json()
        qa.check("channels listed", {"qa-ok", "qa-flaky"} <= {c["name"] for c in listed}, [c["name"] for c in listed])
        qa.expect("POST /channels/{id}/test", qa.call("POST", f"/api/v1/channels/{ok_id}/test"), 200)
        silence = qa.call("POST", "/api/v1/silences", json={"service": "qa-search", "duration_s": 3600, "reason": "QA: planned work"})
        qa.check("create silence for qa-search", silence.status_code == 201, silence.text[:200])
        qa.expect("GET /silences", qa.call("GET", "/api/v1/silences"), 200)

        # re-open notifications for the open incidents by re-running analyze is not deterministic; the outbox already
        # holds 'opened' rows created before these channels existed, so fan out to new channels via a resolve later.
        # First deliver everything that is due now:
        qa.job("notify")
        outage = incidents.get("outage") or {}
        search = incidents["by_root"].get("qa-search") or {}
        # trigger fresh notifications now that channels exist: resolve and reopen is not possible via API, so ack->resolve
        qa.expect("resolve outage incident", qa.call("POST", f"/api/v1/incidents/{outage['id']}/resolve",
                                                      json={"actor": "qa", "note": "db pool resized"}), 200)
        if search:
            qa.call("POST", f"/api/v1/incidents/{search['id']}/resolve", json={"actor": "qa", "note": "cache warmed"})
        for _ in range(4):
            qa.job("notify")
            time.sleep(1.2)
        notes = qa.call("GET", "/api/v1/notifications", params={"since": "1h", "limit": 500}).json()
        def rows(channel_id, inc_id=None):
            return [n for n in notes if n["channel_id"] == channel_id and (inc_id is None or n["incident_id"] == inc_id)]
        ok_rows = rows(ok_id, outage.get("id"))
        qa.check("resolved alert delivered to qa-ok", any(n["trigger"] == "resolved" and n["status"] == "sent" for n in ok_rows),
                 [(n["trigger"], n["status"], n["last_error"]) for n in ok_rows])
        qa.check("SEV1 outage reaches the sev1-only channel", any(n["status"] == "sent" for n in rows(sev1_id, outage.get("id"))),
                 rows(sev1_id))
        milder = [n for n in rows(sev1_id) if n["incident_id"] != outage.get("id")]
        qa.check("milder incidents never reach the sev1-only channel", not milder, milder)
        silenced = [n for n in notes if search and n["incident_id"] == search.get("id")]
        qa.check("silenced service: notifications suppressed, not sent", silenced and all(n["status"] == "suppressed" for n in silenced),
                 [(n["channel_name"], n["status"]) for n in silenced])
        flaky = rows(flaky_id, outage.get("id"))
        qa.check("receiver answering 503: retried with backoff then failed", flaky and all(n["status"] == "failed" and n["attempts"] == 3
                                                                                       for n in flaky),
                 [(n["status"], n["attempts"], n["last_error"]) for n in flaky])
        dead = rows(dead_id, outage.get("id"))
        qa.check("unreachable receiver: error recorded, no crash", dead and all(n["last_error"] for n in dead),
                 [(n["status"], n["last_error"]) for n in dead])
        deliveries = qa.call("GET", "/api/v1/simulator/webhook/deliveries", params={"limit": 200}).json()
        ok = [d for d in deliveries if d["channel"] == "qa-ok"]
        qa.check("webhooks carry a valid HMAC-SHA256 signature", ok and all(d["signature_valid"] for d in ok),
                 [(d["status_code"], d["signature_valid"]) for d in ok])
        payload = next((d["payload"] for d in ok if "resolved" in json.dumps(d["payload"]).lower()), {})
        qa.check("resolved payload names the incident and its severity", "SEV1" in json.dumps(payload).upper()
                 and "qa-db" in json.dumps(payload), json.dumps(payload)[:300])
        forged = qa.call("POST", "/api/v1/simulator/webhook", key=None, params={"channel": "forged"}, json={"text": "fake"},
                         headers={"X-SentinelWatch-Signature": "sha256=deadbeef"})
        last = qa.call("GET", "/api/v1/simulator/webhook/deliveries", params={"channel": "forged"}).json()
        qa.check("forged signature is rejected (401) and logged as invalid", forged.status_code == 401 and last
                 and last[0]["signature_valid"] is False, (forged.status_code, last[:1]))
        qa.expect("PATCH /channels/{id} disable", qa.call("PATCH", f"/api/v1/channels/{dead_id}", json={"enabled": False}), 200)
        qa.expect("DELETE /silences/{id}", qa.call("DELETE", f"/api/v1/silences/{silence.json()['id']}"), 204)
        qa.expect("DELETE /channels/{id}", qa.call("DELETE", f"/api/v1/channels/{flaky_id}"), 204)


def incident_workflow(qa: QA, incidents: Dict[str, Dict]) -> None:
    with qa.phase("7. incident workflow"):
        items = qa.call("GET", "/api/v1/incidents", params={"status": "open", "limit": 50}).json()["items"]
        qa.check("open incidents remain to work on", bool(items), items)
        if not items:
            return
        inc = items[0]
        brief = qa.expect("GET /incidents/{id}/summary", qa.call("GET", f"/api/v1/incidents/{inc['id']}/summary"), 200).json()
        qa.check("AI summary has headline, impact, cause and next steps", all(brief.get(k) for k in
                                                                              ("headline", "summary", "impact", "likely_cause", "next_steps")), brief)
        logs = qa.expect("GET /incidents/{id}/logs", qa.call("GET", f"/api/v1/incidents/{inc['id']}/logs"), 200).json()
        qa.check("supporting logs returned with patterns", logs["count"] > 0 and logs["patterns"], logs.get("count"))
        r = qa.call("GET", f"/api/v1/incidents/{inc['id']}/logs", params={"min_level": "loud"})
        qa.check("supporting logs: invalid min_level -> 422", r.status_code == 422, r.status_code)
        qa.expect("ack", qa.call("POST", f"/api/v1/incidents/{inc['id']}/ack", json={"actor": "qa"}), 200)
        qa.expect("ack twice is idempotent (safe for client retries)", qa.call("POST", f"/api/v1/incidents/{inc['id']}/ack",
                                                                                json={"actor": "qa"}), 200)
        qa.expect("note", qa.call("POST", f"/api/v1/incidents/{inc['id']}/notes", json={"actor": "qa", "message": "looking"}), 200)
        qa.expect("empty note -> 422", qa.call("POST", f"/api/v1/incidents/{inc['id']}/notes", json={"actor": "qa", "message": ""}), 422)
        qa.expect("resolve", qa.call("POST", f"/api/v1/incidents/{inc['id']}/resolve", json={"actor": "qa"}), 200)
        qa.expect("resolve twice -> 409", qa.call("POST", f"/api/v1/incidents/{inc['id']}/resolve", json={"actor": "qa"}), 409)
        r = qa.call("POST", f"/api/v1/incidents/{inc['id']}/ack", json={"actor": "qa"})
        qa.check("ack a resolved incident -> 409", r.status_code == 409, r.status_code)
        detail = qa.call("GET", f"/api/v1/incidents/{inc['id']}").json()
        kinds = [e["kind"] for e in detail["timeline"]]
        qa.check("timeline records opened, acknowledged, note, resolved", {"opened", "acknowledged", "note", "resolved"} <= set(kinds), kinds)
        qa.check("double ack recorded once", kinds.count("acknowledged") == 1, kinds)
        for status in ("open", "acknowledged", "resolved"):
            qa.expect(f"GET /incidents?status={status}", qa.call("GET", "/api/v1/incidents", params={"status": status}), 200)
        qa.expect("GET /incidents?severity=sev1", qa.call("GET", "/api/v1/incidents", params={"severity": "sev1"}), 200)


def remaining_endpoints(qa: QA) -> None:
    with qa.phase("8a. monitors, rules, services, stats"):
        m = qa.call("POST", "/api/v1/monitors", json={"name": "qa-self", "service": "qa-web", "kind": "http",
                                                      "target": f"{qa.server.url}/health", "interval_s": 30})
        qa.check("create HTTP monitor", m.status_code == 201, m.text[:200])
        tcp = qa.call("POST", "/api/v1/monitors", json={"name": "qa-closed", "service": "qa-db", "kind": "tcp",
                                                        "target": "127.0.0.1:9", "interval_s": 30, "timeout_s": 1})
        qa.check("create TCP monitor", tcp.status_code == 201, tcp.text[:200])
        qa.expect("monitor with bad URL -> 422", qa.call("POST", "/api/v1/monitors", json={"name": "bad", "service": "qa-web",
                                                                                          "kind": "http", "target": "not a url"}), 422)
        mid, tid = m.json().get("id"), tcp.json().get("id")
        run = qa.expect("POST /monitors/{id}/run", qa.call("POST", f"/api/v1/monitors/{mid}/run"), 200).json()
        qa.check("HTTP probe against /health is up", run.get("ok") is True, run)
        run = qa.call("POST", f"/api/v1/monitors/{tid}/run").json()
        qa.check("TCP probe against a closed port is down with an error", run.get("ok") is False and run.get("error"), run)
        qa.job("probe")
        qa.expect("GET /monitors", qa.call("GET", "/api/v1/monitors"), 200)
        qa.expect("GET /monitors/{id}", qa.call("GET", f"/api/v1/monitors/{mid}"), 200)
        res = qa.expect("GET /monitors/{id}/results", qa.call("GET", f"/api/v1/monitors/{mid}/results"), 200).json()
        qa.check("probe results persisted", len(res) >= 1 and res[0]["ok"] is True, res[:1])
        qa.expect("PATCH /monitors/{id}", qa.call("PATCH", f"/api/v1/monitors/{mid}", json={"interval_s": 60}), 200)
        qa.expect("DELETE /monitors/{id}", qa.call("DELETE", f"/api/v1/monitors/{tid}"), 204)

        rule = qa.call("POST", "/api/v1/rules", json={"name": "qa-errors", "kind": "event_rate", "service": "qa-ingest",
                                                      "min_level": "error", "operator": ">", "threshold": 0, "window_s": 600,
                                                      "severity": "warning"})
        qa.check("create rule", rule.status_code == 201, rule.text[:200])
        rid = rule.json().get("id")
        qa.expect("rule with unknown kind -> 422", qa.call("POST", "/api/v1/rules", json={"name": "x", "kind": "telepathy"}), 422)
        qa.expect("GET /rules", qa.call("GET", "/api/v1/rules"), 200)
        qa.expect("GET /rules/{id}", qa.call("GET", f"/api/v1/rules/{rid}"), 200)
        qa.expect("PATCH /rules/{id}", qa.call("PATCH", f"/api/v1/rules/{rid}", json={"window_s": 900}), 200)
        qa.job("analyze")
        fired = qa.call("GET", "/api/v1/anomalies", params={"detector": "rule", "service": "qa-ingest", "since": "1h"}).json()
        qa.check("user rule fires on matching data", bool(fired), fired)
        qa.expect("DELETE /rules/{id}", qa.call("DELETE", f"/api/v1/rules/{rid}"), 204)

        qa.expect("GET /services", qa.call("GET", "/api/v1/services"), 200)
        svc = qa.expect("GET /services/{name}", qa.call("GET", "/api/v1/services/qa-web"), 200).json()
        qa.check("service shows owner, criticality and dependency", svc["service"].get("owner") == "team-checkout"
                 and svc["service"].get("criticality") == 1 and "qa-api" in svc.get("depends_on", []), svc)
        deps = qa.expect("GET /services/{name}/dependencies", qa.call("GET", "/api/v1/services/qa-api/dependencies"), 200).json()
        qa.check("dependencies include reverse edges", deps["depends_on"] == ["qa-db"] and "qa-web" in deps["dependents"], deps)
        r = qa.call("PUT", "/api/v1/services/qa-db/dependencies", json={"depends_on": ["qa-web"]})
        qa.check("dependency cycle rejected with the cycle named", r.status_code == 409 and "qa-db -> qa-web -> qa-api -> qa-db" in r.text,
                 f"HTTP {r.status_code}: {r.text[:200]}")
        r = qa.call("PUT", "/api/v1/services/qa-db/dependencies", json={"depends_on": ["qa-db"]})
        qa.check("self-dependency rejected", r.status_code in (409, 422), f"HTTP {r.status_code}: {r.text[:200]}")
        qa.expect("unknown service -> 404", qa.call("GET", "/api/v1/services/does-not-exist"), 404)
        qa.expect("GET /overview", qa.call("GET", "/api/v1/overview"), 200)
        summary = qa.expect("GET /stats/summary", qa.call("GET", "/api/v1/stats/summary", params={"since": "6h"}), 200).json()
        qa.check("stats summary counts events and incidents", summary["events"]["total"] > 30000 and summary["incidents"]["opened"] >= 1,
                 summary["events"])
        for path in ("events", "services", "anomalies"):
            s = qa.expect(f"GET /stats/{path}", qa.call("GET", f"/api/v1/stats/{path}", params={"since": "1h"}), 200).json()
            qa.check(f"/stats/{path} returns buckets", bool(s["points"]), len(s["points"]))
        ev = qa.call("GET", "/api/v1/stats/summary", params={"since": "10m", "service": "qa-web"}).json()["events"]["total"]
        listed = qa.call("GET", "/api/v1/events", params={"since": "10m", "service": "qa-web", "limit": 1000}).json()["count"]
        qa.check("stats agree with raw events (same window, same service)", 0 < listed < 1000 and abs(ev - listed) <= 25, (ev, listed))
        for name in ("retention", "rollup", "train", "analyze", "notify", "probe"):
            qa.job(name)


def persistence(qa: QA, server: Server) -> None:
    with qa.phase("8b. database persistence"):
        def snapshot():
            return {"events": qa.call("GET", "/api/v1/stats/summary", params={"since": "7d"}).json()["events"]["total"],
                    "incidents": qa.call("GET", "/api/v1/incidents", params={"limit": 500}).json()["count"],
                    "anomalies": len(qa.call("GET", "/api/v1/anomalies", params={"since": "7d", "limit": 5000}).json()),
                    "channels": len(qa.call("GET", "/api/v1/channels").json()),
                    "notifications": len(qa.call("GET", "/api/v1/notifications", params={"limit": 1000}).json()),
                    "monitors": len(qa.call("GET", "/api/v1/monitors").json())}
        before = snapshot()
        inc_id = qa.call("GET", "/api/v1/incidents", params={"limit": 1}).json()["items"][0]["id"]
        detail_before = qa.call("GET", f"/api/v1/incidents/{inc_id}").json()
        server.stop(signal.SIGTERM)
        server.start()
        after = snapshot()
        qa.check("graceful restart: every table survives", before == after, (before, after))
        detail_after = qa.call("GET", f"/api/v1/incidents/{inc_id}").json()
        qa.check("graceful restart: incident detail identical", detail_before == detail_after, "detail changed")
        ready = qa.call("GET", "/ready").json()
        qa.check("schema at migration head after restart", ready.get("status") == "ready", ready)
        r = qa.call("POST", "/api/v1/events", key=INGEST, json={"service": "qa-durable", "message": "written before kill -9"})
        eid = r.json()["ids"][0]
        server.stop(signal.SIGKILL)
        server.start()
        r = qa.call("GET", f"/api/v1/events/{eid}")
        qa.check("kill -9 right after a 201: the committed event is still there", r.status_code == 200 and
                 r.json()["message"] == "written before kill -9", r.text[:200])


def dashboard(qa: QA) -> None:
    with qa.phase("8c. dashboard against the live API"):
        os.environ.update(SW_DASHBOARD_API_URL=qa.server.url, SW_DASHBOARD_API_KEY=ADMIN, SW_DASHBOARD_CACHE_S="0")
        import logging
        logging.getLogger("streamlit").setLevel(logging.ERROR)
        sys.path.insert(0, str(ROOT))
        from streamlit.testing.v1 import AppTest  # noqa: E402

        from dashboard import client  # noqa: E402
        client.set_http_client(None)
        script = ("from dashboard import common, theme\nfrom dashboard.views import {p}\ntheme.register_plotly_template()\n"
                  "common.PAGES.update({{n: n for n in ['overview','services','incidents','anomalies','alerts','logs']}})\n"
                  "common.sidebar()\n{p}.render()\n")
        for page in ("overview", "services", "incidents", "anomalies", "alerts", "logs"):
            at = AppTest.from_string(script.format(p=page), default_timeout=90).run()
            problems = [str(e.value)[:200] for e in at.exception] + [e.value[:200] for e in at.error]
            qa.check(f"dashboard page {page} renders over HTTP without errors", not problems, problems)
        at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=90).run()
        qa.check("dashboard entry point (navigation) loads", not at.exception, [str(e.value)[:200] for e in at.exception])


def coverage(qa: QA) -> None:
    with qa.phase("9. endpoint coverage and server health"):
        missing = sorted(f"{m} {p}" for m, p in qa.ops - qa.seen)
        qa.check(f"all {len(qa.ops)} OpenAPI operations exercised", not missing, missing)
        qa.check("server never answered 5xx", not qa.server_errors, qa.server_errors[:10])
        log = qa.server.log_path.read_text(errors="replace")
        expected = ("notify.failed",)  # the QA run points channels at receivers that fail on purpose
        tracebacks = [line[:300] for line in log.splitlines()
                      if "Traceback" in line or '"level": "error"' in line and not any(e in line for e in expected)]
        qa.check("no tracebacks or ERROR lines in the server log", not tracebacks, tracebacks[:5])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep", action="store_true", help="keep the temp database and server log")
    ap.add_argument("--dashboard", action="store_true", help="also render every dashboard page against the live API")
    ap.add_argument("--report", default="", help="write a JSON report here")
    ap.add_argument("--seed", type=int, default=0, help="dataset seed (default 0)")
    args = ap.parse_args()
    global SEED
    SEED = args.seed
    work = Path(tempfile.mkdtemp(prefix="sentinelwatch-qa-"))
    server = Server(work / "qa.db", work / "server.log")
    server.start()
    qa = QA(server)
    started = time.time()
    try:
        contract_and_security(qa)
        ingestion(qa)
        normal_datasets(qa)
        abnormal_datasets(qa)
        incidents = severity(qa)
        webhooks(qa, incidents)
        incident_workflow(qa, incidents)
        remaining_endpoints(qa)
        persistence(qa, server)
        if args.dashboard:
            dashboard(qa)
        coverage(qa)
    finally:
        server.stop()
    failed = [r for r in qa.results if not r[2]]
    print(f"\n{len(qa.results) - len(failed)}/{len(qa.results)} checks passed in {time.time() - started:.0f}s"
          f" · {len(qa.seen)}/{len(qa.ops)} operations exercised · work dir {work}")
    for group, name, _, detail in failed:
        print(f"  FAIL [{group}] {name}: {detail}")
    if args.report:
        Path(args.report).write_text(json.dumps([{"group": g, "check": n, "ok": ok, "detail": d} for g, n, ok, d in qa.results], indent=1))
    if not args.keep and not failed:
        import shutil
        shutil.rmtree(work, ignore_errors=True)
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
