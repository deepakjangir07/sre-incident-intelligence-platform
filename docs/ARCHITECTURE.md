# SentinelWatch — Production Architecture (v2)

> Status: **MVP complete and QA-validated (v0.4.1)**: backend M1–M5, explainable detection, Streamlit dashboard M6 with AI incident summaries · 198 tests, 94.3% branch coverage, acceptance run 191/191 ([QA_REPORT.md](QA_REPORT.md)) · Supersedes v1 (2026-12-18 10:23)
> Stack: FastAPI · SQLite · SQLAlchemy · Alembic · scikit-learn · Streamlit + Plotly
>
> Section 10 records how the backend was actually built and where it deviates from this design.

---

## 0. Goals and non-goals

| Goals | Non-goals (for this MVP) |
|-------|--------------------------|
| Ingest structured and unstructured logs and metrics over REST | Distributed tracing UI, full-text search engine |
| Watch endpoints with synthetic probes | Multi-region or HA clustering |
| Detect problems three ways: rules, statistics, ML (scikit-learn) | Deep-learning models, paid LLM dependency |
| Group related signals into **one incident with a root-cause hint** | Paging rotations (PagerDuty-style schedules) |
| Explainable alerts, an auditable timeline, notifications that don't spam | |
| A dashboard that reads **only** the public API | |
| $0 to run: SQLite, no brokers, no cloud services | |

**Quality bar:** typed contracts, tests at unit, integration and end-to-end scenario level, safe failure modes, self-telemetry, schema migrations, scoped auth, PII redaction.

---

## 1. System architecture

### 1.1 Runtime topology: three processes, one database

```mermaid
flowchart LR
    P[Producers<br/>apps · agents · CI · log shippers] -->|REST + X-API-Key| API

    subgraph API[sentinel-api · FastAPI/Uvicorn]
        R[Routers v1] --> PIPE[Ingest pipeline<br/>parse → normalize → redact → enrich → write]
        R --> SVC[Domain services<br/>monitors · rules · incidents · channels]
    end

    subgraph WRK[sentinel-worker · asyncio scheduler + DB lease]
        J1[Prober<br/>HTTP/TCP] --> J2[Rollup 1m]
        J2 --> J3[Detectors<br/>rules · robust-z/EWMA · IsolationForest]
        J3 --> J4[Correlator<br/>dedup · time · topology]
        J4 --> J5[Incident manager<br/>state machine · RCA · auto-resolve]
        J5 --> J6[Notifier<br/>outbox + retries]
        J7[Trainer<br/>scikit-learn, joblib] -.model.-> J3
        J8[Janitor<br/>retention · optimize]
    end

    PIPE --> DB[(SQLite · WAL<br/>SQLAlchemy 2.0 + Alembic)]
    SVC --> DB
    WRK <--> DB
    J1 -->|probe| T[Target endpoints]
    J6 -->|webhook| N[Slack / any webhook]

    subgraph UI[sentinel-dashboard · Streamlit + Plotly]
        D[Pages] --> C[Typed API client<br/>httpx + cache]
    end
    C -->|GET/POST /api/v1| API
```

### 1.2 Component responsibilities

| Component | Responsibility | Owns (writes) | Reads |
|-----------|----------------|---------------|-------|
| **API: routers** | HTTP contracts, validation, auth scopes, pagination | — | — |
| **API: ingest pipeline** | Turn raw or structured input into canonical events and metrics; fingerprint; redact; upsert services and patterns | `events`, `metric_points`, `log_patterns`, `services` | — |
| **API: domain services** | CRUD for monitors, rules, channels, silences and dependencies; incident ack/resolve/notes | config tables, `incident_timeline` | all |
| **Worker: scheduler** | Runs jobs on intervals; holds a **DB lease** so only one worker is active; records job health | `worker_leases` | — |
| **Prober** | Run HTTP/TCP checks per monitor interval (asyncio, bounded concurrency); emit `probe.up` and `probe.latency_ms` metrics | `check_results`, `monitors` state, `metric_points` | `monitors` |
| **Rollup** | Aggregate the last completed minute per service into feature rows (the ML feature store) | `service_stats_1m` | `events`, `check_results` |
| **Detectors** | Rules, robust z-score/EWMA and IsolationForest produce **signals** | `anomalies` | rollups, raw tables, models |
| **Trainer** | Fit per-service IsolationForest on clean history; version and persist | `ml_models`, `models/*.joblib` | `service_stats_1m`, `incidents` |
| **Correlator** | Attach each new signal to an existing incident or open a new one (dedup, time window, topology) | `incidents`, `anomalies.incident_id` | `service_dependencies` |
| **Incident manager** | State machine, severity and escalation, auto-resolve and reopen, RCA summary | `incidents`, `incident_timeline`, `notifications` | signals, patterns |
| **Notifier** | Deliver the outbox with retries and backoff; respect silences and channel severity floors | `notifications` | `notification_channels`, `silences` |
| **Janitor** | Retention for raw data (events 7d, metrics 14d, checks 14d, rollups 90d); `PRAGMA optimize` | deletes | — |
| **Dashboard** | Visualise and operate through the API only; never touches the DB | — | API |

### 1.3 Process model and deployment

| Mode | Command | Use |
|------|---------|-----|
| Dev (all-in-one) | `uvicorn app.main:app` with `SW_EMBEDDED_WORKER=true` (default) plus `python -m streamlit run dashboard/app.py` | Laptop |
| Production | `uvicorn app.main:app --workers 2` · `python -m app.worker` · `python -m streamlit run dashboard/app.py` | Single host, docker-compose with a shared volume |

**Why a separate worker in production:** the API can run several Uvicorn workers without each one running its own scheduler. The DB lease (`worker_leases`, renewed every 10s, expiring after 30s) guarantees exactly one active scheduler and gives automatic failover if that worker dies.

**SQLite in production, honestly:** a single node with one writer at a time, made viable by WAL, `busy_timeout=30s`, short batched transactions and retention. Fine for tens of services and thousands of events per second in batches. `SW_DATABASE_URL` moves to Postgres with no code change: upserts are already dialect-aware, and Alembic owns the schema.

### 1.4 Code layout (target)

```
app/
  main.py config.py db.py deps.py errors.py models.py
  schemas/            ingest.py query.py monitors.py rules.py incidents.py ...
  api/                health ingest query services monitors rules anomalies incidents
                      channels silences ml overview
  pipeline/           parsers.py normalize.py redact.py enrich.py writer.py
  detection/          features.py rules.py stats.py iforest.py engine.py
  correlation/        correlator.py incidents.py rca.py
  notify/             channels.py outbox.py
  worker/             __main__.py scheduler.py lease.py jobs.py prober.py rollup.py janitor.py
  core/               timeutil levels fingerprint series   (from M1)
dashboard/            app.py (st.navigation) · client.py · charts.py · theme.py · common.py · views/{overview,services,incidents,anomalies,alerts,logs}.py
migrations/           Alembic env + versions
scripts/              simulate.py (traffic + fault injection) smoke.sh
tests/                unit/ integration/ scenarios/
models/               persisted scikit-learn pipelines (gitignored)
```

---

## 2. Database schema

### 2.1 Entity relationships

```mermaid
erDiagram
    services ||--o{ service_dependencies : "calls"
    services ||--o{ events : "name (soft FK)"
    services ||--o{ metric_points : "name (soft FK)"
    services ||--o{ log_patterns : "name (soft FK)"
    services ||--o{ service_stats_1m : "name (soft FK)"
    services ||--o{ monitors : "name (soft FK)"
    services ||--o{ ml_models : "name (soft FK)"
    monitors ||--o{ check_results : has
    alert_rules ||--o{ anomalies : produces
    incidents ||--o{ anomalies : groups
    incidents ||--o{ incident_timeline : records
    incidents ||--o{ notifications : triggers
    notification_channels ||--o{ notifications : delivers
```

**Soft foreign keys on `service` name** are deliberate: ingest never needs a lookup, services are auto-registered, and the name is indexed everywhere. Hard FKs (with `ON DELETE`) are used inside the control plane: monitors, rules, incidents and channels.

### 2.2 Tables

**Telemetry (high-volume, retention-managed)**

| Table | Columns | Indexes / constraints |
|-------|---------|-----------------------|
| `events` ✅ | id, ts, received_at, service, level, **severity_num** (0–4), message, template, fingerprint, source, trace_id, **span_id**, **host**, attributes JSON | (service, ts), (fingerprint), (trace_id), (ts) |
| `metric_points` ✅ | id, ts, service, name, value, tags JSON | (service, name, ts) |
| `check_results` ✅ | id, monitor_id FK, ts, ok, status_code, latency_ms, error | (monitor_id, ts) |
| `log_patterns` 🆕 | id, service, fingerprint, template, first_seen, last_seen, total_count, max_severity, **state** (new/known/muted) | UNIQUE (service, fingerprint) |
| `service_stats_1m` 🆕 | service, bucket_start, event_count, warn_count, error_count, critical_count, error_rate, distinct_patterns, new_patterns, probe_checks, probe_failures, probe_latency_avg | PK (service, bucket_start) |

**Intelligence**

| Table | Columns | Notes |
|-------|---------|-------|
| `anomalies` 🆕 (signals) | id, ts, service, **detector** (rule/robust_z/ewma/iforest/new_pattern/monitor_down/heartbeat), signal (feature or metric name), value, expected, score, severity, dedup_key, rule_id FK?, incident_id FK?, details JSON (contributors, window) | (service, ts), (incident_id), (dedup_key) |
| `ml_models` 🆕 | id, service, kind (`iforest`), version, trained_at, n_samples, features JSON, params JSON, threshold, threshold_critical, artifact_path, active | One active row per (service, kind) |

**Control plane**

| Table | Columns | Notes |
|-------|---------|-------|
| `services` ✅ | id, name UNIQUE, description, **owner**, **criticality** (1 high – 3 low), created_at, last_seen_at | Criticality raises incident severity |
| `service_dependencies` 🆕 | id, service, depends_on, created_at | UNIQUE pair; drives topology correlation |
| `monitors` ✅ | id, name, service, kind (http/tcp), target, method, interval_s, timeout_s, expected_status, keyword, **failure_threshold**, enabled, last_* state, consecutive_failures | |
| `alert_rules` ✅ | id, name, kind, service?, metric?, min_level?, operator?, threshold?, window_s, severity, enabled, params JSON, **resolve_after_s** | kinds: metric_threshold · event_rate · error_rate · monitor_down · heartbeat · new_error_pattern |
| `incidents` ✅ | id, dedup_key, rule_id?, service, **root_cause_service**, title, severity, status, opened_at, acknowledged_at, resolved_at, last_seen_at, occurrences, **signal_count**, summary, details JSON, **reopened_count** | (status), (service), (dedup_key, status) |
| `incident_timeline` 🆕 | id, incident_id FK CASCADE, ts, kind (opened/signal/acknowledged/escalated/resolved/reopened/note/notified), actor, message, data JSON | Append-only audit trail |
| `notification_channels` 🆕 | id, name UNIQUE, kind (webhook/slack/log), target, min_severity, enabled, config JSON | |
| `notifications` 🆕 (outbox) | id, incident_id FK, channel_id FK, trigger (opened/escalated/resolved), status (pending/sent/failed/suppressed), attempts, next_attempt_at, last_error, created_at, sent_at | (status, next_attempt_at) |
| `silences` 🆕 | id, service?, starts_at, ends_at, reason, created_by | Suppresses notifications, not detection |
| `worker_leases` 🆕 | name PK, holder, acquired_at, expires_at | Single active scheduler |

✅ = exists from M1 (some columns get added) · 🆕 = new. All schema changes go through **Alembic** (SQLite batch mode).

---

## 3. REST API (`/api/v1`)

**Auth scopes** (backward-compatible with M1): `SW_API_KEYS` are **admin**, `SW_INGEST_KEYS` can only write telemetry, and reads are open or need any key (`SW_REQUIRE_AUTH_FOR_READS`). The dashboard holds its keys server-side (Streamlit runs on the server), so they are never exposed to a browser.

| Area | Endpoints | Scope |
|------|-----------|-------|
| Probes | `GET /health` · `GET /ready` · `GET /internal/stats` (self-telemetry) | open |
| Ingest | `POST /events` · `POST /events/batch` ✅ · `POST /metrics` · `POST /metrics/batch` ✅ · **`POST /logs/raw`** (text/plain or NDJSON, `?service=&format=auto\|json\|logfmt\|syslog\|text`, partial accept) | ingest |
| Services | `GET /services` ✅ · `GET /services/{name}` (health, SLO-ish stats) · `PATCH /services/{name}` · `GET/PUT /services/{name}/dependencies` | read / admin |
| Events | `GET /events` ✅ · `GET /events/{id}` · `GET /events/patterns` ✅ · `PATCH /patterns/{service}/{fingerprint}` (mute/known) | read / admin |
| Metrics | `GET /metrics` ✅ · `GET /metrics/series` ✅ | read |
| Monitors | `GET/POST /monitors` · `GET/PATCH/DELETE /monitors/{id}` · `GET /monitors/{id}/results` · `POST /monitors/{id}/run` | read / admin |
| Rules | `GET/POST /rules` · `GET/PATCH/DELETE /rules/{id}` · `POST /rules/{id}/test` (dry-run against current data) | read / admin |
| Anomalies | `GET /anomalies` (service, detector, since, min_severity) · `GET /services/{name}/anomaly-scores` (iforest score series + threshold) | read |
| Incidents | `GET /incidents` (status, service, severity, since) · `GET /incidents/{id}` (signals, RCA, timeline) · `POST /incidents/{id}/ack` · `/resolve` · `/notes` | read / admin |
| Notifications | `GET/POST /channels` · `PATCH/DELETE /channels/{id}` · `POST /channels/{id}/test` · `GET /notifications` | admin |
| Silences | `GET/POST /silences` · `DELETE /silences/{id}` | admin |
| ML | `GET /ml/models` · `POST /ml/train?service=` (async trigger) | read / admin |
| Overview | `GET /overview?since=` (KPIs, service health grid, MTTA/MTTR) | read |

Conventions: versioned prefix; `limit`/`offset` pagination; `since`/`until` accept ISO or `15m`/`2h`/`7d`; errors are `{"detail": ...}`; 401 auth, 403 scope, 404, 409 conflict, 413 batch, 422 validation; `X-Response-Time-ms` on every response; OpenAPI at `/docs`.

---

## 4. Log ingestion and normalization pipeline

```
receive → parse → normalize → redact → enrich → write (1 txn) → post-ingest counters
```

| Stage | What happens |
|-------|--------------|
| **1. Receive** | Auth scope, body ≤ 5 MB, batch ≤ `SW_MAX_BATCH_SIZE`. Structured batches are all-or-nothing (422). `/logs/raw` accepts partially and returns `{accepted, rejected:[{line, reason}]}` |
| **2. Parse** (`format=auto` tries in order) | **JSON/NDJSON** object · **logfmt** (`level=error msg="..." user=42`) · **syslog** RFC 5424/3164 (`<PRI>`, which gives severity) · **common text** (`2026-12-18T10:00:00Z ERROR [svc] message`) · **fallback**: whole line as message, level inferred from keywords |
| **3. Normalize** | Canonical event: ts to UTC (ISO, epoch s/ms, syslog); level aliases plus syslog numeric 0–7 mapped to 5 levels and `severity_num`; well-known keys lifted (`msg/message/log`, `lvl/severity`, `traceId/trace.id/dd.trace_id` → `trace_id`, `span_id`, `host/hostname`); everything else goes to `attributes` (flattened to depth 2, ≤ 64 keys) |
| **4. Redact** (on by default) | Masks secrets and PII **before persistence**: emails, `Bearer`/JWT tokens, `password=`/`secret=`/`api_key=` values, AWS access keys, card numbers (Luhn-checked), IPv4 optional. Each match becomes `<REDACTED:kind>`; `attributes._redactions` counts them |
| **5. Enrich** | Template + fingerprint (Drain-lite, M1); service auto-register; `received_at`; clock-skew flag if `ts` is more than 5 min in the future |
| **6. Write** | One transaction: bulk insert events; **upsert `log_patterns`** (counts, last_seen, max_severity). The first time a fingerprint is seen it gets `state=new` and `first_seen=now`, which the new-error-pattern detector picks up |
| **7. Post-ingest** | In-process counters (accepted, rejected, latency) are flushed every 10s as `sentinelwatch.*` metrics, so SentinelWatch monitors itself |

Metrics take the same path minus parse and redact. Probe results become metrics (`probe.up`, `probe.latency_ms`) so **every signal reaches detection through one road**.

---

## 5. Anomaly detection: three complementary layers

All detectors emit the same **signal** row (`anomalies`) with `detector`, `score`, `value` versus `expected`, `severity` and `details.contributors`, so every alert explains itself.

### 5.1 Layer A: deterministic rules (every 30s)

| Kind | Fires when | Example |
|------|------------|---------|
| `metric_threshold` | avg(metric over window) `op` threshold | `latency_ms > 800` for 5m |
| `event_rate` | count(level ≥ X in window) > N | > 50 errors in 5m |
| `error_rate` | (error+critical)/total in window > ratio, with min volume | > 5% with ≥ 20 events |
| `monitor_down` | consecutive_failures ≥ failure_threshold | 3 failed probes |
| `heartbeat` | no events or metrics from service for window | silent for 10m |
| `new_error_pattern` | log_pattern `state=new`, severity ≥ error, count ≥ N in window | a never-seen exception |

### 5.2 Layer B: univariate statistics (every 60s, on 1-minute rollups)

* **Robust z-score:** `z = 0.6745·(x − median) / MAD` over a trailing 60-point baseline (resistant to past spikes); **EWMA** (α = 0.1) for the `expected` value and trend.
* Fire when |z| ≥ 3.5 for **2 consecutive minutes** (debounce) **and** |x − median| ≥ a minimum absolute delta (avoids alerting on 0 → 1). Direction is configurable (`up` for latency and error rate, `both` for volume, which also catches traffic drops).
* Warm-up guard: at least 30 baseline points, otherwise the series is skipped. MAD = 0 falls back to the mean absolute deviation, or skips.
* Applied to per-service event volume, error rate, probe latency, and **every custom metric** in the catalog (capped per cycle).

### 5.3 Layer C: multivariate ML with scikit-learn (score every 60s, retrain every 6h)

* **Model:** per service, `Pipeline([StandardScaler(), IsolationForest(n_estimators=200, contamination="auto", random_state=42)])`. Unsupervised, fast, needs no labels, and catches **combinations** that look normal one at a time (for example a slight latency rise plus fewer events plus new patterns).
* **Features** (from `service_stats_1m`): `log1p(event_count)`, `error_rate`, `log1p(warn_count)`, `distinct_patterns`, `new_patterns`, `probe_latency_avg`, `probe_fail_ratio`, plus a 5-minute rolling mean of error_rate. Missing probe features are imputed with the training median.
* **Training hygiene:** trailing 7 days; **minutes overlapping past incidents are excluded** so the model never learns outages as normal; at least 240 samples (4h), otherwise the service runs on layers A and B only.
* **Threshold:** anomaly score = `−score_samples`. Warning at the 99.5th percentile of training scores, critical at the 99.9th. Fires on **2 of the last 3 minutes**.
* **Explainability:** contributors = standardized deviation of each feature from its training median, top 3 reported, e.g. `error_rate +8.1σ, new_patterns +5.0σ`.
* **Lifecycle:** artifacts saved with `joblib` to `models/{service}/iforest_v{n}.joblib`; metadata, threshold and sample count in `ml_models`; one active version; retrain on demand through `POST /ml/train`.

### 5.4 Noise control

Silences (notifications only) · muted patterns · cooldown per dedup_key (signal re-emitted at most every 5 min) · warm-up guards · minimum volume and minimum delta · debounce.

### 5.5 Proving it works

`scripts/simulate.py` generates realistic baseline traffic and **injects faults**: latency spike, error burst, dependency outage, new exception type, traffic drop. Scenario tests assert time-to-detect, the correct root cause, and no incidents during a clean baseline. Precision and recall per scenario are printed as a report.

---

## 6. Incident correlation and alert workflow

### 6.1 Correlation (each new signal, in order)

1. **Dedup:** an open incident with the same `dedup_key` (`service|detector|signal`) gets the signal attached; `occurrences` goes up.
2. **Same-service window:** an open incident for the same service with activity in the last `SW_CORRELATION_WINDOW` (10 min) gets the signal attached. Different detectors, one problem, one incident.
3. **Topology:** if this service **depends on** a service with an open incident in the window, the signal is attached as *downstream impact*, and `root_cause_service` becomes the most upstream implicated service. A dependency whose incident opens later re-parents the downstream one (merge).
4. **Reopen:** an incident with the same dedup_key resolved less than 30 min ago is reopened rather than duplicated (`reopened_count++`).
5. Otherwise a **new incident** opens.

### 6.2 Root-cause hints (deterministic, explainable)

The RCA builder runs on open, and again whenever signals attach:
* **Earliest signal** in the group, plus the most upstream service in the dependency graph.
* **New or surging log templates** for implicated services in [open − 5m, now], ranked by lift against the 24h baseline.
* **Top IsolationForest contributors** and **monitor state** (down, latency).
* Rendered summary, for example: *"checkout-api error_rate 12.4% (baseline 0.3%, z = 9.2) since 10:41. Likely cause: **payments-db** (probe down since 10:40, upstream dependency). New pattern ×320: `Connection refused to <IP>`."*

### 6.3 State machine

```mermaid
stateDiagram-v2
    [*] --> open: signal (new)
    open --> acknowledged: POST /ack
    open --> resolved: auto (quiet ≥ resolve_after) / POST /resolve
    acknowledged --> resolved: auto / POST /resolve
    resolved --> open: same dedup_key within 30m (reopen)
    open --> open: escalate (critical & unacked ≥ 15m)
```

* **Severity** = max(signal severities), raised one step for criticality-1 services or duration > 30 min.
* **Auto-resolve:** no new signals for `resolve_after_s` (default 10 min) **and** rule conditions re-evaluate clear.
* Every transition appends to `incident_timeline`, which gives **MTTA and MTTR** for the overview.

### 6.4 Notification workflow (transactional outbox)

On a transition (opened, escalated, resolved) the incident manager inserts `notifications` rows in the same transaction for each enabled channel with `min_severity ≤ severity`. The notifier delivers them with **exponential backoff** (5 attempts: 30s to 8 min). Active silences mark rows `suppressed`. Payloads are Slack-compatible (`text` plus `blocks`), or generic JSON for webhooks. Result: **at most one message per state change**, nothing lost if the worker restarts, and no alert storms.

---

## 7. Dashboard (Streamlit + Plotly)

**Principles:** API-only (typed `httpx` client, `st.cache_data(ttl=10s)`); live refresh with `st.fragment(run_every=...)`; one semantic palette (healthy green, warning amber, critical red, unknown grey); every chart has a time-range control; a clear degraded mode when the API is unreachable.

| Page | Content (Plotly unless noted) |
|------|-------------------------------|
| **Home / Overview** | KPI tiles: services healthy/degraded/down, open incidents by severity, events/min, error rate, MTTA, MTTR · service health grid (colored tiles) · stacked area of event volume by level · open-incidents table |
| **Services** | Service picker; error rate and latency lines with **anomaly markers** overlaid; probe uptime %; top log patterns; dependencies list; recent errors |
| **Incidents** | Filterable list → detail: RCA summary, **signal timeline** (Plotly timeline across services), contributor bars, timeline log, **Ack / Resolve / Add note** buttons |
| **Logs Explorer** | Search (service, level, text, trace); patterns table (count, error count, first seen, state) with **mute** action; drill-down to raw events |
| **Anomalies & ML** | IsolationForest score versus warning/critical threshold lines; feature-contribution bars; model registry (version, samples, trained_at); **Retrain** button |
| **Monitors** | Uptime % and latency per monitor; recent failures; create/edit monitor form |
| **Settings** | Rules, channels (with "send test"), silences, service owner/criticality/dependencies |

---

## 8. Cross-cutting concerns

| Concern | Approach |
|---------|----------|
| Security | Scoped API keys (constant-time compare); redaction before persistence; payload limits; server-side dashboard keys; CORS allow-list |
| Reliability | DB lease for a single scheduler; outbox for notifications; idempotent jobs (rollup upsert by PK); per-job timeouts and exception isolation (one failing job never stops others) |
| Self-observability | Structured JSON logs; `sentinelwatch.*` self-metrics (ingest rate, job duration, lag); `/internal/stats` |
| Data lifecycle | Retention per table (configurable); `PRAGMA optimize`; rollups keep 90 days of cheap history for ML |
| Schema evolution | Alembic migrations, with the M1 schema as baseline revision 0001 |
| Testing | Unit (parsers, redaction, detectors on synthetic series), integration (API on temp SQLite), scenario end-to-end (simulator → incident → correct RCA → auto-resolve) |
| Delivery | `requirements.txt` pinned ranges; Docker images and compose for api, worker and dashboard sharing a volume |

---

## 9. Implementation plan (T0 = 2026-12-18 10:23 IST)

| # | Milestone | Scope | Budget | Status |
|---|-----------|-------|--------|--------|
| M0 | Scaffold | Repo, audit log, timer | — | ✅ |
| M1 | Core API | Ingest, query, auth, fingerprinting (27 tests) | 0:10 actual | ✅ |
| D | **Design v2** | This document | 0:11 actual | ✅ |
| M2 | Schema v2 + pipeline | Alembic baseline + v2 tables; scoped keys; JSON/NDJSON/CSV parsers, normalize, redact; `log_patterns` upsert | 0:50 | ✅ |
| M3 | Worker + watchdog | Scheduler, DB lease, embedded/standalone modes; HTTP/TCP prober and monitors API; 1-minute rollup job | 0:50 | ✅ |
| M4 | Detection | Rules engine; robust-z/EWMA; **scikit-learn IsolationForest** trainer and scorer; `ml_models`; anomalies and ML API | 1:00 | ✅ |
| M5 | Correlation and alerting | Correlator (dedup, time, topology, reopen); state machine; RCA; auto-resolve and escalate; incidents API; outbox notifier; channels and silences | 1:00 | ✅ (M2–M5 built together: 0:31 actual) |
| M6 | Dashboard | Streamlit + Plotly, 6 pages, API client, stats + AI-summary APIs (see 10.7) | 1:00 | ✅ |
| M7 | Proof and polish | ~~Fault-injection simulator and scenario tests; retention job; self-telemetry~~ (done early); ~~QA/SRE validation, coverage report~~ (see 10.9); Docker/compose | 0:20 | ◐ |
| | **Projected total** | | **≈ 5:50** | Target 4–6h · cap 16h |

**What gets cut first if we run behind** (in this order): dependency re-parenting/merge → `/rules/{id}/test` dry-run → Settings page forms (configure via `/docs` instead) → Docker. Not cut: correlation, IsolationForest, simulator, Ack/Resolve.

### Decision changes from v1

| v1 | v2 | Reason |
|----|----|--------|
| ADR-003: in-process scheduler only | **Embedded (dev) or standalone worker with DB lease (prod)** | Lets the API scale its Uvicorn workers without duplicate schedulers |
| ADR-004: HTML/JS dashboard served by API | **Streamlit + Plotly, separate process, API-only** | Requested stack; richer interactivity; still API-first |
| ADR-005: statistical intelligence | **Statistical plus scikit-learn IsolationForest, explainable contributors** | Catches multivariate anomalies that single-metric checks miss |
| ADR-006: single key tier | **Admin and ingest scopes** (backward compatible) | Least privilege for producers |
| — | **ADR-009: Alembic migrations** | Production schema evolution |
| — | **ADR-010: transactional outbox for notifications** | No lost or duplicate alerts |


---

## 10. As built (v0.2.0): implementation notes and deviations

### 10.1 Package layout (clean architecture)

| Layer | Packages | Depends on |
|-------|----------|------------|
| Interface | `app/api/*` (routers), `app/contracts/*` (Pydantic contracts per bounded context), `app/errors.py`, `app/middleware.py`, `app/deps.py` | application, domain |
| Application | `app/ingestion`, `app/detection`, `app/incidents`, `app/notifications`, `app/monitoring`, `app/catalog`, `app/analysis.py`, `app/maintenance.py` | domain, infrastructure |
| Domain primitives | `app/core/*`: exceptions, levels, fingerprint, time, series, logging, telemetry | nothing |
| Infrastructure | `app/db.py`, `app/models.py`, `app/migrations/*`, `app/migrate.py`, `app/core/sql.py` | SQLAlchemy / Alembic |
| Composition root | `app/container.py` (wires everything; shared by API and worker), `app/main.py`, `app/worker/__main__.py` | all |

Domain code raises `app.core.exceptions.*` and never knows about HTTP; `app/errors.py` maps them to status codes.
`app/schemas.py` and `app/core/ingest.py` remain as thin backward-compatible shims from v0.1.

### 10.2 Deviations from the design, and why

| Design | As built | Reason |
|--------|----------|--------|
| `POST /logs/raw` (text/syslog/logfmt) | `POST /ingest/json` (JSON array, wrapper object, NDJSON) and `POST /ingest/csv` (raw `text/csv` or multipart upload) | The turn-3 requirement was JSON and CSV. The normaliser still parses syslog/Apache timestamps and numeric syslog levels |
| Auto-resolve when rule conditions re-evaluate clear | Auto-resolve after `SW_AUTO_RESOLVE_S` with no new signals | Persistent conditions re-emit every `SW_SIGNAL_COOLDOWN_S` (5 min) < 10 min quiet period, so this is equivalent and detector-agnostic |
| `alembic.ini` | Programmatic Alembic (`python -m app.migrate`) | No ini file to keep in sync; v0.1 databases are auto-stamped at baseline then upgraded with data backfill |
| — | `POST /api/v1/jobs/{analyze,notify,train,retention,probe,rollup}/run` | Operability and demos: run any worker job on demand |
| — | `POST /api/v1/simulator/webhook` (fake Slack, HMAC verification, failure injection) and `simulated` channel kind | Simulated webhook alert service requirement |

### 10.3 ADR-011: IsolationForest + feature-range guard

**Finding (from the end-to-end scenario):** isolation trees cannot split on a feature that never varied
in training. A service with a clean baseline (error_rate exactly 0) let a 60% error rate score as *normal*.
**Decision:** a minute is anomalous if the IsolationForest score exceeds its percentile threshold **or**
any feature is at least `SW_ML_GUARD_Z` (6) robust standard deviations from its training median, using a
per-feature minimum scale (error rate 0.02, latency 10 ms, ...). The forest still catches unusual
*combinations*, and the guard catches out-of-range values on dimensions that never varied in training.
Alerts report which one triggered (`details.trigger`) and the top contributors (|z| ≥ 1 only).
Models are only trained for services with at least `SW_ML_MIN_SAMPLES/2` active minutes.

### 10.4 ADR-012: graceful degradation of the ML layer

**Finding (first run on the developer Mac):** an older scikit-learn next to NumPy 2 crashed the whole API at import
(`ImportError: cannot import name 'ComplexWarning'`). **Decision:** (1) dependency floors `numpy>=1.26, scipy>=1.13,
scikit-learn>=1.5`, so `pip install -U -r requirements.txt` always lands on a compatible set; (2) the scientific stack is
imported defensively. If it fails, ingestion, rules, statistics, incidents and alerts keep working, the IsolationForest
layer is switched off, an `ml.unavailable` error is logged with the fix, `GET /ready` reports `"ml": "unavailable: ..."`,
and ML endpoints answer `503 dependency_unavailable`. A watchdog must degrade, never go dark.

### 10.5 ADR-013: Intelligent, explainable anomaly detection (v0.3.0)

Every detection result carries **anomaly_score** (calibrated 0–100: 50 = detection threshold, 85 = critical threshold,
the same for every detector), **severity** (≥85 critical, ≥50 warning, else info; user rules keep their configured
severity and a down monitor is always critical), **reason** (one sentence with the numbers and the test used),
**evidence** (log lines, top patterns with baseline counts, probe checks, failing traces, ML feature deviations) and
**remediation** (priority-ordered actions, each with *why*: the matched log text or the triggering signal).
The structured statistics are kept in `details.explanation`. Schema: migration `0003` adds
`category, anomaly_score, reason, evidence, remediation` to `anomalies`.

| Requirement | Detector (category) | Method | Why this method |
|-------------|---------------------|--------|-----------------|
| Sudden ERROR spikes | `error_spike` | Poisson tail p-value of the last minute's error count vs a 60-min baseline that excludes the last 3 min; plus dispersion-adjusted z, min count 5, ratio ≥ 3x | Exact for count data. The dispersion guard keeps naturally bursty services quiet |
| Abnormal error-rate increases | `error_rate` | One-sided two-proportion z-test (last 3 min vs 60 min). Score = min(certainty, magnitude) | Needs statistical certainty *and* practical size (≥ 5 points, ≥ 2x) |
| Unusual service behaviour | `behaviour` (iforest, pattern_shift), `traffic`, `latency`, `metric` | IsolationForest + feature-range guard (ADR-011); Jensen–Shannon divergence of the log-template mix; robust z for volume, latency and metrics | The forest catches unusual combinations; the log-mix shift names the messages that changed |
| Repeated failures | `repeated_failure` | Same error template across ≥ 5 distinct minutes of 15 (chronic if 24h lift < 2x, reported as info); monitor flapping (≥ 3 state changes in 30 min); incidents reopened ≥ 2 times | Separates persistent faults (retry and crash loops) from one-off bursts and known noise |
| Correlated incidents | `correlated` | Cascade within an incident (order of first errors, dependency path to the root, failing traces across services); co-occurrence between separate incidents (≤ 3 min apart) with shared traces and hosts | Causal evidence when it exists; says "timing only" when it doesn't. Additive, itemised score |

Incident-level remediation merges all its signals' recommendations (evidence-specific first, then by how many signals
agree). The top action is appended to the incident summary and sent in webhook alerts as *Recommended actions*.
`GET /api/v1/services/{name}/diagnosis` runs every detector for one service without saving anything and returns the
findings plus the current baselines, the ML state and every threshold. That explains why a service is **not** flagged too.

Also fixed: the log-pattern catalog now records **event time** for `first_seen` (capped at receive time), so
backfilled history is not mistaken for new patterns.

### 10.6 Verified behaviour

* 198 tests (unit, API, migrations, worker, end-to-end, dashboard pages via Streamlit AppTest, live acceptance run). The scenario test proves a dependency outage
  becomes **one SEV1 incident, root cause `payments-db`**, with all three detection layers contributing,
  an alert delivered, then auto-resolution and a resolved alert. A clean-baseline test proves no incidents.
* `scripts/simulate.py` live runs: outage, error-burst, latency, new-exception and traffic-drop are all
  detected; the `none` baseline raises 0 signals.

### 10.7 Dashboard as built (v0.4.0, M6)

Six pages via `st.navigation` (callable pages; section 7 was the plan). Monitors and Settings forms were cut, as the
cut list allowed; those are configured through `/docs`.

| Page | Built |
|------|-------|
| **Overview** | Health hero (status, healthy/total services, reasons) · 6 KPI tiles with change vs the previous window of the same length · log volume by level · errors and warnings · error rate by service (top 7 + Other, 5% reference) · anomaly trend by family · anomaly scores vs 50/85 · active incidents by severity · service health grid · active incident list (row click opens the incident) · AI summary of the worst incident |
| **Services** | Health table · per-service KPIs and charts · live diagnosis (findings, baseline vs now, ML state, thresholds) · monitors |
| **Anomalies** | Severity KPIs, trend, scores, categories · table with selectable rows → reason, evidence, statistics, remediation |
| **Incidents** | Status/severity filters, worst first · AI summary + regenerate · ack / resolve / note form · tabs: signals & evidence, supporting logs (patterns + lines from the impact window), timeline chart, remediation |
| **Alert history** | Outcome KPIs · alerts over time · notification table (status, severity, channel, attempts, errors) · simulated webhook payloads |
| **Log explorer** | Text/level/service search · pattern catalog |

**APIs added for it (63 operations in total):**
* `GET /stats/summary`: health, event totals, the previous window's totals, anomalies by severity and category, incidents (active, opened, resolved, MTTA, MTTR) and alerts by status.
* `GET /stats/events|services|anomalies`: SQL-bucketed, zero-filled time series. Bucket = span/90, minimum 60 s; windows up to 31 days.
* `GET /incidents/{id}/logs`: lines at or above `min_level` (default warning) and log patterns from the incident's services, starting 10 minutes before the incident opened.
* `GET /incidents/{id}/summary`: the AI summary.
* `GET /notifications?since=`: now returns channel and incident fields.

**Chart rules** (dataviz method; palette validated with the six-check script on the dark surface `#191919`):
* one y-axis per chart; colour assigned by job, never cycled
* a service keeps its colour slot on every chart, and services beyond the slots borrow unused slots, never the Other grey
* status colours only with text labels; 2 px lines; columns at most about 24 px, with time axes pinned to the selected window
* dashed reference lines named in the right gutter; titles are HTML card headers, so they cannot collide with legends
* every chart has a Table view

Each page runs in an `st.fragment(run_every=…)` when auto-refresh is on. API errors render a panel with the start command instead of a traceback.

### 10.8 ADR-014: AI incident summaries = deterministic narrative + optional LLM

* **Context.** The request asks for AI-generated summaries. The MVP must stay free, offline-capable and testable. It must also not hallucinate during an outage.
* **Decision.** `IncidentNarrator` first collects facts: signals with scores and reasons, per-service traffic and error share since the first error, RCA root cause, cascade order, shared traces, failing probes, remediation and timeline. From those facts the **narrative engine** composes headline, summary, impact, likely cause, confidence with a reason, evidence, next steps and timeline. It is deterministic and free.
  If `SW_LLM_PROVIDER=anthropic`, the same facts go to Claude (`/v1/messages`, default `claude-haiku-5-5`, 20 s timeout, system prompt: use only these facts, never invent). Claude rewrites only the **summary paragraph**. Headline, impact, likely cause, confidence, evidence, next steps and timeline always come from the narrative engine, so nothing the operator acts on is model-generated.
  The result is cached in `incidents.details.ai_summary`, keyed on signal count, occurrences, status, severity and generator. Any LLM error falls back to the narrative text with `llm_error` set, and the UI says so.
* **Consequences.** Summaries are always available and reproducible in tests. LLM cost and latency apply only when opted in, and once per incident change. The cached text holds no relative times, so it never goes stale.

### 10.9 QA/SRE validation (v0.4.1)

Full report: [QA_REPORT.md](QA_REPORT.md).
* `scripts/qa_live.py` is a black-box acceptance run (real uvicorn, real HTTP, throwaway database) and also runs as a pytest test (`-m live`).
* Results: all 63 operations exercised, no 5xx and a clean server log. Healthy datasets stayed quiet and every injected fault was detected, across 6 random datasets.
* Coverage: 94.3% branch, including the API subprocess (`.coveragerc`: `patch = subprocess`).

Defects fixed:

| ID | Change |
|----|--------|
| QA-1 | Dependency cycles are refused (409, the cycle is named) |
| QA-2 | Multipart CSV uploads: early Content-Length check, bounded read, one file per request, temp files always released |
| QA-3 | When severity is held at its peak, the stored reasons keep explaining the peak (plus a "held at" note) |
| QA-4 | Test fixtures close their SQLite engines; the suite runs with zero warnings |

**ADR-015: the dependency graph is a DAG.**
* **Context.** Root-cause analysis picks the *most upstream* implicated service. In a cycle there is no "most upstream", and the result silently degraded to "earliest signal".
* **Decision.** `PUT /services/{name}/dependencies` refuses any edge set that would close a cycle. The 409 names the path, so the operator can see which edge to drop. Traversal stays cycle-safe (visited set, depth cap) for data written before this check.
* **Consequences.** Root causes are well-defined. Genuinely mutual services (callbacks) are modelled by their dominant direction.

