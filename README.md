# SentinelWatch

API-first **observability and event watchdog** for SRE work, built with Python, FastAPI, SQLite + SQLAlchemy and scikit-learn.
It ingests logs and metrics, probes your endpoints, detects anomalies three ways, correlates them into incidents with a
SEV1–SEV4 severity and a root-cause hint, and sends webhook alerts.

> **v0.4.1**: MVP complete and QA-validated. Backend (M0–M5) with explainable anomaly detection, plus a Streamlit + Plotly observability dashboard (M6) with AI incident summaries. 198 tests, 94% branch coverage, black-box acceptance run 191/191: see [docs/QA_REPORT.md](docs/QA_REPORT.md).
> Design and decisions: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · Build audit log: [`prompts.md`](prompts.md)

## Quickstart (macOS / Linux, Python 3.10+)

Always use the project virtualenv, and call tools through `python -m`. That guarantees pip, pytest and uvicorn
all use the same interpreter, never a global pyenv/Homebrew Python with older packages.

```bash
cd ~/Projects/Research/sentinelwatch
python3 -m venv .venv                       # once
source .venv/bin/activate                   # every new terminal
python -m pip install -U -r requirements.txt
python -m pytest                            # 198 tests incl. a live acceptance run, about 50 s
python -m uvicorn app.main:app --reload     # http://127.0.0.1:8000/docs
```

In a **second terminal** (activate the venv again), start the dashboard:

```bash
python -m streamlit run dashboard/app.py     # http://localhost:8501
```

Check with `which python`: it must print `.../sentinelwatch/.venv/bin/python`.

> **Troubleshooting.** `ImportError: cannot import name 'ComplexWarning'` or `numpy.dtype size changed` means an old
> scikit-learn is sitting next to NumPy 2 in whatever Python you ran. Run the activate and `pip install -U` lines above.
> SentinelWatch still starts in that state with the ML layer switched off, and `GET /ready` shows `"ml": "unavailable: ..."`.

On first start the API **migrates the database automatically**. Existing v0.1 databases are upgraded in place and keep their data.
It also seeds a `simulated-webhook` alert channel and two default rules, and runs the background worker inside the API process.

**See it work.** In a second terminal (run `source .venv/bin/activate` first), run:

```bash
python scripts/simulate.py --fault outage
```

The script backfills 4 hours of traffic, trains the ML models and breaks the payments database. It then prints the incident SentinelWatch opened:

```
#1 [SEV1] High error rate: error rate 45.0% > 10% on checkout
  root cause: payments-db   status: open   signals: 8
  summary: ... Likely root cause: payments-db (most upstream affected service, monitor down).
  Monitors down: payments-db-tcp. Top error patterns: [checkout] Connection refused to <IP> ... ×54 (new) ...
  ML contributors: error_rate +50.0σ, error_rate_5m +30.0σ.
Simulated webhook received 1 recent alert(s):  [SEV1] OPENED: High error rate ...
```

Other faults: `--fault error-burst | latency | new-exception | traffic-drop | recurring | none`. Each anomaly is printed with its score, reason, evidence and recommended fix.
Then open the dashboard at http://localhost:8501: the overview turns **Critical** and the incident page shows the AI summary.

## Dashboard

A dark, operator-focused Streamlit app that reads everything from the REST API (it never touches the database).
The sidebar holds the time range (15 min to 7 days), a service filter and auto-refresh (10 s / 30 s / 1 min).

| Page | What you see |
|------|--------------|
| **Overview** | Overall system health with reasons · total events, errors, warnings, error rate, active incidents and anomalies with change vs the previous window · log volume by level · errors and warnings · error rate by service with the 5% degraded line · anomaly trend by family · anomaly scores against the 50/85 thresholds · active incidents by severity · service health grid · active incident list (click a row to open it) · AI summary of the most severe incident |
| **Services** | Health table for every service · per-service KPIs, volume and error-rate charts · live **diagnosis** (why it is or isn't flagged, baseline vs now, ML state) · monitors |
| **Anomalies** | Counts by severity · trend · score scatter · categories · table of every anomaly; select one for its reason, evidence, statistics and remediation |
| **Incidents** | Filter by status and severity · **AI incident summary** (headline, impact, likely cause, next steps, confidence) · acknowledge / resolve / add note · tabs for signals with evidence, **supporting logs** (patterns + log lines from the impact window), timeline chart, remediation |
| **Alert history** | Delivered / retrying / failed / suppressed counts · alerts over time · every notification with channel, incident and error · what the simulated webhook received, payload included |
| **Log explorer** | Search messages by text, level and service · the log-pattern catalog |

Every chart has a **Table view** with the same numbers. Colours follow one validated palette. Status colours (healthy, degraded, down; SEV1–SEV4) always come with a text label, and a service keeps its colour on every chart.

**AI incident summaries.** `GET /api/v1/incidents/{id}/summary` always returns a summary from the built-in narrative engine,
which is deterministic, offline and free and works only from facts SentinelWatch collected: signals, traffic, root cause, cascade, timeline and remediation.
Set `SW_LLM_PROVIDER=anthropic` and `SW_LLM_API_KEY` to have Claude (`SW_LLM_MODEL`, default `claude-haiku-5-5`) rewrite the summary paragraph from the same facts. Impact, likely cause, next steps and evidence always stay deterministic.
If the call fails, the dashboard keeps the narrative-engine version and says why. Summaries are cached until the incident changes.

The dashboard connects to `SW_DASHBOARD_API_URL` (default `http://127.0.0.1:8000`) and acts with `SW_DASHBOARD_API_KEY`.
If the API is down it shows how to start it instead of failing.

## What it does

| Stage | How |
|-------|-----|
| **Ingest** | Typed `POST /events` and `/metrics` (single or batch). Lenient **`POST /ingest/json`** accepts an array, `{"events": [...]}` or NDJSON. **`POST /ingest/csv`** accepts a raw body or a multipart `file`. Lenient endpoints accept valid records and report each rejected one with a reason |
| **Normalise and validate** | Field aliases (`msg`, `svc`, `@timestamp`, `lvl`, `trace.id` ...). Timestamps as ISO-8601, epoch s/ms/µs/ns, Apache or syslog, all stored in UTC. Levels by name, alias, syslog 0–7 or Python 10–50, inferred from the message if missing. Nested objects are flattened |
| **Redact** | Emails, bearer tokens, JWTs, `password=`/`api_key=`, AWS keys and Luhn-valid card numbers are masked **before** storage |
| **Fingerprint** | `User 42 failed login from 10.0.0.1` is stored as `User <NUM> failed login from <IP>`. Patterns are catalogued so that **new error patterns** can be detected and noisy ones muted |
| **Watch** | HTTP and TCP monitors (status code, keyword, timeout) run by the background worker |
| **Detect** | **ERROR spikes** (Poisson test) · **error-rate increases** (two-proportion z-test) · **unusual behaviour** (scikit-learn IsolationForest + log-mix shift + robust z on traffic, latency and metrics) · **repeated failures** (recurring patterns, flapping probes, reopening incidents) · **correlated incidents** (cascades and co-occurrence backed by shared traces) · user rules |
| **Explain** | Every anomaly has a **0–100 score** (50 = threshold, 85 = critical), **severity**, a **reason** with the numbers and test used, **evidence** (log lines, patterns, probe checks, traces, ML deviations) and **remediation** steps that say why. `GET /services/{name}/diagnosis` explains why a service is or isn't flagged |
| **Correlate** | Signals are grouped into one incident by dedup key, by service within 10 minutes, or along the **dependency graph**. The root cause is the most upstream affected service. A recurrence within 30 minutes reopens the old incident |
| **Classify** | Base SEV2 for critical signals, SEV3 for warnings, SEV4 for info. One step worse for business-critical services, a blast radius of 3+ services, or 30+ minutes ongoing; one step milder for low-criticality services. Each step is recorded as a reason |
| **Alert** | Transactional outbox with retries and exponential backoff. Silences suppress alerts. Channels: `webhook` (HMAC-signed), `simulated` (built-in fake Slack) or `log` |
| **Lifecycle** | Acknowledge, resolve and add notes through the API. Incidents auto-resolve after 10 quiet minutes, and unacknowledged SEV1/SEV2 incidents escalate after 15 minutes. Every step goes on the timeline, which feeds MTTA and MTTR |

## API at a glance (63 operations, all documented at `/docs`)

| Area | Endpoints |
|------|-----------|
| Ingest | `POST /api/v1/events[/batch]` · `/metrics[/batch]` · `/ingest/json` · `/ingest/csv` |
| Query | `GET /api/v1/events` · `/events/{id}` · `/events/patterns` · `/patterns` (+`PATCH` to mute) · `/metrics` · `/metrics/series` |
| Services | `GET /api/v1/services[/{name}]` (health) · `PATCH /services/{name}` · `GET/PUT /services/{name}/dependencies` (cycles are refused with 409) |
| Watchdog | `/api/v1/monitors` CRUD · `/monitors/{id}/results` · `POST /monitors/{id}/run` |
| Detection | `/api/v1/rules` CRUD · `GET /anomalies?category=&min_score=&order=score` · `GET /anomalies/{id}` · `GET /services/{name}/diagnosis` · `GET /ml/models` · `POST /ml/train?service=` |
| Incidents | `GET /api/v1/incidents[/{id}]` · `GET /incidents/{id}/summary?refresh=` (AI summary) · `GET /incidents/{id}/logs?min_level=` (supporting logs) · `POST /incidents/{id}/ack` · `/resolve` · `/notes` |
| Alerts | `/api/v1/channels` CRUD · `POST /channels/{id}/test` · `GET /notifications?since=` (alert history) · `/silences` |
| Stats | `GET /api/v1/stats/summary` (health, totals, deltas, MTTA/MTTR) · `/stats/events` · `/stats/services` · `/stats/anomalies` (time series, `since=15m..31d`) |
| Simulator | `POST /api/v1/simulator/webhook` (fake Slack) · `GET /simulator/webhook/deliveries` |
| Ops | `GET /api/v1/overview` · `POST /api/v1/jobs/{analyze\|notify\|train\|retention\|probe\|rollup}/run` · `/health` · `/ready` · `/internal/stats` |

**Auth:** send `X-API-Key`. **Admin** keys (`SW_API_KEYS`, default `dev-key-change-me`) can do everything. **Ingest** keys (`SW_INGEST_KEYS`) can only push telemetry. Reads are open unless `SW_REQUIRE_AUTH_FOR_READS=true`.
**Errors** always look like `{"error": {"code": "...", "message": "...", "details": ...}, "request_id": "..."}`. The `X-Request-ID` header is echoed back and appears in every log line.

### Examples

```bash
KEY='X-API-Key: dev-key-change-me'

# heterogeneous JSON logs
curl -X POST localhost:8000/api/v1/ingest/json -H "$KEY" -H 'Content-Type: application/json' \
  -d '[{"@timestamp":1797588000123,"svc":"orders","lvl":"ERR","msg":"DB timeout","trace":{"id":"t-1"}}]'

# CSV file upload, with a default service for rows that lack one
curl -X POST 'localhost:8000/api/v1/ingest/csv?service=billing' -H "$KEY" -F file=@logs.csv

# declare a dependency, add a probe, then look at incidents
curl -X PUT localhost:8000/api/v1/services/checkout/dependencies -H "$KEY" -H 'Content-Type: application/json' -d '{"depends_on":["payments-db"]}'
curl -X POST localhost:8000/api/v1/monitors -H "$KEY" -H 'Content-Type: application/json' \
  -d '{"name":"shop","service":"checkout","target":"https://example.com/health"}'
curl 'localhost:8000/api/v1/incidents?status=active'
```

## Configuration (env vars, prefix `SW_`, or a `.env` file)

| Setting | Default | Meaning |
|---------|---------|---------|
| `SW_DATABASE_URL` | `sqlite:///./sentinelwatch.db` | Use Postgres (e.g. Neon or Supabase free tier) with no code change |
| `SW_API_KEYS` / `SW_INGEST_KEYS` | `dev-key-change-me` / empty | Admin and ingest-only keys (comma-separated) |
| `SW_EMBEDDED_WORKER` | `true` | Run the scheduler inside the API. Set `false` and run `python -m app.worker` for production |
| `SW_LOG_FORMAT` / `SW_LOG_LEVEL` | `json` / `INFO` | `console` gives human-readable logs |
| `SW_WEBHOOK_SECRET` | empty | Enables HMAC-SHA256 `X-SentinelWatch-Signature` on outgoing webhooks |
| `SW_ML_MIN_SAMPLES` | `240` | Minutes of history needed before an IsolationForest model is trained (4h) |
| `SW_AUTO_RESOLVE_S` / `SW_ESCALATE_AFTER_S` | `600` / `900` | Incident lifecycle timings |
| `SW_LLM_PROVIDER` / `SW_LLM_API_KEY` / `SW_LLM_MODEL` | `none` / empty / `claude-haiku-5-5` | Optional Claude rewrite of AI incident summaries |
| `SW_DASHBOARD_API_URL` / `SW_DASHBOARD_API_KEY` | `http://127.0.0.1:8000` / `dev-key-change-me` | Where the dashboard finds the API, and the admin key it acts with |

See [`.env.example`](.env.example) for the full list.

## Testing and QA

```bash
python -m pytest                                # everything, incl. the live acceptance run (~50 s)
python -m pytest -m "not live"                  # unit + integration only (~15 s)
python -m pytest --cov --cov-report=html        # coverage report -> reports/coverage-html/index.html
python scripts/qa_live.py --dashboard           # black-box acceptance: real API process, real HTTP, 191 checks
python scripts/qa_live.py --seed 3              # the same run on a different random dataset
python scripts/db_check.py                      # read-only health check of ./sentinelwatch.db (safe while running)
```

`qa_live.py` starts its own API on a throwaway database, so it never touches your data. It covers:
* every endpoint, auth scopes and limits
* JSON and CSV edge cases
* healthy datasets that must stay quiet (steady, growing, cron-bursty, sparse) and faults that must be caught (dependency outage, latency regression, new exception, traffic drop)
* severity and root cause, webhook signatures, retries, silences and severity floors
* the incident workflow, restart and `kill -9` durability, and the dashboard

Results and the defects it found: [docs/QA_REPORT.md](docs/QA_REPORT.md).

## Layout

```
app/
  main.py container.py config.py db.py models.py migrate.py  composition root, config, ORM, migrations
  api/            REST routers (thin)
  contracts/      Pydantic request/response models per domain
  ingestion/      parsers (JSON/NDJSON/CSV) -> normalizer -> redactor -> writer
  detection/      statistical, behaviour, repeated, correlation, ML detectors + scoring, evidence, remediation, explainer
  incidents/      correlator, severity classifier, RCA, topology, lifecycle, AI narrative
  notifications/  outbox, dispatcher, senders (webhook/simulated/log), payloads
  monitoring/     HTTP/TCP prober
  worker/         scheduler, DB lease, standalone entry point
  catalog/        service health, overview KPIs and dashboard statistics
  core/           exceptions, structured logging, levels, fingerprinting, time helpers
  migrations/     Alembic revisions (0001 baseline v0.1, 0002 schema v2, 0003 explainable anomalies)
dashboard/
  app.py          Streamlit entry point (navigation, theme)
  client.py       typed REST client with short-lived caching
  charts.py       pure Plotly figure builders (unit-tested)
  theme.py common.py views/   palette and CSS, shared layout, one module per page
.streamlit/       dark theme config
tests/            198 tests incl. end-to-end incident scenario, every dashboard page, and the live acceptance run
scripts/          simulate.py (traffic + fault injection), qa_live.py (black-box acceptance), db_check.py (read-only DB health), smoke.sh
reports/          coverage report (HTML, XML, text) and the acceptance run's check list
docs/             ARCHITECTURE.md, QA_REPORT.md
```
