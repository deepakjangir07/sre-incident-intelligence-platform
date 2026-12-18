# SentinelWatch — Prompt Audit Log

| Field | Value |
|-------|-------|
| Timer start (T0) | 2026-12-18 10:23 IST |
| MVP target | 4–6 h |
| Hard cap | 16 h |
| Rule | No manual code edits by the user. Every prompt is logged here verbatim. |

---

## Turn 1 — 2026-12-18 10:23 IST

**Prompt (verbatim):**

> Lead Architect mode: ON. We are building a Python-based, API-first Intelligent Observability & Event Watchdog (SRE) using a free database and a dashboard.
> Rules:
> ● No Manual Edits: You provide all logic and fixes. I will not edit any code.
> ● Audit Log: You must maintain a file named prompts.md. After every turn, update that file (or provide the text block) with the prompt I just used.
> ● Time-Check: Start a timer. Goal is an MVP in 4-6 hours (Max window: 16h). Report 'Elapsed Time' at the end of every response. Acknowledge and let's start.

**Outcome:** Rules acknowledged and the timer started. Architecture decided (FastAPI + SQLite/SQLAlchemy + in-process asyncio scheduler + an API-served dashboard). ADRs and the roadmap are in `docs/ARCHITECTURE.md`. Milestones M0 (scaffold) and M1 (core API: ingest, query, auth, health, log fingerprinting) are built and tested.

**Elapsed at end of turn:** 0h 10m (turn closed 10:33 IST). M0 + M1 done: 27/27 tests passing on Python 3.9, 3.10 and 3.13.

---

## Turn 2 — 2026-12-18 10:39 IST

**Prompt (verbatim):**

> Design a production-quality architecture for SentinelWatch.
>
> Define:
> 1. System architecture and component responsibilities.
> 2. Database schema and relationships.
> 3. REST API endpoints.
> 4. Log ingestion and normalization pipeline.
> 5. Anomaly detection approach.
> 6. Incident correlation and alert workflow.
> 7. Dashboard design.
>
> Use FastAPI, SQLite, SQLAlchemy, Streamlit,
> Plotly and Scikit-learn.
>
> First present the architecture and implementation plan.
> Do not start coding until the plan is presented.

**Outcome:** Production architecture v2 written to `docs/ARCHITECTURE.md`, covering all 7 areas plus cross-cutting concerns and a re-baselined plan (M2–M7, about 5h 50m projected in total). The stack moves to Streamlit + Plotly for the dashboard and scikit-learn IsolationForest for multivariate anomalies. Added a standalone worker with a DB lease, Alembic, scoped keys and a notification outbox. No code changed; waiting for approval to start M2.

**Elapsed at end of turn:** 0h 21m (turn closed 10:44 IST). Design presented; no code changed this turn.

---

## Turn 3 — 2026-12-18 10:44 IST

**Prompt (verbatim):**

> Implement the complete backend.
>
> Requirements:
> - FastAPI REST APIs.
> - SQLite database with SQLAlchemy.
> - Log ingestion from JSON and CSV.
> - Log normalization and validation.
> - Event storage and retrieval.
> - Anomaly detection engine.
> - Incident creation and severity classification.
> - Simulated webhook alert service.
> - Proper exception handling and structured logging.
>
> Use clean architecture and modular Python packages.
> Generate all code and tests yourself.

**Outcome:** Backend v0.2.0 implemented (milestones M2–M5). It has 55 API operations, schema v2 across 18 tables with Alembic migrations (v0.1 databases auto-upgrade with backfill), and JSON/NDJSON/CSV ingestion with normalisation, validation and redaction. Detection has three layers: rules, robust-z statistics, and scikit-learn IsolationForest with a feature-range guard (ADR-011). On top of that: topology-aware correlation, SEV1–4 classification, RCA summaries, the incident lifecycle, an outbox alert dispatcher, and a simulated webhook receiver. Also built: the background worker with a DB lease, HTTP/TCP probes, a structured JSON logging + error envelope, and `scripts/simulate.py`. **127 tests pass** on Python 3.11 and 3.13, including an end-to-end outage → SEV1 → auto-resolve scenario. Bugs caught and fixed during the build: level inference missed `NullPointerException`, a CSV byte-order mark, a SQLAlchemy relationship typing error, IsolationForest blind to constant-in-training features, and `.env.example` inline comments turning into API keys.

**Elapsed at end of turn:** 0h 57m (turn closed 11:20 IST; turn duration 36 min). Backend milestones M2–M5 complete; next is M6 (Streamlit + Plotly dashboard).

---

## Turn 4 — 2026-12-18 11:31 IST

**Prompt (verbatim):**

> Implement intelligent anomaly detection.
>
> Detect:
> 1. Sudden spikes in ERROR events.
> 2. Abnormal error-rate increases.
> 3. Unusual service behaviour.
> 4. Repeated failures and correlated incidents.
>
> Use statistical baselines and Isolation Forest
> where appropriate.
>
> For every detected anomaly provide:
> - Anomaly score.
> - Severity.
> - Detection reason.
> - Supporting log evidence.
> - Recommended remediation.
>
> Ensure detection results are explainable.

**Outcome:** v0.3.0, explainable detection (ADR-013).

| Ask | Detector and method |
|-----|---------------------|
| 1. ERROR spikes | Poisson tail test plus dispersion-adjusted z on per-minute error counts |
| 2. Error-rate increases | One-sided two-proportion z-test; score = min(certainty, magnitude) |
| 3. Unusual behaviour | IsolationForest with feature-range guard and readable contributors; Jensen–Shannon log-mix shift; robust z on traffic, latency and metrics |
| 4a. Repeated failures | Recurring error patterns (chronic ones downgraded to info); flapping monitors; reopening incidents |
| 4b. Correlated incidents | Cascade analysis (order of first errors, dependency path, failing traces across services) and co-occurrence between incidents (shared traces and hosts), with itemised points |

Every anomaly stores a calibrated 0–100 score, severity, reason, evidence (log lines, patterns, checks, traces, ML features) and remediation with a *why* (migration 0003).

Other changes:
- Incident remediation is aggregated, appended to the summary and sent in alerts.
- New endpoints: `GET /anomalies/{id}`, anomaly filters by category and score, and the `GET /services/{name}/diagnosis` dry run.
- Simulator: shared trace IDs and a `recurring` fault.

Fixed along the way:
- The error-spike baseline was contaminated by the spike itself.
- Cascade order now uses first-error time.
- New-pattern severity now follows its score.
- `OutOfMemoryError` keyword matching.
- The pattern catalog's `first_seen` now uses event time, so backfill no longer looks "new".

**144 tests pass** on Python 3.11 and 3.13. Live runs: outage, recurring, traffic-drop, latency and new-exception are all detected with complete explanations (the outage cascade has 30 shared traces); the clean baseline raises 0 signals.

**Elapsed at end of turn:** 1h 27m (turn closed 11:50 IST; turn duration 19 min).

---

## Turn 5 — 2026-12-18 11:49 IST

**Prompt (verbatim):**

> Build a professional Streamlit dashboard.
>
> Include:
> - Overall system health.
> - Total log events.
> - Error and warning counts.
> - Error rate trends.
> - Anomaly detection trends.
> - Service-wise health.
> - Active incident list.
> - Severity distribution.
> - Incident details and supporting logs.
> - Alert history.
> - AI-generated incident summaries.
>
> Use Plotly visualizations and a modern professional observability design.
> Connect the dashboard to FastAPI APIs.

**Outcome:** v0.4.0, MVP complete. A Streamlit + Plotly dashboard (M6) that talks only to the REST API, with six pages.

| Ask | Where |
|-----|-------|
| Overall system health | Overview health card: status, healthy/total services, reasons |
| Total events, errors, warnings | Overview KPI tiles with change vs the previous window; log-volume-by-level and errors/warnings charts |
| Error rate trends | Error rate by service (top 7 + Other, 5% degraded line); per-service chart on Services |
| Anomaly detection trends | Trend by detector family, score scatter vs the 50/85 thresholds, categories; full Anomalies page with explanations |
| Service-wise health | Overview service grid; Services page with health table, KPIs, charts and live diagnosis |
| Active incident list | Overview table (row click opens the incident); Incidents page with status and severity filters |
| Severity distribution | Active incidents by SEV1–SEV4 |
| Incident details and supporting logs | Incident page: header, actions (ack / resolve / note), signals with evidence and remediation, supporting logs (patterns and lines from the impact window), timeline chart |
| Alert history | Outcome KPIs, alerts over time, notification table, simulated webhook payloads |
| AI incident summaries | `GET /incidents/{id}/summary`: fact-grounded narrative engine (always on, free), optional Claude rewrite via `SW_LLM_PROVIDER=anthropic` (ADR-014) |

New APIs: `/stats/summary`, `/stats/events`, `/stats/services`, `/stats/anomalies`, `/incidents/{id}/summary`, `/incidents/{id}/logs`, plus `since` and incident fields on `/notifications` (63 operations in total).

Design: dark theme, a palette validated for colour-blind safety, a service keeps its colour on every chart, status colours always with text labels, a table view for every chart, auto-refresh via `st.fragment`, and a helpful panel when the API is down.

Checked live with simulated outage and recurring-failure data: every page was screenshotted in Chrome and reviewed. Fixed from that review:
- clipped axis labels
- title/legend collisions
- reference labels over data
- a stretched single-bucket bar
- a stray legend
- a status column pushed off-screen
- truncated action buttons
- remediation numbering
- a stale relative time inside cached AI summaries

The tests also caught charts with more than 7 services drawing some in "Other" grey; fixed.

**166 tests pass** on Python 3.11 and 3.13 (22 new: API, chart builders, every page rendered via Streamlit AppTest against the real API, acknowledge from the UI, API-down panel).

**Elapsed at end of turn:** 1h 50m (turn closed 12:13 IST; turn duration 24 min).

---

## Turn 6 — 2026-12-18 13:24 IST

**Prompt (verbatim):**

> Act as a senior QA and SRE engineer.
>
> Validate the entire application.
>
> 1. Test all REST API endpoints.
> 2. Test JSON and CSV ingestion.
> 3. Test anomaly detection with normal and abnormal datasets.
> 4. Validate incident severity classification.
> 5. Test simulated webhook alerts.
> 6. Test dashboard integration.
> 7. Check database persistence.
> 8. Fix every discovered issue yourself.
> 9. Generate pytest test coverage report.
>
> Do not ask me to manually edit code.

**Outcome:** v0.4.1, validated. Full report: `docs/QA_REPORT.md`.

| Ask | Result |
|-----|--------|
| 1. All endpoints | 63/63 operations exercised over real HTTP; every write needs a key; garbage ids and parameters return 4xx; no 5xx |
| 2. JSON / CSV | Aliases, 3 timestamp formats, NDJSON partial accept, CSV BOM/quotes/newlines/delimiters/upload, redaction, unicode, limits |
| 3. Normal vs abnormal | Steady, growing, cron-bursty and sparse traffic: 0 false alarms. Outage, latency, new exception, traffic drop: all detected. Same results on 6 random datasets (915/915 extra checks) |
| 4. Severity | Outage = one SEV1 incident, root cause correct; single-service faults milder; classifier truth table + exhaustive monotonicity test |
| 5. Webhooks | HMAC valid, severity floors, silences, retries then failed, unreachable receiver, forged signature rejected (401) |
| 6. Dashboard | All 6 pages over live HTTP (AppTest) and real Chrome; no exceptions or JS errors; acknowledge from the UI works |
| 7. Persistence | Graceful restart and `kill -9` keep every committed row; schema at head; new read-only `scripts/db_check.py` |
| 8. Fixes | 4 defects: dependency cycles accepted (now 409), multipart uploads leaked temp files and checked size late, held severity showed outdated reasons, test fixtures leaked connections |
| 9. Coverage | 94.3% branch (96.3% lines), up from 91.4%; HTML/XML/text in `reports/` |

New: `scripts/qa_live.py` (black-box acceptance run, also a pytest test), `scripts/db_check.py`, `tests/test_qa_regressions.py`, `tests/test_ops.py`, `tests/test_live_acceptance.py`, `.coveragerc`, `docs/QA_REPORT.md`, `reports/`.

Not done: your live `sentinelwatch.db` could not be copied while the API was running; `python scripts/db_check.py` checks it in place.

**198 tests pass** on Python 3.11 and 3.13 with zero warnings; acceptance run 191/191.

**Elapsed at end of turn:** 3h 34m (turn closed 13:57 IST; turn duration 33 min).
