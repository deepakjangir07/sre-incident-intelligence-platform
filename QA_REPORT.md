# SentinelWatch — QA / SRE Validation Report (v0.4.1)

> Date: 2026-12-18 · Scope: the whole application (API, ingestion, detection, incidents, alerts, dashboard, storage)
> Verdict: **pass.** 4 defects found and fixed, each with a regression test. 198 automated tests pass on
> Python 3.11 and 3.13, the black-box acceptance run passes 191/191 checks, and branch coverage is **94.3%**.

---

## 1. How the application was validated

| Layer | Tool | What it proves |
|-------|------|----------------|
| Unit and integration | `pytest` (198 tests, in-process API on a temp SQLite file) | Each component behaves to spec, including edge cases and error paths |
| **Black-box acceptance** | `scripts/qa_live.py`: starts a real `uvicorn` process on a temp database and drives it **only over HTTP** | The deployed system works end to end, with no 5xx and a clean server log |
| Robustness | The same acceptance run on **5 more random datasets** (`--seed 1..5`) | Detection results are not luck: 915/915 checks passed |
| Dashboard | Streamlit AppTest against the live API, plus real Chrome (Playwright) | Every page renders from real API data; actions work from the UI |
| Storage | Graceful restart, `kill -9`, migration CLI, `scripts/db_check.py` | Committed data survives crashes; the schema is at head; no orphaned rows |
| Coverage | `pytest-cov`, branch mode, including the API **subprocess** of the acceptance run | Which code the tests actually execute |

The acceptance run never touches your database: it creates and deletes its own.

---

## 2. Results by requirement

### 2.1 All REST API endpoints

* **63/63 OpenAPI operations exercised** over real HTTP, verified automatically against `/openapi.json`.
* **Security:**
  * Every state-changing operation refuses anonymous callers (401). The one exception is the simulated webhook *receiver*, which verifies HMAC signatures instead.
  * Ingest keys are refused on admin routes (403).
  * The channel list is admin-only, because webhook targets may embed secrets.
* **Robustness:**
  * Garbage ids (`0`, `-1`, `999999999`, `abc`, 300 characters) return 404 or 422 and never 5xx.
  * Bad parameters return 422: negative or huge `limit`, an unparseable `since`, windows over 31 days, `bucket_s=0`, `min_score=500`, unknown severity or job.
  * Malformed JSON returns 422 in the standard error envelope.
* **Limits:**
  * A batch over `SW_MAX_BATCH_SIZE` returns 413.
  * A body over `SW_MAX_UPLOAD_BYTES` returns 413 for JSON, raw CSV and **multipart** uploads.
  * `NaN` metric values are rejected.
* **Injection:**
  * SQL-like text in searches is treated as data.
  * `%` and `_` are matched literally, not as SQL wildcards.
* **Tracing:** `X-Request-ID` is echoed and `X-Response-Time-ms` is present.

### 2.2 JSON and CSV ingestion

| Input | Result |
|-------|--------|
| JSON array with field aliases (`msg`, `svc`, `severity`, `time`, `traceId`) and ISO / epoch-ms / epoch-s timestamps | Accepted and normalised (`ERR` → `error`, `warn` → `warning`) |
| Record without a service | Rejected with a reason; the rest of the batch is kept |
| Wrapper object `{"events": [...]}`, `?service=` default | Accepted |
| NDJSON with a broken line | Good lines kept, the broken line reported |
| Empty body | 4xx |
| CSV with BOM, quoted comma, quoted newline, empty timestamp (uses now) | Accepted (3/3) |
| CSV row without a service | Rejected with its line number |
| CSV with `;` delimiter and header aliases, multipart upload | Accepted |
| CSV with a header only / no message column | 0 accepted / 4xx, never 5xx |
| Emails, card numbers, `password=`, Bearer tokens | **Redacted before storage** |
| Unicode (`✓ 日本語 🚀`) | Preserved |

### 2.3 Anomaly detection: normal and abnormal datasets

The run builds **4.5 hours of realistic history** (~34,000 events and per-minute latency metrics) and trains IsolationForest models for every service. Then:

| Normal dataset (must stay quiet) | Result, 6 seeds |
|----------------------------------|-----------------|
| Steady traffic with Poisson noise, 3% warnings, rare known errors (4 services) | 0 warning/critical anomalies, 0 incidents |
| Traffic that **doubles** over the window | Quiet |
| **Cron bursts**: 5× volume for one minute every 15 min, with a burst in the most recent minute | Quiet |
| **Sparse** service (2 events/min) with an occasional known error | Quiet |
| Service diagnosis (`/services/{name}/diagnosis`) for all 7 | `normal` |

| Abnormal dataset (must be detected) | Detected as, 6 seeds |
|-------------------------------------|----------------------|
| Dependency outage: `qa-db` refuses connections; `qa-api` and `qa-web` fail on the **same traces** | error spike / error rate on all three + **correlated cascade** |
| Latency regression on `qa-search` (120 → 950 ms, no errors) | latency / metric anomaly |
| Brand-new exception on the sparse service | `new_pattern` |
| Traffic drop to ~0 on `qa-drop` | `traffic` |

In every run, every anomaly carried a score, reason, evidence and remediation.

### 2.4 Incident severity classification

* **Live run:**
  * The 3-service outage becomes **exactly one incident, SEV1**, with root cause **`qa-db`** (the upstream dependency).
  * Its severity reasons cite the blast radius and the business-critical service.
  * The single-service faults (latency, new exception, traffic drop) get their own incidents, all milder than SEV1.
* **Unit tests:**
  * a 12-row truth table of the classifier;
  * an **exhaustive monotonicity check** (144 input combinations): a worse signal, more critical service, wider blast radius or longer duration never produces a milder incident;
  * every modifier is explained in the reasons;
  * SEV1/SEV2 incidents left unacknowledged are escalated.

### 2.5 Simulated webhook alerts

| Scenario | Result |
|----------|--------|
| Healthy receiver | Opened and resolved alerts delivered, every one with a **valid HMAC-SHA256 signature**; the payload names the incident, severity and root cause |
| Channel with `min_severity=sev1` | Receives the SEV1 outage; never receives milder incidents |
| Active silence on a service | Its notifications are recorded as `suppressed`, not sent |
| Receiver answering 503 | Retried with exponential backoff, then `failed` after `SW_NOTIFY_MAX_ATTEMPTS` |
| Unreachable receiver (connection refused) | Error recorded; the notifier and the API keep working |
| **Forged signature** sent to the receiver | **Rejected with 401** and logged as invalid |
| Channel test, update, disable, delete; duplicate name (409); webhook without target (422) | As specified |

### 2.6 Dashboard integration

* Every page renders through the live HTTP API with no exceptions and no error panels: Overview, Services, Incidents, Anomalies, Alert history and Log explorer. The navigation entry point (`dashboard/app.py`) loads too.
* **Real Chrome** shows the same pages with no JavaScript errors. Charts are present: Overview 6, Anomalies 3, Services 2, Incidents 1, Alerts 1.
* **Acknowledge from the UI** changes the incident state in the API.
* With the API stopped, the dashboard shows a "how to start it" panel instead of a traceback.

### 2.7 Database persistence

| Check | Result |
|-------|--------|
| Graceful restart (SIGTERM) | Event, incident, anomaly, channel, notification and monitor counts identical; incident detail identical |
| **`kill -9`** immediately after a `201` | The committed event is present after restart (WAL durability) |
| Schema after restart | At migration head (`0003`); `python -m app.migrate` is idempotent |
| `scripts/db_check.py` on the acceptance database | integrity_check ok, foreign keys ok, WAL mode, revision = head, no orphaned rows |
| Legacy v0.1 database | Stamped and upgraded with data backfill (existing test) |

> Your own `sentinelwatch.db` could not be copied off your Mac while the API was running (the transfer
> failed twice). Run **`python scripts/db_check.py`** in the project folder to apply the same read-only checks to it.

---

## 3. Defects found and fixed

| ID | Severity | Defect | Fix | Regression test |
|----|----------|--------|-----|-----------------|
| **QA-1** | Medium | `PUT /services/{name}/dependencies` accepted **cycles** (db → web → api → db). Root-cause analysis relies on "most upstream" and silently fell back to "earliest signal", so the named root cause could be wrong. | Reject with **409** and name the cycle (`qa-db -> qa-web -> qa-api -> qa-db`). Fan-outs, shared dependencies and edge replacement are still allowed. | `test_dependency_cycle_is_rejected_with_the_cycle_named`, `test_acyclic_shapes_are_still_accepted` |
| **QA-2** | Medium | **Multipart CSV uploads**: (a) the spooled temp files were never closed, leaking a file handle per upload until garbage collection; (b) the size limit was checked only after the whole file was read into memory; (c) any number of files per request. | Refuse early on Content-Length; bounded read (`max + 1` bytes); one file per request (400 otherwise); the form is always closed. | `test_multipart_upload_limits_and_cleanup` + a 12.6 MB live upload → 413 |
| **QA-3** | Low | Severity never lowers while an incident is active, but its **reasons were recomputed**. After, for example, a service's criticality was lowered, a SEV1 incident could show reasons that justify only SEV3. | When severity is held, keep the reasons that justified the peak and add one note: "held at sev1 … current evidence alone would be sev3". | `test_held_severity_keeps_the_reasons_that_justified_it` |
| **QA-4** | Low (tests) | Test fixtures left SQLite connections open (34 `ResourceWarning`s). These could mask real leaks. Production already closed them on shutdown. | Fixtures dispose their engines; **the suite now runs with zero warnings**. | Whole suite with `-W default` |

**Checked and found correct (no change):**
* a second acknowledge returns 200 and records nothing new (idempotent, safe for client retries);
* a second resolve, or acknowledging a resolved incident, returns 409;
* the receiver's 401 for forged signatures;
* duplicate dependencies are de-duplicated;
* a probe job skips monitors that are not yet due.

---

## 4. Coverage

`python -m pytest --cov` (branch coverage; also measures the API process the acceptance run starts):

| Area | Lines | Branches | Combined |
|------|------:|---------:|---------:|
| API routers (`app/api`) | 97.8% | 86.2% | 96.1% |
| Contracts and models | 99.1% / 100% | 84.0% | 98.0% |
| Detection (`app/detection`) | 96.2% | 88.1% | 94.4% |
| Incidents (`app/incidents`) | 95.6% | 84.3% | 93.0% |
| Ingestion (`app/ingestion`) | 94.0% | 87.9% | 92.5% |
| Notifications | 97.0% | 89.3% | 95.9% |
| Catalog and stats | 94.6% | 86.2% | 92.4% |
| Worker, monitoring, maintenance, migrations CLI | 96.7–100% | 90–100% | 95.8–100% |
| Dashboard (entry point, charts, client, pages, theme) | 89–100% | 50–100% | 86–100% |
| **Total** (5,728 statements, 1,188 branches) | **96.3%** | **84.6%** | **94.3%** |

Baseline before this validation: 91.4%. The lowest remaining area is `app/migrations/env.py` (65%): Alembic's offline-mode branch, which SentinelWatch never uses.

Reports: `reports/coverage.txt` (per file, with missing lines), `reports/coverage.xml` (Cobertura, for CI) and **`reports/coverage-html/index.html`** (browsable, with branch highlighting). `reports/qa_live.json` is the acceptance run's check-by-check record.

---

## 5. Reproduce

```bash
python -m pip install -U -r requirements.txt
python -m pytest                                    # 198 tests incl. the live acceptance run, ~50 s
python -m pytest -m "not live"                      # skip the live run, ~15 s
python -m pytest --cov --cov-report=html            # coverage -> reports/coverage-html/index.html
python scripts/qa_live.py --dashboard               # black-box acceptance run, prints every check
python scripts/qa_live.py --seed 3                  # the same run on a different random dataset
python scripts/db_check.py                          # read-only health check of ./sentinelwatch.db
```

## 6. Limits of this validation

* The detection datasets are synthetic, though realistic: noise, trends, cron bursts, sparse services, shared traces. Thresholds may need tuning on real traffic. `/services/{name}/diagnosis` shows why a service is or isn't flagged.
* The acceptance run uses a 1-second retry backoff to observe the full retry cycle quickly; production defaults to 30 s.
* Throughput was measured on one host: bulk ingestion over HTTP at about **12,800 events/s** into SQLite. This is not a load test. SQLite allows one writer at a time; use Postgres via `SW_DATABASE_URL` beyond a single node.
