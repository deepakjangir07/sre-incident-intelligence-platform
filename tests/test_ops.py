"""Operational paths: migration CLI, first-start seeding, retention, console logging, dashboard entry point."""

import logging
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path

from sqlalchemy import func, select
from streamlit.testing.v1 import AppTest

from app.config import Settings
from app.core.logging import ConsoleFormatter, configure_logging, get_logger, request_id_ctx
from app.core.timeutil import utcnow
from app.maintenance import DEFAULT_RULES, purge_expired, seed_defaults
from app.migrate import main as migrate_main
from app.models import AlertRule, Anomaly, Event, MetricPoint, NotificationChannel
from dashboard import client as dash_client
from tests.test_dashboard_api import _incident


def test_migration_cli_upgrades_to_head_and_is_idempotent(tmp_path, monkeypatch, capsys):
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    monkeypatch.setenv("SW_DATABASE_URL", url)
    assert migrate_main([]) == 0 and "migrated to 0003" in capsys.readouterr().out
    assert migrate_main([]) == 0 and "migrated to 0003" in capsys.readouterr().out  # second run is a no-op
    assert migrate_main(["current"]) == 0 and capsys.readouterr().out.strip() == "0003"
    with closing(sqlite3.connect(tmp_path / "cli.db")) as con:
        tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
    assert {"events", "incidents", "anomalies", "notifications", "alembic_version", "worker_leases"} <= tables


def test_first_start_seeds_defaults_once(db):
    assert seed_defaults(db) == {"channels": 1, "rules": len(DEFAULT_RULES)}
    assert seed_defaults(db) == {"channels": 0, "rules": 0}  # never duplicates or overwrites user config
    assert db.scalar(select(func.count(NotificationChannel.id))) == 1
    assert db.scalar(select(func.count(AlertRule.id))) == len(DEFAULT_RULES)


def test_retention_purges_only_expired_rows(container, db):
    now = utcnow()
    s = container.settings
    db.add_all([
        Event(ts=now - timedelta(days=s.retention_events_days + 1), received_at=now, service="r", level="info",
              severity_num=1, message="old", template="old", fingerprint="f1", attributes={}),
        Event(ts=now - timedelta(days=1), received_at=now, service="r", level="info", severity_num=1, message="new",
              template="new", fingerprint="f2", attributes={}),
        MetricPoint(ts=now - timedelta(days=s.retention_metrics_days + 1), service="r", name="m", value=1.0, tags={}),
        MetricPoint(ts=now, service="r", name="m", value=2.0, tags={}),
    ])
    db.commit()
    removed = purge_expired(db, s, now)
    assert removed["events"] == 1 and removed["metric_points"] == 1
    assert [e.message for e in db.scalars(select(Event)).all()] == ["new"]
    assert db.scalar(select(func.count(MetricPoint.id))) == 1


def test_retention_job_over_the_api(client, auth, container):
    _incident(container)
    r = client.post("/api/v1/jobs/retention/run", headers=auth)
    assert r.status_code == 200 and set(r.json()["result"]) >= {"events", "metric_points", "anomalies"}
    with container.db.session_scope() as s:
        assert s.scalar(select(func.count(Anomaly.id))) >= 1  # fresh anomalies are kept


def test_console_log_format_includes_fields_request_id_and_traceback():
    fmt = ConsoleFormatter()
    token = request_id_ctx.set("req-123")
    try:
        record = logging.LogRecord("sentinelwatch.test", logging.ERROR, __file__, 1, "job.failed", None, None)
        record.job = "analyze"
        try:
            raise RuntimeError("boom")
        except RuntimeError:
            import sys
            record.exc_info = sys.exc_info()
        line = fmt.format(record)
    finally:
        request_id_ctx.reset(token)
    assert "ERROR" in line and "job.failed" in line and "job=analyze" in line and "request_id=req-123" in line
    assert "RuntimeError: boom" in line


def test_configure_logging_console_mode(capsys):
    configure_logging("INFO", "console")
    try:
        get_logger("sentinelwatch.test").info("hello.console", extra={"n": 1})
        out = capsys.readouterr().out
        assert "hello.console" in out and "n=1" in out
    finally:
        configure_logging("WARNING", "json")


def test_key_lists_ignore_blanks_and_whitespace(tmp_path):
    s = Settings(_env_file=None, api_keys=" a , b ,", ingest_keys=" ", cors_origins="https://x.example, ",
                 database_url=f"sqlite:///{tmp_path}/x.db")
    assert s.admin_key_set == {"a", "b"} and s.ingest_key_set == set()  # an empty key must never authenticate
    assert s.cors_origin_list == ["https://x.example"]


def test_dashboard_entry_point_runs_navigation(client, auth, container, monkeypatch):
    monkeypatch.setenv("SW_DASHBOARD_API_KEY", auth["X-API-Key"])
    _incident(container)
    dash_client.set_http_client(client)
    dash_client._cached_get.clear()
    try:
        at = AppTest.from_file(str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py"), default_timeout=60).run()
        assert not at.exception, at.exception
        assert at.sidebar  # time range, service filter and refresh controls
    finally:
        dash_client.set_http_client(None)
        dash_client._cached_get.clear()


def test_backwards_compatible_shims_still_import():
    import app.core.ingest as legacy_ingest
    import app.schemas as legacy_schemas

    assert legacy_schemas and legacy_ingest
