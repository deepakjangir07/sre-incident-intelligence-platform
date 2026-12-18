"""Read-only health check of a SentinelWatch SQLite database (safe while the API is running).

    python scripts/db_check.py                       # ./sentinelwatch.db
    python scripts/db_check.py path/to/other.db

Checks: SQLite integrity, foreign keys, schema revision vs the code's head, orphaned rows, WAL mode, and a
summary of what is stored. Opens the file read-only, so it never changes or locks out the running service.
Exit code 0 when every check passes.
"""

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLES = ["services", "events", "metric_points", "log_patterns", "service_stats_1m", "monitors", "check_results", "alert_rules",
          "anomalies", "incidents", "incident_timeline", "notification_channels", "notifications", "silences", "ml_models",
          "service_dependencies", "webhook_deliveries", "worker_leases"]
ORPHANS = {
    "anomalies -> incidents": "SELECT count(*) FROM anomalies a WHERE a.incident_id IS NOT NULL AND NOT EXISTS "
                              "(SELECT 1 FROM incidents i WHERE i.id = a.incident_id)",
    "incident_timeline -> incidents": "SELECT count(*) FROM incident_timeline t WHERE NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = t.incident_id)",
    "notifications -> incidents": "SELECT count(*) FROM notifications n WHERE NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = n.incident_id)",
    "check_results -> monitors": "SELECT count(*) FROM check_results c WHERE NOT EXISTS (SELECT 1 FROM monitors m WHERE m.id = c.monitor_id)",
}


def code_head() -> str:
    versions = sorted(p.name.split("_")[0] for p in (ROOT / "app" / "migrations" / "versions").glob("[0-9]*_*.py"))
    return versions[-1] if versions else "?"


def main(argv) -> int:
    path = Path(argv[0] if argv else ROOT / "sentinelwatch.db").resolve()
    if not path.exists():
        print(f"FAIL  database not found: {path}")
        return 2
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    failures = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal failures
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name}{'' if ok or not detail else '  ->  ' + detail}")

    print(f"database: {path} ({path.stat().st_size / 1e6:.1f} MB"
          + (f", WAL {Path(str(path) + '-wal').stat().st_size / 1e6:.1f} MB" if Path(str(path) + "-wal").exists() else "") + ")\n")
    result = con.execute("PRAGMA integrity_check").fetchall()
    check("SQLite integrity_check", result == [("ok",)], str(result[:5]))
    fk = con.execute("PRAGMA foreign_key_check").fetchall()
    check("foreign keys consistent", not fk, str(fk[:5]))
    mode = con.execute("PRAGMA journal_mode").fetchone()[0]
    check("journal mode is WAL (concurrent readers, crash-safe commits)", mode.lower() == "wal", mode)
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    revision = con.execute("SELECT version_num FROM alembic_version").fetchone()[0] if "alembic_version" in tables else None
    head = code_head()
    check(f"schema revision {revision} matches the code's head {head}", revision == head,
          "start the API once (it migrates automatically) or run: python -m app.migrate")
    missing = [t for t in TABLES if t not in tables]
    check("all tables present", not missing, ", ".join(missing))
    for name, sql in ORPHANS.items():
        if all(t in tables for t in name.replace(" -> ", " ").split()):
            n = con.execute(sql).fetchone()[0]
            check(f"no orphaned rows: {name}", n == 0, f"{n} orphaned")
    if "events" in tables:
        bad = con.execute("SELECT count(*) FROM events WHERE service IS NULL OR service = '' OR ts IS NULL").fetchone()[0]
        check("every event has a service and a timestamp", bad == 0, f"{bad} rows")
    print("\nstored:")
    for t in TABLES:
        if t in tables:
            print(f"  {t:22} {con.execute(f'SELECT count(*) FROM {t}').fetchone()[0]:>10,}")
    if "events" in tables:
        first, last = con.execute("SELECT min(ts), max(ts) FROM events").fetchone()
        print(f"\n  events span {first} .. {last} (UTC)")
    if "incidents" in tables:
        rows = con.execute("SELECT status, severity, count(*) FROM incidents GROUP BY status, severity ORDER BY status, severity").fetchall()
        print("  incidents " + (", ".join(f"{s}/{v}: {n}" for s, v, n in rows) or "none"))
    con.close()
    print(f"\n{'all checks passed' if not failures else f'{failures} check(s) failed'}")
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
