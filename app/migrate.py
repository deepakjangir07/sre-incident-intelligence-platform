"""Schema migrations (ADR-009), driven programmatically so no alembic.ini is needed.

Usage:  python -m app.migrate            # upgrade to head
        python -m app.migrate current    # show current revision

Databases created by v0.1 (create_all, no alembic_version table) are stamped at the
baseline revision first, then upgraded, so existing data is preserved.
"""

import sys
from pathlib import Path
from typing import Optional

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
BASELINE_REVISION = "0001"


def alembic_config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS_DIR))
    return cfg


def current_revision(engine: Engine) -> Optional[str]:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def run_migrations(engine: Engine) -> Optional[str]:
    cfg = alembic_config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        tables = set(inspect(conn).get_table_names())
        if "alembic_version" not in tables and "events" in tables:
            command.stamp(cfg, BASELINE_REVISION)  # legacy v0.1 database
        command.upgrade(cfg, "head")
    return current_revision(engine)


def main(argv: Optional[list] = None) -> int:
    from app.config import Settings
    from app.db import Database

    args = argv if argv is not None else sys.argv[1:]
    db = Database(Settings().database_url)
    if args and args[0] == "current":
        print(current_revision(db.engine) or "<none>")
    else:
        print(f"migrated to {run_migrations(db.engine)}")
    db.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
