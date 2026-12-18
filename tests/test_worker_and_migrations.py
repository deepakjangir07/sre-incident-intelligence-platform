import asyncio
from datetime import timedelta

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text

from app.db import Base, Database
from app.migrate import alembic_config, run_migrations
from app.worker.lease import acquire_lease, release_lease
from app.worker.scheduler import Job, Scheduler
from tests.helpers import T0


def test_lease_acquire_renew_contend_and_takeover(db):
    assert acquire_lease(db, "scheduler", "a", T0, ttl_s=30)
    assert acquire_lease(db, "scheduler", "a", T0 + timedelta(seconds=10), ttl_s=30)  # renew
    assert not acquire_lease(db, "scheduler", "b", T0 + timedelta(seconds=20), ttl_s=30)  # held by a
    assert acquire_lease(db, "scheduler", "b", T0 + timedelta(seconds=41), ttl_s=30)  # a expired -> failover
    assert not acquire_lease(db, "scheduler", "a", T0 + timedelta(seconds=42), ttl_s=30)
    release_lease(db, "scheduler", "b")
    assert acquire_lease(db, "scheduler", "a", T0 + timedelta(seconds=43), ttl_s=30)


def test_scheduler_runs_due_jobs_and_isolates_failures(container, settings):
    container.init_schema()
    calls = []

    async def good(now):
        calls.append(now)
        return "ok"

    async def bad(now):
        raise RuntimeError("job exploded")

    jobs = [Job("good", 60, good), Job("bad", 60, bad)]
    scheduler = Scheduler(container.db, settings, jobs, holder="test-holder")
    assert asyncio.run(scheduler.tick(T0)) is True
    assert calls == [T0]
    status = scheduler.status()
    assert status["leader"] and status["jobs"]["good"]["runs"] == 1 and status["jobs"]["good"]["last_error"] is None
    assert status["jobs"]["bad"]["failures"] == 1 and "job exploded" in status["jobs"]["bad"]["last_error"]
    asyncio.run(scheduler.tick(T0))  # not due again within 60s
    assert len(calls) == 1

    other = Scheduler(container.db, settings, [Job("good", 0, good)], holder="someone-else")
    assert asyncio.run(other.tick(T0 + timedelta(seconds=5))) is False  # not the leader
    assert len(calls) == 1


def test_scheduler_run_forever_stops_cleanly(container, settings):
    container.init_schema()
    settings.worker_tick_s = 0.05
    scheduler = container.build_scheduler()

    async def scenario():
        task = asyncio.create_task(scheduler.run_forever())
        await asyncio.sleep(0.3)
        scheduler.stop()
        await asyncio.wait_for(task, 5)

    asyncio.run(scenario())
    status = scheduler.status()
    assert status["jobs"]["analyze"]["runs"] >= 1 and status["jobs"]["notify"]["failures"] == 0


def test_migrations_match_models(tmp_path):
    db = Database(f"sqlite:///{tmp_path / 'm.db'}")
    assert run_migrations(db.engine) == "0003"
    with db.engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == [], diff
    assert run_migrations(db.engine) == "0003"  # idempotent
    db.dispose()


def test_legacy_v01_database_is_stamped_and_upgraded(tmp_path):
    from alembic import command

    db = Database(f"sqlite:///{tmp_path / 'legacy.db'}")
    cfg = alembic_config()
    with db.engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0001")
        conn.execute(text("DROP TABLE alembic_version"))  # what v0.1 create_all left behind
        conn.execute(
            text(
                "INSERT INTO events (ts, received_at, service, level, message, template, fingerprint, attributes) "
                "VALUES ('2026-12-18 10:00:00', '2026-12-18 10:00:00', 'api', 'error', 'boom', 'boom', 'abc', '{}')"
            )
        )
    assert run_migrations(db.engine) == "0003"
    with db.engine.connect() as conn:
        assert conn.execute(text("SELECT severity_num FROM events")).scalar() == 3
        assert conn.execute(text("SELECT state, total_count FROM log_patterns")).one() == ("known", 1)
    assert "incident_timeline" in inspect(db.engine).get_table_names()
    db.dispose()
