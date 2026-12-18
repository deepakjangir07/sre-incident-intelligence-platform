"""Asyncio scheduler: runs jobs on intervals while holding the DB lease; failures are isolated per job."""

import asyncio
import os
import socket
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Awaitable, Callable, Dict, List, Optional

from app.config import Settings
from app.core.logging import get_logger
from app.core.telemetry import counters
from app.core.timeutil import iso_z, utcnow
from app.db import Database
from app.worker.lease import acquire_lease, release_lease

log = get_logger("sentinelwatch.scheduler")
LEASE_NAME = "scheduler"


@dataclass
class Job:
    name: str
    interval_s: float
    func: Callable[[datetime], Awaitable[Any]]
    timeout_s: float = 120.0
    last_started: float = 0.0  # monotonic
    runs: int = 0
    failures: int = 0
    last_run_at: Optional[datetime] = None
    last_duration_ms: Optional[float] = None
    last_error: Optional[str] = None
    last_result: Any = field(default=None, repr=False)

    def due(self, mono: float) -> bool:
        return self.last_started == 0.0 or mono - self.last_started >= self.interval_s


class Scheduler:
    def __init__(self, database: Database, settings: Settings, jobs: List[Job], holder: Optional[str] = None) -> None:
        self.database = database
        self.settings = settings
        self.jobs = {job.name: job for job in jobs}
        self.holder = holder or f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:6]}"
        self.is_leader = False
        self._stop = asyncio.Event()

    def _renew(self, now: datetime) -> bool:
        with self.database.session_scope() as db:
            return acquire_lease(db, LEASE_NAME, self.holder, now, self.settings.lease_ttl_s)

    async def run_job(self, job: Job, now: Optional[datetime] = None) -> Any:
        job.last_started = time.monotonic()
        job.last_run_at = now or utcnow()
        started = time.perf_counter()
        try:
            job.last_result = await asyncio.wait_for(job.func(job.last_run_at), timeout=job.timeout_s)
            job.last_error = None
            return job.last_result
        except Exception as exc:
            job.failures += 1
            job.last_error = f"{type(exc).__name__}: {exc}"[:500]
            counters.incr(f"worker.{job.name}.failures")
            log.exception("job.failed", extra={"job": job.name})
            return None
        finally:
            job.runs += 1
            job.last_duration_ms = round((time.perf_counter() - started) * 1000, 2)
            counters.set(f"worker.{job.name}.last_duration_ms", job.last_duration_ms)

    async def tick(self, now: Optional[datetime] = None) -> bool:
        now = now or utcnow()
        try:
            leader = await asyncio.to_thread(self._renew, now)
        except Exception:
            log.exception("lease.renew_failed")
            leader = False
        if leader != self.is_leader:
            log.info("lease.changed", extra={"leader": leader, "holder": self.holder})
            self.is_leader = leader
        if not leader:
            return False
        mono = time.monotonic()
        for job in self.jobs.values():
            if job.due(mono):
                await self.run_job(job, now)
        return True

    async def run_forever(self) -> None:
        log.info("scheduler.started", extra={"holder": self.holder, "jobs": list(self.jobs)})
        while not self._stop.is_set():
            await self.tick()
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.settings.worker_tick_s)
            except asyncio.TimeoutError:
                pass
        if self.is_leader:
            await asyncio.to_thread(self._release)
        log.info("scheduler.stopped", extra={"holder": self.holder})

    def _release(self) -> None:
        with self.database.session_scope() as db:
            release_lease(db, LEASE_NAME, self.holder)

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> Dict[str, Any]:
        return {
            "holder": self.holder,
            "leader": self.is_leader,
            "jobs": {
                name: {
                    "interval_s": job.interval_s,
                    "runs": job.runs,
                    "failures": job.failures,
                    "last_run_at": iso_z(job.last_run_at) if job.last_run_at else None,
                    "last_duration_ms": job.last_duration_ms,
                    "last_error": job.last_error,
                }
                for name, job in self.jobs.items()
            },
        }
