"""Composition root: builds every service once and wires the worker jobs.

Shared by the API process (``app.state.container``) and the standalone worker (``python -m app.worker``).
"""

import asyncio
from datetime import datetime
from typing import Any, Dict, Optional

import httpx

from app.analysis import Analyzer
from app.config import Settings
from app.core.logging import get_logger
from app.db import Database
from app.detection.engine import DetectionEngine
from app.detection.features import rollup
from app.incidents.correlator import Correlator
from app.incidents.lifecycle import IncidentService
from app.incidents.narrative import IncidentNarrator
from app.ingestion.service import IngestionService
from app.maintenance import purge_expired, seed_defaults
from app.monitoring.prober import Prober
from app.notifications.dispatcher import Dispatcher
from app.notifications.outbox import Outbox
from app.worker.scheduler import Job, Scheduler

log = get_logger("sentinelwatch.container")


class Container:
    def __init__(
        self,
        settings: Settings,
        database: Optional[Database] = None,
        http_transport: Optional[httpx.BaseTransport] = None,
        probe_transport: Optional[httpx.AsyncBaseTransport] = None,
        llm_transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.settings = settings
        self.db = database or Database(settings.database_url)
        self.outbox = Outbox()
        self.ingestion = IngestionService(settings)
        self.detection = DetectionEngine(settings)
        self.correlator = Correlator(settings, self.outbox)
        self.incidents = IncidentService(settings, self.outbox)
        self.analyzer = Analyzer(settings, self.detection, self.correlator, self.incidents)
        self.dispatcher = Dispatcher(settings, transport=http_transport)
        self.prober = Prober(settings, transport=probe_transport)
        self.narrator = IncidentNarrator(settings, transport=llm_transport)
        self.scheduler: Optional[Scheduler] = None
        self.schema_revision: Optional[str] = None

    # ---- lifecycle -------------------------------------------------------------------------------

    def init_schema(self) -> None:
        if self.settings.auto_migrate:
            self.schema_revision = self.db.migrate()
        else:
            self.db.create_all()
        if self.settings.seed_defaults:
            with self.db.session_scope() as session:
                seed_defaults(session)
        log.info("schema.ready", extra={"revision": self.schema_revision or "create_all"})

    # ---- jobs (sync bodies run in threads so the event loop stays free) ---------------------------

    def run_analysis(self, now: datetime) -> Dict[str, Any]:
        with self.db.session_scope() as session:
            return self.analyzer.run(session, now)

    def run_rollup(self, now: datetime, lookback_minutes: int = 5) -> Dict[str, int]:
        """Recompute 1-minute rollups for a window (used after backfilling history)."""
        with self.db.session_scope() as session:
            rows = rollup(session, now, lookback_minutes=lookback_minutes, active_window_minutes=max(60, lookback_minutes))
            session.commit()
            return {"rows": rows, "minutes": lookback_minutes}

    def run_notify(self, now: datetime) -> Dict[str, int]:
        with self.db.session_scope() as session:
            return self.dispatcher.dispatch_due(session, now)

    def run_training(self, now: datetime) -> Dict[str, Any]:
        if not (self.settings.ml_enabled and self.detection.ml_available):
            return {"skipped": f"ML layer {self.detection.ml_state}"}
        with self.db.session_scope() as session:
            outcomes = self.detection.iforest.train_due(session, now)
            return {o.service: o.status if o.status == "trained" else f"skipped: {o.reason}" for o in outcomes}

    def run_retention(self, now: datetime) -> Dict[str, int]:
        with self.db.session_scope() as session:
            return purge_expired(session, self.settings, now)

    async def run_probes(self, now: datetime) -> Dict[str, int]:
        return {"checked": await self.prober.run_due(self.db, now)}

    def sync_jobs(self) -> Dict[str, Any]:
        return {
            "analyze": self.run_analysis,
            "notify": self.run_notify,
            "train": self.run_training,
            "retention": self.run_retention,
        }

    def build_scheduler(self) -> Scheduler:
        s = self.settings

        def threaded(fn):
            async def runner(now: datetime) -> Any:
                return await asyncio.to_thread(fn, now)

            return runner

        jobs = [
            Job("probe", s.worker_tick_s, self.run_probes, timeout_s=90),
            Job("analyze", s.analyze_interval_s, threaded(self.run_analysis)),
            Job("notify", s.notify_interval_s, threaded(self.run_notify)),
            Job("train", s.train_interval_s, threaded(self.run_training), timeout_s=600),
            Job("retention", s.retention_interval_s, threaded(self.run_retention), timeout_s=600),
        ]
        self.scheduler = Scheduler(self.db, s, jobs)
        return self.scheduler
