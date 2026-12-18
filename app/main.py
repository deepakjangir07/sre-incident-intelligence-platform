"""Application factory. Run with:  uvicorn app.main:app --reload"""

import asyncio
from contextlib import asynccontextmanager
from typing import AsyncIterator, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from app import __version__
from app.api import anomalies, health, incidents, ingest, monitors, notifications, overview, query, rules, services, simulator, stats
from app.config import Settings
from app.container import Container
from app.core.logging import configure_logging, get_logger
from app.errors import register_error_handlers
from app.middleware import RequestContextMiddleware

log = get_logger("sentinelwatch.app")

DESCRIPTION = """
**SentinelWatch**: API-first observability and event watchdog.

* **Ingest**: typed events and metrics, or heterogeneous **JSON / NDJSON / CSV** logs (normalised, redacted, partial-accept).
* **Detect**: rules, robust z-score statistics and **scikit-learn IsolationForest**, all explainable.
* **Respond**: correlated **incidents** with SEV1–SEV4 classification, root-cause hints, ack/resolve,
  and **webhook alerts** (real, simulated or log).

Auth: `X-API-Key`. Admin keys (`SW_API_KEYS`) can configure; ingest keys (`SW_INGEST_KEYS`) can only push telemetry.
Errors always use `{"error": {"code", "message", "details"}, "request_id"}`.
"""

TAGS = [
    {"name": "ingest", "description": "Push telemetry"},
    {"name": "query", "description": "Search events, patterns and metrics"},
    {"name": "services", "description": "Service catalog, health and dependencies"},
    {"name": "monitors", "description": "Synthetic HTTP/TCP probes"},
    {"name": "rules", "description": "User-defined alert rules"},
    {"name": "detection", "description": "Signals and ML models"},
    {"name": "incidents", "description": "Correlated incidents"},
    {"name": "notifications", "description": "Channels, outbox and silences"},
    {"name": "simulator", "description": "Simulated webhook alert receiver"},
    {"name": "overview", "description": "Dashboard KPIs and on-demand jobs"},
    {"name": "stats", "description": "Dashboard aggregations and time series"},
    {"name": "health", "description": "Probes and self-telemetry"},
]


def create_app(settings: Optional[Settings] = None, container: Optional[Container] = None) -> FastAPI:
    settings = settings or (container.settings if container else Settings())
    configure_logging(settings.log_level, settings.log_format)
    container = container or Container(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        container.init_schema()
        task = None
        if settings.embedded_worker:
            scheduler = container.build_scheduler()
            task = asyncio.create_task(scheduler.run_forever(), name="sentinelwatch-scheduler")
        log.info("app.started", extra={"version": __version__, "embedded_worker": settings.embedded_worker})
        try:
            yield
        finally:
            if task is not None:
                container.scheduler.stop()
                await task
            container.db.dispose()
            log.info("app.stopped")

    app = FastAPI(
        title=settings.app_name, version=__version__, description=DESCRIPTION, openapi_tags=TAGS, lifespan=lifespan
    )
    app.state.settings = settings
    app.state.container = container
    app.state.db = container.db

    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origin_list, allow_methods=["*"], allow_headers=["*"]
    )
    app.add_middleware(RequestContextMiddleware)
    register_error_handlers(app)

    for module in (health, ingest, query, services, monitors, rules, anomalies, incidents, notifications, simulator, overview, stats):
        app.include_router(module.router)

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/docs")

    return app


app = create_app()
