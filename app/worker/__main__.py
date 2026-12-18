"""Standalone worker:  python -m app.worker

Run this in production next to the API (with SW_EMBEDDED_WORKER=false on the API) so the API can
scale its Uvicorn workers without duplicate schedulers. The DB lease makes running two workers safe.
"""

import asyncio
import signal

from app.config import Settings
from app.container import Container
from app.core.logging import configure_logging, get_logger


async def _main() -> None:
    settings = Settings()
    configure_logging(settings.log_level, settings.log_format)
    log = get_logger("sentinelwatch.worker")
    container = Container(settings)
    container.init_schema()
    scheduler = container.build_scheduler()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, scheduler.stop)
        except NotImplementedError:  # pragma: no cover - Windows
            pass
    log.info("worker.starting")
    await scheduler.run_forever()
    container.db.dispose()


if __name__ == "__main__":
    asyncio.run(_main())
