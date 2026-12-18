"""Synthetic probes (HTTP and TCP). Checks run concurrently on asyncio; DB work happens in threads."""

import asyncio
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Optional

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.exceptions import NotFoundError
from app.core.logging import get_logger
from app.core.telemetry import counters
from app.core.timeutil import utcnow
from app.db import Database
from app.ingestion.writer import write_metric_points
from app.models import CheckResult, MetricPoint, Monitor

log = get_logger("sentinelwatch.prober")


@dataclass
class MonitorSpec:
    id: int
    name: str
    service: str
    kind: str
    target: str
    method: str
    timeout_s: float
    expected_status: int
    keyword: Optional[str]

    @classmethod
    def of(cls, m: Monitor) -> "MonitorSpec":
        return cls(m.id, m.name, m.service, m.kind, m.target, m.method, m.timeout_s, m.expected_status, m.keyword)


@dataclass
class CheckOutcome:
    ok: bool
    status_code: Optional[int]
    latency_ms: Optional[float]
    error: Optional[str]


async def check_http(spec: MonitorSpec, client: httpx.AsyncClient) -> CheckOutcome:
    started = time.perf_counter()
    try:
        response = await client.request(spec.method, spec.target, timeout=spec.timeout_s)
    except httpx.TimeoutException:
        return CheckOutcome(False, None, None, f"timeout after {spec.timeout_s}s")
    except httpx.HTTPError as exc:
        return CheckOutcome(False, None, None, f"{type(exc).__name__}: {exc}"[:500])
    latency = round((time.perf_counter() - started) * 1000, 2)
    if response.status_code != spec.expected_status:
        return CheckOutcome(False, response.status_code, latency, f"expected HTTP {spec.expected_status}, got {response.status_code}")
    if spec.keyword and spec.keyword not in response.text:
        return CheckOutcome(False, response.status_code, latency, f"keyword '{spec.keyword}' not found in body")
    return CheckOutcome(True, response.status_code, latency, None)


async def check_tcp(spec: MonitorSpec) -> CheckOutcome:
    host, _, port = spec.target.rpartition(":")
    started = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host.strip("[]"), int(port)), spec.timeout_s)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # pragma: no cover - best effort close
            pass
    except asyncio.TimeoutError:
        return CheckOutcome(False, None, None, f"timeout after {spec.timeout_s}s")
    except OSError as exc:
        return CheckOutcome(False, None, None, f"{type(exc).__name__}: {exc}"[:500])
    return CheckOutcome(True, None, round((time.perf_counter() - started) * 1000, 2), None)


def record_outcome(db: Session, monitor_id: int, outcome: CheckOutcome, now: datetime) -> CheckResult:
    monitor = db.get(Monitor, monitor_id)
    if monitor is None:
        raise NotFoundError(f"Monitor {monitor_id} not found.")
    result = CheckResult(
        monitor_id=monitor_id,
        ts=now,
        ok=outcome.ok,
        status_code=outcome.status_code,
        latency_ms=outcome.latency_ms,
        error=outcome.error,
    )
    db.add(result)
    monitor.last_checked_at = now
    monitor.last_ok = outcome.ok
    monitor.last_latency_ms = outcome.latency_ms
    monitor.consecutive_failures = 0 if outcome.ok else monitor.consecutive_failures + 1
    points = [MetricPoint(ts=now, service=monitor.service, name="probe.up", value=1.0 if outcome.ok else 0.0, tags={"monitor": monitor.name})]
    if outcome.latency_ms is not None:
        points.append(
            MetricPoint(ts=now, service=monitor.service, name="probe.latency_ms", value=outcome.latency_ms, tags={"monitor": monitor.name})
        )
    write_metric_points(db, points, now, touch_services=False)
    counters.incr("prober.checks")
    if not outcome.ok:
        counters.incr("prober.failures")
    return result


class Prober:
    def __init__(self, settings: Settings, transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
        self.settings = settings
        self.transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport, follow_redirects=True, headers={"User-Agent": "SentinelWatch-Probe"})

    async def check(self, spec: MonitorSpec, client: Optional[httpx.AsyncClient] = None) -> CheckOutcome:
        if spec.kind == "tcp":
            return await check_tcp(spec)
        if client is not None:
            return await check_http(spec, client)
        async with self._client() as own:
            return await check_http(spec, own)

    @staticmethod
    def due(db: Session, now: datetime) -> List[MonitorSpec]:
        monitors = db.scalars(
            select(Monitor).where(
                Monitor.enabled.is_(True),
                or_(Monitor.last_checked_at.is_(None), Monitor.last_checked_at <= now),
            )
        ).all()
        return [
            MonitorSpec.of(m)
            for m in monitors
            if m.last_checked_at is None or m.last_checked_at + timedelta(seconds=m.interval_s) <= now
        ]

    async def run_due(self, database: Database, now: Optional[datetime] = None) -> int:
        now = now or utcnow()

        def load() -> List[MonitorSpec]:
            with database.session_scope() as db:
                return self.due(db, now)

        specs = await asyncio.to_thread(load)
        if not specs:
            return 0
        semaphore = asyncio.Semaphore(self.settings.prober_concurrency)

        async with self._client() as client:

            async def guarded(spec: MonitorSpec) -> CheckOutcome:
                async with semaphore:
                    return await self.check(spec, client)

            outcomes = await asyncio.gather(*(guarded(s) for s in specs))

        def save() -> None:
            with database.session_scope() as db:
                for spec, outcome in zip(specs, outcomes):
                    record_outcome(db, spec.id, outcome, now)
                    if not outcome.ok:
                        log.warning("probe.failed", extra={"monitor": spec.name, "target": spec.target, "error": outcome.error})
                db.commit()

        await asyncio.to_thread(save)
        return len(specs)
