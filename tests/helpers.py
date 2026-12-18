"""Test data builders."""

import random
from datetime import datetime, timedelta
from typing import List, Optional

from sqlalchemy.orm import Session

from app.ingestion.normalizer import CanonicalEvent
from app.models import ServiceStat1m

T0 = datetime(2026, 12, 18, 12, 0, 0)  # fixed "now" for deterministic tests


def events_for(
    service: str,
    start: datetime,
    minutes: int,
    per_minute: int,
    error_ratio: float = 0.0,
    error_message: str = "Upstream call failed with code 500",
    info_message: str = "GET /api/orders/{n} 200 in {ms}ms",
    seed: int = 7,
) -> List[CanonicalEvent]:
    rng = random.Random(seed)
    out: List[CanonicalEvent] = []
    for m in range(minutes):
        minute = start + timedelta(minutes=m)
        n_err = round(per_minute * error_ratio)
        for i in range(per_minute):
            ts = minute + timedelta(seconds=(i * 59) // max(per_minute, 1))
            if i < n_err:
                out.append(CanonicalEvent(ts=ts, service=service, level="error", message=error_message))
            else:
                msg = info_message.format(n=rng.randint(1, 9999), ms=rng.randint(5, 80))
                out.append(CanonicalEvent(ts=ts, service=service, level="info", message=msg))
    return out


def stat_rows(
    service: str,
    end: datetime,
    minutes: int,
    event_count: float = 100,
    error_rate: float = 0.01,
    jitter: float = 0.05,
    latency: Optional[float] = None,
    seed: int = 3,
) -> List[ServiceStat1m]:
    """Synthetic 1-minute rollups ending just before `end`."""
    rng = random.Random(seed)
    rows = []
    for i in range(minutes, 0, -1):
        count = max(0, int(event_count * (1 + rng.uniform(-jitter, jitter))))
        rate = max(0.0, error_rate * (1 + rng.uniform(-0.5, 0.5)))
        rows.append(
            ServiceStat1m(
                service=service,
                bucket_start=end - timedelta(minutes=i),
                event_count=count,
                warn_count=int(count * 0.02),
                error_count=int(count * rate),
                critical_count=0,
                error_rate=rate,
                distinct_patterns=5 + rng.randint(-1, 1),
                new_patterns=0,
                probe_checks=2 if latency else 0,
                probe_failures=0,
                probe_latency_avg=(latency * (1 + rng.uniform(-jitter, jitter))) if latency else None,
            )
        )
    return rows


def add_stats(db: Session, rows: List[ServiceStat1m]) -> None:
    db.add_all(rows)
    db.commit()
