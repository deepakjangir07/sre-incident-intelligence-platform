"""Time helpers. Convention (ADR-007): store naive UTC, serve ISO-8601 with a 'Z' suffix."""

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

EPOCH = datetime(1970, 1, 1)
_RELATIVE = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.IGNORECASE)
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_utc_naive(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def iso_z(dt: datetime) -> str:
    return to_utc_naive(dt).isoformat(timespec="milliseconds") + "Z"


def epoch_seconds(dt: datetime) -> float:
    return (to_utc_naive(dt) - EPOCH).total_seconds()


def from_epoch_seconds(seconds: float) -> datetime:
    return EPOCH + timedelta(seconds=seconds)


def parse_time(value: Optional[str], now: Optional[datetime] = None) -> Optional[datetime]:
    """Parse '15m' / '2h' / '7d' (relative to now) or an ISO-8601 timestamp into naive UTC."""
    if value is None or not value.strip():
        return None
    match = _RELATIVE.match(value)
    if match:
        seconds = int(match.group(1)) * _UNIT_SECONDS[match.group(2).lower()]
        return (now or utcnow()) - timedelta(seconds=seconds)
    raw = value.strip()
    if raw[-1] in "Zz":
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(
            f"invalid time '{value}': use ISO-8601 (2026-12-18T10:00:00Z) or relative (15m, 2h, 7d)"
        ) from exc
    return to_utc_naive(parsed)
