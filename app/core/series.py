"""Time-series bucketing (portable across SQLite/Postgres; done in Python for the MVP)."""

from datetime import datetime
from typing import Dict, Iterable, List, Tuple

from app.core.timeutil import epoch_seconds, from_epoch_seconds

_NICE_BUCKETS = (1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400)


def auto_bucket(span_seconds: float, target_points: int = 240) -> int:
    for size in _NICE_BUCKETS:
        if span_seconds / size <= target_points:
            return size
    return _NICE_BUCKETS[-1]


def bucketize(rows: Iterable[Tuple[datetime, float]], bucket_s: int) -> List[Dict[str, object]]:
    acc: Dict[int, List[float]] = {}  # bucket_start -> [sum, min, max, count]
    for ts, value in rows:
        start = int(epoch_seconds(ts) // bucket_s) * bucket_s
        cur = acc.get(start)
        if cur is None:
            acc[start] = [value, value, value, 1.0]
        else:
            cur[0] += value
            cur[1] = min(cur[1], value)
            cur[2] = max(cur[2], value)
            cur[3] += 1
    return [
        {"ts": from_epoch_seconds(start), "avg": s / c, "min": lo, "max": hi, "count": int(c)}
        for start, (s, lo, hi, c) in sorted(acc.items())
    ]
