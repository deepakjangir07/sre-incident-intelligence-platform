"""In-process self-telemetry counters (exposed at GET /internal/stats)."""

import threading
from collections import defaultdict
from typing import Dict


class Counters:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: Dict[str, float] = defaultdict(float)

    def incr(self, name: str, amount: float = 1.0) -> None:
        with self._lock:
            self._values[name] += amount

    def set(self, name: str, value: float) -> None:
        with self._lock:
            self._values[name] = value

    def snapshot(self) -> Dict[str, float]:
        with self._lock:
            return dict(self._values)


counters = Counters()
