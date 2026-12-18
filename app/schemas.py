"""Backward-compatible import location (v0.1). Contracts now live in ``app.contracts``."""

from app.contracts.common import HARD_BATCH_CAP, METRIC_PATTERN, SERVICE_PATTERN, Level, UTCDatetime  # noqa: F401
from app.contracts.telemetry import (  # noqa: F401
    EventBatchIn,
    EventIn,
    EventOut,
    EventPage,
    HealthOut,
    IngestAck,
    MetricBatchIn,
    MetricIn,
    MetricNameOut,
    PatternOut,
    ReadyOut,
    SeriesOut,
    SeriesPoint,
    ServiceOut,
)
