"""Contracts for telemetry ingest and query: events, metrics, services, patterns."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.contracts.common import (
    HARD_BATCH_CAP,
    METRIC_PATTERN,
    SERVICE_PATTERN,
    Level,
    ORMModel,
    UTCDatetime,
)
from app.core.levels import normalize_level

# ---------- ingest (strict, typed) ----------


class EventIn(BaseModel):
    """A log line or discrete event. Unknown top-level fields are kept under `attributes` (ADR-008)."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "service": "checkout-api",
                "level": "error",
                "message": "Payment gateway timeout after 5000ms for order 9f1c2a7e-5b1d-4c3e-9a77-0e2f6f1b8c11",
                "ts": "2026-12-18T05:00:00Z",
                "trace_id": "abc123",
                "attributes": {"region": "ap-south-1"},
            }
        }
    )

    service: str = Field(..., pattern=SERVICE_PATTERN)
    level: Level = "info"
    message: str = Field(..., min_length=1, max_length=16_384)
    ts: Optional[datetime] = None
    source: Optional[str] = Field(None, max_length=128)
    host: Optional[str] = Field(None, max_length=255)
    trace_id: Optional[str] = Field(None, max_length=64)
    span_id: Optional[str] = Field(None, max_length=64)
    attributes: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _fold_unknown_into_attributes(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        known = set(cls.model_fields)
        extras = {k: v for k, v in data.items() if k not in known}
        if not extras:
            return data
        cleaned = {k: v for k, v in data.items() if k in known}
        attrs = dict(cleaned.get("attributes") or {})
        for k, v in extras.items():
            attrs.setdefault(k, v)
        cleaned["attributes"] = attrs
        return cleaned

    @field_validator("level", mode="before")
    @classmethod
    def _normalize_level(cls, v: Any) -> Any:
        return normalize_level(v)


class EventBatchIn(BaseModel):
    events: List[EventIn] = Field(..., min_length=1, max_length=HARD_BATCH_CAP)


class MetricIn(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "example": {"service": "checkout-api", "name": "http.latency_ms", "value": 182.4, "tags": {"route": "/pay"}}
        }
    )

    service: str = Field(..., pattern=SERVICE_PATTERN)
    name: str = Field(..., pattern=METRIC_PATTERN)
    value: float = Field(..., allow_inf_nan=False)
    ts: Optional[datetime] = None
    tags: Dict[str, str] = Field(default_factory=dict, max_length=32)


class MetricBatchIn(BaseModel):
    metrics: List[MetricIn] = Field(..., min_length=1, max_length=HARD_BATCH_CAP)


class IngestAck(BaseModel):
    accepted: int
    ids: List[int]


class RecordError(BaseModel):
    index: int = Field(..., description="0-based position of the record in the payload")
    field: Optional[str] = None
    error: str


class IngestReport(BaseModel):
    """Result of lenient (partial-accept) ingestion from JSON/NDJSON/CSV."""

    format: str
    accepted: int
    rejected: int
    ids: List[int]
    errors: List[RecordError] = Field(default_factory=list, description="First 100 rejections")


# ---------- services ----------


class ServiceOut(ORMModel):
    id: int
    name: str
    description: Optional[str] = None
    owner: Optional[str] = None
    criticality: int = 2
    created_at: UTCDatetime
    last_seen_at: Optional[UTCDatetime] = None


class ServicePatch(BaseModel):
    description: Optional[str] = Field(None, max_length=512)
    owner: Optional[str] = Field(None, max_length=128)
    criticality: Optional[int] = Field(None, ge=1, le=3, description="1 = business critical, 3 = low")


class DependenciesIn(BaseModel):
    depends_on: List[str] = Field(default_factory=list, max_length=100)

    @field_validator("depends_on")
    @classmethod
    def _valid_names(cls, v: List[str]) -> List[str]:
        import re

        pattern = re.compile(SERVICE_PATTERN)
        bad = [n for n in v if not pattern.match(n)]
        if bad:
            raise ValueError(f"invalid service names: {bad}")
        return sorted(set(v))


class DependenciesOut(BaseModel):
    service: str
    depends_on: List[str]
    dependents: List[str]


class MonitorBrief(BaseModel):
    id: int
    name: str
    status: str
    last_latency_ms: Optional[float] = None


class ServiceHealthOut(BaseModel):
    service: ServiceOut
    status: Literal["healthy", "degraded", "down", "unknown"]
    reasons: List[str]
    open_incidents: int
    events_15m: int
    error_rate_15m: float
    monitors: List[MonitorBrief]
    depends_on: List[str]
    dependents: List[str]


# ---------- events ----------


class EventOut(ORMModel):
    id: int
    ts: UTCDatetime
    received_at: UTCDatetime
    service: str
    level: str
    message: str
    template: str
    fingerprint: str
    source: Optional[str] = None
    host: Optional[str] = None
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    attributes: Dict[str, Any] = Field(default_factory=dict)


class EventPage(BaseModel):
    items: List[EventOut]
    count: int
    limit: int
    offset: int


class PatternOut(BaseModel):
    """Window aggregation of events by fingerprint."""

    fingerprint: str
    service: str
    template: str
    count: int
    error_count: int
    first_seen: UTCDatetime
    last_seen: UTCDatetime


class PatternCatalogOut(ORMModel):
    """Persistent catalog entry from log_patterns."""

    id: int
    service: str
    fingerprint: str
    template: str
    first_seen: UTCDatetime
    last_seen: UTCDatetime
    total_count: int
    max_severity_num: int
    state: str


class PatternPatch(BaseModel):
    state: Literal["new", "known", "muted"]


# ---------- metrics ----------


class MetricNameOut(BaseModel):
    service: str
    name: str
    points: int
    last_ts: UTCDatetime


class SeriesPoint(BaseModel):
    ts: UTCDatetime
    avg: float
    min: float
    max: float
    count: int


class SeriesOut(BaseModel):
    service: str
    name: str
    bucket_s: int
    points: List[SeriesPoint]


# ---------- health ----------


class HealthOut(BaseModel):
    status: str
    app: str
    version: str
    time: UTCDatetime


class ReadyOut(BaseModel):
    status: str
    database: str
    schema_revision: Optional[str] = None
    ml: Optional[str] = Field(None, description="ok | disabled | unavailable: <reason>")
