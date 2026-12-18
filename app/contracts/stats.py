"""Contracts for dashboard aggregations and AI incident summaries."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.contracts.common import UTCDatetime


class Window(BaseModel):
    since: UTCDatetime
    until: UTCDatetime
    minutes: float


class EventBlock(BaseModel):
    total: int
    errors: int
    warnings: int
    by_level: Dict[str, int]
    error_rate: float
    per_min: float


class SystemHealth(BaseModel):
    status: str = Field(..., description="healthy | degraded | critical | unknown")
    reasons: List[str]
    services_by_status: Dict[str, int]
    healthy_ratio: Optional[float] = None


class SummaryOut(BaseModel):
    window: Window
    health: SystemHealth
    events: EventBlock
    previous: EventBlock = Field(..., description="Same-length window immediately before, for deltas")
    anomalies: Dict[str, Any]
    incidents: Dict[str, Any]
    alerts: Dict[str, Any]


class EventBucket(BaseModel):
    ts: UTCDatetime
    total: int
    debug: int
    info: int
    warning: int
    error: int
    critical: int
    error_rate: float


class ServiceBucket(BaseModel):
    ts: UTCDatetime
    service: str
    total: int
    errors: int
    warnings: int
    error_rate: Optional[float] = None


class AnomalyBucket(BaseModel):
    ts: UTCDatetime
    category: str
    severity: str
    count: int
    max_score: Optional[float] = None
    avg_score: Optional[float] = None


class SeriesEnvelope(BaseModel):
    since: UTCDatetime
    until: UTCDatetime
    bucket_s: int


class EventSeriesOut(SeriesEnvelope):
    points: List[EventBucket]


class ServiceSeriesOut(SeriesEnvelope):
    points: List[ServiceBucket]


class AnomalySeriesOut(SeriesEnvelope):
    points: List[AnomalyBucket]


class TimelineItem(BaseModel):
    ts: UTCDatetime
    text: str
    kind: str


class AiSummaryOut(BaseModel):
    incident_id: int
    generator: str = Field(..., description="'narrative-engine' (built in) or 'llm'")
    model: Optional[str] = None
    generated_at: UTCDatetime
    headline: str
    summary: str
    impact: List[str]
    likely_cause: str
    confidence: str = Field(..., description="high | medium | low")
    confidence_reason: str
    evidence: List[str]
    next_steps: List[str]
    timeline: List[TimelineItem]
    llm_error: Optional[str] = None
