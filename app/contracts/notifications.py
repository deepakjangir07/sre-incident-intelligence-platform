"""Contracts for notification channels, the outbox, silences and the simulated webhook receiver."""

from datetime import datetime
from typing import Any, Dict, Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, model_validator

from app.contracts.common import SERVICE_PATTERN, IncidentSeverity, ORMModel, UTCDatetime

ChannelKind = Literal["webhook", "simulated", "log"]


def channel_problem(kind: Optional[str], target: Optional[str]) -> Optional[str]:
    if kind == "webhook":
        parsed = urlparse(target or "")
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return "webhook channels need an http(s) target URL"
    return None


class ChannelIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    kind: ChannelKind
    target: Optional[str] = Field(None, max_length=2048)
    min_severity: IncidentSeverity = Field("sev3", description="Notify for this severity and anything worse")
    enabled: bool = True
    config: Dict[str, Any] = Field(default_factory=dict, description="simulated: {'failure_rate': 0.2}")

    @model_validator(mode="after")
    def _check(self) -> "ChannelIn":
        problem = channel_problem(self.kind, self.target)
        if problem:
            raise ValueError(problem)
        return self


class ChannelPatch(BaseModel):
    target: Optional[str] = Field(None, max_length=2048)
    min_severity: Optional[IncidentSeverity] = None
    enabled: Optional[bool] = None
    config: Optional[Dict[str, Any]] = None


class ChannelOut(ORMModel):
    id: int
    name: str
    kind: str
    target: Optional[str] = None
    min_severity: str
    enabled: bool
    config: Dict[str, Any] = Field(default_factory=dict)
    created_at: UTCDatetime


class DeliveryResultOut(BaseModel):
    ok: bool
    status_code: Optional[int] = None
    error: Optional[str] = None
    latency_ms: float


class NotificationOut(ORMModel):
    id: int
    incident_id: int
    channel_id: int
    trigger: str
    status: str
    attempts: int
    next_attempt_at: UTCDatetime
    last_error: Optional[str] = None
    created_at: UTCDatetime
    sent_at: Optional[UTCDatetime] = None
    channel_name: Optional[str] = None
    channel_kind: Optional[str] = None
    incident_title: Optional[str] = None
    incident_severity: Optional[str] = None
    incident_service: Optional[str] = None


class SilenceIn(BaseModel):
    service: Optional[str] = Field(None, pattern=SERVICE_PATTERN, description="Omit to silence everything")
    starts_at: Optional[datetime] = None
    ends_at: Optional[datetime] = None
    duration_s: Optional[int] = Field(None, ge=60, le=30 * 86_400)
    reason: str = Field(..., min_length=1, max_length=512)
    created_by: str = Field("api", max_length=128)

    @model_validator(mode="after")
    def _window(self) -> "SilenceIn":
        if self.ends_at is None and self.duration_s is None:
            raise ValueError("give ends_at or duration_s")
        return self


class SilenceOut(ORMModel):
    id: int
    service: Optional[str] = None
    starts_at: UTCDatetime
    ends_at: UTCDatetime
    reason: str
    created_by: str
    created_at: UTCDatetime


class DeliveryOut(ORMModel):
    id: int
    received_at: UTCDatetime
    channel: str
    transport: str
    status_code: int
    signature_valid: Optional[bool] = None
    payload: Dict[str, Any] = Field(default_factory=dict)
    headers: Dict[str, Any] = Field(default_factory=dict)
