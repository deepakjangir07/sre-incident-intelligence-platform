"""Contracts for synthetic monitors (watchdog probes)."""

from typing import Literal, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field, computed_field, model_validator

from app.contracts.common import SERVICE_PATTERN, ORMModel, UTCDatetime


def target_problem(kind: str, target: str) -> Optional[str]:
    """Return a human-readable problem with the target, or None if valid."""
    if kind == "http":
        parsed = urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return "http monitors need an absolute http(s) URL"
        return None
    if kind == "tcp":
        host, sep, port = target.rpartition(":")
        if not sep or not host or not port.isdigit() or not (1 <= int(port) <= 65535):
            return "tcp monitors need host:port"
        return None
    return f"unknown monitor kind '{kind}'"


class MonitorIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    service: str = Field(..., pattern=SERVICE_PATTERN)
    kind: Literal["http", "tcp"] = "http"
    target: str = Field(..., min_length=1, max_length=2048, examples=["https://example.com/health"])
    method: Literal["GET", "HEAD", "POST"] = "GET"
    interval_s: int = Field(30, ge=5, le=86_400)
    timeout_s: float = Field(5.0, gt=0, le=60)
    expected_status: int = Field(200, ge=100, le=599)
    keyword: Optional[str] = Field(None, max_length=256, description="Body must contain this text (http only)")
    failure_threshold: int = Field(3, ge=1, le=100, description="Consecutive failures before 'down'")
    enabled: bool = True

    @model_validator(mode="after")
    def _check_target(self) -> "MonitorIn":
        problem = target_problem(self.kind, self.target)
        if problem:
            raise ValueError(problem)
        return self


class MonitorPatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=128)
    service: Optional[str] = Field(None, pattern=SERVICE_PATTERN)
    kind: Optional[Literal["http", "tcp"]] = None
    target: Optional[str] = Field(None, min_length=1, max_length=2048)
    method: Optional[Literal["GET", "HEAD", "POST"]] = None
    interval_s: Optional[int] = Field(None, ge=5, le=86_400)
    timeout_s: Optional[float] = Field(None, gt=0, le=60)
    expected_status: Optional[int] = Field(None, ge=100, le=599)
    keyword: Optional[str] = Field(None, max_length=256)
    failure_threshold: Optional[int] = Field(None, ge=1, le=100)
    enabled: Optional[bool] = None


class MonitorOut(ORMModel):
    id: int
    name: str
    service: str
    kind: str
    target: str
    method: str
    interval_s: int
    timeout_s: float
    expected_status: int
    keyword: Optional[str] = None
    failure_threshold: int
    enabled: bool
    created_at: UTCDatetime
    last_checked_at: Optional[UTCDatetime] = None
    last_ok: Optional[bool] = None
    last_latency_ms: Optional[float] = None
    consecutive_failures: int = 0

    @computed_field  # type: ignore[misc]
    @property
    def status(self) -> str:
        if not self.enabled:
            return "paused"
        if self.last_ok is None:
            return "unknown"
        if self.consecutive_failures >= self.failure_threshold:
            return "down"
        if self.last_ok is False:
            return "degraded"
        return "up"


class CheckResultOut(ORMModel):
    id: int
    monitor_id: int
    ts: UTCDatetime
    ok: bool
    status_code: Optional[int] = None
    latency_ms: Optional[float] = None
    error: Optional[str] = None
