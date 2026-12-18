"""Contracts for incidents and their timeline."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.contracts.common import ORMModel, UTCDatetime
from app.contracts.detection import AnomalyOut


class TimelineOut(ORMModel):
    id: int
    ts: UTCDatetime
    kind: str
    actor: str
    message: str
    data: Dict[str, Any] = Field(default_factory=dict)


class IncidentOut(ORMModel):
    id: int
    title: str
    service: Optional[str] = None
    root_cause_service: Optional[str] = None
    severity: str
    status: str
    dedup_key: str
    opened_at: UTCDatetime
    acknowledged_at: Optional[UTCDatetime] = None
    escalated_at: Optional[UTCDatetime] = None
    resolved_at: Optional[UTCDatetime] = None
    last_seen_at: UTCDatetime
    occurrences: int
    signal_count: int
    reopened_count: int
    summary: Optional[str] = None


class IncidentDetailOut(IncidentOut):
    details: Dict[str, Any] = Field(default_factory=dict)
    signals: List[AnomalyOut] = Field(default_factory=list)
    timeline: List[TimelineOut] = Field(default_factory=list)


class IncidentPage(BaseModel):
    items: List[IncidentOut]
    count: int
    limit: int
    offset: int


class IncidentActionIn(BaseModel):
    actor: str = Field("api", min_length=1, max_length=128)
    note: Optional[str] = Field(None, max_length=2000)


class NoteIn(BaseModel):
    actor: str = Field("api", min_length=1, max_length=128)
    message: str = Field(..., min_length=1, max_length=4000)
