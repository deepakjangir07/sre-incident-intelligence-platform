"""Shared types for API contracts."""

from datetime import datetime
from typing import Annotated, Generic, List, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, PlainSerializer

from app.core.timeutil import iso_z

SERVICE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:/\-]{0,127}$"
METRIC_PATTERN = r"^[A-Za-z_][A-Za-z0-9_.:\-]{0,127}$"
HARD_BATCH_CAP = 10_000

UTCDatetime = Annotated[datetime, PlainSerializer(iso_z, return_type=str, when_used="json")]
Level = Literal["debug", "info", "warning", "error", "critical"]
SignalSeverity = Literal["info", "warning", "critical"]
IncidentSeverity = Literal["sev1", "sev2", "sev3", "sev4"]
IncidentStatus = Literal["open", "acknowledged", "resolved"]

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):
    items: List[T]
    count: int
    limit: int
    offset: int
