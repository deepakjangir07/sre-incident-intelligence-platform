"""Contract for the dashboard overview endpoint."""

from typing import Dict, List, Optional

from pydantic import BaseModel

from app.contracts.common import UTCDatetime
from app.contracts.incidents import IncidentOut


class ServiceTile(BaseModel):
    name: str
    status: str
    open_incidents: int
    events_15m: int
    error_rate_15m: float


class OverviewOut(BaseModel):
    generated_at: UTCDatetime
    services_total: int
    services_by_status: Dict[str, int]
    open_incidents: int
    open_incidents_by_severity: Dict[str, int]
    events_per_min_15m: float
    error_rate_15m: float
    mtta_s_7d: Optional[float] = None
    mttr_s_7d: Optional[float] = None
    services: List[ServiceTile]
    recent_incidents: List[IncidentOut]
