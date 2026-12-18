"""Append-only incident timeline."""

from datetime import datetime
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models import Incident, IncidentTimeline


def add_timeline(
    db: Session,
    incident: Incident,
    kind: str,
    message: str,
    now: datetime,
    actor: str = "system",
    data: Optional[Dict[str, Any]] = None,
) -> IncidentTimeline:
    entry = IncidentTimeline(incident_id=incident.id, ts=now, kind=kind, actor=actor, message=message, data=data or {})
    db.add(entry)
    return entry
