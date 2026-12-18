"""Incidents: list, detail (signals + timeline + RCA), acknowledge, resolve, notes."""

from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func
from sqlalchemy import Integer, select
from sqlalchemy.orm import Session

from app.api.query import TIME_HELP, time_param
from app.contracts.common import Level
from app.contracts.detection import AnomalyOut
from app.contracts.stats import AiSummaryOut
from app.contracts.telemetry import EventOut, PatternOut
from app.core.levels import LEVEL_RANK
from app.core.timeutil import utcnow
from app.contracts.incidents import IncidentActionIn, IncidentDetailOut, IncidentOut, IncidentPage, NoteIn, TimelineOut
from app.deps import get_container, get_db, require_admin, require_read
from app.models import Anomaly, Event, Incident, IncidentTimeline

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"], dependencies=[Depends(require_read)])


def _detail(db: Session, incident: Incident) -> IncidentDetailOut:
    signals = db.scalars(select(Anomaly).where(Anomaly.incident_id == incident.id).order_by(Anomaly.ts, Anomaly.id)).all()
    timeline = db.scalars(
        select(IncidentTimeline).where(IncidentTimeline.incident_id == incident.id).order_by(IncidentTimeline.id)
    ).all()
    base = IncidentOut.model_validate(incident).model_dump()
    return IncidentDetailOut(
        **base,
        details=incident.details or {},
        signals=[AnomalyOut.model_validate(s) for s in signals],
        timeline=[TimelineOut.model_validate(t) for t in timeline],
    )


@router.get("", response_model=IncidentPage, summary="List incidents (newest first)")
def list_incidents(
    status: Optional[str] = Query(None, pattern="^(open|acknowledged|resolved|active)$", description="'active' = open+acked"),
    service: Optional[str] = Query(None, description="Matches service or root-cause service"),
    severity: Optional[str] = Query(None, pattern="^sev[1-4]$"),
    since: Optional[str] = Query(None, description=TIME_HELP),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> IncidentPage:
    stmt = select(Incident)
    if status == "active":
        stmt = stmt.where(Incident.status.in_(("open", "acknowledged")))
    elif status:
        stmt = stmt.where(Incident.status == status)
    if service:
        stmt = stmt.where((Incident.service == service) | (Incident.root_cause_service == service))
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    start = time_param(since, "since")
    if start:
        stmt = stmt.where(Incident.opened_at >= start)
    rows = db.scalars(stmt.order_by(Incident.opened_at.desc(), Incident.id.desc()).limit(limit).offset(offset)).all()
    return IncidentPage(items=[IncidentOut.model_validate(r) for r in rows], count=len(rows), limit=limit, offset=offset)


@router.get("/{incident_id}", response_model=IncidentDetailOut, summary="Incident detail with signals, RCA and timeline")
def get_incident(incident_id: int, db: Session = Depends(get_db), container=Depends(get_container)) -> IncidentDetailOut:
    return _detail(db, container.incidents.get(db, incident_id))


@router.post("/{incident_id}/ack", response_model=IncidentDetailOut, dependencies=[Depends(require_admin)])
def acknowledge(
    incident_id: int, body: IncidentActionIn = IncidentActionIn(), db: Session = Depends(get_db), container=Depends(get_container)
) -> IncidentDetailOut:
    return _detail(db, container.incidents.acknowledge(db, incident_id, body.actor, body.note))


@router.post("/{incident_id}/resolve", response_model=IncidentDetailOut, dependencies=[Depends(require_admin)])
def resolve(
    incident_id: int, body: IncidentActionIn = IncidentActionIn(), db: Session = Depends(get_db), container=Depends(get_container)
) -> IncidentDetailOut:
    return _detail(db, container.incidents.resolve(db, incident_id, body.actor, body.note))


@router.post("/{incident_id}/notes", response_model=IncidentDetailOut, dependencies=[Depends(require_admin)])
def add_note(incident_id: int, body: NoteIn, db: Session = Depends(get_db), container=Depends(get_container)) -> IncidentDetailOut:
    return _detail(db, container.incidents.add_note(db, incident_id, body.actor, body.message))


@router.get(
    "/{incident_id}/summary",
    response_model=AiSummaryOut,
    summary="AI-generated incident brief (narrative engine; Claude when SW_LLM_PROVIDER=anthropic)",
)
async def incident_summary(
    incident_id: int, refresh: bool = False, db: Session = Depends(get_db), container=Depends(get_container)
) -> AiSummaryOut:
    def build():
        return container.narrator.summarize(db, container.incidents.get(db, incident_id), refresh=refresh)

    return AiSummaryOut(**await run_in_threadpool(build))


@router.get("/{incident_id}/logs", summary="Supporting logs: events from the incident's services during the incident window")
def incident_logs(
    incident_id: int,
    min_level: Level = Query("warning"),
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    container=Depends(get_container),
) -> dict:
    inc = container.incidents.get(db, incident_id)
    services = (inc.details or {}).get("services") or [inc.service]
    start = inc.opened_at - timedelta(minutes=10)
    end = inc.resolved_at or utcnow()
    where = (Event.service.in_(services), Event.ts >= start, Event.ts <= end, Event.severity_num >= LEVEL_RANK[min_level])
    rows = db.scalars(select(Event).where(*where).order_by(Event.ts.desc(), Event.id.desc()).limit(limit)).all()
    patterns = db.execute(
        select(Event.fingerprint, Event.service, func.max(Event.template), func.count(Event.id),
               func.sum((Event.severity_num >= LEVEL_RANK["error"]).cast(Integer)), func.min(Event.ts), func.max(Event.ts))
        .where(*where).group_by(Event.fingerprint, Event.service).order_by(func.count(Event.id).desc()).limit(10)
    ).all()
    items = [EventOut.model_validate(e) for e in rows]
    return {
        "items": [i.model_dump(mode="json") for i in items],
        "count": len(items),
        "limit": limit,
        "offset": 0,
        "window": {"since": start.isoformat() + "Z", "until": end.isoformat() + "Z", "services": services},
        "patterns": [
            PatternOut(fingerprint=fp, service=svc, template=tpl, count=cnt, error_count=int(errs or 0), first_seen=first, last_seen=last).model_dump(mode="json")
            for fp, svc, tpl, cnt, errs, first, last in patterns
        ],
    }
