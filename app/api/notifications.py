"""Notification channels, outbox inspection and silences."""

from datetime import timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, Query, Response, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.notifications import (
    ChannelIn,
    ChannelOut,
    ChannelPatch,
    DeliveryResultOut,
    NotificationOut,
    SilenceIn,
    SilenceOut,
    channel_problem,
)
from app.core.exceptions import ValidationFailedError
from app.core.sql import apply_patch, commit_or_conflict, get_or_404
from app.core.timeutil import to_utc_naive, utcnow
from app.deps import get_container, get_db, require_admin, require_read
from app.models import Notification, NotificationChannel, Silence

router = APIRouter(prefix="/api/v1", tags=["notifications"])


# ---- channels (admin only: targets can embed secrets such as Slack webhook tokens) -----------------


@router.get("/channels", response_model=List[ChannelOut], dependencies=[Depends(require_admin)])
def list_channels(db: Session = Depends(get_db)) -> List[NotificationChannel]:
    return list(db.scalars(select(NotificationChannel).order_by(NotificationChannel.id)))


@router.post("/channels", response_model=ChannelOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def create_channel(body: ChannelIn, db: Session = Depends(get_db)) -> NotificationChannel:
    channel = NotificationChannel(**body.model_dump())
    db.add(channel)
    commit_or_conflict(db, f"Channel '{body.name}' already exists.")
    return channel


@router.patch("/channels/{channel_id}", response_model=ChannelOut, dependencies=[Depends(require_admin)])
def patch_channel(channel_id: int, patch: ChannelPatch, db: Session = Depends(get_db)) -> NotificationChannel:
    channel = get_or_404(db, NotificationChannel, channel_id, "Channel")
    changes = patch.model_dump(exclude_unset=True)
    problem = channel_problem(channel.kind, changes.get("target", channel.target))
    if problem:
        raise ValidationFailedError(problem)
    apply_patch(channel, changes)
    db.commit()
    return channel


@router.delete("/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def delete_channel(channel_id: int, db: Session = Depends(get_db)) -> Response:
    db.delete(get_or_404(db, NotificationChannel, channel_id, "Channel"))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/channels/{channel_id}/test",
    response_model=DeliveryResultOut,
    dependencies=[Depends(require_admin)],
    summary="Send a test alert through this channel now",
)
async def test_channel(channel_id: int, db: Session = Depends(get_db), container=Depends(get_container)) -> DeliveryResultOut:
    channel = await run_in_threadpool(get_or_404, db, NotificationChannel, channel_id, "Channel")
    result = await run_in_threadpool(container.dispatcher.send_test, db, channel)
    return DeliveryResultOut(ok=result.ok, status_code=result.status_code, error=result.error, latency_ms=result.latency_ms)


# ---- outbox ------------------------------------------------------------------------------------------


@router.get(
    "/notifications",
    response_model=List[NotificationOut],
    dependencies=[Depends(require_read)],
    summary="Alert history (outbox) with channel and incident context",
)
def list_notifications(
    incident_id: Optional[int] = None,
    status_: Optional[str] = Query(None, alias="status", pattern="^(pending|sent|failed|suppressed)$"),
    since: Optional[str] = Query(None, description="ISO-8601 or relative (15m, 2h, 7d)"),
    limit: int = Query(100, ge=1, le=1000),
    db: Session = Depends(get_db),
) -> List[NotificationOut]:
    from app.api.query import time_param

    stmt = select(Notification).order_by(Notification.id.desc()).limit(limit)
    if incident_id is not None:
        stmt = stmt.where(Notification.incident_id == incident_id)
    if status_:
        stmt = stmt.where(Notification.status == status_)
    start = time_param(since, "since")
    if start:
        stmt = stmt.where(Notification.created_at >= start)
    out = []
    for n in db.scalars(stmt):
        item = NotificationOut.model_validate(n)
        item.channel_name, item.channel_kind = n.channel.name, n.channel.kind
        item.incident_title, item.incident_severity, item.incident_service = n.incident.title, n.incident.severity, n.incident.service
        out.append(item)
    return out


# ---- silences --------------------------------------------------------------------------------------------


@router.get("/silences", response_model=List[SilenceOut], dependencies=[Depends(require_read)])
def list_silences(active_only: bool = False, db: Session = Depends(get_db)) -> List[Silence]:
    stmt = select(Silence).order_by(Silence.id.desc())
    if active_only:
        now = utcnow()
        stmt = stmt.where(Silence.starts_at <= now, Silence.ends_at > now)
    return list(db.scalars(stmt))


@router.post("/silences", response_model=SilenceOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def create_silence(body: SilenceIn, db: Session = Depends(get_db)) -> Silence:
    starts = to_utc_naive(body.starts_at) if body.starts_at else utcnow()
    ends = to_utc_naive(body.ends_at) if body.ends_at else starts + timedelta(seconds=body.duration_s or 0)
    if ends <= starts:
        raise ValidationFailedError("Silence must end after it starts.")
    silence = Silence(service=body.service, starts_at=starts, ends_at=ends, reason=body.reason, created_by=body.created_by)
    db.add(silence)
    db.commit()
    return silence


@router.delete("/silences/{silence_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def delete_silence(silence_id: int, db: Session = Depends(get_db)) -> Response:
    db.delete(get_or_404(db, Silence, silence_id, "Silence"))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
