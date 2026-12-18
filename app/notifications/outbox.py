"""Transactional outbox (ADR-010): notification rows are written in the same transaction as the
incident change that triggers them, then delivered asynchronously by the dispatcher."""

from datetime import datetime
from typing import List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.incidents.severity import sev_rank
from app.models import Incident, Notification, NotificationChannel


class Outbox:
    def enqueue(self, db: Session, incident: Incident, trigger: str, now: datetime) -> List[Notification]:
        rows = []
        channels = db.scalars(select(NotificationChannel).where(NotificationChannel.enabled.is_(True))).all()
        for channel in channels:
            if sev_rank(incident.severity) <= sev_rank(channel.min_severity):
                rows.append(
                    Notification(
                        incident_id=incident.id,
                        channel_id=channel.id,
                        trigger=trigger,
                        status="pending",
                        attempts=0,
                        next_attempt_at=now,
                        created_at=now,
                    )
                )
        db.add_all(rows)
        db.flush()
        return rows
