"""Incident lifecycle use cases: acknowledge, resolve, notes, auto-resolve and escalation."""

from datetime import datetime, timedelta
from typing import Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.exceptions import InvalidStateError, NotFoundError
from app.core.logging import get_logger
from app.core.timeutil import utcnow
from app.incidents.timeline import add_timeline
from app.models import AlertRule, Incident
from app.notifications.outbox import Outbox

log = get_logger("sentinelwatch.incidents")


class IncidentService:
    def __init__(self, settings: Settings, outbox: Outbox) -> None:
        self.settings = settings
        self.outbox = outbox

    def get(self, db: Session, incident_id: int) -> Incident:
        incident = db.get(Incident, incident_id)
        if incident is None:
            raise NotFoundError(f"Incident {incident_id} not found.")
        return incident

    def acknowledge(
        self, db: Session, incident_id: int, actor: str, note: Optional[str] = None, now: Optional[datetime] = None
    ) -> Incident:
        now = now or utcnow()
        inc = self.get(db, incident_id)
        if inc.status == "resolved":
            raise InvalidStateError("Cannot acknowledge a resolved incident.")
        if inc.status == "acknowledged":
            return inc  # idempotent
        inc.status = "acknowledged"
        inc.acknowledged_at = now
        add_timeline(db, inc, "acknowledged", note or f"Acknowledged by {actor}", now, actor=actor)
        db.commit()
        log.info("incident.acknowledged", extra={"incident_id": inc.id, "actor": actor})
        return inc

    def resolve(
        self, db: Session, incident_id: int, actor: str, note: Optional[str] = None, now: Optional[datetime] = None
    ) -> Incident:
        now = now or utcnow()
        inc = self.get(db, incident_id)
        if inc.status == "resolved":
            raise InvalidStateError("Incident is already resolved.")
        self._resolve(db, inc, actor, note or f"Resolved by {actor}", now)
        db.commit()
        return inc

    def add_note(self, db: Session, incident_id: int, actor: str, message: str, now: Optional[datetime] = None) -> Incident:
        now = now or utcnow()
        inc = self.get(db, incident_id)
        add_timeline(db, inc, "note", message, now, actor=actor)
        db.commit()
        return inc

    def _resolve(self, db: Session, inc: Incident, actor: str, message: str, now: datetime) -> None:
        inc.status = "resolved"
        inc.resolved_at = now
        add_timeline(db, inc, "resolved", message, now, actor=actor)
        self.outbox.enqueue(db, inc, "resolved", now)
        log.info("incident.resolved", extra={"incident_id": inc.id, "actor": actor})

    def _quiet_period(self, db: Session, inc: Incident) -> int:
        if inc.rule_id:
            rule = db.get(AlertRule, inc.rule_id)
            if rule is not None and rule.resolve_after_s:
                return rule.resolve_after_s
        return self.settings.auto_resolve_s

    def maintain(self, db: Session, now: Optional[datetime] = None) -> Dict[str, int]:
        """Auto-resolve quiet incidents and escalate unacknowledged severe ones. Flushes; caller commits."""
        now = now or utcnow()
        resolved = escalated = 0
        active = db.scalars(select(Incident).where(Incident.status.in_(("open", "acknowledged")))).all()
        for inc in active:
            quiet = self._quiet_period(db, inc)
            if inc.last_seen_at <= now - timedelta(seconds=quiet):
                self._resolve(db, inc, "system:auto-resolve", f"Auto-resolved: no new signals for {quiet // 60} min", now)
                resolved += 1
                continue
            overdue = inc.opened_at <= now - timedelta(seconds=self.settings.escalate_after_s)
            if inc.status == "open" and inc.escalated_at is None and inc.severity in ("sev1", "sev2") and overdue:
                inc.escalated_at = now
                add_timeline(
                    db, inc, "escalated", f"Escalated: {inc.severity} unacknowledged for {self.settings.escalate_after_s // 60}+ min", now
                )
                self.outbox.enqueue(db, inc, "escalated", now)
                escalated += 1
        db.flush()
        return {"auto_resolved": resolved, "escalated": escalated}
