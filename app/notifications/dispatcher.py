"""Outbox dispatcher: delivers pending notifications with exponential backoff, honouring silences."""

from datetime import datetime, timedelta
from typing import Dict, Optional

import httpx
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.logging import get_logger
from app.core.telemetry import counters
from app.core.timeutil import utcnow
from app.incidents.timeline import add_timeline
from app.models import Incident, Notification, NotificationChannel, Silence
from app.notifications.payloads import build_payload
from app.notifications.senders import DeliveryResult, LogSender, SimulatedSender, WebhookSender

log = get_logger("sentinelwatch.dispatcher")


def active_silence(db: Session, incident: Incident, now: datetime) -> Optional[Silence]:
    services = [s for s in {incident.service, incident.root_cause_service} if s]
    return db.scalar(
        select(Silence)
        .where(
            Silence.starts_at <= now,
            Silence.ends_at > now,
            or_(Silence.service.is_(None), Silence.service.in_(services)),
        )
        .limit(1)
    )


class Dispatcher:
    def __init__(self, settings: Settings, transport: Optional[httpx.BaseTransport] = None) -> None:
        self.settings = settings
        self.senders = {
            "webhook": WebhookSender(settings, transport),
            "simulated": SimulatedSender(settings),
            "log": LogSender(),
        }

    def deliver(self, db: Session, channel: NotificationChannel, payload: dict, event: str) -> DeliveryResult:
        sender = self.senders.get(channel.kind)
        if sender is None:
            return DeliveryResult(False, None, f"unknown channel kind '{channel.kind}'")
        return sender.send(db, channel, payload, event)

    def dispatch_due(self, db: Session, now: Optional[datetime] = None, limit: int = 100) -> Dict[str, int]:
        now = now or utcnow()
        stats = {"sent": 0, "retrying": 0, "failed": 0, "suppressed": 0}
        due = db.scalars(
            select(Notification)
            .where(Notification.status == "pending", Notification.next_attempt_at <= now)
            .order_by(Notification.id)
            .limit(limit)
        ).all()
        for notification in due:
            outcome = self._process(db, notification, now)
            stats[outcome] += 1
            db.commit()
        for key, value in stats.items():
            if value:
                counters.incr(f"notify.{key}", value)
        return stats

    def _process(self, db: Session, n: Notification, now: datetime) -> str:
        channel, incident = n.channel, n.incident
        if not channel.enabled:
            n.status, n.last_error = "suppressed", "channel disabled"
            return "suppressed"
        silence = active_silence(db, incident, now)
        if silence is not None:
            n.status, n.last_error = "suppressed", f"silenced by #{silence.id}: {silence.reason}"[:512]
            add_timeline(db, incident, "notified", f"{channel.name}: {n.trigger} suppressed by silence #{silence.id}", now)
            return "suppressed"

        payload = build_payload(incident, n.trigger)
        result = self.deliver(db, channel, payload, n.trigger)
        n.attempts += 1
        n.payload = payload
        if result.ok:
            n.status, n.sent_at, n.last_error = "sent", now, None
            add_timeline(
                db, incident, "notified", f"{channel.name}: {n.trigger} delivered", now, data={"status_code": result.status_code}
            )
            log.info("notify.sent", extra={"channel": channel.name, "incident_id": incident.id, "trigger": n.trigger})
            return "sent"

        n.last_error = (result.error or "delivery failed")[:512]
        if n.attempts >= self.settings.notify_max_attempts:
            n.status = "failed"
            add_timeline(db, incident, "notified", f"{channel.name}: {n.trigger} failed after {n.attempts} attempts", now)
            log.error("notify.failed", extra={"channel": channel.name, "incident_id": incident.id, "error": n.last_error})
            return "failed"
        backoff = self.settings.notify_backoff_base_s * (2 ** (n.attempts - 1))
        n.next_attempt_at = now + timedelta(seconds=backoff)
        log.warning(
            "notify.retry",
            extra={"channel": channel.name, "incident_id": incident.id, "attempt": n.attempts, "backoff_s": backoff},
        )
        return "retrying"

    def send_test(self, db: Session, channel: NotificationChannel, now: Optional[datetime] = None) -> DeliveryResult:
        now = now or utcnow()
        probe = Incident(
            id=0,
            dedup_key="test",
            title=f"Test alert for channel '{channel.name}'",
            service="sentinelwatch",
            root_cause_service="sentinelwatch",
            severity="sev4",
            status="open",
            opened_at=now,
            last_seen_at=now,
            occurrences=1,
            summary="This is a test notification from SentinelWatch.",
        )
        result = self.deliver(db, channel, build_payload(probe, "test"), "test")
        db.commit()
        return result
