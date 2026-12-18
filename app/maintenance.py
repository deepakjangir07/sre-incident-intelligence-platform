"""Data retention (janitor) and first-start seeding."""

from datetime import datetime, timedelta
from typing import Dict

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.logging import get_logger
from app.models import AlertRule, Anomaly, CheckResult, Event, MetricPoint, NotificationChannel, ServiceStat1m, WebhookDelivery

log = get_logger("sentinelwatch.maintenance")


def purge_expired(db: Session, settings: Settings, now: datetime) -> Dict[str, int]:
    plan = [
        ("events", Event, Event.ts, settings.retention_events_days),
        ("metric_points", MetricPoint, MetricPoint.ts, settings.retention_metrics_days),
        ("check_results", CheckResult, CheckResult.ts, settings.retention_checks_days),
        ("service_stats_1m", ServiceStat1m, ServiceStat1m.bucket_start, settings.retention_stats_days),
        ("anomalies", Anomaly, Anomaly.ts, settings.retention_anomalies_days),
        ("webhook_deliveries", WebhookDelivery, WebhookDelivery.received_at, settings.retention_anomalies_days),
    ]
    removed: Dict[str, int] = {}
    for name, model, column, days in plan:
        result = db.execute(delete(model).where(column < now - timedelta(days=days)))
        removed[name] = result.rowcount or 0
    db.commit()
    if db.get_bind().dialect.name == "sqlite":
        db.execute(text("PRAGMA optimize"))
    if any(removed.values()):
        log.info("retention.purged", extra=removed)
    return removed


DEFAULT_RULES = [
    {
        "name": "High error rate",
        "kind": "error_rate",
        "threshold": 0.10,
        "window_s": 300,
        "severity": "critical",
        "params": {"min_events": 20},
    },
    {"name": "Error burst", "kind": "event_rate", "threshold": 50, "min_level": "error", "window_s": 300, "severity": "warning"},
]


def seed_defaults(db: Session) -> Dict[str, int]:
    created = {"channels": 0, "rules": 0}
    if db.scalar(select(NotificationChannel.id).limit(1)) is None:
        db.add(NotificationChannel(name="simulated-webhook", kind="simulated", min_severity="sev4", enabled=True, config={}))
        created["channels"] = 1
    if db.scalar(select(AlertRule.id).limit(1)) is None:
        db.add_all(AlertRule(enabled=True, **rule) for rule in DEFAULT_RULES)
        created["rules"] = len(DEFAULT_RULES)
    db.commit()
    if any(created.values()):
        log.info("seed.defaults", extra=created)
    return created
