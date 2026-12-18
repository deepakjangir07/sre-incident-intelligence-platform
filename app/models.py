"""ORM models: schema v2 (see docs/ARCHITECTURE.md, section 2).

Telemetry tables reference services by name (indexed soft key) so that ingest never needs a lookup.
Control-plane tables use real foreign keys.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.timeutil import utcnow
from app.db import Base

# ---------------------------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------------------------


class Service(Base):
    __tablename__ = "services"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    description: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    owner: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    criticality: Mapped[int] = mapped_column(Integer, default=2, server_default="2")  # 1 high .. 3 low
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class ServiceDependency(Base):
    """`service` calls / depends on `depends_on` (edge used for topology-aware correlation)."""

    __tablename__ = "service_dependencies"
    __table_args__ = (UniqueConstraint("service", "depends_on", name="uq_service_dependency"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String(128), index=True)
    depends_on: Mapped[str] = mapped_column(String(128), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (Index("ix_events_service_ts", "service", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    service: Mapped[str] = mapped_column(String(128), index=True)
    level: Mapped[str] = mapped_column(String(16), index=True)
    severity_num: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    message: Mapped[str] = mapped_column(Text)
    template: Mapped[str] = mapped_column(Text)
    fingerprint: Mapped[str] = mapped_column(String(16), index=True)
    source: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    host: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    trace_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    span_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    attributes: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)


class LogPattern(Base):
    """Catalog of log templates per service (drives new-error-pattern detection and muting)."""

    __tablename__ = "log_patterns"
    __table_args__ = (UniqueConstraint("service", "fingerprint", name="uq_log_pattern"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String(128), index=True)
    fingerprint: Mapped[str] = mapped_column(String(16))
    template: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime, index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    total_count: Mapped[int] = mapped_column(Integer, default=0)
    max_severity_num: Mapped[int] = mapped_column(Integer, default=1)
    state: Mapped[str] = mapped_column(String(16), default="new")  # new | known | muted


class MetricPoint(Base):
    __tablename__ = "metric_points"
    __table_args__ = (Index("ix_metrics_service_name_ts", "service", "name", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True)
    service: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(128))
    value: Mapped[float] = mapped_column(Float)
    tags: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)


class ServiceStat1m(Base):
    """Per-service, per-minute rollup. Feature store for statistical and ML detection."""

    __tablename__ = "service_stats_1m"

    service: Mapped[str] = mapped_column(String(128), primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, primary_key=True)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    warn_count: Mapped[int] = mapped_column(Integer, default=0)
    error_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    error_rate: Mapped[float] = mapped_column(Float, default=0.0)
    distinct_patterns: Mapped[int] = mapped_column(Integer, default=0)
    new_patterns: Mapped[int] = mapped_column(Integer, default=0)
    probe_checks: Mapped[int] = mapped_column(Integer, default=0)
    probe_failures: Mapped[int] = mapped_column(Integer, default=0)
    probe_latency_avg: Mapped[Optional[float]] = mapped_column(Float, nullable=True)


# ---------------------------------------------------------------------------------------------
# Watchdog
# ---------------------------------------------------------------------------------------------


class Monitor(Base):
    """Synthetic probe definition plus its rolling state."""

    __tablename__ = "monitors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    service: Mapped[str] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(String(8), default="http")  # http | tcp
    target: Mapped[str] = mapped_column(String(2048))  # URL for http, host:port for tcp
    method: Mapped[str] = mapped_column(String(8), default="GET")
    interval_s: Mapped[int] = mapped_column(Integer, default=30)
    timeout_s: Mapped[float] = mapped_column(Float, default=5.0)
    expected_status: Mapped[int] = mapped_column(Integer, default=200)
    keyword: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    failure_threshold: Mapped[int] = mapped_column(Integer, default=3, server_default="3")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_ok: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_latency_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)


class CheckResult(Base):
    __tablename__ = "check_results"
    __table_args__ = (Index("ix_check_results_monitor_ts", "monitor_id", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("monitors.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    ok: Mapped[bool] = mapped_column(Boolean)
    status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    latency_ms: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)


# ---------------------------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------------------------


class AlertRule(Base):
    """User-defined rule. kind: metric_threshold | event_rate | error_rate | heartbeat."""

    __tablename__ = "alert_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    kind: Mapped[str] = mapped_column(String(32))
    service: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)  # None = all services
    metric: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    min_level: Mapped[Optional[str]] = mapped_column(String(16), nullable=True)
    operator: Mapped[Optional[str]] = mapped_column(String(2), nullable=True)  # > >= < <=
    threshold: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    window_s: Mapped[int] = mapped_column(Integer, default=300)
    severity: Mapped[str] = mapped_column(String(16), default="warning")  # info | warning | critical
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    params: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    resolve_after_s: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Anomaly(Base):
    """A detection signal (from any detector). Correlated into incidents."""

    __tablename__ = "anomalies"
    __table_args__ = (Index("ix_anomalies_service_ts", "service", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, index=True)
    service: Mapped[str] = mapped_column(String(128))
    detector: Mapped[str] = mapped_column(String(32))  # error_spike | error_rate | robust_z | iforest | ...
    category: Mapped[str] = mapped_column(String(32), default="other", server_default="other", index=True)
    signal: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(String(256))
    value: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    expected: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)  # detector-native statistic (z, IF score, ...)
    anomaly_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)  # calibrated 0-100
    severity: Mapped[str] = mapped_column(String(16))  # info | warning | critical
    reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    remediation: Mapped[Optional[Any]] = mapped_column(JSON, nullable=True)
    dedup_key: Mapped[str] = mapped_column(String(256), index=True)
    rule_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alert_rules.id", ondelete="SET NULL"), nullable=True)
    incident_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)


class MLModel(Base):
    __tablename__ = "ml_models"
    __table_args__ = (Index("ix_ml_models_service_active", "service", "kind", "active"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(32), default="iforest")
    version: Mapped[int] = mapped_column(Integer)
    trained_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    n_samples: Mapped[int] = mapped_column(Integer)
    features: Mapped[Any] = mapped_column(JSON, default=list)
    params: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    stats: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)  # per-feature median/scale, imputation
    threshold: Mapped[float] = mapped_column(Float)
    threshold_critical: Mapped[float] = mapped_column(Float)
    artifact_path: Mapped[str] = mapped_column(String(512))
    active: Mapped[bool] = mapped_column(Boolean, default=True)


# ---------------------------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------------------------


class Incident(Base):
    """Lifecycle: open -> acknowledged -> resolved (-> reopened). Severity: sev1 (worst) .. sev4."""

    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_dedup_status", "dedup_key", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dedup_key: Mapped[str] = mapped_column(String(256))
    rule_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alert_rules.id", ondelete="SET NULL"), nullable=True)
    service: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    root_cause_service: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16), default="sev3")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    opened_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    acknowledged_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    escalated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    signal_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    reopened_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)

    timeline: Mapped[List["IncidentTimeline"]] = relationship(
        order_by="IncidentTimeline.id", cascade="all, delete-orphan", lazy="select", passive_deletes=True
    )


class IncidentTimeline(Base):
    __tablename__ = "incident_timeline"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    kind: Mapped[str] = mapped_column(String(32))  # opened|signal|severity|acknowledged|escalated|resolved|reopened|note|notified
    actor: Mapped[str] = mapped_column(String(128), default="system")
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)


# ---------------------------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------------------------


class NotificationChannel(Base):
    __tablename__ = "notification_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    kind: Mapped[str] = mapped_column(String(16))  # webhook | simulated | log
    target: Mapped[Optional[str]] = mapped_column(String(2048), nullable=True)
    min_severity: Mapped[str] = mapped_column(String(8), default="sev3")  # notify this severity and worse
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Notification(Base):
    """Transactional outbox row (ADR-010)."""

    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_status_next", "status", "next_attempt_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    channel_id: Mapped[int] = mapped_column(ForeignKey("notification_channels.id", ondelete="CASCADE"))
    trigger: Mapped[str] = mapped_column(String(16))  # opened | escalated | reopened | resolved
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | sent | failed | suppressed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_error: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    payload: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    channel: Mapped[NotificationChannel] = relationship(lazy="joined")
    incident: Mapped[Incident] = relationship(lazy="joined")


class Silence(Base):
    """Suppresses notifications (not detection) for a service, or for everything when service is NULL."""

    __tablename__ = "silences"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    starts_at: Mapped[datetime] = mapped_column(DateTime)
    ends_at: Mapped[datetime] = mapped_column(DateTime)
    reason: Mapped[str] = mapped_column(String(512))
    created_by: Mapped[str] = mapped_column(String(128), default="api")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class WebhookDelivery(Base):
    """What the simulated webhook receiver got (the 'fake Slack')."""

    __tablename__ = "webhook_deliveries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    channel: Mapped[str] = mapped_column(String(128))
    transport: Mapped[str] = mapped_column(String(16))  # simulated | http
    status_code: Mapped[int] = mapped_column(Integer)
    signature_valid: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    payload: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    headers: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)


# ---------------------------------------------------------------------------------------------
# Worker coordination
# ---------------------------------------------------------------------------------------------


class WorkerLease(Base):
    __tablename__ = "worker_leases"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    holder: Mapped[str] = mapped_column(String(128))
    acquired_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
