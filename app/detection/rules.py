"""Deterministic detectors: user rules, monitor-down and new error patterns (all explainable by construction)."""

import operator
from datetime import datetime, timedelta
from typing import Callable, Dict, List

from sqlalchemy import case, exists, func, select, update
from sqlalchemy.orm import Session, aliased

from app.config import Settings
from app.core.levels import LEVEL_RANK
from app.core.logging import get_logger
from app.detection.scoring import calibrate, severity_from_score
from app.detection.signals import Signal
from app.models import AlertRule, CheckResult, Event, LogPattern, MetricPoint, Monitor, Service

log = get_logger("sentinelwatch.rules")

OPERATORS: Dict[str, Callable[[float, float], bool]] = {
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}


def _ratio(value: float, threshold: float, op: str) -> float:
    """How far past the threshold (1.0 = exactly at it), oriented by the operator."""
    if op in ("<", "<="):
        return threshold / value if value else float("inf")
    return value / threshold if threshold else float("inf")


class RuleDetector:
    name = "rule"

    def detect(self, db: Session, now: datetime) -> List[Signal]:
        signals: List[Signal] = []
        for rule in db.scalars(select(AlertRule).where(AlertRule.enabled.is_(True))).all():
            evaluator = getattr(self, f"_eval_{rule.kind}", None)
            if evaluator is None:
                log.warning("rule.unknown_kind", extra={"rule_id": rule.id, "kind": rule.kind})
                continue
            try:
                signals.extend(evaluator(db, rule, now))
            except Exception:  # one broken rule must not stop the others
                log.exception("rule.evaluation_failed", extra={"rule_id": rule.id})
        return signals

    @staticmethod
    def _signal(rule: AlertRule, service: str, title: str, value: float, condition: str, observed: str,
                category: str, hint: dict, op: str = ">", **details) -> Signal:
        ratio = _ratio(value, rule.threshold or 0.0, op) if rule.threshold is not None else 2.0
        return Signal(
            service=service,
            detector="rule",
            signal=f"rule:{rule.id}",
            category=category,
            title=title,
            severity=rule.severity,  # user-defined rules keep the severity the user chose
            value=value,
            expected=rule.threshold,
            score=round(ratio, 3),
            anomaly_score=calibrate(ratio, 1.0, 2.0),
            reason=f"Rule '{rule.name}' fired on {service}: {observed}; condition is {condition} "
            f"(window {rule.window_s // 60} min). Severity '{rule.severity}' is set by the rule.",
            rule_id=rule.id,
            details={"rule": rule.name, "kind": rule.kind, "window_s": rule.window_s,
                     "explanation": {"method": "user rule", "condition": condition, "observed": observed,
                                     "ratio_to_threshold": round(ratio, 3)}, **details},
            evidence_hint=hint,
        )

    def _eval_metric_threshold(self, db: Session, rule: AlertRule, now: datetime) -> List[Signal]:
        stmt = (
            select(MetricPoint.service, func.avg(MetricPoint.value), func.count(MetricPoint.id))
            .where(MetricPoint.name == rule.metric, MetricPoint.ts >= now - timedelta(seconds=rule.window_s))
            .group_by(MetricPoint.service)
        )
        if rule.service:
            stmt = stmt.where(MetricPoint.service == rule.service)
        op = rule.operator or ">"
        compare = OPERATORS[op]
        return [
            self._signal(
                rule, svc, f"{rule.name}: {rule.metric} avg {avg:.4g} {op} {rule.threshold:g} on {svc}", avg,
                f"avg({rule.metric}) {op} {rule.threshold:g}", f"avg({rule.metric}) = {avg:.4g} over {n} samples",
                "latency" if "latency" in (rule.metric or "") else "metric",
                {"levels": ["warning", "error", "critical"], "window_s": rule.window_s}, op, samples=n,
            )
            for svc, avg, n in db.execute(stmt)
            if compare(avg, rule.threshold)
        ]

    def _eval_event_rate(self, db: Session, rule: AlertRule, now: datetime) -> List[Signal]:
        min_level = rule.min_level or "error"
        stmt = (
            select(Event.service, func.count(Event.id))
            .where(Event.ts >= now - timedelta(seconds=rule.window_s), Event.severity_num >= LEVEL_RANK[min_level])
            .group_by(Event.service)
        )
        if rule.service:
            stmt = stmt.where(Event.service == rule.service)
        levels = [lv for lv, rank in LEVEL_RANK.items() if rank >= LEVEL_RANK[min_level]]
        return [
            self._signal(
                rule, svc, f"{rule.name}: {count} {min_level}+ events in {rule.window_s // 60} min on {svc}", float(count),
                f"count({min_level}+ events) > {rule.threshold:g}", f"{count} {min_level}+ events",
                "error_spike" if LEVEL_RANK[min_level] >= LEVEL_RANK["error"] else "rule",
                {"levels": levels, "window_s": rule.window_s},
            )
            for svc, count in db.execute(stmt)
            if count > rule.threshold
        ]

    def _eval_error_rate(self, db: Session, rule: AlertRule, now: datetime) -> List[Signal]:
        min_events = int((rule.params or {}).get("min_events", 20))
        bad = func.sum(case((Event.severity_num >= LEVEL_RANK["error"], 1), else_=0))
        stmt = (
            select(Event.service, func.count(Event.id), bad)
            .where(Event.ts >= now - timedelta(seconds=rule.window_s))
            .group_by(Event.service)
        )
        if rule.service:
            stmt = stmt.where(Event.service == rule.service)
        out = []
        for svc, total, errors in db.execute(stmt):
            ratio = (errors or 0) / total if total else 0.0
            if total >= min_events and ratio > rule.threshold:
                out.append(
                    self._signal(
                        rule, svc, f"{rule.name}: error rate {ratio:.1%} > {rule.threshold:.0%} on {svc}", ratio,
                        f"error rate > {rule.threshold:.0%} with >= {min_events} events",
                        f"error rate {ratio:.1%} ({int(errors or 0)}/{total} events)", "error_rate",
                        {"levels": ["error", "critical"], "window_s": rule.window_s},
                        events=total, errors=int(errors or 0),
                    )
                )
        return out

    def _eval_heartbeat(self, db: Session, rule: AlertRule, now: datetime) -> List[Signal]:
        cutoff = now - timedelta(seconds=rule.window_s)
        stmt = select(Service).where(Service.last_seen_at.is_not(None), Service.last_seen_at < cutoff)
        if rule.service:
            stmt = stmt.where(Service.name == rule.service)
        out = []
        for svc in db.scalars(stmt):
            silent_min = (now - svc.last_seen_at).total_seconds() / 60
            sig = self._signal(
                rule, svc.name, f"{rule.name}: no telemetry from {svc.name} for {silent_min:.0f} min", silent_min,
                f"no telemetry for > {rule.window_s // 60} min", f"last telemetry {silent_min:.0f} min ago",
                "traffic", {"levels": None, "window_s": 3600}, direction="down",
            )
            sig.anomaly_score = calibrate(silent_min / (rule.window_s / 60), 1.0, 3.0)
            out.append(sig)
        return out


class MonitorDetector:
    name = "monitor"

    def detect(self, db: Session, now: datetime) -> List[Signal]:
        out = []
        monitors = db.scalars(
            select(Monitor).where(Monitor.enabled.is_(True), Monitor.consecutive_failures >= Monitor.failure_threshold)
        ).all()
        for m in monitors:
            last = db.scalar(
                select(CheckResult).where(CheckResult.monitor_id == m.id).order_by(CheckResult.ts.desc()).limit(1)
            )
            last_error = (last.error if last else None) or (f"HTTP {last.status_code}" if last and last.status_code else "unknown")
            out.append(
                Signal(
                    service=m.service,
                    detector=self.name,
                    signal=f"monitor:{m.id}",
                    category="availability",
                    title=f"Monitor '{m.name}' is down ({m.consecutive_failures} consecutive failures)",
                    severity="critical",  # policy: a down endpoint is always critical
                    value=float(m.consecutive_failures),
                    expected=float(m.failure_threshold),
                    score=float(m.consecutive_failures),
                    anomaly_score=calibrate(m.consecutive_failures / m.failure_threshold, 0.5, 1.0),
                    reason=(
                        f"{m.kind.upper()} probe '{m.name}' to {m.target} failed {m.consecutive_failures} consecutive times "
                        f"(threshold {m.failure_threshold}); last error: {last_error}. Availability loss is always critical."
                    ),
                    details={
                        "monitor": m.name,
                        "target": m.target,
                        "last_error": last.error if last else None,
                        "last_status_code": last.status_code if last else None,
                        "explanation": {"method": "consecutive probe failures", "failures": m.consecutive_failures,
                                        "threshold": m.failure_threshold},
                    },
                    evidence_hint={"monitor_ids": [m.id], "levels": ["error", "critical"], "window_s": 300},
                )
            )
        return out


class NewPatternDetector:
    name = "new_pattern"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def detect(self, db: Session, now: datetime) -> List[Signal]:
        window_start = now - timedelta(seconds=self.settings.new_pattern_window_s)
        established_before = now - timedelta(seconds=self.settings.new_pattern_service_age_s)
        older = aliased(LogPattern)
        has_history = exists().where(older.service == LogPattern.service, older.first_seen < established_before)
        patterns = db.scalars(
            select(LogPattern).where(
                LogPattern.state == "new",
                LogPattern.max_severity_num >= LEVEL_RANK["error"],
                LogPattern.first_seen >= window_start,
                has_history,
            )
        ).all()
        out = []
        for p in patterns:
            known = db.scalar(select(func.count(LogPattern.id)).where(LogPattern.service == p.service)) or 0
            is_critical = p.max_severity_num >= LEVEL_RANK["critical"]
            score = calibrate(p.total_count, 1, 25)
            if is_critical:
                score = max(score, 85.0)
            age_min = (now - p.first_seen).total_seconds() / 60
            out.append(
                Signal(
                    service=p.service,
                    detector=self.name,
                    signal=f"pattern:{p.fingerprint}",
                    category="new_pattern",
                    title=f"New error pattern on {p.service}: {p.template[:120]}",
                    severity=severity_from_score(score),
                    value=float(p.total_count),
                    score=float(p.total_count),
                    anomaly_score=score,
                    reason=(
                        f"Never-before-seen {'CRITICAL' if is_critical else 'ERROR'} message on {p.service}, first seen "
                        f"{age_min:.0f} min ago and logged {p.total_count} times since. The service has "
                        f"{known - 1} other known patterns and history older than {self.settings.new_pattern_service_age_s // 3600}h."
                    ),
                    details={"fingerprint": p.fingerprint, "template": p.template, "count": p.total_count, "pattern_id": p.id,
                             "explanation": {"method": "first occurrence of a log template", "occurrences": p.total_count,
                                             "first_seen_min_ago": round(age_min, 1)}},
                    evidence_hint={"fingerprints": [p.fingerprint], "levels": ["error", "critical"],
                                   "window_s": self.settings.new_pattern_window_s},
                )
            )
        db.execute(
            update(LogPattern)
            .where(LogPattern.state == "new", LogPattern.first_seen < now - timedelta(days=1))
            .values(state="known")
        )
        db.commit()
        return out
