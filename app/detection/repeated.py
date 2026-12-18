"""Repeated failures: problems that persist or keep coming back.

* recurring error pattern   the same error template across many distinct minutes (retry loops, crash loops,
                            poison messages). Chronic patterns, at a similar rate in the previous 24h, are
                            reported at info level as known issues instead of new problems.
* flapping monitor          a probe toggling between up and down.
* recurring incident        an incident that keeps reopening after being resolved.
"""

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.levels import LEVEL_RANK
from app.detection.features import _minute
from app.detection.scoring import calibrate, severity_from_score
from app.detection.signals import Signal
from app.models import CheckResult, Event, Incident, LogPattern, Monitor


class RepeatedFailureDetector:
    name = "repeated"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def detect(self, db: Session, now) -> List[Signal]:
        return self._recurring_patterns(db, now) + self._flapping(db, now) + self._reopened(db, now)

    # ---- recurring error patterns ---------------------------------------------------------------------

    def _recurring_patterns(self, db: Session, now) -> List[Signal]:
        s = self.settings
        start = now - timedelta(seconds=s.repeat_window_s)
        window_min = s.repeat_window_s / 60
        minute = _minute(db, Event.ts)
        rows = db.execute(
            select(
                Event.service,
                Event.fingerprint,
                func.max(Event.template),
                func.count(Event.id),
                func.count(distinct(minute)),
                func.count(distinct(Event.host)),
            )
            .where(Event.ts >= start, Event.ts <= now, Event.severity_num >= LEVEL_RANK["error"])
            .group_by(Event.service, Event.fingerprint)
        ).all()
        out: List[Signal] = []
        for svc, fp, template, count, minutes, hosts in rows:
            if count < s.repeat_min_count or minutes < s.repeat_min_minutes:
                continue
            state = db.scalar(select(LogPattern.state).where(LogPattern.service == svc, LogPattern.fingerprint == fp))
            if state == "muted":
                continue
            baseline = db.scalar(
                select(func.count(Event.id)).where(
                    Event.service == svc, Event.fingerprint == fp, Event.ts >= start - timedelta(days=1), Event.ts < start
                )
            ) or 0
            rate_now = count / window_min
            rate_base = baseline / 1440.0
            lift = rate_now / max(rate_base, 1 / 1440.0)
            chronic = lift < 2.0 and baseline > 0
            score = calibrate(minutes, s.repeat_min_minutes, max(window_min * 0.8, s.repeat_min_minutes + 1))
            if chronic:
                score = min(score, 45.0)
            reason = (
                f"'{template[:100]}' failed {count} times across {minutes} of the last {window_min:.0f} minutes on {svc} "
                f"({hosts} host(s), {rate_now:.1f}/min): a persistent, recurring failure rather than a one-off burst. "
                + (
                    f"It ran at a similar rate over the previous 24h ({rate_base:.2f}/min), so it is chronic: reported as info."
                    if chronic
                    else f"That is {lift:.0f}x its rate over the previous 24h."
                )
            )
            out.append(
                Signal(
                    service=svc,
                    detector=self.name,
                    signal=f"pattern:{fp}",
                    category="repeated_failure",
                    title=f"Recurring failure on {svc}: {template[:110]}",
                    severity=severity_from_score(score),
                    value=float(count),
                    expected=round(rate_base * window_min, 2),
                    score=float(minutes),
                    anomaly_score=score,
                    reason=reason,
                    details={
                        "kind": "recurring_pattern",
                        "chronic": chronic,
                        "explanation": {
                            "method": "recurrence across distinct minutes + 24h lift",
                            "occurrences": count,
                            "distinct_minutes": minutes,
                            "window_minutes": window_min,
                            "hosts": hosts,
                            "lift_vs_24h": round(lift, 1),
                            "thresholds": {"min_count": s.repeat_min_count, "min_minutes": s.repeat_min_minutes},
                        },
                    },
                    evidence_hint={"fingerprints": [fp], "levels": ["error", "critical"], "window_s": s.repeat_window_s},
                )
            )
        return out

    # ---- flapping monitors --------------------------------------------------------------------------------

    def _flapping(self, db: Session, now) -> List[Signal]:
        s = self.settings
        start = now - timedelta(seconds=s.flap_window_s)
        history: Dict[int, List[bool]] = defaultdict(list)
        for monitor_id, ok in db.execute(
            select(CheckResult.monitor_id, CheckResult.ok).where(CheckResult.ts >= start).order_by(CheckResult.ts)
        ):
            history[monitor_id].append(ok)
        out: List[Signal] = []
        for monitor_id, states in history.items():
            transitions = sum(1 for a, b in zip(states, states[1:]) if a != b)
            if transitions < s.flap_min_transitions:
                continue
            monitor = db.get(Monitor, monitor_id)
            if monitor is None or not monitor.enabled:
                continue
            ok_ratio = sum(states) / len(states)
            score = calibrate(transitions, s.flap_min_transitions, 3 * s.flap_min_transitions)
            out.append(
                Signal(
                    service=monitor.service,
                    detector=self.name,
                    signal=f"flapping:{monitor_id}",
                    category="repeated_failure",
                    title=f"Monitor '{monitor.name}' is flapping ({transitions} state changes)",
                    severity=severity_from_score(score),
                    value=float(transitions),
                    expected=float(s.flap_min_transitions),
                    score=float(transitions),
                    anomaly_score=score,
                    reason=(
                        f"Monitor '{monitor.name}' ({monitor.target}) switched between up and down {transitions} times in the last "
                        f"{s.flap_window_s // 60} min ({len(states)} checks, {ok_ratio:.0%} successful; threshold "
                        f"{s.flap_min_transitions} changes): an intermittent failure."
                    ),
                    details={"kind": "flapping", "monitor": monitor.name, "target": monitor.target,
                             "explanation": {"method": "state transitions in window", "transitions": transitions,
                                             "checks": len(states), "ok_ratio": round(ok_ratio, 3)}},
                    evidence_hint={"monitor_ids": [monitor_id], "logs": False},
                )
            )
        return out

    # ---- incidents that keep coming back --------------------------------------------------------------------

    def _reopened(self, db: Session, now) -> List[Signal]:
        s = self.settings
        rows = db.scalars(
            select(Incident).where(
                Incident.status.in_(("open", "acknowledged")), Incident.reopened_count >= s.reopen_alert_count
            )
        ).all()
        out = []
        for inc in rows:
            score = calibrate(inc.reopened_count, s.reopen_alert_count, 2 * s.reopen_alert_count)
            out.append(
                Signal(
                    service=inc.service or "unknown",
                    detector=self.name,
                    signal=f"reopened:{inc.id}:{inc.reopened_count}",
                    category="repeated_failure",
                    title=f"Incident #{inc.id} reopened {inc.reopened_count} times",
                    severity=severity_from_score(score),
                    value=float(inc.reopened_count),
                    expected=float(s.reopen_alert_count),
                    anomaly_score=score,
                    reason=(
                        f"Incident #{inc.id} ('{inc.title[:80]}') has been resolved and reopened {inc.reopened_count} times "
                        f"(threshold {s.reopen_alert_count}): earlier resolutions did not fix the underlying cause."
                    ),
                    details={"kind": "reopened", "incident_id": inc.id},
                    evidence_hint={"levels": ["error", "critical"], "window_s": 1800},
                )
            )
        return out
