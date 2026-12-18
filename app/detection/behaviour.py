"""Unusual service behaviour: log-mix shift.

Compares the distribution of log templates in the last few minutes with the previous hour using the
Jensen-Shannon divergence (0 = identical mix, 1 = completely different). It complements the
IsolationForest (which looks at numeric features) by saying *which messages* changed.
"""

from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.detection.scoring import calibrate, jensen_shannon, severity_from_score
from app.detection.signals import Signal
from app.models import Event

MIN_BASELINE_EVENTS = 100
MIN_SHARE_DELTA = 0.15


class PatternShiftDetector:
    name = "pattern_shift"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def detect(self, db: Session, now) -> List[Signal]:
        s = self.settings
        recent_start = now - timedelta(minutes=s.pattern_shift_window_min)
        base_start = recent_start - timedelta(minutes=60)
        is_recent = case((Event.ts >= recent_start, 1), else_=0)
        rows = db.execute(
            select(Event.service, Event.fingerprint, func.max(Event.template), is_recent, func.count(Event.id))
            .where(Event.ts >= base_start, Event.ts <= now)
            .group_by(Event.service, Event.fingerprint, is_recent)
        ).all()
        recent: Dict[str, Dict[str, int]] = defaultdict(dict)
        base: Dict[str, Dict[str, int]] = defaultdict(dict)
        templates: Dict[str, str] = {}
        for svc, fp, template, flag, count in rows:
            (recent if flag else base)[svc][fp] = count
            templates[fp] = template

        signals: List[Signal] = []
        for svc in recent:
            r, b = recent[svc], base.get(svc, {})
            n_r, n_b = sum(r.values()), sum(b.values())
            if n_r < s.pattern_shift_min_events or n_b < MIN_BASELINE_EVENTS:
                continue
            jsd = jensen_shannon(r, b)
            if jsd < s.pattern_shift_jsd:
                continue
            shifts = sorted(
                (
                    {
                        "fingerprint": fp,
                        "template": templates[fp],
                        "share_before": round(b.get(fp, 0) / n_b, 4),
                        "share_now": round(r.get(fp, 0) / n_r, 4),
                        "count_now": r.get(fp, 0),
                    }
                    for fp in set(r) | set(b)
                ),
                key=lambda x: -abs(x["share_now"] - x["share_before"]),
            )[:3]
            if abs(shifts[0]["share_now"] - shifts[0]["share_before"]) < MIN_SHARE_DELTA:
                continue
            score = calibrate(jsd, s.pattern_shift_jsd, 0.5)
            changes = "; ".join(
                f"'{x['template'][:70]}' {'rose' if x['share_now'] > x['share_before'] else 'fell'} from "
                f"{x['share_before']:.0%} to {x['share_now']:.0%} of logs"
                for x in shifts[:2]
            )
            rising = [x["fingerprint"] for x in shifts if x["share_now"] > x["share_before"]]
            signals.append(
                Signal(
                    service=svc,
                    detector=self.name,
                    signal="log_mix",
                    category="behaviour",
                    title=f"Log mix shifted on {svc} (JSD {jsd:.2f})",
                    severity=severity_from_score(score),
                    value=round(jsd, 4),
                    expected=s.pattern_shift_jsd,
                    score=round(jsd, 4),
                    anomaly_score=score,
                    reason=(
                        f"The mix of log messages on {svc} changed sharply in the last {s.pattern_shift_window_min} min "
                        f"vs the previous hour (Jensen-Shannon divergence {jsd:.2f}, threshold {s.pattern_shift_jsd:g}): {changes}."
                    ),
                    details={
                        "explanation": {
                            "method": "jensen_shannon_divergence (log template distribution)",
                            "jsd": round(jsd, 4),
                            "recent_events": n_r,
                            "baseline_events": n_b,
                            "threshold": s.pattern_shift_jsd,
                        },
                        "shifts": shifts,
                    },
                    evidence=[
                        {
                            "kind": "pattern_shift",
                            "summary": f"'{x['template'][:120]}': {x['share_before']:.0%} -> {x['share_now']:.0%} of logs",
                            **x,
                        }
                        for x in shifts
                    ],
                    evidence_hint={"fingerprints": rising[:2] or None, "levels": None, "window_s": s.pattern_shift_window_min * 60, "patterns": False},
                )
            )
        return signals
