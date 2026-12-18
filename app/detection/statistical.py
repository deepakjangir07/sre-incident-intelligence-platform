"""Statistical baselines on 1-minute rollups (explainable, no ML required).

* error_spike  Sudden spikes in ERROR events. Poisson tail test on the last minute's error count
               against the 60-minute baseline, plus a dispersion-aware z (so naturally bursty
               services do not page) and a minimum ratio and count.
* error_rate   Abnormal error-rate increases. One-sided two-proportion z-test, recent window
               (default 3 min) vs baseline; must be significant AND large (>= 5 points and 2x).
* traffic      Event volume spikes and drops (robust z with median/MAD, 2 consecutive minutes).
* latency      Probe latency increase (robust z).
* metric       Any custom metric deviating from its own baseline (robust z).
"""

import math
import statistics
from collections import defaultdict
from datetime import timedelta
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.series import bucketize
from app.detection.features import floor_minute
from app.detection.scoring import calibrate, fmt_p, mean_var, poisson_sf, severity_from_score, two_proportion_z
from app.detection.signals import Signal
from app.models import MetricPoint, ServiceStat1m

MAX_METRIC_SERIES = 200
SKIP_METRIC_PREFIXES = ("probe.", "ml.")


def robust_z(baseline: Sequence[float], value: float) -> Tuple[float, float, float]:
    """Return (z, median, scale) with scale = 1.4826 * MAD (mean absolute deviation fallback)."""
    med = statistics.median(baseline)
    deviations = [abs(x - med) for x in baseline]
    scale = 1.4826 * statistics.median(deviations)
    if scale == 0:
        scale = 1.2533 * statistics.fmean(deviations)
    if scale == 0:
        if value == med:
            return 0.0, med, 0.0
        return math.copysign(math.inf, value - med), med, 0.0
    return (value - med) / scale, med, scale


def ewma(values: Sequence[float], alpha: float = 0.1) -> float:
    level = values[0]
    for v in values[1:]:
        level = alpha * v + (1 - alpha) * level
    return level


def evaluate_series(
    values: Sequence[float],
    *,
    z_threshold: float,
    consecutive: int,
    min_points: int,
    baseline_points: int,
    direction: str,
    min_delta: Callable[[float], float],
) -> Optional[Dict[str, float]]:
    if len(values) < min_points + consecutive:
        return None
    recent = values[-consecutive:]
    baseline = values[-(consecutive + baseline_points) : -consecutive]
    if len(baseline) < min_points:
        return None
    result: Dict[str, float] = {}
    for v in recent:
        z, med, scale = robust_z(baseline, v)
        if direction == "up" and z <= 0 or direction == "down" and z >= 0:
            return None
        if abs(z) < z_threshold or abs(v - med) < min_delta(med):
            return None
        result = {"value": v, "median": med, "scale": scale, "z": z}
    result["expected"] = ewma(baseline)
    result["baseline_points"] = len(baseline)
    return result


def _z_text(z: float) -> str:
    return "inf" if math.isinf(z) else f"{z:+.1f}"


class StatisticalDetector:
    name = "statistical"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    # ---- shared ------------------------------------------------------------------------------------

    def _robust(self, values: Sequence[float], direction: str, min_delta: Callable[[float], float]):
        s = self.settings
        return evaluate_series(
            values,
            z_threshold=s.stat_z_threshold,
            consecutive=s.stat_consecutive,
            min_points=s.stat_min_points,
            baseline_points=s.stat_baseline_points,
            direction=direction,
            min_delta=min_delta,
        )

    def detect(self, db: Session, now) -> List[Signal]:
        s = self.settings
        end = floor_minute(now)
        start = end - timedelta(minutes=s.stat_baseline_points + max(s.stat_consecutive, s.error_rate_window_min))
        rows = db.scalars(
            select(ServiceStat1m)
            .where(ServiceStat1m.bucket_start >= start, ServiceStat1m.bucket_start < end)
            .order_by(ServiceStat1m.service, ServiceStat1m.bucket_start)
        ).all()
        by_service: Dict[str, List[ServiceStat1m]] = defaultdict(list)
        for r in rows:
            by_service[r.service].append(r)
        last_minute = end - timedelta(minutes=1)
        signals: List[Signal] = []
        for svc, series in by_service.items():
            if series[-1].bucket_start != last_minute:
                continue  # stale series
            for check in (self._error_spike, self._error_rate, self._traffic, self._latency):
                found = check(svc, series)
                if found:
                    signals.append(found)
        signals.extend(self._metric_signals(db, start, end))
        return signals

    # ---- 1. sudden spikes in ERROR events ------------------------------------------------------------

    def _error_spike(self, svc: str, series: List[ServiceStat1m]) -> Optional[Signal]:
        s = self.settings
        counts = [r.error_count + r.critical_count for r in series]
        k = max(s.error_rate_window_min, 1)  # keep the last few minutes out of the baseline so an ongoing spike can't inflate it
        baseline = counts[-(s.stat_baseline_points + k) : -k]
        if len(baseline) < s.stat_min_points:
            return None
        observed = counts[-1]
        mean, var = mean_var(baseline)
        lam = max(mean, 0.05)
        expected_floor = max(mean, 1.0)
        p_value = poisson_sf(observed, lam)
        sd = math.sqrt(max(var, mean, 1.0))  # dispersion-aware: never tighter than Poisson
        z = (observed - mean) / sd
        if not (
            observed >= s.error_spike_min_count
            and observed >= s.error_spike_min_ratio * expected_floor
            and p_value <= s.error_spike_p_value
            and z >= s.stat_z_threshold
        ):
            return None
        score = calibrate(z, s.stat_z_threshold, 2 * s.stat_z_threshold)
        severity = severity_from_score(score)
        ratio = observed / expected_floor
        vs = f"{ratio:.0f}x" if mean >= 0.5 else "baseline is essentially error-free"
        reason = (
            f"{observed} ERROR/CRITICAL events in the last minute on {svc}, vs {mean:.1f}/min expected from the "
            f"{len(baseline)} min before the last {k} ({vs}). Poisson tail p = {fmt_p(p_value)} (threshold {s.error_spike_p_value:g}); "
            f"dispersion-adjusted z = {z:.1f} (threshold {s.stat_z_threshold:g})."
        )
        return Signal(
            service=svc,
            detector="error_spike",
            signal="error_count",
            category="error_spike",
            title=f"ERROR spike on {svc}: {observed}/min (expected {mean:.1f}/min)",
            severity=severity,
            value=float(observed),
            expected=round(mean, 3),
            score=round(z, 2),
            anomaly_score=score,
            reason=reason,
            details={
                "explanation": {
                    "method": "poisson_tail + dispersion-adjusted z",
                    "observed_per_min": observed,
                    "baseline_mean_per_min": round(mean, 3),
                    "baseline_variance": round(var, 3),
                    "baseline_minutes": len(baseline),
                    "p_value": p_value,
                    "z": round(z, 2),
                    "ratio": round(ratio, 1),
                    "thresholds": {
                        "p_value": s.error_spike_p_value,
                        "z": s.stat_z_threshold,
                        "min_count": s.error_spike_min_count,
                        "min_ratio": s.error_spike_min_ratio,
                    },
                }
            },
            evidence_hint={"levels": ["error", "critical"], "window_s": 60, "baseline_window_s": 3600},
        )

    # ---- 2. abnormal error-rate increases ---------------------------------------------------------------

    def _error_rate(self, svc: str, series: List[ServiceStat1m]) -> Optional[Signal]:
        s = self.settings
        k = s.error_rate_window_min
        recent, base = series[-k:], series[-(k + s.stat_baseline_points) : -k]
        if len(base) < s.stat_min_points:
            return None
        e1 = sum(r.error_count + r.critical_count for r in recent)
        n1 = sum(r.event_count for r in recent)
        e0 = sum(r.error_count + r.critical_count for r in base)
        n0 = sum(r.event_count for r in base)
        if n1 < s.error_rate_min_events or n0 < s.error_rate_min_events:
            return None
        p1, p0 = e1 / n1, e0 / n0
        z = two_proportion_z(e1, n1, e0, n0)
        increase = p1 - p0
        if not (z >= s.error_rate_z and increase >= s.error_rate_min_increase and p1 >= 2 * p0):
            return None
        certainty = calibrate(z, s.error_rate_z, 2 * s.error_rate_z)
        magnitude = calibrate(increase, s.error_rate_min_increase, 0.25)
        score = min(certainty, magnitude)
        reason = (
            f"Error rate on {svc} is {p1:.1%} over the last {k} min ({e1}/{n1} events) vs {p0:.1%} baseline "
            f"({e0}/{n0} over {len(base)} min): +{increase * 100:.1f} points. Two-proportion z = {z:.1f} "
            f"(threshold {s.error_rate_z:g}); score is the lower of certainty ({certainty:.0f}) and magnitude ({magnitude:.0f})."
        )
        return Signal(
            service=svc,
            detector="error_rate",
            signal="error_rate",
            category="error_rate",
            title=f"Error rate {p1:.1%} on {svc} (baseline {p0:.1%})",
            severity=severity_from_score(score),
            value=round(p1, 4),
            expected=round(p0, 4),
            score=round(z, 2),
            anomaly_score=score,
            reason=reason,
            details={
                "explanation": {
                    "method": "two_proportion_z_test (one-sided)",
                    "recent": {"errors": e1, "events": n1, "rate": round(p1, 4), "minutes": k},
                    "baseline": {"errors": e0, "events": n0, "rate": round(p0, 4), "minutes": len(base)},
                    "z": round(z, 2),
                    "increase_points": round(increase * 100, 2),
                    "score_parts": {"certainty": round(certainty, 1), "magnitude": round(magnitude, 1)},
                    "thresholds": {"z": s.error_rate_z, "min_increase": s.error_rate_min_increase, "min_ratio": 2.0},
                }
            },
            evidence_hint={"levels": ["error", "critical"], "window_s": k * 60, "baseline_window_s": 3600},
        )

    # ---- traffic, latency ---------------------------------------------------------------------------------

    def _traffic(self, svc: str, series: List[ServiceStat1m]) -> Optional[Signal]:
        res = self._robust([float(r.event_count) for r in series], "both", lambda med: max(10.0, 0.3 * med))
        if not res:
            return None
        spike = res["z"] > 0
        score = calibrate(abs(res["z"]), self.settings.stat_z_threshold, 6.0)
        if res["value"] == 0 and res["median"] >= 20:
            score = max(score, 90.0)  # total silence from a busy service
        reason = (
            f"Event volume on {svc} {'rose' if spike else 'fell'} to {res['value']:.0f}/min for "
            f"{self.settings.stat_consecutive} consecutive minutes vs a median of {res['median']:.0f}/min "
            f"(robust z = {_z_text(res['z'])}, threshold ±{self.settings.stat_z_threshold:g})."
        )
        return Signal(
            service=svc,
            detector="robust_z",
            signal="event_volume",
            category="traffic",
            title=f"Event volume {'spike' if spike else 'drop'} on {svc}: {res['value']:.0f}/min (baseline {res['median']:.0f}/min)",
            severity=severity_from_score(score),
            value=res["value"],
            expected=res["expected"],
            score=res["z"] if math.isfinite(res["z"]) else None,
            anomaly_score=score,
            reason=reason,
            details={
                "direction": "up" if spike else "down",
                "explanation": {
                    "method": "robust_z (median/MAD)",
                    "z": _z_text(res["z"]),
                    "median": res["median"],
                    "baseline_minutes": res["baseline_points"],
                },
            },
            evidence_hint={"levels": None, "window_s": 120},
        )

    def _latency(self, svc: str, series: List[ServiceStat1m]) -> Optional[Signal]:
        k = self.settings.stat_consecutive
        if not all(r.probe_latency_avg is not None for r in series[-k:]):
            return None
        latencies = [r.probe_latency_avg for r in series if r.probe_latency_avg is not None]
        res = self._robust(latencies, "up", lambda med: max(50.0, 0.5 * med))
        if not res:
            return None
        score = calibrate(res["z"], self.settings.stat_z_threshold, 6.0)
        return Signal(
            service=svc,
            detector="robust_z",
            signal="probe_latency",
            category="latency",
            title=f"Probe latency {res['value']:.0f} ms on {svc} (baseline {res['median']:.0f} ms)",
            severity=severity_from_score(score),
            value=res["value"],
            expected=res["expected"],
            score=res["z"] if math.isfinite(res["z"]) else None,
            anomaly_score=score,
            reason=(
                f"Synthetic probe latency on {svc} averaged {res['value']:.0f} ms for {k} consecutive minutes vs a "
                f"median of {res['median']:.0f} ms (robust z = {_z_text(res['z'])})."
            ),
            details={"explanation": {"method": "robust_z (median/MAD)", "z": _z_text(res["z"]), "median": res["median"]}},
            evidence_hint={"monitors": True, "window_s": 600},
        )

    # ---- custom metrics ----------------------------------------------------------------------------------

    def _metric_signals(self, db: Session, start, end) -> List[Signal]:
        pairs = db.execute(
            select(MetricPoint.service, MetricPoint.name)
            .where(and_(MetricPoint.ts >= end - timedelta(minutes=2), MetricPoint.ts < end))
            .group_by(MetricPoint.service, MetricPoint.name)
            .limit(MAX_METRIC_SERIES)
        ).all()
        out: List[Signal] = []
        for svc, name in pairs:
            if name.startswith(SKIP_METRIC_PREFIXES):
                continue
            rows = db.execute(
                select(MetricPoint.ts, MetricPoint.value)
                .where(MetricPoint.service == svc, MetricPoint.name == name, MetricPoint.ts >= start, MetricPoint.ts < end)
                .order_by(MetricPoint.ts)
            ).all()
            buckets = bucketize(rows, 60)
            if not buckets or buckets[-1]["ts"] < end - timedelta(minutes=1):
                continue
            values = [b["avg"] for b in buckets]
            res = self._robust(values, "both", lambda med: max(abs(med) * 0.2, 1e-9))
            if not res:
                continue
            score = calibrate(abs(res["z"]), self.settings.stat_z_threshold, 6.0)
            recent = [round(v, 4) for v in values[-5:]]
            out.append(
                Signal(
                    service=svc,
                    detector="robust_z",
                    signal=f"metric:{name}",
                    category="latency" if "latency" in name or name.endswith("_ms") else "metric",
                    title=f"Metric {name} on {svc} is {res['value']:.4g} (baseline {res['median']:.4g})",
                    severity=severity_from_score(score),
                    value=res["value"],
                    expected=res["expected"],
                    score=res["z"] if math.isfinite(res["z"]) else None,
                    anomaly_score=score,
                    reason=(
                        f"Metric {name} on {svc} averaged {res['value']:.4g} for {self.settings.stat_consecutive} consecutive "
                        f"minutes vs a median of {res['median']:.4g} (robust z = {_z_text(res['z'])}, "
                        f"{res['value'] / res['median']:.1f}x)." if res["median"] else
                        f"Metric {name} on {svc} averaged {res['value']:.4g} vs a median of 0 (robust z = {_z_text(res['z'])})."
                    ),
                    details={"metric": name, "explanation": {"method": "robust_z (median/MAD)", "z": _z_text(res["z"]), "median": res["median"]}},
                    evidence=[
                        {
                            "kind": "metric",
                            "summary": f"{name}: last 5 min {recent} vs baseline median {res['median']:.4g}",
                            "metric": name,
                            "recent": recent,
                            "baseline_median": res["median"],
                        }
                    ],
                    evidence_hint={"levels": ["warning", "error", "critical"], "window_s": 300},
                )
            )
        return out
