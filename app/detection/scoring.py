"""Scoring and statistics shared by all detectors (pure functions, no dependencies beyond math).

Anomaly score (0-100) is calibrated the same way for every detector, so scores are comparable:

    score = 50  exactly at the detector's detection threshold
    score = 85  at the detector's critical threshold
    score -> 100 asymptotically beyond that; below threshold scales linearly from 0 to 50

Severity follows the score unless a detector has an explicit policy (user rules, monitor down):
    >= 85 critical, >= 50 warning, otherwise info.
"""

import math
from typing import Dict, Mapping, Optional, Tuple

CRITICAL_SCORE = 85.0
THRESHOLD_SCORE = 50.0


def calibrate(value: Optional[float], threshold: float, critical: float) -> float:
    """Map a detector statistic to 0-100 (50 at `threshold`, 85 at `critical`)."""
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return 0.0
    if math.isinf(value):
        return 100.0 if value > 0 else 0.0
    if value <= threshold:
        if threshold <= 0:
            return THRESHOLD_SCORE if value >= threshold else 0.0
        return max(0.0, THRESHOLD_SCORE * value / threshold)
    span = max(critical - threshold, 1e-12)
    if value <= critical:
        return THRESHOLD_SCORE + (CRITICAL_SCORE - THRESHOLD_SCORE) * (value - threshold) / span
    return min(100.0, CRITICAL_SCORE + 15.0 * (1.0 - math.exp(-(value - critical) / span)))


def severity_from_score(score: float) -> str:
    if score >= CRITICAL_SCORE:
        return "critical"
    if score >= THRESHOLD_SCORE:
        return "warning"
    return "info"


def poisson_sf(x: int, lam: float) -> float:
    """P(X >= x) for X ~ Poisson(lam), numerically stable in the far tail."""
    if x <= 0:
        return 1.0
    if lam <= 0:
        return 0.0
    if x <= lam:
        cdf, logp = 0.0, -lam
        for k in range(x):
            if k:
                logp += math.log(lam) - math.log(k)
            cdf += math.exp(logp)
        return max(0.0, 1.0 - cdf)
    logp = -lam + x * math.log(lam) - math.lgamma(x + 1)
    total, k = 0.0, x
    while True:
        term = math.exp(logp)
        total += term
        k += 1
        logp += math.log(lam) - math.log(k)
        if term <= total * 1e-12 or k > x + 100_000:
            break
    return min(1.0, total)


def two_proportion_z(errors_recent: int, n_recent: int, errors_base: int, n_base: int) -> float:
    """z statistic for H1: recent error proportion > baseline proportion (pooled standard error)."""
    if n_recent <= 0 or n_base <= 0:
        return 0.0
    p1, p0 = errors_recent / n_recent, errors_base / n_base
    pooled = (errors_recent + errors_base) / (n_recent + n_base)
    se = math.sqrt(max(pooled * (1 - pooled), 1e-12) * (1 / n_recent + 1 / n_base))
    return (p1 - p0) / se


def jensen_shannon(p: Mapping[str, float], q: Mapping[str, float]) -> float:
    """Jensen-Shannon divergence (base 2, in [0, 1]) between two discrete distributions."""
    keys = set(p) | set(q)
    sp, sq = sum(p.values()) or 1.0, sum(q.values()) or 1.0
    total = 0.0
    for k in keys:
        a, b = p.get(k, 0.0) / sp, q.get(k, 0.0) / sq
        m = (a + b) / 2
        if a > 0:
            total += 0.5 * a * math.log2(a / m)
        if b > 0:
            total += 0.5 * b * math.log2(b / m)
    return max(0.0, min(1.0, total))


def mean_var(values) -> Tuple[float, float]:
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    mean = sum(values) / n
    var = sum((v - mean) ** 2 for v in values) / max(n - 1, 1)
    return mean, var


def fmt_p(p: float) -> str:
    return "< 1e-300" if p <= 0 else f"{p:.1e}"


def points_breakdown(parts: Dict[str, float], cap: float = 100.0) -> Tuple[float, Dict[str, float]]:
    """Additive, explainable score (used for correlation evidence)."""
    total = min(cap, sum(parts.values()))
    return total, {k: round(v, 1) for k, v in parts.items() if v}
