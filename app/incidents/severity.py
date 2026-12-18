"""Incident severity classification (SEV1 = worst ... SEV4), explainable.

Base level from the strongest signal (critical -> SEV2, warning -> SEV3, info -> SEV4), then
one step up or down per modifier:
  * business-critical service (criticality 1): one step worse; low criticality (3): one step milder
  * blast radius of 3+ services: one step worse
  * ongoing for 30+ minutes: one step worse
"""

from dataclasses import dataclass, field
from typing import List

SEVERITIES = ("sev1", "sev2", "sev3", "sev4")
_BASE = {"critical": 2, "warning": 3, "info": 4}


def sev_rank(severity: str) -> int:
    """1 (sev1, worst) .. 4 (sev4)."""
    return SEVERITIES.index(severity) + 1 if severity in SEVERITIES else 4


def worse(a: str, b: str) -> str:
    return a if sev_rank(a) <= sev_rank(b) else b


@dataclass
class Classification:
    severity: str
    reasons: List[str] = field(default_factory=list)


def classify(max_signal_severity: str, criticality: int, affected_services: int, duration_s: float) -> Classification:
    rank = _BASE.get(max_signal_severity, 3)
    reasons = [f"strongest signal is {max_signal_severity} (base sev{rank})"]
    if criticality == 1:
        rank -= 1
        reasons.append("business-critical service (criticality 1)")
    elif criticality >= 3:
        rank += 1
        reasons.append("low-criticality service (criticality 3)")
    if affected_services >= 3:
        rank -= 1
        reasons.append(f"blast radius: {affected_services} services affected")
    if duration_s >= 1800:
        rank -= 1
        reasons.append("ongoing for 30+ minutes")
    rank = min(4, max(1, rank))
    return Classification(f"sev{rank}", reasons)
