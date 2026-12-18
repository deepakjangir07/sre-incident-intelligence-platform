"""Contracts for rules, anomalies (signals) and ML models."""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from pydantic import ConfigDict

from app.contracts.common import SERVICE_PATTERN, Level, ORMModel, SignalSeverity, UTCDatetime

RuleKind = Literal["metric_threshold", "event_rate", "error_rate", "heartbeat"]
Operator = Literal[">", ">=", "<", "<="]


def rule_problem(data: Dict[str, Any]) -> Optional[str]:
    """Kind-specific validation shared by create and patch."""
    kind = data.get("kind")
    if kind == "metric_threshold":
        missing = [f for f in ("metric", "operator", "threshold") if data.get(f) is None]
        if missing:
            return f"metric_threshold rules need: {', '.join(missing)}"
    elif kind == "event_rate":
        if data.get("threshold") is None:
            return "event_rate rules need a threshold (event count in window)"
    elif kind == "error_rate":
        threshold = data.get("threshold")
        if threshold is None or not (0 < threshold <= 1):
            return "error_rate rules need a threshold ratio in (0, 1]"
    elif kind != "heartbeat":
        return f"unknown rule kind '{kind}'"
    return None


class RuleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    kind: RuleKind
    service: Optional[str] = Field(None, pattern=SERVICE_PATTERN, description="Omit to apply to all services")
    metric: Optional[str] = Field(None, max_length=128)
    min_level: Optional[Level] = None
    operator: Optional[Operator] = None
    threshold: Optional[float] = None
    window_s: int = Field(300, ge=30, le=86_400)
    severity: SignalSeverity = "warning"
    enabled: bool = True
    params: Dict[str, Any] = Field(default_factory=dict, description="error_rate: {'min_events': 20}")
    resolve_after_s: Optional[int] = Field(None, ge=60, le=86_400)

    @model_validator(mode="after")
    def _kind_rules(self) -> "RuleIn":
        problem = rule_problem(self.model_dump())
        if problem:
            raise ValueError(problem)
        return self


class RulePatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=128)
    service: Optional[str] = Field(None, pattern=SERVICE_PATTERN)
    metric: Optional[str] = Field(None, max_length=128)
    min_level: Optional[Level] = None
    operator: Optional[Operator] = None
    threshold: Optional[float] = None
    window_s: Optional[int] = Field(None, ge=30, le=86_400)
    severity: Optional[SignalSeverity] = None
    enabled: Optional[bool] = None
    params: Optional[Dict[str, Any]] = None
    resolve_after_s: Optional[int] = Field(None, ge=60, le=86_400)


class RuleOut(ORMModel):
    id: int
    name: str
    kind: str
    service: Optional[str] = None
    metric: Optional[str] = None
    min_level: Optional[str] = None
    operator: Optional[str] = None
    threshold: Optional[float] = None
    window_s: int
    severity: str
    enabled: bool
    params: Dict[str, Any] = Field(default_factory=dict)
    resolve_after_s: Optional[int] = None
    created_at: UTCDatetime


class Explained(BaseModel):
    """Fields every detection result carries (ADR-013)."""

    category: str = Field(..., description="error_spike | error_rate | behaviour | traffic | latency | availability | "
                                           "new_pattern | repeated_failure | correlated | metric | rule")
    anomaly_score: Optional[float] = Field(None, description="Calibrated 0-100: 50 = detection threshold, 85 = critical")
    severity: str
    reason: Optional[str] = Field(None, description="Why it fired, with the numbers and the test used")
    evidence: List[Dict[str, Any]] = Field(default_factory=list, description="Log lines, patterns, checks, traces, features")
    remediation: List[Dict[str, Any]] = Field(default_factory=list, description="Recommended actions with priority and why")

    @field_validator("evidence", "remediation", mode="before")
    @classmethod
    def _none_to_list(cls, v: Any) -> Any:
        return v or []


class AnomalyOut(Explained):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: UTCDatetime
    service: str
    detector: str
    signal: str
    title: str
    value: Optional[float] = None
    expected: Optional[float] = None
    score: Optional[float] = Field(None, description="Detector-native statistic (z, p, IsolationForest score, ...)")
    dedup_key: str
    rule_id: Optional[int] = None
    incident_id: Optional[int] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class FindingOut(Explained):
    """A dry-run detection result (not persisted)."""

    detector: str
    signal: str
    title: str
    value: Optional[float] = None
    expected: Optional[float] = None
    score: Optional[float] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class DiagnosisOut(BaseModel):
    service: str
    generated_at: UTCDatetime
    status: Literal["anomalous", "normal", "insufficient_data"]
    baseline: Dict[str, Any]
    current: Dict[str, Any]
    ml: Dict[str, Any]
    thresholds: Dict[str, str]
    findings: List[FindingOut]


class MLModelOut(ORMModel):
    id: int
    service: str
    kind: str
    version: int
    trained_at: UTCDatetime
    n_samples: int
    features: List[str]
    params: Dict[str, Any] = Field(default_factory=dict)
    threshold: float
    threshold_critical: float
    active: bool


class TrainResultOut(BaseModel):
    service: str
    status: Literal["trained", "skipped"]
    reason: Optional[str] = None
    model: Optional[MLModelOut] = None


class JobRunOut(BaseModel):
    job: str
    duration_ms: float
    result: Any = None
