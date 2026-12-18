"""Recommended remediation: deterministic playbooks driven by the anomaly category and by the evidence.

Every recommendation says *why* it was chosen (which keyword in which log line, or which signal),
so recommendations are as explainable as the detections themselves.
Priority: 1 = do first (evidence-specific), 2 = category playbook, 3 = general hygiene.
"""

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from app.detection.signals import Signal

# (regex on evidence text, action, why)
KEYWORD_PLAYS: List[Tuple[re.Pattern, str, str]] = [
    (
        re.compile(r"remaining connection slots|too many connections|pool (exhausted|timeout)|connection pool", re.I),
        "Database connection pool exhaustion: compare active connections with max_connections, look for leaked "
        "connections or long-running transactions, then raise the pool limit or add a pooler (e.g. PgBouncer).",
        "the logs report exhausted connection slots or pool",
    ),
    (
        re.compile(r"connection refused|econnrefused|could not connect|no route to host|connection reset", re.I),
        "A dependency is refusing connections: check the target process or container is running, the port is "
        "listening, and firewall, security-group and DNS settings between the two services.",
        "the logs report refused or reset connections",
    ),
    (
        re.compile(r"timed? ?out|timeout|deadline exceeded|\b504\b", re.I),
        "Find the slow downstream call (traces, latency metrics) and check its saturation before raising timeouts; "
        "add circuit breaking and retry backoff.",
        "the logs report timeouts",
    ),
    (
        re.compile(r"outofmemory|out of memory|\boom\b|memoryerror|cannot allocate|killed process", re.I),
        "Memory pressure: check container memory limits and usage trend, look for a leak introduced by a recent "
        "change, then scale up or out.",
        "the logs report out-of-memory conditions",
    ),
    (
        re.compile(r"no space left|disk full|quota exceeded", re.I),
        "Disk exhaustion: free space or expand the volume, and check log rotation and temp-file cleanup.",
        "the logs report a full disk",
    ),
    (
        re.compile(r"deadlock|lock wait timeout", re.I),
        "Lock contention: find the conflicting transactions (DB lock views), check recent query or migration "
        "changes, and add retry with backoff.",
        "the logs report deadlocks",
    ),
    (
        re.compile(r"\b(401|403)\b|unauthori[sz]ed|forbidden|invalid token|token expired|access denied", re.I),
        "Authentication failures: check credential, API-key, token or certificate rotation and expiry for the "
        "failing integration.",
        "the logs report authentication or authorisation failures",
    ),
    (
        re.compile(r"certificate|\bssl\b|\btls\b|x509", re.I),
        "TLS problems: check certificate validity, expiry and chain on both ends.",
        "the logs mention certificates or TLS",
    ),
    (
        re.compile(r"\b429\b|rate.?limit|throttl", re.I),
        "Rate limiting: reduce request concurrency, add exponential backoff, or request a quota increase.",
        "the logs report rate limiting",
    ),
    (
        re.compile(r"\bdns\b|name resolution|getaddrinfo|nxdomain|unknown host", re.I),
        "DNS resolution failures: check resolver health and recent DNS or service-discovery changes.",
        "the logs report DNS failures",
    ),
    (
        re.compile(r"exception|keyerror|typeerror|attributeerror|nullpointer|undefined|traceback|panic", re.I),
        "Likely a code defect: compare with the latest deploy, roll back if it started right after a release, and "
        "add a regression test.",
        "the logs contain exception or stack-trace errors",
    ),
    (
        re.compile(r"\b50[0-3]\b|internal server error|bad gateway|service unavailable", re.I),
        "An upstream is returning 5xx: check that service's own health, incidents and recent deploys.",
        "the logs report upstream 5xx responses",
    ),
]

CATEGORY_PLAYS: Dict[str, Tuple[str, str]] = {
    "error_spike": (
        "Check what changed on {service} shortly before the spike (deploys, config, feature flags) and roll back if it "
        "lines up.",
        "error spikes most often follow a change",
    ),
    "error_rate": (
        "Compare failing and successful requests (route, host, client version) to isolate the failing slice; if it matches "
        "a recent change, roll that change back.",
        "the error rate rose significantly above baseline",
    ),
    "traffic_down": (
        "Verify {service} is still receiving traffic (load balancer and ingress health, upstream callers) and that its "
        "log shipper is running; a drop can also be a telemetry gap.",
        "event volume dropped far below baseline",
    ),
    "traffic_up": (
        "Look for retry storms, bot traffic or a client bug amplifying requests; apply rate limits if needed.",
        "event volume rose far above baseline",
    ),
    "latency": (
        "Check saturation on {service} (CPU, memory, connection pools) and slow downstream calls; scale out if "
        "saturated.",
        "latency rose above baseline",
    ),
    "availability": (
        "Probe {target} directly from the probe host; check process or container status and recent restarts; fail over "
        "to a replica if the primary is down.",
        "the synthetic monitor reports the endpoint down",
    ),
    "new_pattern": (
        "Read the new error message; if it appeared with a recent release, roll back or hot-fix. Once triaged, mark the "
        "pattern known or muted (PATCH /api/v1/patterns/{{id}}).",
        "a never-before-seen error pattern appeared",
    ),
    "behaviour": (
        "Start with the biggest deviations listed in the reason and evidence; they show which part of {service} changed.",
        "the service's overall behaviour departed from its learned profile",
    ),
    "recurring_pattern": (
        "Treat this as a persistent fault: fix the cause rather than restarting. Look for retry loops, poison messages "
        "or stuck jobs, and add backoff and a circuit breaker.",
        "the same error recurs across many minutes",
    ),
    "flapping": (
        "Investigate intermittent failure (resource saturation, health-check timeouts, network blips); raise "
        "failure_threshold only if the target is confirmed healthy.",
        "the monitor keeps switching between up and down",
    ),
    "reopened": (
        "Previous fixes were not durable: write a short post-incident review and address the root cause before resolving "
        "again.",
        "the incident keeps reopening",
    ),
    "correlated": (
        "Fix the root-cause service {root} first. Downstream services ({downstream}) are likely symptoms and should "
        "recover on their own, so avoid restarting them.",
        "anomalies spread from {root} to services that depend on it",
    ),
    "co_occurrence": (
        "Look for a shared cause between the related incidents (shared infrastructure, host, deploy or dependency) "
        "before working them separately.",
        "separate incidents started at the same time",
    ),
    "metric": (
        "Check what drives the metric on {service} and correlate with recent changes.",
        "a custom metric left its baseline range",
    ),
    "rule": ("Follow the runbook for rule '{rule}'.", "a user-defined rule fired"),
}

GENERAL = (
    "Acknowledge the incident, then check recent deploys and config changes on {service} from the 30 minutes before "
    "detection.",
    "standard first response",
)

CONTRIBUTOR_TO_PLAY = {
    "error_rate": "error_rate",
    "error_rate_5m": "error_rate",
    "probe_latency_avg": "latency",
    "probe_fail_ratio": "availability",
    "new_patterns": "new_pattern",
    "distinct_patterns": "new_pattern",
}


class _Safe(dict):
    def __missing__(self, key: str) -> str:
        return "the affected service"


def _evidence_texts(evidence: Iterable[Dict[str, Any]]) -> List[Tuple[str, str]]:
    texts = []
    for item in evidence:
        for key in ("template", "message", "error"):
            if item.get(key):
                texts.append((str(item[key]), item.get("kind", "evidence")))
        for event in item.get("events", []) or []:
            texts.append((str(event.get("message", "")), "trace"))
    return texts


def _play_key(sig: Signal) -> Optional[str]:
    kind = (sig.details or {}).get("kind")
    if sig.category == "repeated_failure":
        return {"flapping": "flapping", "reopened": "reopened"}.get(kind, "recurring_pattern")
    if sig.category == "traffic":
        return "traffic_down" if (sig.details or {}).get("direction") == "down" else "traffic_up"
    if sig.category == "correlated":
        return "co_occurrence" if kind == "co_occurrence" else "correlated"
    return sig.category if sig.category in CATEGORY_PLAYS else None


def recommend(sig: Signal, evidence: Sequence[Dict[str, Any]], limit: int = 5) -> List[Dict[str, Any]]:
    d = sig.details or {}
    ctx = _Safe(
        service=sig.service,
        target=d.get("target", sig.service),
        root=d.get("root_cause_service", sig.service),
        downstream=", ".join(d.get("downstream", [])) or "the dependent services",
        rule=d.get("rule", "?"),
    )
    recs: List[Dict[str, Any]] = []
    seen = set()

    def add(action: str, why: str, priority: int, source: str) -> None:
        action = action.format_map(ctx)
        if action not in seen:
            seen.add(action)
            recs.append({"priority": priority, "action": action, "why": why.format_map(ctx), "source": source})

    key = _play_key(sig)
    if key in ("correlated", "co_occurrence"):  # for cross-service problems, "where to start" comes first
        action, why = CATEGORY_PLAYS[key]
        add(action, why, 1, f"category:{key}")
    for text, where in _evidence_texts(evidence):
        for pattern, action, why in KEYWORD_PLAYS:
            match = pattern.search(text)
            if match:
                add(action, f"{why} (matched '{match.group(0)}' in {where}: \"{text[:80]}\")", 1, "evidence")
    if key and key not in ("correlated", "co_occurrence"):
        action, why = CATEGORY_PLAYS[key]
        add(action, why, 2, f"category:{key}")
    for contributor in d.get("contributors", []) or []:
        play = CONTRIBUTOR_TO_PLAY.get(contributor.get("feature"))
        if play is None and contributor.get("feature") == "log_event_count":
            play = "traffic_down" if contributor.get("z", 0) < 0 else "traffic_up"
        if play:
            action, why = CATEGORY_PLAYS[play]
            add(action, f"{why} (ML contributor {contributor.get('label', contributor['feature'])} {contributor.get('z', 0):+.1f}σ)", 2, f"ml:{contributor['feature']}")
    add(*GENERAL, 3, "general")
    recs.sort(key=lambda r: r["priority"])  # stable: keeps "where to start" ahead of keyword plays
    return recs[:limit]


def aggregate(anomalies: Iterable[Any], limit: int = 5) -> List[Dict[str, Any]]:
    """Incident-level remediation: merge the recommendations of all its signals (highest-scoring first)."""
    merged: Dict[str, Dict[str, Any]] = {}
    for a in sorted(anomalies, key=lambda x: -(x.anomaly_score or 0)):
        for rec in a.remediation or []:
            entry = merged.get(rec["action"])
            if entry is None:
                merged[rec["action"]] = {**rec, "signals": [a.id]}
            else:
                entry["priority"] = min(entry["priority"], rec["priority"])
                if a.id not in entry["signals"]:
                    entry["signals"].append(a.id)
    ranked = sorted(merged.values(), key=lambda r: (r["priority"], -len(r["signals"])))
    return ranked[:limit]
