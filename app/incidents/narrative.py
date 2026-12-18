"""AI-generated incident summaries.

Two generators, same output shape:

* narrative-engine (default, free, deterministic): turns the incident's detection facts (signals with
  their statistics, RCA, cascade analysis, remediation, timeline) into a written brief, with headline,
  summary, impact, likely cause, a confidence level and why, evidence, next steps and a timeline.
* llm (opt-in, SW_LLM_PROVIDER=anthropic + SW_LLM_API_KEY): sends the same facts to Claude, which writes
  the summary paragraph. Facts, confidence, evidence and next steps stay deterministic, and if the call
  fails the narrative-engine text is kept and the error is reported. Logs were redacted at ingestion.

Summaries are cached on the incident and regenerated when its signals or state change.
"""

import json
import re
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import httpx
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.levels import LEVEL_RANK
from app.core.logging import get_logger
from app.core.timeutil import iso_z, utcnow
from app.incidents.correlator import merge_details
from app.models import Anomaly, Event, Incident, IncidentTimeline

log = get_logger("sentinelwatch.narrative")

KIND = {
    "availability": "outage",
    "error_rate": "error surge",
    "error_spike": "error surge",
    "latency": "latency regression",
    "traffic": "traffic anomaly",
    "repeated_failure": "recurring failure",
    "behaviour": "abnormal behaviour",
    "new_pattern": "new failure mode",
    "metric": "metric anomaly",
    "rule": "rule breach",
}
TIMELINE_KINDS = {"opened", "severity", "correlation", "acknowledged", "escalated", "resolved", "reopened", "note"}
SYSTEM_PROMPT = (
    "You are an SRE incident commander writing the summary paragraph of an incident brief for on-call engineers. "
    "Use ONLY the facts in the JSON you are given; never invent services, numbers, causes or times. "
    "Write 3-5 plain sentences: what is broken and since when, the impact with numbers, the most likely cause and "
    "the evidence for it, and the current status. No headings, no bullet points, no markdown."
)


def _duration(seconds: float) -> str:
    seconds = int(max(seconds, 0))
    if seconds < 90:
        return f"{seconds}s"
    minutes = seconds // 60
    if minutes < 90:
        return f"{minutes} min"
    return f"{minutes // 60}h {minutes % 60:02d}m"


def _join(items: List[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _first_sentence(text: str) -> str:
    match = re.match(r"(.+?[.!?])(\s|$)", text or "")
    return (match.group(1) if match else (text or ""))[:220]


class IncidentNarrator:
    def __init__(self, settings: Settings, transport: Optional[httpx.BaseTransport] = None) -> None:
        self.settings = settings
        self.transport = transport

    @property
    def llm_enabled(self) -> bool:
        return self.settings.llm_provider == "anthropic" and bool(self.settings.llm_api_key)

    # ---- facts --------------------------------------------------------------------------------------

    def facts(self, db: Session, inc: Incident, now: datetime) -> Dict[str, Any]:
        details = inc.details or {}
        signals = db.scalars(
            select(Anomaly).where(Anomaly.incident_id == inc.id).order_by(Anomaly.anomaly_score.desc().nulls_last(), Anomaly.id)
        ).all()
        services = sorted(details.get("services") or [inc.service or "unknown"])
        end = inc.resolved_at or now
        first_error = db.scalar(
            select(func.min(Event.ts)).where(
                Event.service.in_(services),
                Event.ts >= inc.opened_at - timedelta(minutes=10),
                Event.ts <= end,
                Event.severity_num >= LEVEL_RANK["error"],
            )
        )
        start = min(first_error or inc.opened_at, inc.opened_at)
        bad = func.sum(case((Event.severity_num >= LEVEL_RANK["error"], 1), else_=0))
        traffic = {
            svc: (total, int(errors or 0))
            for svc, total, errors in db.execute(
                select(Event.service, func.count(Event.id), bad)
                .where(Event.service.in_(services), Event.ts >= start, Event.ts <= end)
                .group_by(Event.service)
            )
        }
        cascade = next(
            (v for v in (details.get("correlation") or {}).values() if isinstance(v, dict) and v.get("kind") == "cascade"), None
        )
        timeline = db.scalars(
            select(IncidentTimeline).where(IncidentTimeline.incident_id == inc.id).order_by(IncidentTimeline.id)
        ).all()
        return {
            "incident": inc,
            "signals": signals,
            "services": services,
            "root": inc.root_cause_service or inc.service,
            "duration_s": (end - inc.opened_at).total_seconds(),
            "impact_start": start,
            "first_error": first_error,
            "traffic": traffic,
            "rca": details.get("rca") or {},
            "cascade": cascade,
            "remediation": details.get("remediation") or [],
            "severity_reasons": details.get("severity_reasons") or [],
            "timeline": timeline,
        }

    # ---- deterministic narrative ------------------------------------------------------------------------

    def compose(self, f: Dict[str, Any], now: datetime) -> Dict[str, Any]:
        inc: Incident = f["incident"]
        root, services, rca, cascade = f["root"], f["services"], f["rca"], f["cascade"]
        signals = [s for s in f["signals"] if s.category != "correlated"]
        top = signals[0] if signals else None
        kind = "cascading failure" if cascade else KIND.get(top.category if top else "", "anomaly")
        downstream = [s for s in services if s != root]
        headline = f"{inc.severity.upper()} {kind} on {root}" + (f" impacting {_join(downstream)}" if downstream else "")

        impact, impaired = [], []
        since = f["impact_start"]
        for svc in services:
            total, errors = f["traffic"].get(svc, (0, 0))
            role = " (likely root cause)" if svc == root and downstream else (" (downstream)" if svc in downstream else "")
            if total:
                impact.append(f"{svc}{role}: {errors / total:.0%} of {total} events were errors since {since:%H:%M} UTC")
                impaired.append(f"{svc} ({errors / total:.0%} errors)")
            else:
                impact.append(f"{svc}{role}: no events received since {since:%H:%M} UTC")
                impaired.append(f"{svc} (silent)")

        cause_parts: List[str] = []
        down = [m for m in rca.get("monitors_down", []) if m.get("service") == root]
        if down:
            cause_parts.append(f"its probe '{down[0]['name']}' ({down[0]['target']}) is failing")
        root_patterns = [p for p in rca.get("top_patterns", []) if p.get("service") == root]
        if root_patterns:
            p = root_patterns[0]
            cause_parts.append(f"it is logging '{p['template'][:90]}' ({p['count']}x{', never seen before' if p.get('new') else ''})")
        keyword = next((r for r in f["remediation"] if r.get("source") == "evidence"), None)
        if keyword:
            cause_parts.append(re.sub(r"\s*\(matched.*$", "", keyword["why"]))
        if not cause_parts and top:
            cause_parts.append(_first_sentence(top.reason or top.title).rstrip("."))
        likely_cause = f"{root}: " + "; ".join(cause_parts) if cause_parts else "undetermined from the available evidence"

        strong = []
        if cascade and cascade.get("dependency_confirmed"):
            deps = cascade["dependency_confirmed"]
            strong.append(f"{_join(deps)} {'depends' if len(deps) == 1 else 'depend'} on {root}")
        if cascade and cascade.get("shared_traces"):
            strong.append(f"{len(cascade['shared_traces'])} failing request trace(s) cross services")
        if down:
            strong.append(f"the synthetic probe of {root} is failing")
        if strong:
            confidence, confidence_reason = "high", "; ".join(strong)
        elif keyword or len({s.detector for s in signals if s.service == root}) >= 2:
            confidence = "medium"
            agree = len({s.detector for s in signals if s.service == root})
            confidence_reason = f"{agree} independent detector(s) agree on {root}" + ("; log evidence names the failure" if keyword else "")
        else:
            confidence, confidence_reason = "low", "a single detector fired and the logs do not name a cause"

        opened = f"opened at {inc.opened_at:%H:%M} UTC" + (f", resolved after {_duration(f['duration_s'])}" if inc.status == "resolved" else "")
        if f["first_error"] and f["first_error"] < inc.opened_at - timedelta(seconds=30):
            lead = f"Errors began at {f['first_error']:%H:%M} UTC (incident {opened})"
        else:
            lead = f"Since {inc.opened_at:%H:%M} UTC (incident {opened})"
        sentences = [f"{lead}: {_join(impaired)} {'has' if len(impaired) == 1 else 'have'} been impaired."]
        if cause_parts:
            sentences.append(f"The most likely cause is {root}: {'; '.join(cause_parts)}.")
        if cascade and downstream:
            trace_note = f" and {len(cascade['shared_traces'])} failing request trace(s) span services" if cascade.get("shared_traces") else ""
            if cascade.get("dependency_confirmed"):
                sentences.append(
                    f"{_join(downstream)} {'depends' if len(downstream) == 1 else 'depend'} on {root}{trace_note}, "
                    f"so {'its' if len(downstream) == 1 else 'their'} errors are most likely a symptom."
                )
        if inc.status == "resolved" and inc.resolved_at:
            sentences.append(f"It was resolved at {inc.resolved_at:%H:%M} UTC after {_duration(f['duration_s'])}.")
        elif inc.status == "acknowledged" and inc.acknowledged_at:
            sentences.append(f"It was acknowledged at {inc.acknowledged_at:%H:%M} UTC and is still active.")
        else:
            sentences.append("It is open and not yet acknowledged.")

        timeline = [
            {"ts": iso_z(t.ts), "kind": t.kind, "text": f"{t.message[:160]}" + (f" ({t.actor})" if t.actor != "system" else "")}
            for t in f["timeline"]
            if t.kind in TIMELINE_KINDS
        ][:12]
        return {
            "incident_id": inc.id,
            "generator": "narrative-engine",
            "model": None,
            "generated_at": iso_z(now),
            "headline": headline,
            "summary": " ".join(sentences),
            "impact": impact,
            "likely_cause": likely_cause,
            "confidence": confidence,
            "confidence_reason": confidence_reason,
            "evidence": [f"[score {s.anomaly_score or 0:.0f}] {_first_sentence(s.reason or s.title)}" for s in f["signals"][:5]],
            "next_steps": [r["action"] for r in f["remediation"][:3]],
            "timeline": timeline,
            "llm_error": None,
        }

    # ---- optional LLM -----------------------------------------------------------------------------------

    def _llm(self, brief: Dict[str, Any], f: Dict[str, Any]) -> str:
        inc: Incident = f["incident"]
        payload = {
            "incident": {
                "id": inc.id,
                "severity": inc.severity,
                "status": inc.status,
                "opened_at_utc": iso_z(inc.opened_at),
                "duration": _duration(f["duration_s"]),
                "root_cause_candidate": f["root"],
            },
            "impact": brief["impact"],
            "likely_cause": brief["likely_cause"],
            "confidence": f"{brief['confidence']} ({brief['confidence_reason']})",
            "evidence": brief["evidence"],
            "severity_reasons": f["severity_reasons"],
            "recommended_next_steps": brief["next_steps"],
        }
        with httpx.Client(timeout=self.settings.llm_timeout_s, transport=self.transport) as client:
            response = client.post(
                f"{self.settings.llm_base_url.rstrip('/')}/v1/messages",
                headers={
                    "x-api-key": self.settings.llm_api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": self.settings.llm_model,
                    "max_tokens": 400,
                    "system": SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": json.dumps(payload, ensure_ascii=False)}],
                },
            )
        response.raise_for_status()
        text = "".join(block.get("text", "") for block in response.json().get("content", []) if block.get("type") == "text")
        if not text.strip():
            raise ValueError("empty response from model")
        return text.strip()

    # ---- entry point ---------------------------------------------------------------------------------------

    def summarize(self, db: Session, inc: Incident, refresh: bool = False, now: Optional[datetime] = None) -> Dict[str, Any]:
        now = now or utcnow()
        generator = f"llm:{self.settings.llm_model}" if self.llm_enabled else "narrative-engine"
        signature = f"{inc.signal_count}|{inc.occurrences}|{inc.status}|{inc.severity}|{generator}"
        cached = (inc.details or {}).get("ai_summary")
        if cached and cached.get("signature") == signature and not refresh:
            return cached
        f = self.facts(db, inc, now)
        brief = self.compose(f, now)
        if self.llm_enabled:
            try:
                brief["summary"] = self._llm(brief, f)
                brief["generator"], brief["model"] = "llm", self.settings.llm_model
            except Exception as exc:  # keep the deterministic summary
                brief["llm_error"] = f"{type(exc).__name__}: {exc}"[:300]
                log.warning("narrative.llm_failed", extra={"incident_id": inc.id, "error": brief["llm_error"]})
        brief["signature"] = signature
        merge_details(inc, ai_summary=brief)
        db.commit()
        return brief
