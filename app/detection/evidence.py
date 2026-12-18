"""Supporting evidence for anomalies: log patterns, sample log lines, probe checks and traces.

Messages are already redacted at ingestion. Every evidence item has a `kind` and a one-line `summary`.
"""

from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.levels import LEVEL_RANK
from app.core.timeutil import iso_z
from app.detection.signals import Signal
from app.models import CheckResult, Event, Monitor

MAX_MESSAGE = 300


def _clip(text: Optional[str], limit: int = MAX_MESSAGE) -> Optional[str]:
    if text is None:
        return None
    return text if len(text) <= limit else text[: limit - 1] + "…"


def log_item(e: Event) -> Dict[str, Any]:
    return {
        "kind": "log",
        "id": e.id,
        "ts": iso_z(e.ts),
        "service": e.service,
        "level": e.level,
        "message": _clip(e.message),
        "host": e.host,
        "trace_id": e.trace_id,
        "summary": f"{iso_z(e.ts)} {e.level.upper()} [{e.service}{'@' + e.host if e.host else ''}] {_clip(e.message, 160)}",
    }


class EvidenceCollector:
    def __init__(self, samples: int = 3, patterns: int = 3) -> None:
        self.samples = samples
        self.patterns = patterns

    def collect(self, db: Session, sig: Signal, now: datetime) -> List[Dict[str, Any]]:
        hint = sig.evidence_hint or {}
        window = int(hint.get("window_s", 300))
        start = now - timedelta(seconds=window)
        services = hint.get("services") or [sig.service]
        levels = hint.get("levels", ["error", "critical"])
        fingerprints = hint.get("fingerprints")
        items: List[Dict[str, Any]] = []
        if hint.get("logs", True):
            if hint.get("patterns", True):
                items += self.patterns_in(db, services, start, now, levels, fingerprints, hint.get("baseline_window_s"))
            items += self.samples_in(db, services, start, now, levels, fingerprints)
        monitor_ids = hint.get("monitor_ids")
        if monitor_ids is None and hint.get("monitors"):
            monitor_ids = list(db.scalars(select(Monitor.id).where(Monitor.service.in_(services))))
        if monitor_ids:
            items += self.checks(db, monitor_ids)
        if hint.get("trace_ids"):
            items += self.traces(db, hint["trace_ids"])
        return items

    def _filter(self, stmt, services, start, end, levels, fingerprints):
        stmt = stmt.where(Event.service.in_(services), Event.ts >= start, Event.ts <= end)
        if levels:
            stmt = stmt.where(Event.severity_num >= min(LEVEL_RANK[lv] for lv in levels))
        if fingerprints:
            stmt = stmt.where(Event.fingerprint.in_(fingerprints))
        return stmt

    def patterns_in(self, db, services, start, end, levels, fingerprints, baseline_window_s=None) -> List[Dict[str, Any]]:
        stmt = self._filter(
            select(Event.service, Event.fingerprint, func.max(Event.template), func.count(Event.id)),
            services, start, end, levels, fingerprints,
        )
        rows = db.execute(stmt.group_by(Event.service, Event.fingerprint).order_by(func.count(Event.id).desc()).limit(self.patterns)).all()
        window_min = max((end - start).total_seconds() / 60, 1 / 60)
        out = []
        for svc, fp, template, count in rows:
            item = {
                "kind": "pattern",
                "service": svc,
                "fingerprint": fp,
                "template": _clip(template),
                "count": count,
                "window_s": int((end - start).total_seconds()),
            }
            summary = f"'{_clip(template, 120)}' ×{count} in the last {window_min:.0f} min"
            if baseline_window_s:
                base_start = start - timedelta(seconds=baseline_window_s)
                base = db.scalar(
                    select(func.count(Event.id)).where(
                        Event.service == svc, Event.fingerprint == fp, Event.ts >= base_start, Event.ts < start
                    )
                ) or 0
                item["baseline_count"] = base
                summary += f" (previous {baseline_window_s // 60} min: {base})"
            item["summary"] = summary
            out.append(item)
        return out

    def samples_in(self, db, services, start, end, levels, fingerprints) -> List[Dict[str, Any]]:
        stmt = self._filter(select(Event), services, start, end, levels, fingerprints)
        rows = db.scalars(stmt.order_by(Event.ts.desc(), Event.id.desc()).limit(self.samples)).all()
        return [log_item(e) for e in rows]

    def checks(self, db, monitor_ids: Iterable[int], limit: int = 5) -> List[Dict[str, Any]]:
        out = []
        for monitor_id in list(monitor_ids)[:3]:
            monitor = db.get(Monitor, monitor_id)
            if monitor is None:
                continue
            rows = db.scalars(
                select(CheckResult).where(CheckResult.monitor_id == monitor_id).order_by(CheckResult.ts.desc()).limit(limit)
            ).all()
            for r in rows:
                status = "OK" if r.ok else "FAIL"
                detail = r.error or (f"HTTP {r.status_code}" if r.status_code else "")
                latency = f"{r.latency_ms:.0f} ms" if r.latency_ms is not None else "no response"
                out.append(
                    {
                        "kind": "check",
                        "monitor": monitor.name,
                        "target": monitor.target,
                        "ts": iso_z(r.ts),
                        "ok": r.ok,
                        "status_code": r.status_code,
                        "latency_ms": r.latency_ms,
                        "error": _clip(r.error),
                        "summary": f"{iso_z(r.ts)} {status} {monitor.name} -> {monitor.target} ({latency}) {detail}".strip(),
                    }
                )
        return out

    def traces(self, db, trace_ids: Iterable[str], per_trace: int = 6) -> List[Dict[str, Any]]:
        out = []
        for trace_id in list(trace_ids)[:3]:
            rows = db.scalars(select(Event).where(Event.trace_id == trace_id).order_by(Event.ts).limit(per_trace)).all()
            if not rows:
                continue
            services = sorted({e.service for e in rows})
            out.append(
                {
                    "kind": "trace",
                    "trace_id": trace_id,
                    "services": services,
                    "events": [log_item(e) for e in rows],
                    "summary": f"trace {trace_id} spans {', '.join(services)}: "
                    + " -> ".join(f"[{e.service}] {_clip(e.message, 60)}" for e in rows[:3]),
                }
            )
        return out
