"""Alert payloads: Slack-compatible (`text` + `blocks`) plus a machine-readable `sentinelwatch` section."""

from typing import Any, Dict

from app.core.timeutil import iso_z
from app.models import Incident

VERBS = {"opened": "OPENED", "escalated": "ESCALATED", "reopened": "REOPENED", "resolved": "RESOLVED", "test": "TEST"}


def build_payload(incident: Incident, trigger: str) -> Dict[str, Any]:
    verb = VERBS.get(trigger, trigger.upper())
    headline = f"[{incident.severity.upper()}] {verb}: {incident.title}"
    context = (
        f"Incident #{incident.id} | service *{incident.service or '-'}* | root cause *{incident.root_cause_service or '-'}* "
        f"| status {incident.status} | opened {iso_z(incident.opened_at)}"
    )
    actions = [r["action"] for r in (incident.details or {}).get("remediation", [])[:3]]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": headline[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": (incident.summary or "No summary yet.")[:2900]}},
    ]
    if actions and trigger != "resolved":
        steps = "\n".join(f"{i}. {a}" for i, a in enumerate(actions, 1))
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"*Recommended actions*\n{steps}"[:2900]}})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": context}]})
    return {
        "text": headline,
        "blocks": blocks,
        "sentinelwatch": {
            "trigger": trigger,
            "incident_id": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "service": incident.service,
            "root_cause_service": incident.root_cause_service,
            "opened_at": iso_z(incident.opened_at),
            "resolved_at": iso_z(incident.resolved_at) if incident.resolved_at else None,
            "occurrences": incident.occurrences,
            "summary": incident.summary,
            "remediation": actions,
        },
    }
