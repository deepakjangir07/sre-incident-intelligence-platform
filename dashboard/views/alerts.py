"""Alert history: notification outbox (status, retries, channels) and what the webhook receiver got."""

import json

import pandas as pd
import streamlit as st

from dashboard import charts, client, common
from dashboard import theme as t


def _body() -> None:
    ctx = common.context()
    common.header("Alert history", ctx.label)
    items = client.notifications(since=ctx.since, limit=1000)
    if ctx.service:
        items = [n for n in items if n.get("incident_service") == ctx.service]
    counts = pd.Series([n["status"] for n in items]).value_counts().to_dict() if items else {}
    cols = st.columns(4, gap="small")
    cols[0].html(t.tile("Delivered", str(counts.get("sent", 0)), tone="good"))
    cols[1].html(t.tile("Retrying / pending", str(counts.get("pending", 0))))
    cols[2].html(t.tile("Failed", str(counts.get("failed", 0)), "after all retries", "bad" if counts.get("failed") else ""))
    cols[3].html(t.tile("Suppressed", str(counts.get("suppressed", 0)), "silences / disabled channels"))

    bucket = {"15m": "1min", "1h": "2min", "6h": "10min", "24h": "30min", "7d": "4h"}.get(ctx.since, "10min")
    common.chart(*charts.alerts_over_time(items, bucket, charts.window_of(ctx.since)), key="al_time")

    common.section("Notifications", "one row per channel per incident state change")
    if items:
        df = pd.DataFrame(items)
        df["created"] = common.ts_col(df["created_at"])
        df["sent"] = common.ts_col(df["sent_at"]) if df["sent_at"].notna().any() else None
        table = df[["created", "status", "incident_severity", "incident_id", "incident_service", "channel_name", "channel_kind",
                    "trigger", "attempts", "incident_title", "last_error"]]
        st.dataframe(
            table, hide_index=True, key="al_table", height=min(38 * len(table) + 40, 420),
            column_config={"created": st.column_config.DatetimeColumn("created (UTC)", format="MMM D, HH:mm:ss"),
                           "incident_id": st.column_config.NumberColumn("incident"), "incident_severity": "severity",
                           "incident_service": "service", "incident_title": st.column_config.TextColumn("incident title", width="large"),
                           "channel_name": "channel", "channel_kind": "kind"},
        )
    else:
        st.html('<div class="sw-card sw-muted">No alerts in this window.</div>')

    common.section("Simulated webhook receiver", "what the fake Slack received (latest 25)")
    deliveries = client.deliveries(limit=25)
    if not deliveries:
        st.caption("Nothing received yet.")
    for d in deliveries[:25]:
        text = d["payload"].get("text") or json.dumps(d["payload"])[:120]
        ok = "healthy" if d["status_code"] < 300 else "down"
        with st.expander(f"{charts.fmt_ts(d['received_at'])} · {d['channel']} · HTTP {d['status_code']} · {text[:110]}"):
            st.html(t.pill(ok, f"HTTP {d['status_code']} via {d['transport']}")
                    + (f' {t.pill("healthy" if d["signature_valid"] else "down", "signature " + ("valid" if d["signature_valid"] else "invalid"))}' if d["signature_valid"] is not None else ""))
            st.json(d["payload"], expanded=False)


def render() -> None:
    common.guard(lambda: common.live(common.context(), _body))
