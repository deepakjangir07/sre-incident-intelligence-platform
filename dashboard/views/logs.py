"""Log explorer: search events and browse the log-pattern catalog."""

import pandas as pd
import streamlit as st

from dashboard import client, common


def _body() -> None:
    ctx = common.context()
    common.header("Log explorer", f"{ctx.label} · {ctx.service or 'all services'}")
    c1, c2, c3 = st.columns([3, 1.2, 1])
    q = c1.text_input("Search messages", placeholder="e.g. timeout, connection refused, order 42", key="log_q")
    level = c2.selectbox("Minimum level", ["debug", "info", "warning", "error", "critical"], index=2, key="log_level")
    limit = c3.selectbox("Rows", [100, 200, 500, 1000], index=1, key="log_limit")
    page = client.events(ctx.since, ctx.service, level, q or None, limit)
    tab_events, tab_patterns = st.tabs([f"Events ({page['count']})", "Patterns"])
    with tab_events:
        if not page["items"]:
            st.caption("No events match.")
        else:
            df = pd.DataFrame(page["items"])
            df["ts"] = common.ts_col(df["ts"])
            st.dataframe(
                df[["ts", "level", "service", "host", "message", "trace_id", "fingerprint"]], hide_index=True, key="log_events", height=520,
                column_config={"ts": st.column_config.DatetimeColumn("time (UTC)", format="MMM D, HH:mm:ss.SSS"),
                               "message": st.column_config.TextColumn(width="large")},
            )
    with tab_patterns:
        pats = client.patterns(ctx.service, limit=200)
        if not pats:
            st.caption("No patterns yet.")
        else:
            pdf = pd.DataFrame(pats)
            pdf["first_seen"], pdf["last_seen"] = common.ts_col(pdf["first_seen"]), common.ts_col(pdf["last_seen"])
            pdf["max level"] = pdf["max_severity_num"].map(["debug", "info", "warning", "error", "critical"].__getitem__)
            st.dataframe(
                pdf[["service", "template", "total_count", "max level", "state", "first_seen", "last_seen"]], hide_index=True, key="log_patterns",
                height=520, column_config={"template": st.column_config.TextColumn(width="large"), "total_count": "count",
                                           "first_seen": st.column_config.DatetimeColumn(format="MMM D, HH:mm"),
                                           "last_seen": st.column_config.DatetimeColumn(format="MMM D, HH:mm")},
            )
            st.caption("Mute a noisy pattern via PATCH /api/v1/patterns/{id} with {\"state\": \"muted\"}; muted patterns never alert.")


def render() -> None:
    common.guard(lambda: common.live(common.context(), _body))
