"""Anomaly detection: trends by family, score distribution, categories, and each anomaly's explanation."""

import pandas as pd
import streamlit as st

from dashboard import charts, client, common
from dashboard import theme as t


def _body() -> None:
    ctx = common.context()
    common.header("Anomaly detection", f"{ctx.label} · {ctx.service or 'all services'}")
    items = client.anomalies(ctx.since, ctx.service, order="time", limit=1000)
    s = client.summary(ctx.since, ctx.service)["anomalies"]
    sev = s.get("by_severity", {})
    cols = st.columns(4, gap="small")
    cols[0].html(t.tile("Anomalies", common.compact(s["total"])))
    cols[1].html(t.tile("Critical", str(sev.get("critical", 0)), "score ≥ 85 or critical policy", "bad" if sev.get("critical") else ""))
    cols[2].html(t.tile("Warning", str(sev.get("warning", 0)), "score 50 to 85"))
    cols[3].html(t.tile("Highest score", f"{s['max_score']:.0f}" if s["max_score"] is not None else "-", "0-100, 50 = threshold"))

    left, right = st.columns(2, gap="medium")
    with left:
        common.chart(*charts.anomaly_trend(client.anomaly_series(ctx.since, ctx.service)), key="an_trend")
    with right:
        common.chart(*charts.anomaly_scores(items, charts.window_of(ctx.since)), key="an_scores")
    left, right = st.columns([1, 1.7], gap="medium")
    with left:
        common.chart(*charts.category_bars(s.get("by_category", {})), key="an_categories")
    with right:
        common.section("How detection works")
        st.html(
            '<div class="sw-card sw-muted" style="line-height:1.6">'
            "<b>Errors</b>: Poisson spike test and two-proportion error-rate test against a 60-minute baseline. "
            "<b>Behaviour</b>: scikit-learn IsolationForest per service, plus log-mix shift and robust z-scores on traffic, latency and metrics. "
            "<b>Availability</b>: synthetic probes. <b>New patterns</b>: never-seen error templates. "
            "<b>Repeated failures</b>: recurring patterns, flapping monitors, reopening incidents. "
            "<b>Correlated</b>: cascades along dependencies and shared failing traces.<br>"
            "Every score is on one scale: <b>50</b> is the detection threshold, <b>85</b> is critical.</div>"
        )

    common.section("Detected anomalies", "select a row for the full explanation")
    if not items:
        st.html('<div class="sw-card sw-muted">No anomalies in this window.</div>')
        return
    df = pd.DataFrame(items)
    df["time"] = common.ts_col(df["ts"])
    df["family"] = df["category"].map(lambda c: t.FAMILY_OF.get(c, "Rules & other"))
    table = df[["time", "anomaly_score", "severity", "family", "category", "service", "title", "incident_id", "id"]]
    picked = st.dataframe(
        table, hide_index=True, on_select="rerun", selection_mode="single-row", key="an_table", height=360,
        column_config={
            "time": st.column_config.DatetimeColumn("time (UTC)", format="MMM D, HH:mm:ss"),
            "anomaly_score": st.column_config.ProgressColumn("score", min_value=0, max_value=100, format="%.0f"),
            "title": st.column_config.TextColumn(width="large"),
            "incident_id": st.column_config.NumberColumn("incident"),
            "id": None,
        },
    )
    rows = picked.selection.rows if picked and picked.selection else []
    chosen = items[rows[0]] if rows else items[0]
    st.html(
        f'<div class="sw-card" style="margin-top:8px"><div class="sw-kv">{t.pill(chosen["severity"])} &nbsp; score '
        f'<b>{chosen["anomaly_score"] or 0:.1f}</b> · {t.esc(chosen["category"].replace("_", " "))} · detector <b>{t.esc(chosen["detector"])}</b> · '
        f'{t.esc(chosen["service"])} · {t.esc(charts.fmt_ts(chosen["ts"]))}</div>'
        f'<div style="color:{t.INK};font-weight:600;margin-top:8px">{t.esc(chosen["title"])}</div>'
        f'<div class="body" style="color:#d6d6d6;margin-top:6px">{t.esc(chosen["reason"] or "")}</div></div>'
    )
    left, right = st.columns(2, gap="medium")
    with left:
        st.markdown("**Supporting evidence**")
        st.html('<div class="sw-log">' + "<br>".join(t.esc(e.get("summary", "")) for e in chosen.get("evidence", [])[:10]) + "</div>")
    with right:
        st.markdown("**Recommended remediation**")
        st.html(t.remediation_list(chosen.get("remediation", [])))
    explanation = (chosen.get("details") or {}).get("explanation")
    if explanation:
        with st.expander("Statistics behind this detection"):
            st.json(explanation)


def render() -> None:
    common.guard(lambda: common.live(common.context(), _body))
