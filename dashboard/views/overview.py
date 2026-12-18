"""Overview: system health, totals, error and anomaly trends, service health, severity, active incidents."""

import pandas as pd
import streamlit as st

from dashboard import charts, client, common
from dashboard import theme as t


def _hero(s: dict) -> str:
    health = s["health"]
    by_status = health.get("services_by_status", {})
    total = sum(by_status.values())
    order = ["down", "degraded", "unknown", "healthy"]
    counts = " · ".join(f"{by_status[k]} {k}" for k in order if by_status.get(k)) or "no services yet"
    reasons = "<br>".join(t.esc(r) for r in health["reasons"][:3]) or "All services within baseline; no active incidents."
    return (
        f'<div class="sw-card"><div class="sw-tile"><div class="label">Overall system health</div></div>'
        f'<div class="sw-hero" style="margin-top:10px">{t.pill(health["status"], health["status"].capitalize(), large=True)}'
        f'<div><span class="big" style="font-size:2rem">{by_status.get("healthy", 0)}</span><span class="sw-muted" style="font-size:1rem"> / {total}</span>'
        f'<div class="sw-muted" style="font-size:.78rem">services healthy</div></div></div>'
        f'<div class="sw-kv" style="margin-top:10px">{t.esc(counts)}</div>'
        f'<div class="reasons" style="margin-top:4px">{reasons}</div></div>'
    )


def _service_grid(tiles: list) -> str:
    cards = []
    for tl in sorted(tiles, key=lambda x: (["down", "degraded", "unknown", "healthy"].index(x["status"]), x["name"])):
        cards.append(
            f'<div class="sw-svc">{t.pill(tl["status"])}<div class="name" title="{t.esc(tl["name"])}">{t.esc(tl["name"])}</div>'
            f'<div class="meta">{common.compact(tl["events_15m"])} events · {common.pct(tl["error_rate_15m"])} errors · '
            f'{tl["open_incidents"]} incident(s)</div></div>'
        )
    return '<div class="sw-grid">' + "".join(cards) + "</div>" if cards else '<div class="sw-muted">No services have sent telemetry yet.</div>'


def _body() -> None:
    ctx = common.context()
    common.header("System overview", f"{ctx.label} · {ctx.service or 'all services'}")
    s = client.summary(ctx.since, ctx.service)
    ev, prev = s["events"], s["previous"]

    hero, tiles = st.columns([1.35, 3], gap="small")
    hero.html(_hero(s))
    with tiles:
        row1 = st.columns(3, gap="small")
        txt, tone = common.delta(ev["total"], prev["total"], False, "prev window")
        row1[0].html(t.tile("Total log events", common.compact(ev["total"]), txt, tone if tone == "bad" else "", f"{ev['per_min']}/min"))
        txt, tone = common.delta(ev["errors"], prev["errors"], True, "prev window")
        row1[1].html(t.tile("Errors (error + critical)", common.compact(ev["errors"]), txt, tone))
        txt, tone = common.delta(ev["warnings"], prev["warnings"], True, "prev window")
        row1[2].html(t.tile("Warnings", common.compact(ev["warnings"]), txt, tone))
        row2 = st.columns(3, gap="small")
        txt, tone = common.delta(ev["error_rate"], prev["error_rate"], True, "prev window")
        row2[0].html(t.tile("Error rate", common.pct(ev["error_rate"], 2), txt, tone))
        inc = s["incidents"]
        sev_text = " · ".join(f"{k.upper()} {v}" for k, v in sorted(inc["active_by_severity"].items())) or "none active"
        row2[1].html(t.tile("Active incidents", str(inc["active"]), sev_text, "bad" if inc["active"] else "good"))
        an = s["anomalies"]
        row2[2].html(t.tile("Anomalies detected", common.compact(an["total"]),
                            f"max score {an['max_score']:.0f}" if an["max_score"] is not None else "none in window"))

    series = client.event_series(ctx.since, ctx.service)
    left, right = st.columns(2, gap="medium")
    with left:
        common.chart(*charts.volume_by_level(series), key="ov_volume")
    with right:
        common.chart(*charts.errors_and_warnings(series), key="ov_errwarn")

    catalog = [x["name"] for x in client.services()]
    svc_series = client.service_series(ctx.since, ctx.service)
    common.chart(*charts.error_rate_by_service(svc_series, t.service_colors(catalog)), key="ov_error_rate")

    left, right = st.columns(2, gap="medium")
    with left:
        common.chart(*charts.anomaly_trend(client.anomaly_series(ctx.since, ctx.service)), key="ov_anomaly_trend")
    with right:
        common.chart(*charts.anomaly_scores(client.anomalies(ctx.since, ctx.service, limit=500), charts.window_of(ctx.since)), key="ov_anomaly_scores")

    left, right = st.columns([1, 1.6], gap="medium")
    with left:
        common.chart(*charts.severity_distribution(s["incidents"]["active_by_severity"]), key="ov_severity")
    with right:
        common.section("Service health", "last 15 min")
        overview = client.overview()
        tiles_data = [x for x in overview["services"] if not ctx.service or x["name"] == ctx.service]
        st.html(_service_grid(tiles_data))

    common.section("Active incidents")
    active = client.incidents(status="active", service=ctx.service, limit=50)["items"]
    if not active:
        st.html('<div class="sw-card sw-muted">No active incidents. All quiet.</div>')
        return
    df = pd.DataFrame(active)
    df["opened"] = common.ts_col(df["opened_at"])
    df["age"] = df["opened_at"].map(common.age)
    df["root cause"] = df["root_cause_service"]
    table = df[["id", "severity", "status", "title", "service", "root cause", "signal_count", "opened", "age"]]
    picked = st.dataframe(
        table, hide_index=True, on_select="rerun", selection_mode="single-row", key="ov_incidents",
        column_config={"id": st.column_config.NumberColumn("#", width="small"), "signal_count": st.column_config.NumberColumn("signals"),
                       "title": st.column_config.TextColumn(width="large"), "opened": st.column_config.DatetimeColumn(format="HH:mm:ss")},
    )
    rows = picked.selection.rows if picked and picked.selection else []
    if rows and "incidents" in common.PAGES:
        st.switch_page(common.PAGES["incidents"], query_params={"id": str(int(table.iloc[rows[0]]["id"]))})
    st.caption("Select a row to open the incident.")

    top = sorted(active, key=lambda i: (i["severity"], i["opened_at"]))[0]
    brief = client.incident_summary(top["id"])
    st.html(
        f'<div class="sw-ai" style="margin-top:10px"><div class="tag">AI incident summary · #{top["id"]} · {t.esc(top["severity"].upper())}</div>'
        f'<div class="headline">{t.esc(brief["headline"])}</div><div class="body">{t.esc(brief["summary"])}</div>'
        f'<div class="foot">Confidence {t.esc(brief["confidence"])} ({t.esc(brief["confidence_reason"])}) · '
        f'generated by {t.esc(brief["model"] or brief["generator"])}</div></div>'
    )


def render() -> None:
    common.guard(lambda: common.live(common.context(), _body))
