"""Service-wise health: catalog health table, per-service trends, diagnosis (why / why not flagged), monitors."""

import pandas as pd
import streamlit as st

from dashboard import charts, client, common
from dashboard import theme as t


def _body() -> None:
    ctx = common.context()
    common.header("Services", f"{ctx.label}")
    overview = client.overview()
    tiles = overview["services"]
    if not tiles:
        st.html('<div class="sw-card sw-muted">No services have sent telemetry yet.</div>')
        return
    df = pd.DataFrame(tiles)
    order = {"down": 0, "degraded": 1, "unknown": 2, "healthy": 3}
    df = df.sort_values(by=["status", "name"], key=lambda col: col.map(order) if col.name == "status" else col)
    df["health"] = df["status"].map(lambda s: {"down": "🔴 down", "degraded": "🟠 degraded", "healthy": "🟢 healthy"}.get(s, "⚪ unknown"))
    common.section("Service health", "last 15 min")
    st.dataframe(
        df[["name", "health", "events_15m", "error_rate_15m", "open_incidents"]], hide_index=True, key="svc_table",
        column_config={
            "name": "service",
            "events_15m": st.column_config.NumberColumn("events (15 min)", format="%d"),
            "error_rate_15m": st.column_config.ProgressColumn("error rate (15 min)", min_value=0.0, max_value=1.0, format="percent"),
            "open_incidents": st.column_config.NumberColumn("open incidents"),
        },
    )

    names = list(df["name"])
    default = ctx.service if ctx.service in names else names[0]
    name = st.selectbox("Service detail", names, index=names.index(default), key="svc_pick")
    detail = client.service(name)
    s = client.summary(ctx.since, name)
    ev = s["events"]
    cols = st.columns(5, gap="small")
    cols[0].html(f'<div class="sw-card sw-tile"><div class="label">Health</div><div style="margin-top:8px">{t.pill(detail["status"], large=True)}</div>'
                 f'<div class="delta">{t.esc("; ".join(detail["reasons"][:2]) or "no issues")}</div></div>')
    cols[1].html(t.tile("Log events", common.compact(ev["total"]), f"{ev['per_min']}/min"))
    cols[2].html(t.tile("Errors", common.compact(ev["errors"]), common.pct(ev["error_rate"], 2) + " error rate"))
    cols[3].html(t.tile("Warnings", common.compact(ev["warnings"])))
    deps = f"depends on {', '.join(detail['depends_on']) or 'nothing'}"
    cols[4].html(t.tile("Open incidents", str(detail["open_incidents"]), deps))

    left, right = st.columns(2, gap="medium")
    with left:
        common.chart(*charts.service_volume(client.event_series(ctx.since, name), name), key="svc_volume")
    with right:
        colors = t.service_colors([x["name"] for x in client.services()])
        fig, table = charts.error_rate_by_service(client.service_series(ctx.since, name), colors)
        fig.update_layout(title=dict(text=f"{name}: error rate"))
        common.chart(fig, table, key="svc_rate")

    common.section("Diagnosis", "dry run of every detector right now: why this service is or is not flagged")
    diag = client.diagnosis(name)
    b, c, m = diag["baseline"], diag["current"], diag["ml"]
    st.html(
        f'<div class="sw-card"><div style="display:flex;gap:10px;align-items:center">'
        f'{t.pill({"anomalous": "critical", "normal": "healthy", "insufficient_data": "unknown"}[diag["status"]], diag["status"].replace("_", " ").capitalize(), large=True)}'
        f'<span class="sw-muted">{len(diag["findings"])} finding(s)</span></div>'
        f'<div class="sw-kv" style="margin-top:10px">Baseline ({b["minutes"]} min): <b>{b["events_per_min"] if b["events_per_min"] is not None else "-"}</b> events/min, '
        f'<b>{b["errors_per_min"] if b["errors_per_min"] is not None else "-"}</b> errors/min, error rate <b>{common.pct(b["error_rate"], 2)}</b> · '
        f'Now: <b>{c["events_last_min"] if c["events_last_min"] is not None else "-"}</b> events and <b>{c["errors_last_min"] if c["errors_last_min"] is not None else "-"}</b> errors last minute, '
        f'error rate <b>{common.pct(c["error_rate"], 2)}</b> over {c["minutes"]} min</div>'
        f'<div class="sw-kv" style="margin-top:4px">ML: <b>{t.esc(m["state"])}</b>'
        + (f' · model v{m["model_version"]}, latest score <b>{m["latest_score"]}</b> vs threshold <b>{m["threshold"]}</b>' if m["model_version"] else f' · {t.esc(m["note"] or "")}')
        + "</div></div>"
    )
    for f in diag["findings"]:
        with st.expander(f"{f['anomaly_score']:.0f} · {f['severity'].upper()} · {f['category'].replace('_', ' ')} — {f['title']}"[:160]):
            st.markdown(f"**Why.** {f['reason']}")
            if f["remediation"]:
                st.markdown(f"**First step.** {f['remediation'][0]['action']}")
    with st.expander("Detection thresholds"):
        st.table(pd.DataFrame(sorted(diag["thresholds"].items()), columns=["detector", "fires when"]))

    if detail["monitors"]:
        common.section("Monitors")
        mdf = pd.DataFrame(detail["monitors"])
        st.dataframe(mdf[["name", "status", "last_latency_ms"]], hide_index=True, key="svc_monitors",
                     column_config={"last_latency_ms": st.column_config.NumberColumn("last latency (ms)", format="%.1f")})


def render() -> None:
    common.guard(lambda: common.live(common.context(), _body))
