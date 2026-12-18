"""Plotly figure builders (pure functions: API JSON in, figure + tidy table out; unit-testable).

Mark specs: columns <= 24px with a 1px surface gap between stacked segments, 2px lines, 8px markers
with a surface ring, hairline solid grid, one y-axis per chart, dashed 1.5px reference lines that
carry their name, legend for >= 2 series.
"""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Sequence, Tuple

import pandas as pd
import plotly.graph_objects as go

from dashboard import theme as t

LEVEL_STACK = ["critical", "error", "warning", "info", "debug"]  # bottom -> top: what matters sits on the baseline


def _ts(values: Sequence[str]) -> pd.Series:
    return pd.to_datetime(pd.Series(list(values)), utc=True).dt.tz_convert(None)


Window = Optional[Tuple[datetime, datetime]]
_UNITS = {"m": 60, "h": 3600, "d": 86400}


def window_of(since: str, now: Optional[datetime] = None) -> Tuple[datetime, datetime]:
    """'15m' / '1h' / '7d' -> (start, end) as naive UTC, to pin a time axis to the selected range."""
    end = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(tzinfo=None)
    return end - timedelta(seconds=int(since[:-1]) * _UNITS[since[-1]]), end


def series_window(series: Dict) -> Window:
    if not series.get("since") or not series.get("until"):
        return None
    return tuple(pd.Timestamp(series[k]).tz_convert(None).to_pydatetime() for k in ("since", "until"))  # type: ignore[return-value]


def _base(fig: go.Figure, title: str, height: int = 290, y_title: Optional[str] = None, window: Window = None) -> go.Figure:
    named = [tr for tr in fig.data if tr.showlegend is not False]
    fig.update_layout(title=dict(text=title), height=height, showlegend=len(named) >= 2)
    if y_title:
        fig.update_yaxes(title_text=y_title)
    if window:
        fig.update_xaxes(range=list(window))
    return fig


def _reference(fig: go.Figure, y: float, label: str) -> None:
    """Dashed reference line; its name sits in the right gutter so it never collides with data."""
    fig.add_hline(y=y, line=dict(color=t.INK_2, width=1.5, dash="6px,4px"), layer="above")
    fig.add_annotation(x=1, xref="paper", xanchor="left", xshift=6, y=y, yref="y", yanchor="middle", showarrow=False,
                       text=label, font=dict(color=t.INK_2, size=10), align="left")
    fig.update_layout(margin=dict(r=max(fig.layout.margin.r or 0, 8 + 6 * max(len(x) for x in label.split("<br>")))))


def empty(title: str, message: str = "No data in this window", height: int = 290) -> go.Figure:
    fig = go.Figure()
    fig.add_annotation(text=message, showarrow=False, font=dict(color=t.INK_2, size=13), x=0.5, y=0.5, xref="paper", yref="paper")
    fig.update_xaxes(visible=False)
    fig.update_yaxes(visible=False)
    return _base(fig, title, height)


def bar_width_ms(bucket_s: int) -> float:
    return bucket_s * 1000 * 0.72


# ---- events ---------------------------------------------------------------------------------------------


def volume_by_level(series: Dict) -> Tuple[go.Figure, pd.DataFrame]:
    points = series.get("points", [])
    df = pd.DataFrame(points)
    if df.empty or df["total"].sum() == 0:
        return empty("Log volume by level"), df
    df["ts"] = _ts(df["ts"])
    fig = go.Figure()
    for level in LEVEL_STACK:
        fig.add_bar(x=df["ts"], y=df[level], name=level.capitalize(), marker=dict(color=t.LEVEL[level], line=dict(color=t.SURFACE, width=1)),
                    width=bar_width_ms(series["bucket_s"]), hovertemplate=f"{level.capitalize()}: %{{y:,}}<extra></extra>")
    fig.update_layout(barmode="stack", bargap=0.1)
    _base(fig, "Log volume by level", y_title="events / bucket", window=series_window(series))
    return fig, df[["ts", "total", "critical", "error", "warning", "info", "debug"]]


def errors_and_warnings(series: Dict) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(series.get("points", []))
    if df.empty or (df["error"] + df["critical"] + df["warning"]).sum() == 0:
        return empty("Errors and warnings", "No errors or warnings in this window"), df
    df["ts"] = _ts(df["ts"])
    df["errors"] = df["error"] + df["critical"]
    fig = go.Figure()
    fig.add_scatter(x=df["ts"], y=df["errors"], name="Errors (error + critical)", mode="lines",
                    line=dict(color=t.STATUS["critical"], width=2, shape="spline", smoothing=0.3), hovertemplate="Errors: %{y:,}<extra></extra>")
    fig.add_scatter(x=df["ts"], y=df["warning"], name="Warnings", mode="lines",
                    line=dict(color=t.STATUS["warning"], width=2, shape="spline", smoothing=0.3), hovertemplate="Warnings: %{y:,}<extra></extra>")
    fig.update_yaxes(rangemode="tozero")
    _base(fig, "Errors and warnings", y_title="events / bucket", window=series_window(series))
    return fig, df[["ts", "errors", "warning"]].rename(columns={"warning": "warnings"})


def error_rate_by_service(series: Dict, colors: Dict[str, str], threshold: float = 0.05, top: int = 7) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(series.get("points", []))
    if df.empty or df["total"].sum() == 0:
        return empty("Error rate by service"), df
    df["ts"] = _ts(df["ts"])
    ranked = df.groupby("service")["errors"].sum().sort_values(ascending=False)
    shown = sorted(ranked.index[:top]) if len(ranked) > top + 1 else sorted(ranked.index)
    palette = {svc: colors[svc] for svc in shown if svc in colors}  # pinned slots: colour follows the entity
    spare = [c for c in t.SERIES if c not in palette.values()]
    for svc in shown:  # services beyond the pinned slots borrow an unused slot (never the "Other" grey)
        if svc not in palette:
            palette[svc] = spare.pop(0) if spare else t.OTHER
    fig = go.Figure()
    for svc in shown:
        part = df[df["service"] == svc]
        fig.add_scatter(x=part["ts"], y=part["error_rate"], name=svc, mode="lines", connectgaps=False,
                        line=dict(color=palette[svc], width=2), hovertemplate=f"{svc}: %{{y:.1%}}<extra></extra>")
    rest = df[~df["service"].isin(shown)]
    if not rest.empty:
        agg = rest.groupby("ts")[["errors", "total"]].sum().reset_index()
        agg["error_rate"] = agg["errors"] / agg["total"].where(agg["total"] > 0)
        fig.add_scatter(x=agg["ts"], y=agg["error_rate"], name=f"Other ({rest['service'].nunique()})", mode="lines",
                        line=dict(color=t.OTHER, width=2), hovertemplate="Other: %{y:.1%}<extra></extra>")
    _reference(fig, threshold, f"Degraded<br>{threshold:.0%}")
    fig.update_yaxes(tickformat=".0%", rangemode="tozero")
    _base(fig, "Error rate by service", y_title="errors / events", window=series_window(series))
    table = df.pivot_table(index="ts", columns="service", values="error_rate").reset_index()
    return fig, table


# ---- anomalies ------------------------------------------------------------------------------------------


def anomaly_trend(series: Dict) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(series.get("points", []))
    if df.empty:
        return empty("Anomalies detected", "No anomalies in this window"), df
    df["ts"] = _ts(df["ts"])
    df["family"] = df["category"].map(lambda c: t.FAMILY_OF.get(c, "Rules & other"))
    agg = df.groupby(["ts", "family"])["count"].sum().reset_index()
    fig = go.Figure()
    for family, _ in t.FAMILIES:
        part = agg[agg["family"] == family]
        if part.empty:
            continue
        fig.add_bar(x=part["ts"], y=part["count"], name=family, width=bar_width_ms(series["bucket_s"]),
                    marker=dict(color=t.FAMILY_COLOR[family], line=dict(color=t.SURFACE, width=1)),
                    hovertemplate=f"{family}: %{{y}}<extra></extra>")
    fig.update_layout(barmode="stack", bargap=0.1)
    _base(fig, "Anomalies detected", y_title="anomalies / bucket", window=series_window(series))
    return fig, agg.pivot_table(index="ts", columns="family", values="count", fill_value=0).reset_index()


def anomaly_scores(items: List[Dict], window: Window = None) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(items)
    if df.empty:
        return empty("Anomaly scores", "No anomalies in this window"), df
    df["ts"] = _ts(df["ts"])
    fig = go.Figure()
    for severity in ("info", "warning", "critical"):
        part = df[df["severity"] == severity]
        if part.empty:
            continue
        fig.add_scatter(
            x=part["ts"], y=part["anomaly_score"], name=severity.capitalize(), mode="markers",
            marker=dict(size=10, color=t.SIGNAL_SEVERITY[severity], line=dict(color=t.SURFACE, width=2)),
            customdata=part[["service", "category", "title"]].values,
            hovertemplate="<b>%{customdata[0]}</b> · %{customdata[1]}<br>%{customdata[2]}<br>score %{y:.0f}<extra></extra>",
        )
    _reference(fig, 85, "Critical<br>85")
    _reference(fig, 50, "Threshold<br>50")
    fig.update_yaxes(range=[0, 105])
    fig.update_layout(hovermode="closest")
    _base(fig, "Anomaly scores", y_title="score (0-100)", window=window)
    return fig, df[["ts", "service", "category", "severity", "anomaly_score", "title"]]


def category_bars(by_category: Dict[str, int]) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(sorted(by_category.items(), key=lambda kv: kv[1]), columns=["category", "count"])
    if df.empty:
        return empty("By category", "No anomalies", height=260), df
    fig = go.Figure(go.Bar(x=df["count"], y=df["category"].str.replace("_", " "), orientation="h", marker=dict(color=t.SERIES[0]),
                           text=df["count"], textposition="outside", cliponaxis=False, width=0.55,
                           textfont=dict(color=t.INK), hovertemplate="%{y}: %{x}<extra></extra>"))
    fig.update_layout(showlegend=False, hovermode="closest")
    fig.update_xaxes(showgrid=True, showline=False)
    fig.update_yaxes(showgrid=False)
    return _base(fig, "Anomalies by category", height=max(220, 34 * len(df) + 70)), df


# ---- incidents & severity -------------------------------------------------------------------------------------


def severity_distribution(counts: Dict[str, int], title: str = "Active incidents by severity") -> Tuple[go.Figure, pd.DataFrame]:
    order = ["sev4", "sev3", "sev2", "sev1"]
    df = pd.DataFrame({"severity": order, "count": [counts.get(s, 0) for s in order]})
    fig = go.Figure(go.Bar(
        x=df["count"], y=[s.upper() for s in df["severity"]], orientation="h", width=0.42,
        marker=dict(color=[t.SEVERITY[s] for s in df["severity"]]), text=df["count"], textposition="outside",
        cliponaxis=False, textfont=dict(color=t.INK), hovertemplate="%{y}: %{x}<extra></extra>",
    ))
    fig.update_layout(showlegend=False, hovermode="closest")
    fig.update_xaxes(showgrid=True, showline=False, rangemode="tozero", dtick=1 if df["count"].max() <= 6 else None,
                     range=[0, max(1, df["count"].max()) * 1.25])
    return _base(fig, title, height=250), df.iloc[::-1]


def incident_timeline(signals: List[Dict], timeline: List[Dict]) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(signals)
    if df.empty:
        return empty("Signal timeline", height=240), df
    df["ts"] = _ts(df["ts"])
    services = sorted(df["service"].unique())
    fig = go.Figure()
    for severity in ("info", "warning", "critical"):
        part = df[df["severity"] == severity]
        if part.empty:
            continue
        fig.add_scatter(
            x=part["ts"], y=part["service"], name=severity.capitalize(), mode="markers",
            marker=dict(size=12, color=t.SIGNAL_SEVERITY[severity], line=dict(color=t.SURFACE, width=2), symbol="diamond"),
            customdata=part[["category", "title", "anomaly_score"]].values,
            hovertemplate="<b>%{y}</b> · %{customdata[0]}<br>%{customdata[1]}<br>score %{customdata[2]:.0f}<extra></extra>",
        )
    marks = {"opened": "Opened", "acknowledged": "Acknowledged", "resolved": "Resolved", "escalated": "Escalated", "reopened": "Reopened"}
    lifecycle = [e for e in timeline if e["kind"] in marks]
    for i, entry in enumerate(lifecycle):
        x = pd.Timestamp(entry["ts"]).tz_convert(None)
        fig.add_vline(x=x, line=dict(color=t.INK_2, width=1.5, dash="6px,4px"))
        fig.add_annotation(x=x, y=1.0 - 0.11 * (i % 3), yref="paper", text=marks[entry["kind"]], showarrow=False, yanchor="top",
                           xanchor="left", xshift=4, font=dict(size=10, color=t.INK_2), bgcolor=t.SURFACE)
    fig.update_yaxes(categoryorder="array", categoryarray=services, showgrid=True)
    fig.update_layout(hovermode="closest")
    _base(fig, "Signal timeline", height=max(220, 70 * len(services) + 110))
    return fig, df[["ts", "service", "category", "severity", "anomaly_score", "title"]]


# ---- alerts ------------------------------------------------------------------------------------------------


def alerts_over_time(items: List[Dict], bucket: str = "15min", window: Window = None) -> Tuple[go.Figure, pd.DataFrame]:
    df = pd.DataFrame(items)
    if df.empty:
        return empty("Alerts over time", "No alerts in this window"), df
    df["ts"] = _ts(df["created_at"]).dt.floor(bucket)
    agg = df.groupby(["ts", "status"]).size().reset_index(name="count")
    fig = go.Figure()
    for status in ("sent", "pending", "failed", "suppressed"):
        part = agg[agg["status"] == status]
        if part.empty:
            continue
        fig.add_bar(x=part["ts"], y=part["count"], name=status.capitalize(), marker=dict(color=t.ALERT[status], line=dict(color=t.SURFACE, width=1)),
                    width=pd.Timedelta(bucket).total_seconds() * 1000 * 0.6, hovertemplate=f"{status.capitalize()}: %{{y}}<extra></extra>")
    fig.update_layout(barmode="stack")
    fig.update_yaxes(rangemode="tozero", dtick=1 if agg.groupby("ts")["count"].sum().max() <= 6 else None)
    _base(fig, "Alerts over time", y_title="notifications", window=window)
    return fig, agg.pivot_table(index="ts", columns="status", values="count", fill_value=0).reset_index()


def service_volume(series: Dict, service: str) -> Tuple[go.Figure, pd.DataFrame]:
    fig, df = volume_by_level(series)
    fig.update_layout(title=dict(text=f"{service}: log volume by level"))
    return fig, df


def fmt_ts(value: Optional[str]) -> str:
    if not value:
        return "-"
    return datetime.fromisoformat(value.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M:%S UTC")
