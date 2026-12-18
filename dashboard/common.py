"""Shared page plumbing: global controls, headers, live refresh, chart + table view, formatting, errors."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Dict, Optional

import pandas as pd
import streamlit as st

from dashboard import client
from dashboard import theme as t

RANGES: Dict[str, str] = {
    "15m": "Last 15 minutes",
    "1h": "Last hour",
    "6h": "Last 6 hours",
    "24h": "Last 24 hours",
    "7d": "Last 7 days",
}
REFRESH = {0: "Off", 10: "10 s", 30: "30 s", 60: "1 min"}
PLOTLY_CONFIG = {"displaylogo": False, "modeBarButtonsToRemove": ["lasso2d", "select2d", "autoScale2d", "toggleSpikelines"]}
PAGES: Dict[str, object] = {}  # filled by app.py, used for cross-page links


@dataclass
class Ctx:
    since: str
    label: str
    service: Optional[str]
    refresh_s: int


def context() -> Ctx:
    since = st.session_state.get("range", "1h")
    svc = st.session_state.get("service_filter", "All services")
    return Ctx(since, RANGES.get(since, since), None if svc == "All services" else svc, int(st.session_state.get("refresh_s", 0)))


def sidebar() -> None:
    with st.sidebar:
        st.html(
            f'<div style="display:flex;align-items:center;gap:10px;margin:4px 0 14px">'
            f'<div style="width:30px;height:30px;border-radius:8px;background:{t.SERIES[0]};display:flex;align-items:center;'
            f'justify-content:center;color:#fff;font-weight:700">S</div>'
            f'<div><div style="color:{t.INK};font-weight:600">SentinelWatch</div>'
            f'<div style="color:{t.INK_2};font-size:.75rem">Observability &amp; event watchdog</div></div></div>'
        )
        try:
            info = client.ready()
            st.html(
                t.pill("healthy", "API connected")
                + f'<div class="sw-muted" style="margin-top:6px">schema {t.esc(info.get("schema_revision") or "-")} · ML {t.esc(info.get("ml") or "-")[:40]}</div>'
            )
            names = [s["name"] for s in client.services()]
        except client.ApiError as exc:
            st.html(t.pill("down", "API unreachable") + f'<div class="sw-muted" style="margin-top:6px">{t.esc(exc.message)}</div>')
            names = []
        st.selectbox("Time range", list(RANGES), format_func=RANGES.get, index=1, key="range")
        st.selectbox("Service", ["All services"] + names, key="service_filter")
        st.segmented_control("Auto-refresh", list(REFRESH), format_func=REFRESH.get, default=0, key="refresh_s")
        st.caption(f"API {client.base_url()}")


def header(title: str, subtitle: str = "") -> None:
    now = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    sub = f"{t.esc(subtitle)} · updated {now}" if subtitle else f"updated {now}"
    st.html(f'<div class="sw-header"><div><h1>{t.esc(title)}</h1><div class="sub">{sub}</div></div></div>')


def section(title: str, hint: str = "") -> None:
    st.html(f'<div class="sw-section">{t.esc(title)}' + (f' <span class="sw-muted">· {t.esc(hint)}</span>' if hint else "") + "</div>")


def chart(fig, table: Optional[pd.DataFrame], key: str, subtitle: str = "") -> None:
    """A chart card: the title is HTML (never collides with the Plotly legend), then the figure and its table twin."""
    title = fig.layout.title.text or ""
    fig.update_layout(title=dict(text=None))
    with st.container(key=f"swc_{key}"):
        sub = f'<span class="sub">{t.esc(subtitle)}</span>' if subtitle else ""
        st.html(f'<div class="sw-ct">{t.esc(title)}{sub}</div>')
        st.plotly_chart(fig, theme=None, key=key, config=PLOTLY_CONFIG)
        if table is not None and not table.empty:
            with st.expander("Table view"):
                st.dataframe(table, hide_index=True, key=f"{key}_table")


def live(ctx: Ctx, body: Callable[[], None]) -> None:
    """Run the page body; with auto-refresh on, only this fragment reruns on the interval."""
    if ctx.refresh_s:
        st.fragment(run_every=ctx.refresh_s)(body)()
    else:
        body()


def guard(fn: Callable[[], None]) -> None:
    try:
        fn()
    except client.ApiError as exc:
        st.error(f"**SentinelWatch API error** ({exc.code}): {exc.message}")
        if exc.code == "unreachable":
            st.code("python -m uvicorn app.main:app --reload", language="bash")
            st.caption("Start the API in another terminal (project virtualenv active), then refresh this page.")


# ---- formatting ---------------------------------------------------------------------------------------


def compact(n: Optional[float]) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit, size in (("M", 1e6), ("K", 1e3)):
        if abs(n) >= size:
            return f"{n / size:.1f}{unit}".replace(".0", "")
    return f"{n:,.0f}"


def pct(x: Optional[float], digits: int = 1) -> str:
    return "-" if x is None else f"{x * 100:.{digits}f}%"


def duration(seconds: Optional[float]) -> str:
    if seconds is None:
        return "-"
    seconds = int(seconds)
    if seconds < 90:
        return f"{seconds}s"
    if seconds < 5400:
        return f"{seconds // 60} min"
    return f"{seconds // 3600}h {seconds % 3600 // 60:02d}m"


def delta(current: float, previous: float, higher_is_bad: bool, label: str) -> tuple:
    """(text, tone) where tone is 'good' / 'bad' / ''."""
    if previous == 0:
        return (f"none in {label}" if current else f"none in {label} either"), ("bad" if current and higher_is_bad else "")
    change = (current - previous) / previous
    if abs(change) < 0.005:
        return f"flat vs {label}", ""
    arrow = "▲" if change > 0 else "▼"
    tone = "bad" if (change > 0) == higher_is_bad else "good"
    return f"{arrow} {abs(change):.0%} vs {label}", tone


def age(ts_iso: Optional[str]) -> str:
    if not ts_iso:
        return "-"
    then = datetime.fromisoformat(ts_iso.replace("Z", "+00:00"))
    return duration((datetime.now(timezone.utc) - then).total_seconds()) + " ago"


def ts_col(series: pd.Series) -> pd.Series:
    return pd.to_datetime(series, utc=True).dt.tz_convert(None)
