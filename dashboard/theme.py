"""Design system: validated dark palette (data-viz reference instance), Plotly template, CSS, HTML components.

Colour jobs:
  * status (health, severity, log level, alert status): reserved status colours, always with a text label
  * identity (services, anomaly families): categorical slots in a FIXED order, never cycled
Palette validated with the data-viz validator on surface #191919 (all checks pass).
"""

import html
from typing import Dict, List, Optional

import plotly.graph_objects as go
import plotly.io as pio

PAGE = "#0b0b0b"
SURFACE = "#191919"
SURFACE_2 = "#222222"
INK = "#efefef"
INK_2 = "#9c9c9c"
GRID = "#303030"
AXIS = "#474747"
BORDER = "rgba(255,255,255,0.10)"
GOOD_TEXT = "#53c556"
BAD_TEXT = "#f27171"

SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]  # dark steps, fixed order
OTHER = "#6b6b6b"

STATUS = {"good": "#0aac23", "warning": "#fbb315", "serious": "#f18a59", "critical": "#dc3c3d", "neutral": "#8a8a8a"}
HEALTH = {"healthy": STATUS["good"], "degraded": STATUS["warning"], "down": STATUS["critical"],
          "critical": STATUS["critical"], "unknown": STATUS["neutral"]}
SEVERITY = {"sev1": STATUS["critical"], "sev2": STATUS["serious"], "sev3": STATUS["warning"], "sev4": STATUS["neutral"]}
SIGNAL_SEVERITY = {"critical": STATUS["critical"], "warning": STATUS["warning"], "info": STATUS["neutral"]}
LEVEL = {"critical": STATUS["critical"], "error": STATUS["serious"], "warning": STATUS["warning"],
         "info": "#4f5b66", "debug": "#333a40"}
ALERT = {"sent": STATUS["good"], "pending": STATUS["warning"], "failed": STATUS["critical"], "suppressed": STATUS["neutral"]}
ON_FILL_DARK = {STATUS["warning"]}  # fills that need near-black label text

FAMILIES = [  # anomaly categories folded into 7 families -> 7 categorical slots, fixed order
    ("Errors", ("error_spike", "error_rate")),
    ("Behaviour", ("behaviour", "traffic", "latency", "metric")),
    ("Availability", ("availability",)),
    ("New patterns", ("new_pattern",)),
    ("Repeated failures", ("repeated_failure",)),
    ("Correlated", ("correlated",)),
    ("Rules & other", ("rule", "other")),
]
FAMILY_OF = {cat: name for name, cats in FAMILIES for cat in cats}
FAMILY_COLOR = {name: SERIES[i] for i, (name, _) in enumerate(FAMILIES)}

FONT = 'Inter, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif'


def service_colors(all_services: List[str]) -> Dict[str, str]:
    """Colour follows the entity: slot by alphabetical position in the full catalog (first 8 services)."""
    return {name: SERIES[i] for i, name in enumerate(sorted(all_services)[: len(SERIES)])}


def register_plotly_template() -> None:
    axis = dict(gridcolor=GRID, gridwidth=1, linecolor=AXIS, zeroline=False, tickcolor=AXIS, tickfont=dict(color=INK_2, size=11),
                title=dict(font=dict(color=INK_2, size=11), standoff=8), automargin=True)
    pio.templates["sentinel"] = go.layout.Template(
        layout=dict(
            paper_bgcolor=SURFACE,
            plot_bgcolor=SURFACE,
            font=dict(family=FONT, color=INK_2, size=12),
            colorway=SERIES,
            xaxis=dict(axis, showgrid=False, showline=True, ticks="outside", ticklen=4),
            yaxis=dict(axis, showgrid=True, showline=False),
            legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0, xanchor="left", font=dict(color=INK_2, size=11),
                        bgcolor="rgba(0,0,0,0)", itemclick="toggleothers", itemwidth=30, tracegroupgap=4),
            margin=dict(l=4, r=12, t=10, b=4, autoexpand=True),
            hoverlabel=dict(bgcolor=SURFACE_2, bordercolor=AXIS, font=dict(color=INK, family=FONT, size=12)),
            hovermode="x unified",
            bargap=0.25,
            title=dict(font=dict(color=INK, size=13, family=FONT), x=0, xanchor="left", y=0.98),
        )
    )
    pio.templates.default = "sentinel"


CSS = f"""
<style>
:root {{ --sw-surface:{SURFACE}; --sw-ink:{INK}; --sw-ink2:{INK_2}; --sw-border:{BORDER}; }}
.block-container {{ padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1480px; }}
[data-testid="stSidebar"] {{ background: {SURFACE}; border-right: 1px solid {BORDER}; }}
h1, h2, h3 {{ letter-spacing: -0.01em; }}
.sw-header {{ display:flex; align-items:flex-end; justify-content:space-between; margin: 0 0 1rem 0; }}
.sw-header h1 {{ font-size: 1.55rem; font-weight: 600; margin: 0; color: {INK}; }}
.sw-header .sub {{ color: {INK_2}; font-size: .85rem; margin-top: .2rem; }}
div[class*="st-key-swc_"] {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:12px; padding:12px 14px 4px 14px; gap:.35rem; }}
.sw-ct {{ color:{INK}; font-size:.92rem; font-weight:600; }} .sw-ct .sub {{ color:{INK_2}; font-weight:400; font-size:.78rem; margin-left:6px; }}
.sw-card {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:12px; padding:14px 16px; height:100%; }}
.sw-tile .label {{ color:{INK_2}; font-size:.78rem; text-transform:none; letter-spacing:.01em; }}
.sw-tile .value {{ color:{INK}; font-size:1.65rem; font-weight:600; line-height:1.25; margin-top:2px; }}
.sw-tile .delta {{ font-size:.76rem; margin-top:2px; color:{INK_2}; }}
.sw-tile .delta.good {{ color:{GOOD_TEXT}; }} .sw-tile .delta.bad {{ color:{BAD_TEXT}; }}
.sw-hero {{ display:flex; gap:18px; align-items:center; }}
.sw-hero .big {{ font-size:3rem; font-weight:600; color:{INK}; line-height:1; }}
.sw-hero .reasons {{ color:{INK_2}; font-size:.86rem; margin-top:6px; }}
.sw-pill {{ display:inline-flex; align-items:center; gap:6px; padding:2px 10px 2px 8px; border-radius:999px;
           border:1px solid {BORDER}; background:{SURFACE_2}; color:{INK}; font-size:.78rem; font-weight:500; white-space:nowrap; }}
.sw-pill .dot {{ width:8px; height:8px; border-radius:50%; display:inline-block; }}
.sw-pill.lg {{ font-size:1rem; padding:4px 14px 4px 10px; }} .sw-pill.lg .dot {{ width:11px; height:11px; }}
.sw-badge {{ display:inline-block; padding:1px 8px; border-radius:6px; font-size:.74rem; font-weight:700; letter-spacing:.03em; }}
.sw-grid {{ display:grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap:10px; }}
.sw-svc {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:10px; padding:10px 12px; }}
.sw-svc .name {{ color:{INK}; font-weight:600; font-size:.92rem; margin:6px 0 2px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }}
.sw-svc .meta {{ color:{INK_2}; font-size:.76rem; font-variant-numeric: tabular-nums; }}
.sw-ai {{ background: linear-gradient(0deg, {SURFACE}, {SURFACE}); border:1px solid rgba(51,140,237,.35); border-radius:12px; padding:16px 18px; }}
.sw-ai .tag {{ color:#84b9f3; font-size:.74rem; font-weight:600; letter-spacing:.04em; text-transform:uppercase; }}
.sw-ai .headline {{ color:{INK}; font-size:1.08rem; font-weight:600; margin:6px 0 8px; }}
.sw-ai .body {{ color:#d6d6d6; font-size:.92rem; line-height:1.55; }}
.sw-ai .foot {{ color:{INK_2}; font-size:.75rem; margin-top:10px; }}
.sw-kv {{ color:{INK_2}; font-size:.8rem; }} .sw-kv b {{ color:{INK}; font-weight:600; }}
.sw-section {{ color:{INK}; font-size:1.0rem; font-weight:600; margin: 1.2rem 0 .4rem; }}
.sw-muted {{ color:{INK_2}; font-size:.82rem; }}
.sw-log {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size:.78rem; color:#d6d6d6; }}
div[data-testid="stExpander"] details {{ border:1px solid {BORDER}; border-radius:10px; background:{SURFACE}; }}
div[data-testid="stMetric"] {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:12px; padding:12px 14px; }}
</style>
"""


def esc(text: object) -> str:
    return html.escape(str(text), quote=True)


INCIDENT_STATUS = {"open": STATUS["serious"], "acknowledged": STATUS["warning"], "resolved": STATUS["good"]}


def remediation_list(recs: list, show_support: bool = False) -> str:
    """Ordered remediation steps (position = order to try them), each with its 'why'."""
    items = []
    for r in recs:
        extra = f" · supported by {len(r.get('signals', []))} signal(s)" if show_support else ""
        items.append(f'<li><span style="color:{INK}">{esc(r["action"])}</span>'
                     f'<div class="sw-muted" style="font-size:.8rem;margin:2px 0 8px">Why: {esc(r["why"])}{extra}</div></li>')
    return f'<ol style="margin:0 0 0 1.1rem;padding:0;line-height:1.5">{"".join(items)}</ol>'


def pill(status: str, label: Optional[str] = None, large: bool = False) -> str:
    color = (HEALTH.get(status) or INCIDENT_STATUS.get(status) or SEVERITY.get(status) or SIGNAL_SEVERITY.get(status)
             or ALERT.get(status) or STATUS["neutral"])
    text = esc(label or status.replace("_", " ").capitalize())
    return f'<span class="sw-pill{" lg" if large else ""}"><span class="dot" style="background:{color}"></span>{text}</span>'


def severity_badge(sev: str) -> str:
    color = SEVERITY.get(sev, STATUS["neutral"])
    ink = "#0b0b0b" if color in ON_FILL_DARK else "#ffffff"
    return f'<span class="sw-badge" style="background:{color};color:{ink}">{esc(sev.upper())}</span>'


def tile(label: str, value: str, delta: Optional[str] = None, tone: Optional[str] = None, help_text: Optional[str] = None) -> str:
    title = f' title="{esc(help_text)}"' if help_text else ""
    delta_html = f'<div class="delta {tone or ""}">{esc(delta)}</div>' if delta else '<div class="delta">&nbsp;</div>'
    return f'<div class="sw-card sw-tile"{title}><div class="label">{esc(label)}</div><div class="value">{esc(value)}</div>{delta_html}</div>'
