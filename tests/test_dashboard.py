"""Dashboard: pure chart builders, and every page rendered end to end (Streamlit AppTest -> real API in-process)."""

from datetime import datetime, timedelta, timezone

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import charts, client as api
from dashboard import theme as t
from tests.test_dashboard_api import _incident, _ingest

PAGES = ["overview", "services", "incidents", "anomalies", "alerts", "logs"]
SCRIPT = """
from dashboard import common, theme
from dashboard.views import {page}
theme.register_plotly_template()
common.PAGES.update({{name: name for name in {pages!r}}})
common.sidebar()
{page}.render()
"""


def _series(points, bucket_s=60):
    return {"since": "2026-12-18T10:00:00Z", "until": "2026-12-18T11:00:00Z", "bucket_s": bucket_s, "points": points}


def _bucket(ts, **levels):
    row = {"ts": ts, "debug": 0, "info": 0, "warning": 0, "error": 0, "critical": 0, **levels}
    row["total"] = sum(row[k] for k in ("debug", "info", "warning", "error", "critical"))
    return row


# ---- chart builders -----------------------------------------------------------------------------------------


def test_volume_chart_stacks_levels_critical_first_and_pins_the_window():
    fig, table = charts.volume_by_level(_series([_bucket("2026-12-18T10:59:00Z", info=40, error=3, critical=1)]))
    assert [tr.name for tr in fig.data] == ["Critical", "Error", "Warning", "Info", "Debug"]
    assert fig.layout.barmode == "stack" and fig.layout.showlegend is True
    assert [str(x)[:16] for x in fig.layout.xaxis.range] == ["2026-12-18 10:00", "2026-12-18 11:00"]  # one bucket stays a thin column
    assert fig.data[0].width == 60 * 1000 * 0.72 and int(table.iloc[0]["total"]) == 44


def test_empty_series_render_a_message_not_a_broken_chart():
    fig, table = charts.volume_by_level(_series([]))
    assert table.empty and fig.layout.annotations[0].text == "No data in this window"
    fig, _ = charts.errors_and_warnings(_series([_bucket("2026-12-18T10:59:00Z", info=5)]))
    assert "No errors or warnings" in fig.layout.annotations[0].text


def test_error_rate_chart_folds_tail_into_other_and_keeps_entity_colours():
    names = [f"svc{i:02d}" for i in range(10)]
    points = [{"ts": "2026-12-18T10:30:00Z", "service": n, "total": 100, "errors": i, "warnings": 0, "error_rate": i / 100}
              for i, n in enumerate(names)]
    colors = t.service_colors(names)
    fig, _ = charts.error_rate_by_service(_series(points), colors)
    lines = [tr for tr in fig.data if tr.type == "scatter"]
    assert len(lines) == 8 and lines[-1].name == "Other (3)" and lines[-1].line.color == t.OTHER
    assert all(tr.line.color == colors[tr.name] for tr in lines[:-1] if tr.name in colors)  # pinned entities keep their slot
    assert len({tr.line.color for tr in lines}) == 8  # 7 distinct hues + Other grey, no duplicates
    assert any(a.text == "Degraded<br>5%" and a.xanchor == "left" for a in fig.layout.annotations)  # label sits in the gutter


def test_single_series_charts_have_no_legend():
    fig, table = charts.severity_distribution({"sev1": 1, "sev3": 2})
    assert fig.layout.showlegend is False and list(table["severity"]) == ["sev1", "sev2", "sev3", "sev4"]
    fig, _ = charts.category_bars({"error_rate": 3, "traffic": 1})
    assert fig.layout.showlegend is False


def test_anomaly_trend_groups_categories_into_families_in_fixed_order():
    points = [{"ts": "2026-12-18T10:30:00Z", "category": c, "severity": "critical", "count": 1, "max_score": 90, "avg_score": 90}
              for c in ("correlated", "error_spike", "traffic", "error_rate")]
    fig, table = charts.anomaly_trend(_series(points))
    assert [tr.name for tr in fig.data] == ["Errors", "Behaviour", "Correlated"]
    assert int(table.iloc[0]["Errors"]) == 2


def test_anomaly_scores_and_window_helper():
    now = datetime(2026, 12, 18, 11, 0, tzinfo=timezone.utc)
    start, end = charts.window_of("6h", now)
    assert end - start == timedelta(hours=6) and end.tzinfo is None
    items = [{"ts": "2026-12-18T10:59:00Z", "service": "api", "category": "error_rate", "severity": s, "anomaly_score": v, "title": "x"}
             for s, v in (("critical", 92), ("warning", 60))]
    fig, _ = charts.anomaly_scores(items, (start, end))
    assert [tr.name for tr in fig.data] == ["Warning", "Critical"]
    assert {a.text for a in fig.layout.annotations} == {"Critical<br>85", "Threshold<br>50"}


def test_incident_timeline_marks_lifecycle_without_overlap():
    signals = [{"ts": "2026-12-18T10:30:00Z", "service": s, "category": "error_rate", "severity": "critical", "anomaly_score": 90, "title": "x"}
               for s in ("checkout", "payments-db")]
    timeline = [{"ts": "2026-12-18T10:30:05Z", "kind": "opened"}, {"ts": "2026-12-18T10:30:40Z", "kind": "acknowledged"},
                {"ts": "2026-12-18T10:31:00Z", "kind": "note"}]
    fig, _ = charts.incident_timeline(signals, timeline)
    labels = [a for a in fig.layout.annotations if a.text in ("Opened", "Acknowledged")]
    assert len(labels) == 2 and labels[0].y != labels[1].y  # staggered


# ---- pages, rendered against the real API ---------------------------------------------------------------------


@pytest.fixture
def seeded(client, auth, container, monkeypatch):
    monkeypatch.setenv("SW_DASHBOARD_API_KEY", auth["X-API-Key"])  # the dashboard acts with the test admin key
    for minutes in (40, 30, 20, 10, 2):
        _ingest(client, auth, minutes, "checkout", "info", "GET /cart 200", n=5)
        _ingest(client, auth, minutes, "payments-db", "info", "query ok", n=3)
    _ingest(client, auth, 2, "checkout", "error", "Connection refused to 10.0.0.7 while charging order 42", n=6, trace="t-1")
    _ingest(client, auth, 2, "checkout", "warning", "retrying payment call", n=2)
    inc_id = _incident(container)
    api.set_http_client(client)
    api._cached_get.clear()
    yield inc_id
    api.set_http_client(None)
    api._cached_get.clear()


def _run(page: str) -> AppTest:
    at = AppTest.from_string(SCRIPT.format(page=page, pages=PAGES), default_timeout=60)
    return at.run()


@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders_without_errors(seeded, page):
    at = _run(page)
    assert not at.exception, at.exception
    assert not at.error, [e.value for e in at.error]
    assert at.get("plotly_chart") or page == "logs"


def test_overview_and_incident_pages_show_the_incident_and_ai_summary(seeded):
    at = _run("overview")
    html = " ".join(str(el.proto) for el in at.get("html"))
    assert "Overall system health" in html and "AI incident summary" in html and "checkout" in html
    at = _run("incidents")
    html = " ".join(str(el.proto) for el in at.get("html"))
    assert f"#{seeded} " in html and "Likely cause" in html and "Next steps" in html
    assert {"Signals & evidence", "Supporting logs", "Timeline", "Remediation"} <= {tab.label for tab in at.tabs}


def test_incident_can_be_acknowledged_from_the_dashboard(seeded, client):
    at = _run("incidents")
    next(b for b in at.button if b.label == "Acknowledge").click().run()
    assert not at.exception
    assert client.get(f"/api/v1/incidents/{seeded}").json()["status"] == "acknowledged"


def test_api_down_shows_a_helpful_panel(monkeypatch):
    api.set_http_client(None)
    api._cached_get.clear()
    monkeypatch.setenv("SW_DASHBOARD_API_URL", "http://127.0.0.1:9")  # nothing listens on the discard port
    at = _run("overview")
    assert not at.exception
    assert any("unreachable" in e.value for e in at.error)
    assert any("uvicorn" in c.value for c in at.code)
