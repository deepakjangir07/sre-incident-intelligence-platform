"""SentinelWatch dashboard entry point.

    streamlit run dashboard/app.py          (from the project root, with the API running)

Environment: SW_DASHBOARD_API_URL (default http://127.0.0.1:8000), SW_DASHBOARD_API_KEY (admin key for actions).
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # allow `streamlit run dashboard/app.py` from anywhere
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

from dashboard import common  # noqa: E402
from dashboard import theme  # noqa: E402
from dashboard.views import alerts, anomalies, incidents, logs, overview, services  # noqa: E402

st.set_page_config(page_title="SentinelWatch", page_icon=":material/monitor_heart:", layout="wide", initial_sidebar_state="expanded")
theme.register_plotly_template()
st.html(theme.CSS)

pages = {
    "overview": st.Page(overview.render, title="Overview", icon=":material/monitor_heart:", url_path="overview", default=True),
    "services": st.Page(services.render, title="Services", icon=":material/dns:", url_path="services"),
    "incidents": st.Page(incidents.render, title="Incidents", icon=":material/emergency_home:", url_path="incidents"),
    "anomalies": st.Page(anomalies.render, title="Anomalies", icon=":material/query_stats:", url_path="anomalies"),
    "alerts": st.Page(alerts.render, title="Alert history", icon=":material/notifications_active:", url_path="alerts"),
    "logs": st.Page(logs.render, title="Log explorer", icon=":material/manage_search:", url_path="logs"),
}
common.PAGES.update(pages)
nav = st.navigation({"Monitor": [pages["overview"], pages["services"], pages["anomalies"]],
                     "Respond": [pages["incidents"], pages["alerts"]], "Investigate": [pages["logs"]]})
common.sidebar()
nav.run()
