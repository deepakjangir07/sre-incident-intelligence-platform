"""Typed client for the SentinelWatch REST API (the dashboard never touches the database).

Configuration (environment):
  SW_DASHBOARD_API_URL   default http://127.0.0.1:8000
  SW_DASHBOARD_API_KEY   admin key used for actions (ack/resolve/notes); kept server-side by Streamlit
  SW_DASHBOARD_CACHE_S   GET cache TTL in seconds (default 10)
"""

import json
import os
from typing import Any, Dict, Optional

import httpx
import streamlit as st

DEFAULT_URL = "http://127.0.0.1:8000"
_HTTP_OVERRIDE: Optional[httpx.Client] = None  # tests inject a TestClient here


class ApiError(Exception):
    def __init__(self, status: Optional[int], code: str, message: str) -> None:
        self.status, self.code, self.message = status, code, message
        super().__init__(f"{status or 'n/a'} {code}: {message}")


def set_http_client(client: Optional[httpx.Client]) -> None:
    global _HTTP_OVERRIDE
    _HTTP_OVERRIDE = client


def base_url() -> str:
    return os.environ.get("SW_DASHBOARD_API_URL", DEFAULT_URL).rstrip("/")


def _api_key() -> str:
    return os.environ.get("SW_DASHBOARD_API_KEY", "dev-key-change-me")


def _http() -> httpx.Client:
    if _HTTP_OVERRIDE is not None:
        return _HTTP_OVERRIDE
    return httpx.Client(base_url=base_url(), timeout=15)


def _request(method: str, path: str, params: Optional[Dict[str, Any]] = None, body: Any = None) -> Any:
    client = _http()
    try:
        response = client.request(method, path, params=params, json=body, headers={"X-API-Key": _api_key()})
    except httpx.HTTPError as exc:
        raise ApiError(None, "unreachable", f"Cannot reach the SentinelWatch API at {base_url()} ({type(exc).__name__}).")
    finally:
        if client is not _HTTP_OVERRIDE:
            client.close()
    if response.status_code >= 400:
        try:
            err = response.json().get("error", {})
            raise ApiError(response.status_code, err.get("code", "error"), err.get("message", response.text[:200]))
        except ValueError:
            raise ApiError(response.status_code, "error", response.text[:200])
    if response.status_code == 204 or not response.content:
        return None
    return response.json()


@st.cache_data(ttl=int(os.environ.get("SW_DASHBOARD_CACHE_S", "10")), show_spinner=False)
def _cached_get(url: str, path: str, params_json: str) -> Any:
    return _request("GET", path, params=json.loads(params_json))


def get(path: str, **params: Any) -> Any:
    clean = {k: v for k, v in params.items() if v is not None and v != ""}
    return _cached_get(base_url(), path, json.dumps(clean, sort_keys=True))


def post(path: str, body: Any = None, **params: Any) -> Any:
    result = _request("POST", path, params={k: v for k, v in params.items() if v is not None}, body=body)
    _cached_get.clear()  # writes invalidate cached reads
    return result


# ---- endpoints ---------------------------------------------------------------------------------------


def ready() -> Dict[str, Any]:
    return _request("GET", "/ready")


def summary(since: str, service: Optional[str] = None) -> Dict[str, Any]:
    return get("/api/v1/stats/summary", since=since, service=service)


def event_series(since: str, service: Optional[str] = None) -> Dict[str, Any]:
    return get("/api/v1/stats/events", since=since, service=service)


def service_series(since: str, services: Optional[str] = None) -> Dict[str, Any]:
    return get("/api/v1/stats/services", since=since, service=services)


def anomaly_series(since: str, service: Optional[str] = None) -> Dict[str, Any]:
    return get("/api/v1/stats/anomalies", since=since, service=service)


def overview() -> Dict[str, Any]:
    return get("/api/v1/overview")


def services() -> list:
    return get("/api/v1/services")


def service(name: str) -> Dict[str, Any]:
    return get(f"/api/v1/services/{name}")


def diagnosis(name: str) -> Dict[str, Any]:
    return get(f"/api/v1/services/{name}/diagnosis")


def incidents(status: Optional[str] = None, severity: Optional[str] = None, service: Optional[str] = None,
              since: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
    return get("/api/v1/incidents", status=status, severity=severity, service=service, since=since, limit=limit)


def incident(incident_id: int) -> Dict[str, Any]:
    return get(f"/api/v1/incidents/{incident_id}")


def incident_logs(incident_id: int, min_level: str = "warning", limit: int = 200) -> Dict[str, Any]:
    return get(f"/api/v1/incidents/{incident_id}/logs", min_level=min_level, limit=limit)


def incident_summary(incident_id: int, refresh: bool = False) -> Dict[str, Any]:
    if refresh:
        result = _request("GET", f"/api/v1/incidents/{incident_id}/summary", params={"refresh": "true"})
        _cached_get.clear()
        return result
    return get(f"/api/v1/incidents/{incident_id}/summary")


def act(incident_id: int, action: str, actor: str, note: Optional[str] = None) -> Dict[str, Any]:
    if action == "notes":
        return post(f"/api/v1/incidents/{incident_id}/notes", {"actor": actor, "message": note})
    return post(f"/api/v1/incidents/{incident_id}/{action}", {"actor": actor, "note": note or None})


def anomalies(since: str, service: Optional[str] = None, category: Optional[str] = None, min_score: Optional[float] = None,
              order: str = "time", limit: int = 200) -> list:
    return get("/api/v1/anomalies", since=since, service=service, category=category, min_score=min_score, order=order, limit=limit)


def notifications(since: Optional[str] = None, status: Optional[str] = None, limit: int = 500) -> list:
    return get("/api/v1/notifications", since=since, status=status, limit=limit)


def deliveries(limit: int = 50) -> list:
    return get("/api/v1/simulator/webhook/deliveries", limit=limit)


def events(since: str, service: Optional[str] = None, min_level: Optional[str] = None, q: Optional[str] = None,
           limit: int = 200) -> Dict[str, Any]:
    return get("/api/v1/events", since=since, service=service, min_level=min_level, q=q, limit=limit)


def patterns(service: Optional[str] = None, state: Optional[str] = None, limit: int = 100) -> list:
    return get("/api/v1/patterns", service=service, state=state, limit=limit)
