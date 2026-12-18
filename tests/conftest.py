from typing import Dict, List

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.container import Container
from app.main import create_app

API_KEY = "test-key"  # admin
INGEST_KEY = "ingest-key"


@pytest.fixture
def settings(tmp_path):
    return Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        api_keys=f"{API_KEY},second-key",
        ingest_keys=INGEST_KEY,
        max_batch_size=50,
        auto_migrate=False,
        seed_defaults=False,
        embedded_worker=False,
        log_level="WARNING",
        model_dir=str(tmp_path / "models"),
        ml_min_samples=60,
    )


@pytest.fixture
def webhook_log() -> List[httpx.Request]:
    return []


@pytest.fixture
def webhook_status() -> Dict[str, int]:
    """Mutable: set webhook_status['code'] to make the fake webhook endpoint fail."""
    return {"code": 200}


@pytest.fixture
def probe_routes() -> Dict[str, httpx.Response]:
    """URL -> canned response for HTTP probes; unknown URLs raise ConnectError."""
    return {}


@pytest.fixture
def container(settings, webhook_log, webhook_status, probe_routes):
    def webhook_handler(request: httpx.Request) -> httpx.Response:
        webhook_log.append(request)
        return httpx.Response(webhook_status["code"], json={"ok": webhook_status["code"] < 300})

    def probe_handler(request: httpx.Request) -> httpx.Response:
        response = probe_routes.get(str(request.url))
        if response is None:
            raise httpx.ConnectError("connection refused", request=request)
        return response

    container = Container(
        settings,
        http_transport=httpx.MockTransport(webhook_handler),
        probe_transport=httpx.MockTransport(probe_handler),
    )
    yield container
    container.db.dispose()  # close pooled SQLite connections even when no app lifespan ran


@pytest.fixture
def client(container):
    app = create_app(container=container)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db(container):
    container.init_schema()
    session = container.db.session()
    yield session
    session.close()


@pytest.fixture
def auth():
    return {"X-API-Key": API_KEY}


@pytest.fixture
def ingest_auth():
    return {"X-API-Key": INGEST_KEY}
