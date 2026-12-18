"""Request context middleware (pure ASGI).

* Assigns/propagates ``X-Request-ID`` and exposes it to logs via a contextvar.
* Adds ``X-Response-Time-ms``.
* Emits one structured access-log line per request.
* Last line of defence: converts unhandled exceptions into a 500 error envelope (logged with stack).
"""

import json
import re
import time
import uuid
from typing import Any, Callable, Dict

from app.core.logging import get_logger, request_id_ctx

log = get_logger("sentinelwatch.http")
_VALID_ID = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
_QUIET_PATHS = {"/health", "/ready"}


class RequestContextMiddleware:
    def __init__(self, app: Callable) -> None:
        self.app = app

    async def __call__(self, scope: Dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        incoming = dict(scope.get("headers") or []).get(b"x-request-id", b"").decode("latin-1")
        request_id = incoming if _VALID_ID.match(incoming or "") else uuid.uuid4().hex[:16]
        token = request_id_ctx.set(request_id)
        started = time.perf_counter()
        status_holder = {"status": 500, "started": False}

        async def send_wrapper(message: Dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                status_holder["started"] = True
                headers = list(message.get("headers") or [])
                headers.append((b"x-request-id", request_id.encode()))
                elapsed = (time.perf_counter() - started) * 1000
                headers.append((b"x-response-time-ms", f"{elapsed:.1f}".encode()))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception:
            log.exception("request.unhandled_exception", extra={"path": scope.get("path")})
            if status_holder["started"]:
                raise
            body = json.dumps(
                {
                    "error": {
                        "code": "internal_error",
                        "message": f"Unexpected server error. Reference: {request_id}",
                        "details": None,
                    },
                    "request_id": request_id,
                }
            ).encode()
            await send_wrapper(
                {
                    "type": "http.response.start",
                    "status": 500,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
                }
            )
            await send({"type": "http.response.body", "body": body})
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            path = scope.get("path", "")
            level = 10 if path in _QUIET_PATHS else 20  # DEBUG for probes, INFO otherwise
            log.log(
                level,
                "http.request",
                extra={
                    "method": scope.get("method"),
                    "path": path,
                    "status": status_holder["status"],
                    "duration_ms": duration_ms,
                    "client": (scope.get("client") or ("-",))[0],
                },
            )
            request_id_ctx.reset(token)
