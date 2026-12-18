"""HTTP error mapping. Every error response uses one envelope:

    {"error": {"code": "not_found", "message": "...", "details": ...}, "request_id": "..."}
"""

import math
from typing import Any, Dict, Optional, Type

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core import exceptions as exc
from app.core.logging import get_logger, request_id_ctx

log = get_logger("sentinelwatch.errors")

STATUS_BY_ERROR: Dict[Type[exc.SentinelError], int] = {
    exc.NotFoundError: 404,
    exc.ConflictError: 409,
    exc.InvalidStateError: 409,
    exc.ValidationFailedError: 422,
    exc.PayloadTooLargeError: 413,
    exc.UnsupportedMediaTypeError: 415,
    exc.AuthenticationError: 401,
    exc.PermissionDeniedError: 403,
    exc.DependencyUnavailableError: 503,
}

_CODE_BY_STATUS = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_failed",
    429: "rate_limited",
    503: "unavailable",
}


def _json_safe(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def error_response(
    status: int, code: str, message: str, details: Any = None, headers: Optional[Dict[str, str]] = None
) -> JSONResponse:
    request_id = request_id_ctx.get()
    body = {
        "error": {"code": code, "message": message, "details": _json_safe(jsonable_encoder(details))},
        "request_id": request_id,
    }
    return JSONResponse(status_code=status, content=body, headers=headers)


def status_for(error: exc.SentinelError) -> int:
    for cls in type(error).__mro__:
        if cls in STATUS_BY_ERROR:
            return STATUS_BY_ERROR[cls]
    return 500


async def sentinel_error_handler(_request: Request, error: exc.SentinelError) -> JSONResponse:
    status = status_for(error)
    headers = {"WWW-Authenticate": "APIKey"} if status == 401 else None
    if status >= 500:
        log.error("request.failed", extra={"code": error.code, "error_message": error.message})
    return error_response(status, error.code, error.message, error.details, headers)


async def validation_error_handler(_request: Request, error: RequestValidationError) -> JSONResponse:
    details = jsonable_encoder(error.errors(), custom_encoder={BaseException: str})
    return error_response(422, "request_validation", "Request validation failed.", details)


async def http_error_handler(_request: Request, error: StarletteHTTPException) -> JSONResponse:
    code = _CODE_BY_STATUS.get(error.status_code, "http_error")
    message = error.detail if isinstance(error.detail, str) else code.replace("_", " ")
    details = None if isinstance(error.detail, str) else error.detail
    return error_response(error.status_code, code, message, details, getattr(error, "headers", None))


def register_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(exc.SentinelError, sentinel_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_error_handler)
