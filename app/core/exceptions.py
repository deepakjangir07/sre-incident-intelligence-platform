"""Domain exception hierarchy.

Domain and application code raise these; the HTTP layer (app/errors.py) maps them to status
codes and a consistent error envelope. Nothing in here knows about HTTP.
"""

from typing import Any, Optional


class SentinelError(Exception):
    """Base class for all expected (handled) errors."""

    code = "internal_error"
    default_message = "Unexpected error."

    def __init__(self, message: Optional[str] = None, *, details: Any = None) -> None:
        self.message = message or self.default_message
        self.details = details
        super().__init__(self.message)


class NotFoundError(SentinelError):
    code = "not_found"
    default_message = "Resource not found."


class ConflictError(SentinelError):
    code = "conflict"
    default_message = "Resource already exists."


class InvalidStateError(SentinelError):
    code = "invalid_state"
    default_message = "Operation not allowed in the current state."


class ValidationFailedError(SentinelError):
    code = "validation_failed"
    default_message = "Input failed validation."


class PayloadTooLargeError(SentinelError):
    code = "payload_too_large"
    default_message = "Payload too large."


class UnsupportedMediaTypeError(SentinelError):
    code = "unsupported_media_type"
    default_message = "Unsupported content type."


class AuthenticationError(SentinelError):
    code = "unauthorized"
    default_message = "Invalid or missing API key (send header X-API-Key)."


class PermissionDeniedError(SentinelError):
    code = "forbidden"
    default_message = "This API key is not allowed to perform this operation."


class DependencyUnavailableError(SentinelError):
    code = "dependency_unavailable"
    default_message = "A required component is unavailable."
