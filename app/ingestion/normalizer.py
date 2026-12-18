"""Normalisation: turn heterogeneous log records into one canonical event.

Handles field aliases (``msg``/``message``/``log``, ``svc``/``app``, ``@timestamp``/``time``...),
nested objects (flattened with dots), timestamps (ISO-8601, epoch s/ms/us/ns, Apache, syslog),
levels (names, aliases, syslog 0-7, Python 10-50), and validation with field-level errors.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Optional, Set, Tuple

from app.contracts.common import SERVICE_PATTERN
from app.core.levels import coerce_level
from app.core.timeutil import EPOCH, to_utc_naive, utcnow

MAX_MESSAGE = 16_384
MAX_ATTRIBUTES = 64
MAX_KEY = 128
FUTURE_SKEW_S = 300

ALIASES: Dict[str, Tuple[str, ...]] = {
    "service": ("service", "service.name", "service_name", "svc", "app", "app_name", "application", "component"),
    "message": ("message", "msg", "log", "text", "event", "description", "body", "error.message"),
    "level": ("level", "severity", "lvl", "loglevel", "log.level", "log_level", "levelname", "severity_text"),
    "ts": (
        "timestamp",
        "ts",
        "time",
        "@timestamp",
        "datetime",
        "date",
        "event_time",
        "eventtime",
        "logged_at",
        "created_at",
    ),
    "trace_id": ("trace_id", "traceid", "trace.id", "dd.trace_id", "otel.trace_id", "correlation_id"),
    "span_id": ("span_id", "spanid", "span.id", "dd.span_id"),
    "host": ("host", "hostname", "host.name", "node", "pod", "instance"),
    "source": ("source", "logger", "logger_name", "logger.name", "module"),
}
ATTRIBUTE_CONTAINERS = ("attributes", "attrs", "fields", "extra", "labels", "context", "metadata")

_SERVICE_RE = re.compile(SERVICE_PATTERN)
_NUMERIC = re.compile(r"^-?\d+(\.\d+)?$")
_FRACTION = re.compile(r"\.(\d+)")
_ERROR_HINT = re.compile(
    r"(exception|error)\b|\b(traceback|fatal|panic|failed|failure|refused|timed? ?out)\b", re.I
)  # suffix match catches NullPointerException / KeyError
_WARN_HINT = re.compile(r"\b(warn(ing)?|deprecated|retry(ing)?|slow)\b", re.I)
_FALLBACK_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",  # Apache / nginx
    "%Y/%m/%d %H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
)


class NormalizationError(ValueError):
    def __init__(self, field_name: Optional[str], message: str) -> None:
        self.field = field_name
        super().__init__(message)


@dataclass
class CanonicalEvent:
    ts: datetime
    service: str
    level: str
    message: str
    source: Optional[str] = None
    trace_id: Optional[str] = None
    span_id: Optional[str] = None
    host: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)


def flatten(data: Dict[str, Any], prefix: str = "", depth: int = 0, max_depth: int = 3) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in data.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict) and depth < max_depth and value:
            out.update(flatten(value, f"{name}.", depth + 1, max_depth))
        else:
            out[name] = value
    return out


def _from_epoch(value: float) -> datetime:
    magnitude = abs(value)
    if magnitude >= 1e17:
        value /= 1e9
    elif magnitude >= 1e14:
        value /= 1e6
    elif magnitude >= 1e11:
        value /= 1e3
    if not (0 <= value <= 32_503_680_000):  # 1970 .. 3000
        raise NormalizationError("ts", f"epoch timestamp out of range: {value}")
    return EPOCH + timedelta(seconds=value)


def parse_timestamp(value: Any, now: datetime) -> datetime:
    if isinstance(value, datetime):
        return to_utc_naive(value)
    if isinstance(value, bool):
        raise NormalizationError("ts", "timestamp cannot be a boolean")
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    if not isinstance(value, str):
        raise NormalizationError("ts", f"unsupported timestamp type {type(value).__name__}")
    text = value.strip()
    if _NUMERIC.match(text):
        return _from_epoch(float(text))
    iso = text[:-1] + "+00:00" if text[-1:] in ("Z", "z") else text
    iso = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], iso, count=1)  # py3.9/3.10 compatibility
    try:
        return to_utc_naive(datetime.fromisoformat(iso))
    except ValueError:
        pass
    for fmt in _FALLBACK_FORMATS:
        try:
            return to_utc_naive(datetime.strptime(text, fmt))
        except ValueError:
            continue
    try:  # syslog style "Dec 18 10:00:00" (no year)
        parsed = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
        return parsed
    except ValueError:
        pass
    raise NormalizationError("ts", f"unrecognised timestamp '{value}'")


def _jsonable(value: Any) -> Any:
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        return str(value)


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)
    return str(value)


class Normalizer:
    def __init__(self, default_service: Optional[str] = None, now: Optional[datetime] = None) -> None:
        self.default_service = default_service
        self.now = now or utcnow()

    def normalize(self, raw: Any) -> CanonicalEvent:
        if not isinstance(raw, dict):
            raise NormalizationError(None, "record must be a JSON object")

        attributes: Dict[str, Any] = {}
        body: Dict[str, Any] = {}
        for key, value in raw.items():
            if key.lower() in ATTRIBUTE_CONTAINERS and isinstance(value, dict):
                attributes.update(flatten(value))
            else:
                body[key] = value
        flat = flatten(body)

        # CSV-style "attributes.region" / "attr.region" columns.
        for key in list(flat):
            head, _, rest = key.partition(".")
            if rest and head.lower() in ATTRIBUTE_CONTAINERS + ("attr",):
                attributes[rest] = flat.pop(key)

        lookup = {k.lower(): k for k in flat}
        used: Set[str] = set()

        def take(name: str) -> Any:
            for alias in ALIASES[name]:
                key = lookup.get(alias)
                if key is not None and flat[key] is not None and flat[key] != "":
                    used.add(key)
                    return flat[key]
            return None

        # service
        service_raw = take("service")
        service = _as_text(service_raw).strip() if service_raw is not None else self.default_service
        if not service:
            raise NormalizationError("service", "missing service (add a 'service' field or pass ?service=)")
        if not _SERVICE_RE.match(service):
            raise NormalizationError("service", f"invalid service name '{service[:64]}'")

        # message
        message_raw = take("message")
        if message_raw is None:
            raise NormalizationError("message", "missing message (fields: message, msg, log, text, event)")
        message = _as_text(message_raw).strip()
        if not message:
            raise NormalizationError("message", "message is empty")
        if len(message) > MAX_MESSAGE:
            message = message[:MAX_MESSAGE]
            attributes["_truncated"] = True

        # level
        level_raw = take("level")
        if level_raw is None:
            level = "error" if _ERROR_HINT.search(message) else "warning" if _WARN_HINT.search(message) else "info"
            attributes["_level_inferred"] = True
        else:
            level = coerce_level(level_raw)
            if level is None:
                raise NormalizationError("level", f"unknown level '{level_raw}'")

        # timestamp
        ts_raw = take("ts")
        ts = parse_timestamp(ts_raw, self.now) if ts_raw is not None else self.now
        skew = (ts - self.now).total_seconds()
        if skew > FUTURE_SKEW_S:
            attributes["_clock_skew_s"] = round(skew, 1)

        def short(name: str, limit: int) -> Optional[str]:
            value = take(name)
            return _as_text(value)[:limit] if value is not None else None

        trace_id, span_id = short("trace_id", 64), short("span_id", 64)
        host, source = short("host", 255), short("source", 128)

        for key, value in flat.items():
            if key not in used and value is not None:
                attributes.setdefault(key[:MAX_KEY], _jsonable(value))
        if len(attributes) > MAX_ATTRIBUTES:
            kept = dict(list(attributes.items())[:MAX_ATTRIBUTES])
            kept["_dropped_attributes"] = len(attributes) - MAX_ATTRIBUTES
            attributes = kept

        return CanonicalEvent(
            ts=ts,
            service=service,
            level=level,
            message=message,
            source=source,
            trace_id=trace_id,
            span_id=span_id,
            host=host,
            attributes=attributes,
        )
