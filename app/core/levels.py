"""Severity levels for events, with normalisation of common aliases, syslog and Python numeric levels."""

from typing import Any, Dict, List, Optional

LEVELS = ("debug", "info", "warning", "error", "critical")
LEVEL_RANK: Dict[str, int] = {name: i for i, name in enumerate(LEVELS)}

_ALIASES = {
    "trace": "debug",
    "dbg": "debug",
    "fine": "debug",
    "finer": "debug",
    "finest": "debug",
    "information": "info",
    "informational": "info",
    "notice": "info",
    "config": "info",
    "warn": "warning",
    "err": "error",
    "severe": "error",
    "fatal": "critical",
    "crit": "critical",
    "alert": "critical",
    "emerg": "critical",
    "emergency": "critical",
    "panic": "critical",
}

# RFC 5424 syslog severities 0..7 and Python logging levels.
_SYSLOG = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning", 5: "info", 6: "info", 7: "debug"}
_PYTHON = {10: "debug", 20: "info", 30: "warning", 40: "error", 50: "critical"}


def _from_int(value: int) -> Any:
    if value in _SYSLOG:
        return _SYSLOG[value]
    if value in _PYTHON:
        return _PYTHON[value]
    return value


def normalize_level(value: Any) -> Any:
    """Best-effort mapping to one of LEVELS. Unknown values are returned unchanged so validators can reject them."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return _from_int(value)
    if isinstance(value, float) and value.is_integer():
        return _from_int(int(value))
    if isinstance(value, str):
        v = value.strip().lower()
        if v.isdigit():
            return _from_int(int(v))
        return _ALIASES.get(v, v)
    return value


def coerce_level(value: Any) -> Optional[str]:
    """Return a canonical level or None if the value cannot be mapped."""
    level = normalize_level(value)
    return level if isinstance(level, str) and level in LEVEL_RANK else None


def severity_num(level: str) -> int:
    return LEVEL_RANK.get(level, LEVEL_RANK["info"])


def levels_at_or_above(min_level: str) -> List[str]:
    floor = LEVEL_RANK[min_level]
    return [name for name in LEVELS if LEVEL_RANK[name] >= floor]
