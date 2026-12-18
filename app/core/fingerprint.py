"""Log template fingerprinting (Drain-lite).

Masks the variable parts of a log line (numbers, IDs, IPs, URLs, ...) so that
"User 42 failed login from 10.0.0.1" and "User 77 failed login from 10.0.0.9"
fall into the same pattern. The fingerprint drives log clustering, new-error-pattern
detection and incident de-duplication.
"""

import hashlib
import re
from typing import List, Pattern, Tuple

_MASKS: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"\b[a-z][a-z0-9+.\-]*://\S+", re.IGNORECASE), "<URL>"),
    (re.compile(r"\b[\w.+\-]+@[\w\-]+\.[\w.\-]+\b"), "<EMAIL>"),
    (
        re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE),
        "<UUID>",
    ),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE), "<HEX>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{16,}\b", re.IGNORECASE), "<HEX>"),
    (re.compile(r'"[^"\n]*"'), "<STR>"),
    (
        re.compile(r"(?<![\w.])[-+]?\d+(?:\.\d+)?(?:ms|us|ns|s|m|h|kb|mb|gb|b|%)?(?![\w.])", re.IGNORECASE),
        "<NUM>",
    ),
]
_WS = re.compile(r"\s+")
MAX_TEMPLATE_LEN = 512


def template_of(message: str) -> str:
    text = message
    for pattern, token in _MASKS:
        text = pattern.sub(token, text)
    return _WS.sub(" ", text).strip()[:MAX_TEMPLATE_LEN]


def fingerprint(service: str, message: str) -> Tuple[str, str]:
    """Return (template, 16-hex-char fingerprint) for a service's log message."""
    template = template_of(message)
    digest = hashlib.sha1(f"{service}\x1f{template}".encode("utf-8")).hexdigest()[:16]
    return template, digest
