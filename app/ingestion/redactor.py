"""PII / secret redaction applied before persistence.

Each match is replaced with ``<REDACTED:kind>`` and counted in ``attributes._redactions``.
"""

import re
from collections import Counter
from typing import Any, Callable, List, Pattern, Tuple

from app.ingestion.normalizer import CanonicalEvent

_SENSITIVE_KEY = re.compile(
    r"(^|[._\-])(password|passwd|pwd|secret|token|api[_\-]?key|apikey|authorization|cookie|"
    r"private[_\-]?key|credentials?|access[_\-]?key|client[_\-]?secret)($|[._\-])",
    re.IGNORECASE,
)


def _luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class Redactor:
    def __init__(self) -> None:
        self._rules: List[Tuple[str, Pattern[str], Callable[[re.Match], str]]] = [
            (
                "jwt",
                re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"),
                lambda m: "<REDACTED:jwt>",
            ),
            (
                "token",
                re.compile(r"\b(bearer)\s+[A-Za-z0-9\-._~+/]{8,}=*", re.IGNORECASE),
                lambda m: f"{m.group(1)} <REDACTED:token>",
            ),
            (
                "secret",
                re.compile(
                    r"\b(password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?token|token|client[_\-]?secret)"
                    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)",
                    re.IGNORECASE,
                ),
                lambda m: f"{m.group(1)}{m.group(2)}<REDACTED:secret>",
            ),
            ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), lambda m: "<REDACTED:aws_key>"),
            (
                "email",
                re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
                lambda m: "<REDACTED:email>",
            ),
        ]
        self._card = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")

    def redact_text(self, text: str, counts: Counter) -> str:
        for kind, pattern, replace in self._rules:

            def _sub(match: re.Match, _kind: str = kind, _replace: Callable = replace) -> str:
                counts[_kind] += 1
                return _replace(match)

            text = pattern.sub(_sub, text)

        def _card(match: re.Match) -> str:
            digits = re.sub(r"\D", "", match.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                counts["card"] += 1
                return "<REDACTED:card>"
            return match.group(0)

        return self._card.sub(_card, text)

    def _redact_value(self, key: str, value: Any, counts: Counter) -> Any:
        if _SENSITIVE_KEY.search(key) and value not in (None, ""):
            counts["secret"] += 1
            return "<REDACTED:secret>"
        if isinstance(value, str):
            return self.redact_text(value, counts)
        return value

    def redact(self, event: CanonicalEvent) -> CanonicalEvent:
        counts: Counter = Counter()
        event.message = self.redact_text(event.message, counts)
        event.attributes = {k: self._redact_value(k, v, counts) for k, v in event.attributes.items()}
        if counts:
            event.attributes["_redactions"] = dict(counts)
        return event
