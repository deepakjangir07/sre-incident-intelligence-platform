from datetime import datetime

import pytest

from app.core.fingerprint import fingerprint, template_of
from app.core.levels import levels_at_or_above, normalize_level
from app.core.timeutil import parse_time


@pytest.mark.parametrize(
    "message,expected",
    [
        ("User 42 failed login from 10.0.0.1", "User <NUM> failed login from <IP>"),
        ("GET https://api.example.com/v1/x?id=3 took 532ms", "GET <URL> took <NUM>"),
        ("order 9f1c2a7e-5b1d-4c3e-9a77-0e2f6f1b8c11 not found", "order <UUID> not found"),
        ('key "user:991" missing in cache', "key <STR> missing in cache"),
        ("email bob@example.com bounced", "email <EMAIL> bounced"),
        ("sha a3f9c2e81b7d4f6029aa1c55 mismatch at 0xdeadbeef", "sha <HEX> mismatch at <HEX>"),
        ("disk 91.5% full on node-7", "disk <NUM> full on node-<NUM>"),
        ("upgraded to v2.3.1   successfully", "upgraded to v2.3.1 successfully"),
        ("can't reach user's db on port=5432", "can't reach user's db on port=<NUM>"),
    ],
)
def test_template_masks_variables(message, expected):
    assert template_of(message) == expected


def test_fingerprint_is_stable_and_service_scoped():
    t1, f1 = fingerprint("auth", "User 1 failed login from 1.2.3.4")
    t2, f2 = fingerprint("auth", "User 999 failed login from 9.9.9.9")
    _, f3 = fingerprint("billing", "User 1 failed login from 1.2.3.4")
    assert t1 == t2 and f1 == f2
    assert f1 != f3
    assert len(f1) == 16


def test_levels():
    assert normalize_level(" WARN ") == "warning"
    assert normalize_level("Fatal") == "critical"
    assert levels_at_or_above("error") == ["error", "critical"]


def test_parse_time():
    now = datetime(2026, 12, 18, 12, 0, 0)
    assert parse_time("15m", now=now) == datetime(2026, 12, 18, 11, 45)
    assert parse_time("2d", now=now) == datetime(2026, 12, 16, 12, 0)
    assert parse_time("2026-12-18T10:00:00Z") == datetime(2026, 12, 18, 10, 0)
    assert parse_time("2026-12-18T15:30:00+05:30") == datetime(2026, 12, 18, 10, 0)
    assert parse_time(None) is None and parse_time("  ") is None
    with pytest.raises(ValueError):
        parse_time("last tuesday")
