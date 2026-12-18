from collections import Counter
from datetime import datetime

import pytest

from app.core.exceptions import ValidationFailedError
from app.ingestion.normalizer import NormalizationError, Normalizer, parse_timestamp
from app.ingestion.parsers import parse_csv_text, parse_json_body
from app.ingestion.redactor import Redactor

NOW = datetime(2026, 12, 18, 10, 0, 0)


# ---------- normalizer ----------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2026-12-18T10:00:00Z", datetime(2026, 12, 18, 10, 0)),
        ("2026-12-18T15:30:00+05:30", datetime(2026, 12, 18, 10, 0)),
        ("2026-12-18 10:00:00", datetime(2026, 12, 18, 10, 0)),
        ("2026-12-18T10:00:00.1234Z", datetime(2026, 12, 18, 10, 0, 0, 123400)),
        (1797588000, datetime(2026, 12, 18, 10, 0)),
        (1797588000123, datetime(2026, 12, 18, 10, 0, 0, 123000)),
        ("1797588000", datetime(2026, 12, 18, 10, 0)),
        ("18/Dec/2026:15:30:00 +0530", datetime(2026, 12, 18, 10, 0)),
        ("Dec 18 10:00:00", datetime(2026, 12, 18, 10, 0)),
    ],
)
def test_parse_timestamp_formats(value, expected):
    assert parse_timestamp(value, NOW) == expected


def test_parse_timestamp_rejects_garbage():
    with pytest.raises(NormalizationError) as err:
        parse_timestamp("yesterday-ish", NOW)
    assert err.value.field == "ts"
    with pytest.raises(NormalizationError):
        parse_timestamp(True, NOW)


def test_normalizer_aliases_nesting_and_attributes():
    raw = {
        "@timestamp": "2026-12-18T09:59:00Z",
        "msg": "DB timeout after 30s",
        "svc": "orders",
        "lvl": "ERR",
        "trace": {"id": "t-1"},
        "hostname": "pod-7",
        "logger": "orders.db",
        "user": {"id": 42},
        "attributes": {"region": "ap-south-1"},
    }
    ev = Normalizer(now=NOW).normalize(raw)
    assert (ev.service, ev.level, ev.message) == ("orders", "error", "DB timeout after 30s")
    assert ev.ts == datetime(2026, 12, 18, 9, 59)
    assert (ev.trace_id, ev.host, ev.source) == ("t-1", "pod-7", "orders.db")
    assert ev.attributes == {"region": "ap-south-1", "user.id": 42}


@pytest.mark.parametrize("level,expected", [(3, "error"), ("4", "warning"), (40, "error"), ("FATAL", "critical"), ("Notice", "info")])
def test_normalizer_numeric_and_alias_levels(level, expected):
    assert Normalizer(now=NOW).normalize({"service": "s", "message": "m", "level": level}).level == expected


def test_normalizer_infers_level_and_defaults():
    n = Normalizer(default_service="fallback", now=NOW)
    ev = n.normalize({"log": "java.lang.NullPointerException at Foo"})
    assert ev.service == "fallback" and ev.level == "error" and ev.ts == NOW
    assert ev.attributes["_level_inferred"] is True
    assert n.normalize({"text": "retrying connection"}).level == "warning"
    assert n.normalize({"text": "user signed in"}).level == "info"


def test_normalizer_flags_clock_skew_and_truncates():
    ev = Normalizer(now=NOW).normalize({"service": "s", "message": "x" * 20_000, "ts": "2026-12-18T11:00:00Z"})
    assert len(ev.message) == 16_384 and ev.attributes["_truncated"] is True
    assert ev.attributes["_clock_skew_s"] == 3600.0


@pytest.mark.parametrize(
    "raw,field",
    [
        ({"message": "no service"}, "service"),
        ({"service": "bad name!", "message": "m"}, "service"),
        ({"service": "s"}, "message"),
        ({"service": "s", "message": "   "}, "message"),
        ({"service": "s", "message": "m", "level": "loud"}, "level"),
        ({"service": "s", "message": "m", "ts": "not a time"}, "ts"),
        ([1, 2], None),
    ],
)
def test_normalizer_validation_errors(raw, field):
    with pytest.raises(NormalizationError) as err:
        Normalizer(now=NOW).normalize(raw)
    assert err.value.field == field


# ---------- redaction ----------


def test_redactor_masks_secrets_and_pii():
    counts = Counter()
    text = (
        "user bob@example.com password=hunter2 api_key: 'abc123' Authorization: Bearer abcdefghijklmnop "
        "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlXw card 4111-1111-1111-1111 "
        "order 1234 5678 9012 3456 key AKIAABCDEFGHIJKLMNOP"
    )
    out = Redactor().redact_text(text, counts)
    for secret in ("bob@example.com", "hunter2", "abc123", "abcdefghijklmnop", "4111-1111-1111-1111", "AKIAABCDEFGHIJKLMNOP", "eyJhbGci"):
        assert secret not in out
    assert "1234 5678 9012 3456" in out  # fails Luhn -> not a card
    assert counts == Counter({"email": 1, "secret": 2, "token": 1, "jwt": 1, "card": 1, "aws_key": 1})


def test_redactor_on_event_attributes():
    ev = Normalizer(now=NOW).normalize(
        {"service": "s", "message": "login ok for a@b.io", "db_password": "p@ss", "author": "kept", "note": "mail c@d.io"}
    )
    ev = Redactor().redact(ev)
    assert ev.message == "login ok for <REDACTED:email>"
    assert ev.attributes["db_password"] == "<REDACTED:secret>"
    assert ev.attributes["author"] == "kept"
    assert ev.attributes["note"] == "mail <REDACTED:email>"
    assert ev.attributes["_redactions"] == {"email": 2, "secret": 1}


# ---------- parsers ----------


def test_parse_json_shapes():
    assert len(parse_json_body(b'[{"a":1},{"b":2}]')) == 2
    assert len(parse_json_body(b'{"events":[{"a":1}]}')) == 1
    assert len(parse_json_body(b'{"logs":[{"a":1},{"a":2},{"a":3}]}')) == 3
    assert parse_json_body(b'{"a":1}')[0].data == {"a": 1}
    mixed = parse_json_body(b'[{"a":1}, 5]')
    assert mixed[1].error == "record must be a JSON object"
    with pytest.raises(ValidationFailedError):
        parse_json_body(b'"just a string"')
    with pytest.raises(ValidationFailedError):
        parse_json_body(b"{broken")
    with pytest.raises(ValidationFailedError):
        parse_json_body(b"   ")


def test_parse_ndjson_with_bad_lines():
    records = parse_json_body(b'{"a":1}\n\n{oops\n[1]\n{"b":2}\n', ndjson=True)
    assert [r.data for r in records if r.data] == [{"a": 1}, {"b": 2}]
    assert [r.error for r in records if r.error] == [
        "line 3: invalid JSON (Expecting property name enclosed in double quotes)",
        "line 4: record must be a JSON object",
    ]
    # NDJSON auto-detected even without the content type
    assert len(parse_json_body(b'{"a":1}\n{"a":2}')) == 2


def test_parse_csv_variants():
    text = "\ufefftimestamp;service;level;message;attr.region\n2026-12-18T10:00:00Z;api;error;boom;in\n;;;;\nx;y\n"
    records = parse_csv_text(text)
    assert records[0].data == {"timestamp": "2026-12-18T10:00:00Z", "service": "api", "level": "error", "message": "boom", "attr.region": "in"}
    assert records[1].error == "line 4: expected 5 fields, got 2"
    quoted = parse_csv_text('service,message\napi,"hello, world"\napi,"multi\nline"\n')
    assert [r.data["message"] for r in quoted] == ["hello, world", "multi\nline"]
    with pytest.raises(ValidationFailedError):
        parse_csv_text("service,service\na,b\n")
    with pytest.raises(ValidationFailedError):
        parse_csv_text("")


# ---------- API ----------


def test_ingest_json_partial_accept_and_patterns(client, auth):
    payload = [
        {"service": "checkout", "level": "error", "msg": "Payment declined for card 4111111111111111"},
        {"svc": "checkout", "severity": 3, "message": "Payment declined for card 5500005555555559"},
        {"message": "no service here"},
        {"service": "checkout", "message": "ok", "level": "loud"},
    ]
    r = client.post("/api/v1/ingest/json", json=payload, headers=auth)
    assert r.status_code == 201, r.text
    report = r.json()
    assert (report["format"], report["accepted"], report["rejected"]) == ("json", 2, 2)
    assert [(e["index"], e["field"]) for e in report["errors"]] == [(2, "service"), (3, "level")]
    events = client.get("/api/v1/events", params={"service": "checkout"}).json()["items"]
    assert all("<REDACTED:card>" in e["message"] for e in events)
    patterns = client.get("/api/v1/patterns", params={"service": "checkout"}).json()
    assert len(patterns) == 1 and patterns[0]["total_count"] == 2 and patterns[0]["state"] == "new"
    assert patterns[0]["max_severity_num"] == 3


def test_ingest_ndjson_with_default_service(client, auth):
    body = '{"message": "a", "level": "info"}\n{"message": "b", "level": "warn"}\n'
    r = client.post(
        "/api/v1/ingest/json?service=batch-job", content=body, headers={**auth, "Content-Type": "application/x-ndjson"}
    )
    assert r.status_code == 201 and r.json()["accepted"] == 2 and r.json()["format"] == "ndjson"
    assert client.get("/api/v1/events", params={"service": "batch-job"}).json()["count"] == 2


def test_ingest_json_all_rejected_is_422_with_report(client, auth):
    r = client.post("/api/v1/ingest/json", json=[{"nope": 1}], headers=auth)
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_failed" and err["details"]["rejected"] == 1


def test_ingest_csv_raw_and_multipart(client, auth, ingest_auth):
    csv_text = (
        "time,app,severity,msg,host\n"
        "2026-12-18T10:00:00Z,billing,ERROR,Invoice 991 failed,node-1\n"
        "2026-12-18T10:00:01Z,billing,INFO,Invoice 992 sent,node-2\n"
        "bad-time,billing,INFO,x,node-3\n"
    )
    r = client.post("/api/v1/ingest/csv", content=csv_text, headers={**ingest_auth, "Content-Type": "text/csv"})
    assert r.status_code == 201, r.text
    assert (r.json()["accepted"], r.json()["rejected"]) == (2, 1)
    assert r.json()["errors"][0]["field"] == "ts"
    first = client.get("/api/v1/events", params={"service": "billing", "level": "error"}).json()["items"][0]
    assert first["host"] == "node-1" and first["ts"] == "2026-12-18T10:00:00.000Z"

    files = {"file": ("logs.csv", "message,level\nhello from upload,warning\n", "text/csv")}
    r = client.post("/api/v1/ingest/csv?service=uploader", files=files, headers=auth)
    assert r.status_code == 201 and r.json()["accepted"] == 1
    r = client.post("/api/v1/ingest/csv", files={"other": ("x.csv", "a\n1\n")}, headers=auth)
    assert r.status_code == 422


def test_ingest_limits(client, auth, settings):
    settings.max_upload_bytes = 100
    r = client.post("/api/v1/ingest/json", content="[" + ",".join(['{"a":1}'] * 30) + "]", headers={**auth, "Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["error"]["code"] == "payload_too_large"
    settings.max_upload_bytes = 10_000
    settings.max_file_records = 2
    r = client.post("/api/v1/ingest/json", json=[{"service": "s", "message": "m"}] * 3, headers=auth)
    assert r.status_code == 413


def test_strict_event_endpoint_redacts_and_keeps_extras(client, auth):
    r = client.post(
        "/api/v1/events",
        json={"service": "auth", "message": "token=abc123 for x@y.com", "level": "warn", "region": "eu", "host": "h1"},
        headers=auth,
    )
    assert r.status_code == 201
    ev = client.get(f"/api/v1/events/{r.json()['ids'][0]}").json()
    assert ev["message"] == "token=<REDACTED:secret> for <REDACTED:email>"
    assert ev["attributes"]["region"] == "eu" and ev["host"] == "h1" and ev["level"] == "warning"
    assert client.get("/api/v1/events/999999").status_code == 404


def test_pattern_first_seen_uses_event_time(container, db):
    from datetime import timedelta

    from app.ingestion.normalizer import CanonicalEvent
    from app.models import LogPattern

    now = datetime(2026, 12, 18, 12, 0)
    old = CanonicalEvent(ts=now - timedelta(hours=5), service="s", level="error", message="disk 1 failed")
    future = CanonicalEvent(ts=now + timedelta(hours=1), service="s", level="error", message="fan 2 failed")
    container.ingestion.store_canonical(db, [old, future], now=now)
    later = CanonicalEvent(ts=now - timedelta(hours=1), service="s", level="error", message="disk 3 failed")
    older = CanonicalEvent(ts=now - timedelta(hours=9), service="s", level="error", message="disk 4 failed")
    container.ingestion.store_canonical(db, [later, older], now=now)
    rows = {p.template: p for p in db.query(LogPattern)}
    disk, fan = rows["disk <NUM> failed"], rows["fan <NUM> failed"]
    assert disk.first_seen == now - timedelta(hours=9) and disk.last_seen == now - timedelta(hours=1)  # backfill moves first_seen earlier
    assert disk.total_count == 3 and fan.first_seen == now  # future timestamps are capped at receive time


def test_pattern_mute(client, auth):
    client.post("/api/v1/events", json={"service": "a", "message": "noisy 1"}, headers=auth)
    pid = client.get("/api/v1/patterns").json()[0]["id"]
    r = client.patch(f"/api/v1/patterns/{pid}", json={"state": "muted"}, headers=auth)
    assert r.status_code == 200 and r.json()["state"] == "muted"
    assert client.get("/api/v1/patterns", params={"state": "muted"}).json()[0]["id"] == pid
