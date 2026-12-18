import json
from datetime import timedelta

from sqlalchemy import select

from app.detection.signals import Signal, emit_signals
from app.models import IncidentTimeline, Notification, NotificationChannel, Silence, WebhookDelivery
from app.notifications.payloads import build_payload
from app.notifications.senders import sign, verify_signature
from tests.helpers import T0


def _open_incident(db, container, service="api", severity="critical", now=T0):
    anomalies = emit_signals(db, [Signal(service, "monitor", "monitor:1", f"Monitor down on {service}", severity)], now, 0)
    [inc] = container.correlator.process(db, anomalies, now)
    db.commit()
    return inc


def _channel(db, **kw):
    values = {"name": "sim", "kind": "simulated", "min_severity": "sev4", "enabled": True, "config": {}}
    values.update(kw)
    channel = NotificationChannel(**values)
    db.add(channel)
    db.commit()
    return channel


def test_outbox_respects_min_severity(db, container):
    _channel(db, name="all", min_severity="sev4")
    _channel(db, name="pager", min_severity="sev1")
    _channel(db, name="off", enabled=False)
    _open_incident(db, container, severity="critical")  # -> sev2
    names = [n.channel.name for n in db.scalars(select(Notification))]
    assert names == ["all"]


def test_dispatch_simulated_delivery(db, container):
    _channel(db)
    inc = _open_incident(db, container)
    stats = container.dispatcher.dispatch_due(db, T0)
    assert stats == {"sent": 1, "retrying": 0, "failed": 0, "suppressed": 0}
    delivery = db.scalar(select(WebhookDelivery))
    assert delivery.transport == "simulated" and delivery.status_code == 200
    assert delivery.payload["sentinelwatch"]["incident_id"] == inc.id
    assert delivery.payload["text"].startswith("[SEV2] OPENED: Monitor down on api")
    assert delivery.payload["blocks"][0]["type"] == "header"
    note = db.scalar(select(IncidentTimeline).where(IncidentTimeline.kind == "notified"))
    assert note.message == "sim: opened delivered"
    assert container.dispatcher.dispatch_due(db, T0)["sent"] == 0  # nothing left


def test_dispatch_retries_with_backoff_then_fails(db, container, settings):
    _channel(db, config={"failure_rate": 1.0})
    _open_incident(db, container)
    d = container.dispatcher
    assert d.dispatch_due(db, T0)["retrying"] == 1
    n = db.scalar(select(Notification))
    assert n.attempts == 1 and n.next_attempt_at == T0 + timedelta(seconds=30)
    assert d.dispatch_due(db, T0 + timedelta(seconds=10))["retrying"] == 0  # not due yet
    now = T0
    for _ in range(settings.notify_max_attempts - 1):
        now = db.scalar(select(Notification)).next_attempt_at
        d.dispatch_due(db, now)
    n = db.scalar(select(Notification))
    db.refresh(n)
    assert n.status == "failed" and n.attempts == settings.notify_max_attempts
    assert "simulated failure" in n.last_error
    assert db.query(WebhookDelivery).count() == settings.notify_max_attempts  # every attempt recorded


def test_silence_suppresses_notifications(db, container):
    _channel(db)
    db.add(Silence(service="api", starts_at=T0 - timedelta(minutes=1), ends_at=T0 + timedelta(hours=1), reason="maintenance"))
    db.commit()
    _open_incident(db, container)
    assert container.dispatcher.dispatch_due(db, T0)["suppressed"] == 1
    n = db.scalar(select(Notification))
    assert n.status == "suppressed" and "maintenance" in n.last_error
    assert db.query(WebhookDelivery).count() == 0


def test_webhook_sender_signs_payload(db, container, settings, webhook_log, webhook_status):
    settings.webhook_secret = "s3cret"
    _channel(db, name="hook", kind="webhook", target="https://hooks.example.com/alert")
    _open_incident(db, container)
    assert container.dispatcher.dispatch_due(db, T0)["sent"] == 1
    request = webhook_log[0]
    assert request.url == "https://hooks.example.com/alert"
    assert request.headers["X-SentinelWatch-Event"] == "opened"
    assert verify_signature("s3cret", request.content, request.headers["X-SentinelWatch-Signature"])
    assert json.loads(request.content)["sentinelwatch"]["severity"] == "sev2"
    # receiver errors are retried
    webhook_status["code"] = 500
    _open_incident(db, container, service="other")
    assert container.dispatcher.dispatch_due(db, T0)["retrying"] == 1


def test_signature_helpers():
    sig = sign("k", b"body")
    assert sig.startswith("sha256=") and verify_signature("k", b"body", sig)
    assert not verify_signature("k", b"tampered", sig) and not verify_signature("k", b"body", None)


def test_payload_for_resolved(db, container):
    inc = _open_incident(db, container)
    container.incidents.resolve(db, inc.id, "alice", now=T0 + timedelta(minutes=3))
    payload = build_payload(inc, "resolved")
    assert payload["text"].startswith("[SEV2] RESOLVED") and payload["sentinelwatch"]["resolved_at"].endswith("Z")


def test_channels_and_silences_api(client, auth):
    r = client.post("/api/v1/channels", json={"name": "slack", "kind": "webhook", "target": "ftp://nope"}, headers=auth)
    assert r.status_code == 422
    r = client.post("/api/v1/channels", json={"name": "sim", "kind": "simulated", "min_severity": "sev2"}, headers=auth)
    assert r.status_code == 201
    cid = r.json()["id"]
    assert client.post("/api/v1/channels", json={"name": "sim", "kind": "log"}, headers=auth).status_code == 409
    assert client.get("/api/v1/channels").status_code == 401  # channel targets are admin-only
    test = client.post(f"/api/v1/channels/{cid}/test", headers=auth).json()
    assert test["ok"] is True and test["status_code"] == 200
    deliveries = client.get("/api/v1/simulator/webhook/deliveries").json()
    assert deliveries[0]["payload"]["sentinelwatch"]["trigger"] == "test"
    assert client.patch(f"/api/v1/channels/{cid}", json={"enabled": False}, headers=auth).json()["enabled"] is False

    r = client.post("/api/v1/silences", json={"service": "api", "duration_s": 3600, "reason": "deploy"}, headers=auth)
    assert r.status_code == 201
    assert len(client.get("/api/v1/silences", params={"active_only": True}).json()) == 1
    assert client.post("/api/v1/silences", json={"reason": "no window"}, headers=auth).status_code == 422
    assert client.delete(f"/api/v1/silences/{r.json()['id']}", headers=auth).status_code == 204
    assert client.delete(f"/api/v1/channels/{cid}", headers=auth).status_code == 204


def test_simulated_receiver_endpoint(client, auth, settings):
    payload = {"text": "hello"}
    r = client.post("/api/v1/simulator/webhook?channel=manual", json=payload)
    assert r.status_code == 200 and r.json()["received"] is True
    r = client.post("/api/v1/simulator/webhook?fail_rate=1", json=payload)
    assert r.status_code == 503
    settings.webhook_secret = "k"
    body = json.dumps(payload).encode()
    good = client.post("/api/v1/simulator/webhook", content=body, headers={"X-SentinelWatch-Signature": sign("k", body)})
    bad = client.post("/api/v1/simulator/webhook", content=body, headers={"X-SentinelWatch-Signature": "sha256=forged"})
    assert good.status_code == 200 and bad.status_code == 401
    rows = client.get("/api/v1/simulator/webhook/deliveries").json()
    assert [r["signature_valid"] for r in rows[:2]] == [False, True]
    assert client.post("/api/v1/simulator/webhook", content=b"not json").status_code == 422
    assert client.delete("/api/v1/simulator/webhook/deliveries", headers=auth).status_code == 204
    assert client.get("/api/v1/simulator/webhook/deliveries").json() == []
