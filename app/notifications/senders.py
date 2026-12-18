"""Delivery channels.

* ``webhook``   real HTTP POST (httpx) with optional HMAC-SHA256 signature
* ``simulated`` no network: the alert is recorded in ``webhook_deliveries`` like a fake Slack,
                with configurable failure injection to exercise retries
* ``log``       structured log line only
"""

import hashlib
import hmac
import json
import random
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx
from sqlalchemy.orm import Session

from app import __version__
from app.config import Settings
from app.core.logging import get_logger
from app.models import NotificationChannel, WebhookDelivery

log = get_logger("sentinelwatch.notify")
SIGNATURE_HEADER = "X-SentinelWatch-Signature"


@dataclass
class DeliveryResult:
    ok: bool
    status_code: Optional[int] = None
    error: Optional[str] = None
    latency_ms: float = 0.0


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, header: Optional[str]) -> bool:
    return bool(header) and hmac.compare_digest(sign(secret, body), header)


def encode(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")


class WebhookSender:
    def __init__(self, settings: Settings, transport: Optional[httpx.BaseTransport] = None) -> None:
        self.settings = settings
        self.transport = transport

    def send(self, db: Session, channel: NotificationChannel, payload: Dict[str, Any], event: str) -> DeliveryResult:
        body = encode(payload)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"SentinelWatch/{__version__}",
            "X-SentinelWatch-Event": event,
            "X-SentinelWatch-Delivery": uuid.uuid4().hex,
        }
        if self.settings.webhook_secret:
            headers[SIGNATURE_HEADER] = sign(self.settings.webhook_secret, body)
        started = time.perf_counter()
        try:
            with httpx.Client(timeout=self.settings.webhook_timeout_s, transport=self.transport) as client:
                response = client.post(channel.target, content=body, headers=headers)
        except httpx.HTTPError as exc:
            return DeliveryResult(False, None, f"{type(exc).__name__}: {exc}"[:500], (time.perf_counter() - started) * 1000)
        latency = (time.perf_counter() - started) * 1000
        if 200 <= response.status_code < 300:
            return DeliveryResult(True, response.status_code, None, latency)
        return DeliveryResult(False, response.status_code, f"HTTP {response.status_code}: {response.text[:200]}", latency)


class SimulatedSender:
    def __init__(self, settings: Settings, rng: Optional[random.Random] = None) -> None:
        self.settings = settings
        self.rng = rng or random.Random()

    def send(self, db: Session, channel: NotificationChannel, payload: Dict[str, Any], event: str) -> DeliveryResult:
        rate = float((channel.config or {}).get("failure_rate", self.settings.simulated_failure_rate))
        failed = self.rng.random() < rate
        status = 503 if failed else 200
        db.add(
            WebhookDelivery(
                channel=channel.name,
                transport="simulated",
                status_code=status,
                signature_valid=None,
                payload=payload,
                headers={"X-SentinelWatch-Event": event},
            )
        )
        latency = round(self.rng.uniform(5, 60), 1)
        if failed:
            return DeliveryResult(False, status, "simulated failure (HTTP 503)", latency)
        return DeliveryResult(True, status, None, latency)


class LogSender:
    def send(self, db: Session, channel: NotificationChannel, payload: Dict[str, Any], event: str) -> DeliveryResult:
        log.warning("alert", extra={"channel": channel.name, "event": event, "alert": payload.get("sentinelwatch")})
        return DeliveryResult(True, None, None, 0.0)
