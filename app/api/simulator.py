"""Simulated webhook alert service: a built-in "fake Slack" receiver.

Point a `webhook` channel at  http://<host>/api/v1/simulator/webhook  to exercise the real HTTP
delivery path (signatures, retries) without any external service. `simulated` channels write here
directly without the network. `fail_rate` injects HTTP 503s so you can watch retries and backoff.
"""

import json
import random
from typing import List, Optional

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.contracts.notifications import DeliveryOut
from app.core.exceptions import PayloadTooLargeError, ValidationFailedError
from app.deps import get_db, get_settings, require_admin, require_read
from app.models import WebhookDelivery
from app.notifications.senders import SIGNATURE_HEADER, verify_signature

router = APIRouter(prefix="/api/v1/simulator/webhook", tags=["simulator"])
MAX_BODY = 1024 * 1024
_rng = random.Random()


@router.post("", summary="Receive a webhook (no API key: real receivers verify the HMAC signature instead)")
async def receive(
    request: Request,
    channel: str = Query("http", max_length=128),
    fail_rate: float = Query(0.0, ge=0.0, le=1.0, description="Probability of answering HTTP 503"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    body = await request.body()
    if len(body) > MAX_BODY:
        raise PayloadTooLargeError("Webhook body exceeds 1 MiB.")
    try:
        payload = json.loads(body or b"{}")
    except json.JSONDecodeError:
        raise ValidationFailedError("Webhook body must be JSON.")
    signature_valid: Optional[bool] = None
    if settings.webhook_secret:
        signature_valid = verify_signature(settings.webhook_secret, body, request.headers.get(SIGNATURE_HEADER))
    code = 503 if _rng.random() < fail_rate else (401 if signature_valid is False else 200)
    headers = {k: v for k, v in request.headers.items() if k.lower().startswith("x-sentinelwatch")}

    def save() -> int:
        row = WebhookDelivery(
            channel=channel,
            transport="http",
            status_code=code,
            signature_valid=signature_valid,
            payload=payload if isinstance(payload, dict) else {"body": payload},
            headers=headers,
        )
        db.add(row)
        db.commit()
        return row.id

    delivery_id = await run_in_threadpool(save)
    return JSONResponse(status_code=code, content={"received": code == 200, "delivery_id": delivery_id})


@router.get("/deliveries", response_model=List[DeliveryOut], dependencies=[Depends(require_read)], summary="What was received")
def list_deliveries(
    channel: Optional[str] = None, limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)
) -> List[WebhookDelivery]:
    stmt = select(WebhookDelivery).order_by(WebhookDelivery.id.desc()).limit(limit)
    if channel:
        stmt = stmt.where(WebhookDelivery.channel == channel)
    return list(db.scalars(stmt))


@router.delete("/deliveries", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def clear_deliveries(db: Session = Depends(get_db)) -> Response:
    db.execute(delete(WebhookDelivery))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
