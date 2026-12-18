"""Write side of telemetry: strict typed endpoints plus lenient JSON/NDJSON/CSV ingestion."""

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.config import Settings
from app.contracts.common import SERVICE_PATTERN
from app.contracts.telemetry import EventBatchIn, EventIn, IngestAck, IngestReport, MetricBatchIn, MetricIn
from app.core.exceptions import PayloadTooLargeError, ValidationFailedError
from app.deps import get_container, get_db, get_settings, require_ingest
from app.ingestion.parsers import decode_text, parse_csv_text, parse_json_body

router = APIRouter(prefix="/api/v1", tags=["ingest"], dependencies=[Depends(require_ingest)])

_RAW_BODY_DOC = {
    "requestBody": {
        "required": True,
        "content": {
            "application/json": {"schema": {"type": "array", "items": {"type": "object"}}},
            "application/x-ndjson": {"schema": {"type": "string"}},
        },
    }
}
_CSV_BODY_DOC = {
    "requestBody": {
        "required": True,
        "content": {
            "text/csv": {"schema": {"type": "string"}},
            "multipart/form-data": {
                "schema": {"type": "object", "properties": {"file": {"type": "string", "format": "binary"}}}
            },
        },
    }
}


def _check_batch(size: int, settings: Settings) -> None:
    if size > settings.max_batch_size:
        raise PayloadTooLargeError(f"Batch of {size} exceeds SW_MAX_BATCH_SIZE={settings.max_batch_size}.")


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise PayloadTooLargeError(f"Payload exceeds SW_MAX_UPLOAD_BYTES={limit}.")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise PayloadTooLargeError(f"Payload exceeds SW_MAX_UPLOAD_BYTES={limit}.")
        chunks.append(chunk)
    return b"".join(chunks)


def _finish(report: IngestReport) -> IngestReport:
    if report.accepted == 0 and report.rejected > 0:
        raise ValidationFailedError("No records were accepted.", details=report.model_dump())
    return report


@router.post("/events", response_model=IngestAck, status_code=status.HTTP_201_CREATED, summary="Ingest one event")
def ingest_event(payload: EventIn, db: Session = Depends(get_db), container=Depends(get_container)) -> IngestAck:
    ids = container.ingestion.store_typed_events(db, [payload])
    return IngestAck(accepted=len(ids), ids=ids)


@router.post("/events/batch", response_model=IngestAck, status_code=status.HTTP_201_CREATED, summary="Ingest events in bulk")
def ingest_events_batch(
    payload: EventBatchIn,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    container=Depends(get_container),
) -> IngestAck:
    _check_batch(len(payload.events), settings)
    ids = container.ingestion.store_typed_events(db, payload.events)
    return IngestAck(accepted=len(ids), ids=ids)


@router.post("/metrics", response_model=IngestAck, status_code=status.HTTP_201_CREATED, summary="Ingest one metric")
def ingest_metric(payload: MetricIn, db: Session = Depends(get_db), container=Depends(get_container)) -> IngestAck:
    ids = container.ingestion.store_metrics(db, [payload])
    return IngestAck(accepted=len(ids), ids=ids)


@router.post("/metrics/batch", response_model=IngestAck, status_code=status.HTTP_201_CREATED, summary="Ingest metrics in bulk")
def ingest_metrics_batch(
    payload: MetricBatchIn,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    container=Depends(get_container),
) -> IngestAck:
    _check_batch(len(payload.metrics), settings)
    ids = container.ingestion.store_metrics(db, payload.metrics)
    return IngestAck(accepted=len(ids), ids=ids)


@router.post(
    "/ingest/json",
    response_model=IngestReport,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest heterogeneous JSON / NDJSON logs (normalised, partial accept)",
    openapi_extra=_RAW_BODY_DOC,
)
async def ingest_json(
    request: Request,
    service: Optional[str] = Query(None, pattern=SERVICE_PATTERN, description="Default service for records without one"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    container=Depends(get_container),
) -> IngestReport:
    body = await _read_limited(request, settings.max_upload_bytes)
    content_type = request.headers.get("content-type", "")
    ndjson = any(t in content_type for t in ("ndjson", "jsonl", "json-seq"))
    records = parse_json_body(body, ndjson=ndjson)
    if len(records) > settings.max_file_records:
        raise PayloadTooLargeError(f"{len(records)} records exceed SW_MAX_FILE_RECORDS={settings.max_file_records}.")
    fmt = "ndjson" if ndjson else "json"
    report = await run_in_threadpool(container.ingestion.ingest_records, db, records, fmt=fmt, default_service=service)
    return _finish(report)


@router.post(
    "/ingest/csv",
    response_model=IngestReport,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest logs from CSV (raw text/csv body or multipart 'file' upload)",
    openapi_extra=_CSV_BODY_DOC,
)
async def ingest_csv(
    request: Request,
    service: Optional[str] = Query(None, pattern=SERVICE_PATTERN, description="Default service for rows without one"),
    delimiter: Optional[str] = Query(None, min_length=1, max_length=1, description="Auto-detected if omitted"),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    container=Depends(get_container),
) -> IngestReport:
    content_type = request.headers.get("content-type", "")
    if content_type.startswith("multipart/form-data"):
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > settings.max_upload_bytes + 64 * 1024:  # refuse before spooling it
            raise PayloadTooLargeError(f"Payload exceeds SW_MAX_UPLOAD_BYTES={settings.max_upload_bytes}.")
        form = await request.form(max_files=1, max_fields=10)
        try:
            upload = form.get("file")
            if upload is None or not hasattr(upload, "read"):
                raise ValidationFailedError("multipart upload needs a 'file' field")
            body = await upload.read(settings.max_upload_bytes + 1)
            if len(body) > settings.max_upload_bytes:
                raise PayloadTooLargeError(f"Payload exceeds SW_MAX_UPLOAD_BYTES={settings.max_upload_bytes}.")
        finally:
            await form.close()  # release the spooled temp files now, not at garbage collection
    else:
        body = await _read_limited(request, settings.max_upload_bytes)
    records = parse_csv_text(decode_text(body), delimiter)
    if len(records) > settings.max_file_records:
        raise PayloadTooLargeError(f"{len(records)} rows exceed SW_MAX_FILE_RECORDS={settings.max_file_records}.")
    report = await run_in_threadpool(container.ingestion.ingest_records, db, records, fmt="csv", default_service=service)
    return _finish(report)
