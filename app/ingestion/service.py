"""Ingestion use cases: parse -> normalise -> validate -> redact -> enrich -> write."""

from datetime import datetime
from typing import Iterable, List, Optional, Sequence

from sqlalchemy.orm import Session

from app.config import Settings
from app.contracts.telemetry import EventIn, IngestReport, MetricIn, RecordError
from app.core.logging import get_logger
from app.core.telemetry import counters
from app.core.timeutil import to_utc_naive, utcnow
from app.ingestion.normalizer import CanonicalEvent, NormalizationError, Normalizer
from app.ingestion.parsers import ParsedRecord
from app.ingestion.redactor import Redactor
from app.ingestion.writer import write_events, write_metric_points
from app.models import MetricPoint

log = get_logger("sentinelwatch.ingestion")
MAX_REPORTED_ERRORS = 100
WRITE_CHUNK = 1000


class IngestionService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.redactor: Optional[Redactor] = Redactor() if settings.redaction_enabled else None

    # ---- events -------------------------------------------------------------------------------

    def store_canonical(self, db: Session, events: Sequence[CanonicalEvent], now: Optional[datetime] = None) -> List[int]:
        now = now or utcnow()
        ids: List[int] = []
        for start in range(0, len(events), WRITE_CHUNK):
            chunk = list(events[start : start + WRITE_CHUNK])
            if self.redactor is not None:
                chunk = [self.redactor.redact(ev) for ev in chunk]
            rows = write_events(db, chunk, now)
            db.commit()
            ids.extend(r.id for r in rows)
        counters.incr("ingest.events_accepted", len(ids))
        return ids

    def store_typed_events(self, db: Session, items: Sequence[EventIn], now: Optional[datetime] = None) -> List[int]:
        now = now or utcnow()
        events = [
            CanonicalEvent(
                ts=to_utc_naive(item.ts) if item.ts else now,
                service=item.service,
                level=item.level,
                message=item.message,
                source=item.source,
                host=item.host,
                trace_id=item.trace_id,
                span_id=item.span_id,
                attributes=dict(item.attributes),
            )
            for item in items
        ]
        return self.store_canonical(db, events, now)

    def ingest_records(
        self,
        db: Session,
        records: Iterable[ParsedRecord],
        *,
        fmt: str,
        default_service: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> IngestReport:
        now = now or utcnow()
        normalizer = Normalizer(default_service=default_service, now=now)
        accepted: List[CanonicalEvent] = []
        errors: List[RecordError] = []
        rejected = 0
        for record in records:
            if record.error is not None:
                rejected += 1
                if len(errors) < MAX_REPORTED_ERRORS:
                    errors.append(RecordError(index=record.index, error=record.error))
                continue
            try:
                accepted.append(normalizer.normalize(record.data))
            except NormalizationError as exc:
                rejected += 1
                if len(errors) < MAX_REPORTED_ERRORS:
                    errors.append(RecordError(index=record.index, field=exc.field, error=str(exc)))
        ids = self.store_canonical(db, accepted, now) if accepted else []
        counters.incr("ingest.events_rejected", rejected)
        log.info(
            "ingest.batch",
            extra={"format": fmt, "accepted": len(ids), "rejected": rejected, "default_service": default_service},
        )
        return IngestReport(format=fmt, accepted=len(ids), rejected=rejected, ids=ids, errors=errors)

    # ---- metrics -------------------------------------------------------------------------------

    def store_metrics(self, db: Session, items: Sequence[MetricIn], now: Optional[datetime] = None) -> List[int]:
        now = now or utcnow()
        points = [
            MetricPoint(
                ts=to_utc_naive(m.ts) if m.ts else now,
                service=m.service,
                name=m.name,
                value=float(m.value),
                tags=dict(m.tags),
            )
            for m in items
        ]
        write_metric_points(db, points, now)
        db.commit()
        counters.incr("ingest.metrics_accepted", len(points))
        return [p.id for p in points]
