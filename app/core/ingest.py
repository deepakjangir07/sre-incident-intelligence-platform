"""Deprecated location (v0.1). Ingestion now lives in ``app.ingestion``; kept so old imports keep working."""

from typing import List, Sequence

from sqlalchemy.orm import Session

from app.config import Settings
from app.contracts.telemetry import EventIn, MetricIn
from app.ingestion.service import IngestionService


def store_events(db: Session, items: Sequence[EventIn]) -> List[int]:
    return IngestionService(Settings(_env_file=None)).store_typed_events(db, items)


def store_metrics(db: Session, items: Sequence[MetricIn]) -> List[int]:
    return IngestionService(Settings(_env_file=None)).store_metrics(db, items)
