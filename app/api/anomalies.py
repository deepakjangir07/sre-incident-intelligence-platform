"""Detection output (signals) and ML model registry."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.query import TIME_HELP, time_param
from app.contracts.common import SERVICE_PATTERN
from app.contracts.detection import AnomalyOut, MLModelOut, TrainResultOut
from app.core.exceptions import DependencyUnavailableError
from app.core.sql import get_or_404
from app.core.timeutil import utcnow
from app.deps import get_container, get_db, require_admin, require_read
from app.detection.signals import SIGNAL_RANK
from app.models import Anomaly, MLModel

router = APIRouter(prefix="/api/v1", tags=["detection"], dependencies=[Depends(require_read)])


@router.get(
    "/anomalies",
    response_model=List[AnomalyOut],
    summary="Detected anomalies with score, severity, reason, evidence and remediation",
)
def list_anomalies(
    service: Optional[str] = None,
    detector: Optional[str] = None,
    category: Optional[str] = Query(None, max_length=32),
    min_severity: Optional[str] = Query(None, pattern="^(info|warning|critical)$"),
    min_score: Optional[float] = Query(None, ge=0, le=100),
    incident_id: Optional[int] = None,
    order: str = Query("time", pattern="^(time|score)$"),
    since: str = Query("24h", description=TIME_HELP),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
) -> List[Anomaly]:
    stmt = select(Anomaly).where(Anomaly.ts >= time_param(since, "since"))
    if category:
        stmt = stmt.where(Anomaly.category == category)
    if min_score is not None:
        stmt = stmt.where(Anomaly.anomaly_score >= min_score)
    if service:
        stmt = stmt.where(Anomaly.service == service)
    if detector:
        stmt = stmt.where(Anomaly.detector == detector)
    if min_severity:
        allowed = [s for s, rank in SIGNAL_RANK.items() if rank >= SIGNAL_RANK[min_severity]]
        stmt = stmt.where(Anomaly.severity.in_(allowed))
    if incident_id is not None:
        stmt = stmt.where(Anomaly.incident_id == incident_id)
    ordering = (Anomaly.anomaly_score.desc(), Anomaly.id.desc()) if order == "score" else (Anomaly.ts.desc(), Anomaly.id.desc())
    return list(db.scalars(stmt.order_by(*ordering).limit(limit).offset(offset)))


@router.get("/anomalies/{anomaly_id}", response_model=AnomalyOut, summary="One anomaly with its full explanation")
def get_anomaly(anomaly_id: int, db: Session = Depends(get_db)) -> Anomaly:
    return get_or_404(db, Anomaly, anomaly_id, "Anomaly")


@router.get("/ml/models", response_model=List[MLModelOut], summary="IsolationForest model registry")
def list_models(service: Optional[str] = None, active_only: bool = True, db: Session = Depends(get_db)) -> List[MLModel]:
    stmt = select(MLModel).order_by(MLModel.service, MLModel.version.desc())
    if service:
        stmt = stmt.where(MLModel.service == service)
    if active_only:
        stmt = stmt.where(MLModel.active.is_(True))
    return list(db.scalars(stmt))


@router.post(
    "/ml/train",
    response_model=TrainResultOut,
    dependencies=[Depends(require_admin)],
    summary="Train (or retrain) the IsolationForest model for one service now",
)
async def train_model(
    service: str = Query(..., pattern=SERVICE_PATTERN), db: Session = Depends(get_db), container=Depends(get_container)
) -> TrainResultOut:
    if not container.detection.ml_available:
        from app.detection.ml import FIX_HINT

        raise DependencyUnavailableError(f"ML layer {container.detection.ml_state}", details={"fix": FIX_HINT})

    def train():
        outcome = container.detection.iforest.train(db, service, utcnow())
        db.commit()
        return outcome

    outcome = await run_in_threadpool(train)
    return TrainResultOut(
        service=service,
        status=outcome.status,
        reason=outcome.reason,
        model=MLModelOut.model_validate(outcome.model) if outcome.model else None,
    )
