"""Service catalog: metadata, health and dependencies."""

from typing import List

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.catalog import service as catalog
from app.contracts.telemetry import DependenciesIn, DependenciesOut, ServiceHealthOut, ServiceOut, ServicePatch
from app.core.timeutil import utcnow
from app.contracts.detection import DiagnosisOut, FindingOut
from app.deps import get_container, get_db, require_admin, require_read
from app.models import Service

router = APIRouter(prefix="/api/v1/services", tags=["services"], dependencies=[Depends(require_read)])


@router.get("", response_model=List[ServiceOut], summary="Service catalog (auto-registered on ingest)")
def list_services(db: Session = Depends(get_db)) -> List[Service]:
    return list(db.scalars(select(Service).order_by(Service.name)))


@router.get("/{name}", response_model=ServiceHealthOut, summary="Service detail with health status")
def service_health(name: str, db: Session = Depends(get_db)) -> ServiceHealthOut:
    catalog.get_service(db, name)
    info = catalog.compute_health(db, utcnow())[name]
    deps = catalog.get_dependencies(db, name)
    return ServiceHealthOut(
        service=ServiceOut.model_validate(info["service"]),
        status=info["status"],
        reasons=info["reasons"],
        open_incidents=info["open_incidents"],
        events_15m=info["events_15m"],
        error_rate_15m=info["error_rate_15m"],
        monitors=info["monitors"],
        depends_on=deps.depends_on,
        dependents=deps.dependents,
    )


@router.patch("/{name}", response_model=ServiceOut, dependencies=[Depends(require_admin)], summary="Update metadata")
def patch_service(name: str, patch: ServicePatch, db: Session = Depends(get_db)) -> Service:
    return catalog.patch_service(db, name, patch)


@router.get("/{name}/dependencies", response_model=DependenciesOut, summary="Direct dependencies and dependents")
def get_dependencies(name: str, db: Session = Depends(get_db)) -> DependenciesOut:
    return catalog.get_dependencies(db, name)


@router.put(
    "/{name}/dependencies",
    response_model=DependenciesOut,
    dependencies=[Depends(require_admin)],
    summary="Replace the services this one depends on (drives topology-aware correlation)",
)
def put_dependencies(name: str, body: DependenciesIn, db: Session = Depends(get_db)) -> DependenciesOut:
    return catalog.set_dependencies(db, name, body.depends_on)


@router.get(
    "/{name}/diagnosis",
    response_model=DiagnosisOut,
    summary="Explain why this service is (or is not) anomalous right now: dry run of every detector plus baselines",
)
async def diagnosis(name: str, db: Session = Depends(get_db), container=Depends(get_container)) -> DiagnosisOut:
    await run_in_threadpool(catalog.get_service, db, name)
    result = await run_in_threadpool(container.detection.diagnose, db, name, utcnow())
    result["findings"] = [
        FindingOut(
            category=f.category, anomaly_score=f.anomaly_score, severity=f.severity, reason=f.reason, evidence=f.evidence,
            remediation=f.remediation, detector=f.detector, signal=f.signal, title=f.title, value=f.value,
            expected=f.expected, score=f.score, details=f.details,
        )
        for f in result["findings"]
    ]
    return DiagnosisOut(**result)
