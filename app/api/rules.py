"""User-defined alert rules."""

from typing import List

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.contracts.detection import RuleIn, RuleOut, RulePatch, rule_problem
from app.core.exceptions import ValidationFailedError
from app.core.sql import apply_patch, commit_or_conflict, get_or_404
from app.deps import get_db, require_admin, require_read
from app.models import AlertRule

router = APIRouter(prefix="/api/v1/rules", tags=["rules"], dependencies=[Depends(require_read)])


@router.get("", response_model=List[RuleOut], summary="List rules")
def list_rules(db: Session = Depends(get_db)) -> List[AlertRule]:
    return list(db.scalars(select(AlertRule).order_by(AlertRule.id)))


@router.post("", response_model=RuleOut, status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
def create_rule(body: RuleIn, db: Session = Depends(get_db)) -> AlertRule:
    data = body.model_dump()
    if data["kind"] == "event_rate" and not data.get("min_level"):
        data["min_level"] = "error"
    rule = AlertRule(**data)
    db.add(rule)
    commit_or_conflict(db, f"Rule '{body.name}' already exists.")
    return rule


@router.get("/{rule_id}", response_model=RuleOut)
def get_rule(rule_id: int, db: Session = Depends(get_db)) -> AlertRule:
    return get_or_404(db, AlertRule, rule_id, "Rule")


@router.patch("/{rule_id}", response_model=RuleOut, dependencies=[Depends(require_admin)])
def patch_rule(rule_id: int, patch: RulePatch, db: Session = Depends(get_db)) -> AlertRule:
    rule = get_or_404(db, AlertRule, rule_id, "Rule")
    changes = patch.model_dump(exclude_unset=True)
    merged = {c.name: getattr(rule, c.name) for c in AlertRule.__table__.columns} | changes
    problem = rule_problem(merged)
    if problem:
        raise ValidationFailedError(problem)
    apply_patch(rule, changes)
    commit_or_conflict(db, f"Rule '{changes.get('name')}' already exists.")
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_admin)])
def delete_rule(rule_id: int, db: Session = Depends(get_db)) -> Response:
    db.delete(get_or_404(db, AlertRule, rule_id, "Rule"))
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
