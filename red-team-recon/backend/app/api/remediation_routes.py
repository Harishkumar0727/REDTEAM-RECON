"""Phase 8 Remediation Queue, SLA, Outbox & Fresh-Telemetry Verification routes."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import RemediationOutbox, RemediationTask
from app.services.query_service import envelope
from app.services.remediation_ops_service import (
    create_remediation_task,
    serialize_remediation_task,
    transition_remediation_task,
    verify_remediation_with_fresh_telemetry,
)

remediation_router = APIRouter(prefix="/api/v1")


class CreateRemediationTaskInput(BaseModel):
    assessmentId: str = "ASM-INTERNAL-BASELINE"
    assetId: str
    findingId: str
    findingType: str = Field(pattern=r"^(Vulnerability|Configuration)$")
    referenceOrRuleId: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=3, max_length=240)
    severity: str = Field(default="HIGH", pattern=r"^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    owner: str = Field(default="IT Operations", min_length=2, max_length=120)
    team: str = Field(default="IT Infrastructure", min_length=2, max_length=120)
    recommendedAction: str = Field(default="", max_length=2000)
    actor: str = Field(default="R. Chen (Lead Security Analyst)", min_length=2, max_length=120)


class TransitionTaskInput(BaseModel):
    toStatus: str
    actor: str = Field(default="R. Chen (Lead Security Analyst)", min_length=2, max_length=120)
    reason: str = Field(default="", max_length=500)
    owner: str | None = Field(default=None, max_length=120)


class VerifyTaskInput(BaseModel):
    actor: str = Field(default="R. Chen (Lead Security Analyst)", min_length=2, max_length=120)
    notes: str = Field(default="", max_length=500)


@remediation_router.get("/remediation-tasks")
def list_remediation_tasks(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    status: str | None = Query(default=None),
    owner: str | None = Query(default=None),
    overdueOnly: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    q = db.query(RemediationTask).filter(RemediationTask.assessment_id == assessmentId)
    if status:
        q = q.filter(RemediationTask.status == status)
    if owner:
        q = q.filter(RemediationTask.owner.ilike(f"%{owner}%"))
    rows = q.order_by(RemediationTask.sla_due_at.asc(), RemediationTask.created_at.desc()).all()
    items = [serialize_remediation_task(db, r, now) for r in rows]
    if overdueOnly:
        items = [i for i in items if i["isOverdue"]]
    return envelope(items, assessment_id=assessmentId, is_synthetic=False)


@remediation_router.post("/remediation-tasks", status_code=201)
def create_task(payload: CreateRemediationTaskInput, db: Session = Depends(get_db)):
    task = create_remediation_task(
        db,
        assessment_id=payload.assessmentId,
        asset_id=payload.assetId,
        finding_id=payload.findingId,
        finding_type=payload.findingType,
        reference_or_rule_id=payload.referenceOrRuleId,
        title=payload.title,
        severity=payload.severity,
        owner=payload.owner,
        team=payload.team,
        recommended_action=payload.recommendedAction,
        actor=payload.actor,
    )
    return envelope(serialize_remediation_task(db, task), assessment_id=payload.assessmentId, is_synthetic=False)


@remediation_router.post("/remediation-tasks/{task_id}/transition")
def transition_task(task_id: str, payload: TransitionTaskInput, db: Session = Depends(get_db)):
    task = transition_remediation_task(
        db,
        task_id=task_id,
        to_status=payload.toStatus,
        actor=payload.actor,
        reason=payload.reason,
        owner=payload.owner,
    )
    return envelope(serialize_remediation_task(db, task), assessment_id=task.assessment_id, is_synthetic=False)


@remediation_router.post("/remediation-tasks/{task_id}/verify")
def verify_task(task_id: str, payload: VerifyTaskInput | None = None, db: Session = Depends(get_db)):
    task = verify_remediation_with_fresh_telemetry(
        db,
        task_id=task_id,
        actor=payload.actor if payload else "R. Chen (Lead Security Analyst)",
        notes=payload.notes if payload else "",
    )
    return envelope(serialize_remediation_task(db, task), assessment_id=task.assessment_id, is_synthetic=False)


@remediation_router.get("/remediation-tasks/sla-summary")
def get_sla_summary(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    rows = db.query(RemediationTask).filter(RemediationTask.assessment_id == assessmentId).all()
    ser = [serialize_remediation_task(db, r, now) for r in rows]
    outbox_pending = (
        db.query(RemediationOutbox)
        .filter(RemediationOutbox.status == "Pending")
        .count()
    )
    return envelope(
        {
            "totalTasks": len(ser),
            "openTasks": sum(1 for t in ser if t["status"] not in ("Verified Resolved", "Rejected")),
            "overdueTasks": sum(1 for t in ser if t["isOverdue"]),
            "verifiedResolvedTasks": sum(1 for t in ser if t["status"] == "Verified Resolved"),
            "outboxPendingEvents": outbox_pending,
        },
        assessment_id=assessmentId,
        is_synthetic=False,
    )
