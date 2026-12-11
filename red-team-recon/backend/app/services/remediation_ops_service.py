"""Phase 8 Remediation Operations state machine, SLA tracking, outbox, and fresh-telemetry verification."""

from datetime import datetime, timedelta, timezone
import uuid
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.db_models import (
    Asset,
    AssetObservation,
    ConfigurationFinding,
    EvidenceRecord,
    RemediationOutbox,
    RemediationTask,
    RemediationTransitionLog,
    VulnerabilityFinding,
)
from app.services.audit_service import record_audit

VALID_STATUSES = {
    "Proposed",
    "Assigned",
    "In Progress",
    "Awaiting Verification",
    "Verified Resolved",
    "Rejected",
    "Blocked",
    "Risk Accepted",
}

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "Proposed": {"Assigned", "Rejected", "Risk Accepted"},
    "Assigned": {"In Progress", "Blocked", "Rejected", "Risk Accepted"},
    "In Progress": {"Awaiting Verification", "Blocked", "Risk Accepted"},
    "Awaiting Verification": {"Verified Resolved", "In Progress", "Blocked", "Risk Accepted"},
    "Blocked": {"In Progress", "Assigned", "Rejected", "Risk Accepted"},
    "Verified Resolved": set(),
    "Rejected": {"Proposed"},
    "Risk Accepted": {"In Progress"},
}

SLA_DAYS_BY_SEVERITY = {
    "CRITICAL": 3,
    "HIGH": 7,
    "MEDIUM": 30,
    "LOW": 90,
    "INFO": 180,
}


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _enqueue_outbox(db: Session, task: RemediationTask, event_type: str, details: dict) -> None:
    idem_key = f"{task.id}:{event_type}:{task.status}:{task.updated_at.strftime('%Y%m%d%H%M%S')}"
    if db.query(RemediationOutbox).filter(RemediationOutbox.idempotency_key == idem_key).first():
        return
    db.add(
        RemediationOutbox(
            id=f"ROBX-{uuid.uuid4().hex[:12].upper()}",
            task_id=task.id,
            idempotency_key=idem_key,
            event_type=event_type,
            payload_json={"taskId": task.id, "assetId": task.asset_id, "status": task.status, **details},
            status="Pending",
        )
    )


def create_remediation_task(
    db: Session,
    *,
    assessment_id: str,
    asset_id: str,
    finding_id: str,
    finding_type: str,
    reference_or_rule_id: str,
    title: str,
    severity: str,
    owner: str,
    team: str,
    recommended_action: str,
    actor: str,
) -> RemediationTask:
    asset = db.get(Asset, asset_id)
    if asset is None or asset.assessment_id != assessment_id:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found in assessment '{assessment_id}'.")

    now = datetime.now(timezone.utc)
    sev_upper = severity.strip().upper()
    sla_days = SLA_DAYS_BY_SEVERITY.get(sev_upper, 30)
    task = RemediationTask(
        id=f"REM-{uuid.uuid4().hex[:10].upper()}",
        assessment_id=assessment_id,
        asset_id=asset_id,
        finding_id=finding_id,
        finding_type=finding_type,
        reference_or_rule_id=reference_or_rule_id,
        title=title,
        severity=sev_upper,
        status="Proposed",
        owner=owner,
        team=team,
        recommended_action=recommended_action,
        approval_required=True,
        sla_due_at=now + timedelta(days=sla_days),
        created_at=now,
        updated_at=now,
    )
    db.add(task)
    db.flush()
    db.add(
        RemediationTransitionLog(
            id=f"RTRN-{uuid.uuid4().hex[:12].upper()}",
            task_id=task.id,
            from_status=None,
            to_status="Proposed",
            actor=actor,
            reason="Remediation task proposed for human approval (zero autonomous execution).",
        )
    )
    _enqueue_outbox(db, task, "TASK_PROPOSED", {"referenceOrRuleId": reference_or_rule_id})
    db.commit()
    db.refresh(task)
    record_audit(
        db,
        event_type="REMEDIATION_TASK_CREATED",
        actor=actor,
        assessment_id=assessment_id,
        result="SUCCESS",
        details=f"Proposed remediation task {task.id} for {reference_or_rule_id} on {asset.hostname}",
    )
    return task


def transition_remediation_task(
    db: Session,
    *,
    task_id: str,
    to_status: str,
    actor: str,
    reason: str = "",
    owner: str | None = None,
) -> RemediationTask:
    task = db.get(RemediationTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Remediation task '{task_id}' not found.")
    if to_status not in VALID_STATUSES:
        raise HTTPException(status_code=422, detail=f"Invalid remediation status '{to_status}'.")
    if to_status == "Verified Resolved":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Direct transition to 'Verified Resolved' is forbidden; call /verify with post-change Complete telemetry.",
        )

    allowed = ALLOWED_TRANSITIONS.get(task.status, set())
    if to_status not in allowed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid transition '{task.status}' -> '{to_status}'. Allowed: {sorted(allowed)}",
        )

    now = datetime.now(timezone.utc)
    prev = task.status
    task.status = to_status
    task.updated_at = now
    if owner:
        task.owner = owner
    if prev == "Proposed" and to_status == "Assigned":
        task.approved_by = actor

    db.add(
        RemediationTransitionLog(
            id=f"RTRN-{uuid.uuid4().hex[:12].upper()}",
            task_id=task.id,
            from_status=prev,
            to_status=to_status,
            actor=actor,
            reason=reason or f"Transitioned {prev} -> {to_status}",
        )
    )
    _enqueue_outbox(db, task, f"TASK_{to_status.upper().replace(' ', '_')}", {"from": prev, "to": to_status})
    db.commit()
    db.refresh(task)
    record_audit(
        db,
        event_type="REMEDIATION_TASK_TRANSITION",
        actor=actor,
        assessment_id=task.assessment_id,
        result="SUCCESS",
        details=f"Task {task.id}: {prev} -> {to_status} ({reason})",
    )
    return task


def verify_remediation_with_fresh_telemetry(
    db: Session,
    *,
    task_id: str,
    actor: str,
    notes: str = "",
) -> RemediationTask:
    """Verify remediation ONLY against a fresh Complete post-change observation confirming resolution.
    Blocks closure if latest telemetry is Partial/Stale/Unavailable, pre-dates task progression,
    or if the underlying configuration/vulnerability finding still fails.
    """
    task = db.get(RemediationTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Remediation task '{task_id}' not found.")
    if task.status != "Awaiting Verification":
        raise HTTPException(
            status_code=422,
            detail=f"Task '{task.id}' must be in 'Awaiting Verification' state before telemetry verification (current: {task.status}).",
        )

    latest_obs = (
        db.query(AssetObservation)
        .filter(
            AssetObservation.asset_id == task.asset_id,
            AssetObservation.is_superseded.is_(False),
        )
        .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
        .first()
    )
    if latest_obs is None:
        raise HTTPException(status_code=422, detail="No telemetry observation exists to verify remediation.")

    if latest_obs.collection_status != "Complete":
        raise HTTPException(
            status_code=422,
            detail=f"Cannot close task '{task.id}' as Verified Resolved: latest collection_status is '{latest_obs.collection_status}' (Complete required).",
        )

    if _as_utc(latest_obs.observed_at) <= _as_utc(task.created_at):
        raise HTTPException(
            status_code=422,
            detail="Cannot verify remediation with stale pre-task telemetry; submit a fresh Complete observation first.",
        )

    ev_id: str | None = None
    if task.finding_type == "Configuration":
        latest_cfg = (
            db.query(ConfigurationFinding)
            .filter(
                ConfigurationFinding.asset_id == task.asset_id,
                ConfigurationFinding.rule_id == task.reference_or_rule_id,
                ConfigurationFinding.is_current.is_(True),
            )
            .first()
        )
        if latest_cfg is None or latest_cfg.result != "PASS":
            state_desc = latest_cfg.result if latest_cfg else "Missing"
            raise HTTPException(
                status_code=422,
                detail=f"Verification failed: configuration rule '{task.reference_or_rule_id}' still evaluates to '{state_desc}' (PASS required).",
            )
        ev_id = latest_cfg.evidence_id
    else:
        still_vuln = (
            db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.asset_id == task.asset_id,
                VulnerabilityFinding.reference_id == task.reference_or_rule_id,
                VulnerabilityFinding.is_current.is_(True),
            )
            .first()
        )
        if still_vuln is not None and still_vuln.applicability_status != "NOT_APPLICABLE":
            raise HTTPException(
                status_code=422,
                detail=f"Verification failed: vulnerability '{task.reference_or_rule_id}' is still present ({still_vuln.applicability_status}).",
            )
        ev = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.asset_id == task.asset_id,
                EvidenceRecord.observation_id == latest_obs.id,
            )
            .first()
        )
        ev_id = ev.id if ev else latest_obs.id

    now = datetime.now(timezone.utc)
    task.status = "Verified Resolved"
    task.verification_evidence_id = ev_id
    task.verification_notes = notes or f"Verified against fresh Complete observation {latest_obs.id}."
    task.verified_at = now
    task.updated_at = now
    db.add(
        RemediationTransitionLog(
            id=f"RTRN-{uuid.uuid4().hex[:12].upper()}",
            task_id=task.id,
            from_status="Awaiting Verification",
            to_status="Verified Resolved",
            actor=actor,
            reason=task.verification_notes,
            verification_evidence_id=ev_id,
        )
    )
    _enqueue_outbox(db, task, "TASK_VERIFIED_RESOLVED", {"verificationEvidenceId": ev_id})
    db.commit()
    db.refresh(task)
    record_audit(
        db,
        event_type="REMEDIATION_VERIFIED_RESOLVED",
        actor=actor,
        assessment_id=task.assessment_id,
        result="SUCCESS",
        details=f"Verified remediation task {task.id} via observation {latest_obs.id} (evidence={ev_id})",
    )
    return task


def serialize_remediation_task(db: Session, task: RemediationTask, now: datetime | None = None) -> dict:
    current = now or datetime.now(timezone.utc)
    asset = db.get(Asset, task.asset_id)
    due = _as_utc(task.sla_due_at)
    is_closed = task.status in ("Verified Resolved", "Rejected")
    is_overdue = (not is_closed) and (current > due)
    logs = (
        db.query(RemediationTransitionLog)
        .filter(RemediationTransitionLog.task_id == task.id)
        .order_by(RemediationTransitionLog.created_at.asc())
        .all()
    )
    return {
        "id": task.id,
        "assessmentId": task.assessment_id,
        "assetId": task.asset_id,
        "assetHostname": asset.hostname if asset else task.asset_id,
        "department": asset.department if asset else "Unknown",
        "findingId": task.finding_id,
        "findingType": task.finding_type,
        "referenceOrRuleId": task.reference_or_rule_id,
        "title": task.title,
        "severity": task.severity,
        "status": task.status,
        "owner": task.owner,
        "team": task.team,
        "recommendedAction": task.recommended_action,
        "approvedBy": task.approved_by,
        "verificationEvidenceId": task.verification_evidence_id,
        "verificationNotes": task.verification_notes,
        "slaDueAt": due.isoformat(),
        "isOverdue": is_overdue,
        "createdAt": _as_utc(task.created_at).isoformat(),
        "verifiedAt": _as_utc(task.verified_at).isoformat() if task.verified_at else None,
        "transitions": [
            {
                "id": lg.id,
                "fromStatus": lg.from_status,
                "toStatus": lg.to_status,
                "actor": lg.actor,
                "reason": lg.reason,
                "verificationEvidenceId": lg.verification_evidence_id,
                "createdAt": _as_utc(lg.created_at).isoformat(),
            }
            for lg in logs
        ],
    }
