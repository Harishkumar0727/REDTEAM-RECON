"""Phase 4 Configuration Policy Pack & Rule Exception API routes."""

from datetime import datetime, timedelta, timezone
import uuid
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.intelligence.policy_schema import PolicyPackSchema
from app.models.db_models import Assessment, ConfigurationRule, PolicyPack, RuleException
from app.services.audit_service import record_audit
from app.services.query_service import envelope, serialize_assessment

policy_router = APIRouter(prefix="/api/v1")


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _serialize_policy_pack(pack: PolicyPack) -> dict:
    return {
        "id": pack.id,
        "name": pack.name,
        "profile": pack.profile,
        "version": pack.version,
        "description": pack.description,
        "ruleCount": len(pack.rules_json or []),
        "rules": pack.rules_json or [],
        "isActive": pack.is_active,
        "createdAt": _as_utc(pack.created_at).isoformat() if pack.created_at else None,
    }


def _serialize_exception(exc: RuleException, now: datetime | None = None) -> dict:
    current = now or datetime.now(timezone.utc)
    exp = _as_utc(exc.expires_at)
    days_remaining = int((exp - current).total_seconds() // 86400)
    expiring_soon = exc.status == "Approved" and 0 <= days_remaining <= 14
    return {
        "id": exc.id,
        "assessmentId": exc.assessment_id,
        "assetId": exc.asset_id,
        "ruleId": exc.rule_id,
        "owner": exc.owner,
        "reason": exc.reason,
        "status": exc.status,
        "approvedBy": exc.approved_by,
        "approvedAt": _as_utc(exc.approved_at).isoformat() if exc.approved_at else None,
        "expiresAt": exp.isoformat(),
        "expiringSoon": expiring_soon,
        "daysRemaining": days_remaining,
        "createdAt": _as_utc(exc.created_at).isoformat() if exc.created_at else None,
    }


class UpdateAssessmentProfileInput(BaseModel):
    policyProfile: str = Field(pattern=r"^(baseline|hardened|server|workstation|custom)$")
    policyVersion: str | None = Field(default=None, max_length=32)


class CreateRuleExceptionInput(BaseModel):
    assessmentId: str
    assetId: str | None = None
    ruleId: str = Field(min_length=3, max_length=64)
    owner: str = Field(min_length=2, max_length=120)
    reason: str = Field(min_length=5, max_length=1000)
    expiresDays: int = Field(default=30, ge=1, le=365)


class ExceptionDecisionInput(BaseModel):
    actor: str = Field(default="R. Chen (Lead Security Analyst)", min_length=2, max_length=120)


@policy_router.get("/policies")
def list_policy_packs(db: Session = Depends(get_db)):
    packs = db.query(PolicyPack).order_by(PolicyPack.id.asc()).all()
    return envelope([_serialize_policy_pack(p) for p in packs], is_synthetic=False)


@policy_router.post("/policies")
def upsert_policy_pack(pack: PolicyPackSchema, db: Session = Depends(get_db)):
    existing = db.get(PolicyPack, pack.pack_id)
    if existing is None:
        existing = PolicyPack(
            id=pack.pack_id,
            name=pack.name,
            profile=pack.profile,
            version=pack.version,
            description=pack.description,
            rules_json=[r.model_dump(mode="json") for r in pack.rules],
            is_active=True,
        )
        db.add(existing)
    else:
        existing.name = pack.name
        existing.profile = pack.profile
        existing.version = pack.version
        existing.description = pack.description
        existing.rules_json = [r.model_dump(mode="json") for r in pack.rules]
        existing.is_active = True

    for rule in pack.rules:
        if db.get(ConfigurationRule, rule.id) is None:
            ref_str = (
                f"{rule.references[0].framework} {rule.references[0].control} (Advisory Only)"
                if rule.references
                else "Project Security Baseline"
            )
            db.add(
                ConfigurationRule(
                    rule_id=rule.id,
                    rule_title=rule.title,
                    rule_description=rule.expected_evidence,
                    category=rule.family,
                    applicable_systems=", ".join(rule.applicability.os_families),
                    setting_key=rule.check_logic.setting_key,
                    expected_value=rule.check_logic.expected_value,
                    severity=rule.severity,
                    rationale=rule.rationale,
                    recommendation=rule.remediation,
                    reference_doc=ref_str,
                    rule_version=rule.version,
                )
            )
    db.commit()
    db.refresh(existing)
    record_audit(
        db,
        event_type="POLICY_PACK_UPSERTED",
        actor="Security Architect",
        assessment_id=None,
        result="SUCCESS",
        details=f"Registered policy pack {pack.pack_id} v{pack.version} ({len(pack.rules)} rules)",
    )
    return envelope(_serialize_policy_pack(existing), is_synthetic=False)


@policy_router.put("/assessments/{assessment_id}/policy-profile")
def set_assessment_policy_profile(
    assessment_id: str,
    payload: UpdateAssessmentProfileInput,
    db: Session = Depends(get_db),
):
    asm = db.get(Assessment, assessment_id)
    if asm is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    pack = db.query(PolicyPack).filter(PolicyPack.profile == payload.policyProfile).first()
    asm.policy_profile = payload.policyProfile
    asm.policy_version = payload.policyVersion or (pack.version if pack else "2.1.0")
    db.commit()
    db.refresh(asm)
    record_audit(
        db,
        event_type="POLICY_PROFILE_UPDATED",
        actor="Security Analyst",
        assessment_id=asm.id,
        result="SUCCESS",
        details=f"Assessment {asm.id} switched to policy profile '{asm.policy_profile}' v{asm.policy_version}",
    )
    return envelope(serialize_assessment(db, asm), is_synthetic=asm.is_synthetic)


@policy_router.get("/rule-exceptions")
def list_rule_exceptions(
    assessmentId: str = Query(default=""),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    q = db.query(RuleException)
    if assessmentId:
        q = q.filter(RuleException.assessment_id == assessmentId)
    rows = q.order_by(RuleException.created_at.desc()).all()
    changed = False
    for r in rows:
        if r.status == "Approved" and _as_utc(r.expires_at) <= now:
            r.status = "Expired"
            changed = True
    if changed:
        db.commit()
    return envelope([_serialize_exception(r, now) for r in rows], is_synthetic=False)


@policy_router.post("/rule-exceptions")
def create_rule_exception(
    payload: CreateRuleExceptionInput,
    db: Session = Depends(get_db),
):
    asm = db.get(Assessment, payload.assessmentId)
    if asm is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{payload.assessmentId}' not found.")
    now = datetime.now(timezone.utc)
    exc = RuleException(
        id=f"EXC-{uuid.uuid4().hex[:10].upper()}",
        assessment_id=payload.assessmentId,
        asset_id=payload.assetId,
        rule_id=payload.ruleId,
        owner=payload.owner,
        reason=payload.reason,
        status="Pending",
        expires_at=now + timedelta(days=payload.expiresDays),
    )
    db.add(exc)
    db.commit()
    db.refresh(exc)
    record_audit(
        db,
        event_type="RULE_EXCEPTION_REQUESTED",
        actor=payload.owner,
        assessment_id=payload.assessmentId,
        result="SUCCESS",
        details=f"Requested rule exception {exc.id} for rule {exc.rule_id} (expires in {payload.expiresDays}d)",
    )
    return envelope(_serialize_exception(exc, now), is_synthetic=False)


@policy_router.post("/rule-exceptions/{exception_id}/approve")
def approve_rule_exception(
    exception_id: str,
    payload: ExceptionDecisionInput | None = None,
    db: Session = Depends(get_db),
):
    exc = db.get(RuleException, exception_id)
    if exc is None:
        raise HTTPException(status_code=404, detail=f"Rule exception '{exception_id}' not found.")
    now = datetime.now(timezone.utc)
    if _as_utc(exc.expires_at) <= now:
        exc.status = "Expired"
        db.commit()
        raise HTTPException(status_code=422, detail=f"Rule exception '{exception_id}' is already expired.")
    exc.status = "Approved"
    exc.approved_by = payload.actor if payload else "R. Chen (Lead Security Analyst)"
    exc.approved_at = now
    db.commit()
    db.refresh(exc)
    record_audit(
        db,
        event_type="RULE_EXCEPTION_APPROVED",
        actor=exc.approved_by,
        assessment_id=exc.assessment_id,
        result="SUCCESS",
        details=f"Approved exception {exc.id} for {exc.rule_id} until {exc.expires_at.isoformat()}",
    )
    return envelope(_serialize_exception(exc, now), is_synthetic=False)


@policy_router.post("/rule-exceptions/{exception_id}/revoke")
def revoke_rule_exception(
    exception_id: str,
    payload: ExceptionDecisionInput | None = None,
    db: Session = Depends(get_db),
):
    exc = db.get(RuleException, exception_id)
    if exc is None:
        raise HTTPException(status_code=404, detail=f"Rule exception '{exception_id}' not found.")
    exc.status = "Revoked"
    actor = payload.actor if payload else "Security Analyst"
    db.commit()
    db.refresh(exc)
    record_audit(
        db,
        event_type="RULE_EXCEPTION_REVOKED",
        actor=actor,
        assessment_id=exc.assessment_id,
        result="SUCCESS",
        details=f"Revoked exception {exc.id} for {exc.rule_id}",
    )
    return envelope(_serialize_exception(exc), is_synthetic=False)


@policy_router.post("/rule-exceptions/expire-check")
def expire_rule_exceptions(db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    rows = db.query(RuleException).filter(RuleException.status == "Approved").all()
    expired_ids: list[str] = []
    expiring_soon_ids: list[str] = []
    for exc in rows:
        exp = _as_utc(exc.expires_at)
        if exp <= now:
            exc.status = "Expired"
            expired_ids.append(exc.id)
        elif (exp - now).total_seconds() <= 14 * 86400:
            expiring_soon_ids.append(exc.id)
    db.commit()
    return envelope(
        {
            "expiredCount": len(expired_ids),
            "expiredIds": expired_ids,
            "expiringSoonIds": expiring_soon_ids,
        },
        is_synthetic=False,
    )
