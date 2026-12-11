"""Phase 9 Integrity Verification, Signing Key Rotation, Checkpoints, Report Manifests & Legal Hold routes."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import IntegritySigningKey, RetentionPolicy
from app.services.auth_service import Principal, enforce_tenant_assessment_scope, get_current_principal
from app.services.integrity_service import (
    build_signed_report_manifest,
    create_audit_checkpoint,
    rotate_integrity_signing_key,
    upsert_retention_policy,
    verify_audit_chain,
)
from app.services.query_service import envelope

integrity_router = APIRouter(prefix="/api/v1")


class ActorInput(BaseModel):
    actor: str = Field(default="M. Vance (Platform Admin)", min_length=2, max_length=120)


class RetentionPolicyInput(BaseModel):
    retentionDays: int = Field(default=365, ge=30, le=3650)
    legalHold: bool = False
    holdReason: str = Field(default="", max_length=500)
    actor: str = Field(default="M. Vance (Compliance Officer)", min_length=2, max_length=120)


@integrity_router.get("/integrity/audit-verify")
def verify_audit_log_chain(db: Session = Depends(get_db)):
    return envelope(verify_audit_chain(db), is_synthetic=False)


@integrity_router.post("/integrity/checkpoints")
def trigger_audit_checkpoint(payload: ActorInput | None = None, db: Session = Depends(get_db)):
    cp = create_audit_checkpoint(db, actor=payload.actor if payload else "Admin")
    return envelope(
        {
            "id": cp.id,
            "tipEventId": cp.tip_event_id,
            "tipEventHash": cp.tip_event_hash,
            "eventCount": cp.event_count,
            "keyId": cp.key_id,
            "signatureB64": cp.signature_b64,
            "createdAt": cp.created_at.isoformat(),
        },
        is_synthetic=False,
    )


@integrity_router.get("/integrity/keys")
def list_signing_keys(db: Session = Depends(get_db)):
    keys = db.query(IntegritySigningKey).order_by(IntegritySigningKey.created_at.desc()).all()
    return envelope(
        [
            {
                "id": k.id,
                "algorithm": k.algorithm,
                "publicKeyPem": k.public_key_pem,
                "status": k.status,
                "createdAt": k.created_at.isoformat() if k.created_at else None,
                "retiredAt": k.retired_at.isoformat() if k.retired_at else None,
            }
            for k in keys
        ],
        is_synthetic=False,
    )


@integrity_router.post("/integrity/keys/rotate")
def rotate_signing_key_endpoint(
    payload: ActorInput | None = None,
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="*")
    k = rotate_integrity_signing_key(db, actor=payload.actor if payload else principal.display_name)
    return envelope(
        {
            "id": k.id,
            "algorithm": k.algorithm,
            "publicKeyPem": k.public_key_pem,
            "status": k.status,
        },
        is_synthetic=False,
    )


@integrity_router.get("/reports/{report_id}/manifest")
def get_report_manifest(report_id: str, db: Session = Depends(get_db)):
    return envelope(build_signed_report_manifest(db, report_id=report_id), is_synthetic=False)


@integrity_router.get("/retention-policies")
def get_retention_policy(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    db: Session = Depends(get_db),
):
    row = db.query(RetentionPolicy).filter(RetentionPolicy.assessment_id == assessmentId).first()
    if row is None:
        return envelope(
            {
                "assessmentId": assessmentId,
                "retentionDays": 365,
                "legalHold": False,
                "holdReason": "",
                "updatedBy": "System Default",
            },
            assessment_id=assessmentId,
            is_synthetic=False,
        )
    return envelope(
        {
            "id": row.id,
            "assessmentId": row.assessment_id,
            "retentionDays": row.retention_days,
            "legalHold": row.legal_hold,
            "holdReason": row.hold_reason,
            "updatedBy": row.updated_by,
        },
        assessment_id=assessmentId,
        is_synthetic=False,
    )


@integrity_router.put("/retention-policies/{assessment_id}")
def update_retention_policy_endpoint(
    assessment_id: str,
    payload: RetentionPolicyInput,
    db: Session = Depends(get_db),
):
    row = upsert_retention_policy(
        db,
        assessment_id=assessment_id,
        retention_days=payload.retentionDays,
        legal_hold=payload.legalHold,
        hold_reason=payload.holdReason,
        actor=payload.actor,
    )
    return envelope(
        {
            "id": row.id,
            "assessmentId": row.assessment_id,
            "retentionDays": row.retention_days,
            "legalHold": row.legal_hold,
            "holdReason": row.hold_reason,
            "updatedBy": row.updated_by,
        },
        assessment_id=assessment_id,
        is_synthetic=False,
    )
