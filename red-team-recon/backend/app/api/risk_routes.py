"""Phase 5 Risk Policy Configuration & Non-Mutating What-If Simulation routes."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.intelligence.risk_engine import BASE_WEIGHTS, CRITICALITY_SCORES, run_what_if_simulation
from app.models.db_models import Assessment, RiskPolicy
from app.services.audit_service import record_audit
from app.services.query_service import envelope, get_snapshot_risks

risk_router = APIRouter(prefix="/api/v1")


class RiskWeightsInput(BaseModel):
    severity: float = Field(ge=0.0, le=1.0)
    businessCriticality: float = Field(ge=0.0, le=1.0)
    observedExposure: float = Field(ge=0.0, le=1.0)
    threatContext: float = Field(ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _check_sum(self):
        total = self.severity + self.businessCriticality + self.observedExposure + self.threatContext
        if abs(total - 1.0) > 0.01:
            raise ValueError(f"Risk factor weights must sum to 1.0 (got {total:.4f})")
        return self


class UpdateRiskPolicyInput(BaseModel):
    policyVersion: str = Field(default="rtr.risk.v3.0", pattern=r"^rtr\.risk\.v(2\.0|3\.0)$")
    weights: RiskWeightsInput
    riskAppetiteThreshold: int = Field(default=70, ge=10, le=100)
    updatedBy: str = Field(default="M. Vance (Platform Admin)", min_length=2, max_length=120)


class WhatIfSimulationInput(BaseModel):
    assessmentId: str = "ASM-INTERNAL-BASELINE"
    snapshotId: str = "current"
    weights: RiskWeightsInput | None = None
    criticalityOverride: str | None = None
    riskAppetite: int = Field(default=70, ge=10, le=100)
    assumePatchedFindingIds: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_criticality(self):
        if self.criticalityOverride is not None and self.criticalityOverride not in CRITICALITY_SCORES:
            raise ValueError(
                f"Unrecognized criticalityOverride '{self.criticalityOverride}'. Must be one of {list(CRITICALITY_SCORES.keys())}."
            )
        return self


def _serialize_risk_policy(rp: RiskPolicy) -> dict:
    return {
        "id": rp.id,
        "assessmentId": rp.assessment_id,
        "policyVersion": rp.policy_version,
        "weights": rp.weights_json,
        "riskAppetiteThreshold": rp.risk_appetite_threshold,
        "updatedBy": rp.updated_by,
        "updatedAt": rp.updated_at.isoformat() if rp.updated_at else None,
    }


@risk_router.get("/risk-policies")
def list_risk_policies(
    assessmentId: str = Query(default=""),
    db: Session = Depends(get_db),
):
    q = db.query(RiskPolicy)
    if assessmentId:
        q = q.filter(RiskPolicy.assessment_id == assessmentId)
    rows = q.order_by(RiskPolicy.id.asc()).all()
    if not rows and assessmentId:
        return envelope(
            [
                {
                    "id": "RP-VIRTUAL-DEFAULT",
                    "assessmentId": assessmentId,
                    "policyVersion": "rtr.risk.v2.0",
                    "weights": BASE_WEIGHTS,
                    "riskAppetiteThreshold": 70,
                    "updatedBy": "System Default",
                    "updatedAt": None,
                }
            ],
            is_synthetic=False,
        )
    return envelope([_serialize_risk_policy(r) for r in rows], is_synthetic=False)


@risk_router.put("/risk-policies/{assessment_id}")
def upsert_risk_policy(
    assessment_id: str,
    payload: UpdateRiskPolicyInput,
    db: Session = Depends(get_db),
):
    asm = db.get(Assessment, assessment_id)
    if asm is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    rp = db.query(RiskPolicy).filter(RiskPolicy.assessment_id == assessment_id).first()
    if rp is None:
        rp = RiskPolicy(
            id=f"RP-{assessment_id[:16]}",
            assessment_id=assessment_id,
            policy_version=payload.policyVersion,
            weights_json=payload.weights.model_dump(),
            risk_appetite_threshold=payload.riskAppetiteThreshold,
            updated_by=payload.updatedBy,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(rp)
    else:
        rp.policy_version = payload.policyVersion
        rp.weights_json = payload.weights.model_dump()
        rp.risk_appetite_threshold = payload.riskAppetiteThreshold
        rp.updated_by = payload.updatedBy
        rp.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(rp)
    record_audit(
        db,
        event_type="RISK_POLICY_UPDATED",
        actor=payload.updatedBy,
        assessment_id=assessment_id,
        result="SUCCESS",
        details=f"Updated risk policy for {assessment_id} to {rp.policy_version} (appetite={rp.risk_appetite_threshold})",
    )
    return envelope(_serialize_risk_policy(rp), is_synthetic=False)


@risk_router.post("/risks/what-if")
def simulate_risk_what_if(
    payload: WhatIfSimulationInput,
    db: Session = Depends(get_db),
):
    """Pure non-mutating what-if simulation endpoint. Never modifies persisted findings or risk scores."""
    risks = get_snapshot_risks(db, payload.assessmentId, payload.snapshotId)
    sim = run_what_if_simulation(
        risks,
        weights=payload.weights.model_dump() if payload.weights else None,
        criticality_override=payload.criticalityOverride,
        risk_appetite=payload.riskAppetite,
        assume_patched_finding_ids=set(payload.assumePatchedFindingIds),
    )
    return envelope(
        sim,
        snapshot_id=payload.snapshotId,
        assessment_id=payload.assessmentId,
        is_synthetic=False,
    )
