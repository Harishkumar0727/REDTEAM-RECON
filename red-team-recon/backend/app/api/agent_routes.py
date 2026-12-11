"""Phase 2 Agent Fleet, Enrollment, Signed Ingestion (v3), Heartbeat, Policy & Revocation routes."""

from datetime import datetime, timezone
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.db_models import AgentEnrollment, AgentPolicy, EndpointAgent
from app.services.agent_fleet_service import (
    MAX_V3_PAYLOAD_BYTES,
    _ensure_default_policy,
    _iso,
    complete_enrollment,
    create_enrollment_token,
    process_signed_v3_ingestion,
    record_agent_heartbeat,
    revoke_agent,
    rotate_agent_key,
    serialize_endpoint_agent,
    serialize_policy,
)
from app.services.audit_service import record_audit
from app.services.query_service import envelope

agent_router = APIRouter(prefix="/api/v1")


class CreateEnrollmentTokenInput(BaseModel):
    assessmentId: str
    ttlMinutes: int = Field(default=30, ge=1, le=1440)
    allowedSegmentId: str | None = None
    allowedDepartment: str | None = None
    issuedBy: str = "M. Vance (Platform Admin)"


class CompleteEnrollmentInput(BaseModel):
    enrollmentToken: str = Field(min_length=12, max_length=256)
    assetUid: str = Field(min_length=8, max_length=64)
    hostname: str = Field(min_length=2, max_length=120)
    osFamily: str = Field(min_length=2, max_length=32)
    osName: str = Field(min_length=2, max_length=160)
    agentVersion: str = Field(default="0.2.0", min_length=1, max_length=32)
    publicKeyPem: str = Field(min_length=32, max_length=2048)


class RotateAgentKeyInput(BaseModel):
    newPublicKeyPem: str = Field(min_length=32, max_length=2048)
    actor: str = "M. Vance (Platform Admin)"


class RevokeAgentInput(BaseModel):
    actor: str = "M. Vance (Platform Admin)"
    reason: str = Field(default="Administrative revocation", min_length=3, max_length=300)


class UpdateAgentPolicyInput(BaseModel):
    name: str | None = None
    collectionIntervalSeconds: int = Field(default=300, ge=30, le=86400)
    categoryAllowlist: list[str] | None = None
    heartbeatOnlineSeconds: int = Field(default=300, ge=30, le=3600)
    heartbeatStaleSeconds: int = Field(default=900, ge=60, le=7200)
    heartbeatOfflineSeconds: int = Field(default=3600, ge=120, le=86400)
    updatedBy: str = "M. Vance (Platform Admin)"


@agent_router.post("/agents/enrollment-tokens", status_code=status.HTTP_201_CREATED)
def issue_enrollment_token(payload: CreateEnrollmentTokenInput, db: Session = Depends(get_db)):
    data = create_enrollment_token(
        db,
        assessment_id=payload.assessmentId,
        issued_by=payload.issuedBy,
        ttl_minutes=payload.ttlMinutes,
        allowed_segment_id=payload.allowedSegmentId,
        allowed_department=payload.allowedDepartment,
    )
    return envelope(data, assessment_id=payload.assessmentId, is_synthetic=False)


@agent_router.get("/agents/enrollment-tokens")
def list_enrollment_tokens(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(AgentEnrollment)
    if assessmentId:
        q = q.filter(AgentEnrollment.assessment_id == assessmentId)
    rows = q.order_by(AgentEnrollment.issued_at.desc()).limit(50).all()
    return envelope(
        [
            {
                "id": r.id,
                "assessmentId": r.assessment_id,
                "allowedSegmentId": r.allowed_segment_id,
                "allowedDepartment": r.allowed_department,
                "issuedBy": r.issued_by,
                "issuedAt": _iso(r.issued_at),
                "expiresAt": _iso(r.expires_at),
                "usedAt": _iso(r.used_at),
                "status": r.status,
                "enrolledAgentId": r.enrolled_agent_id,
            }
            for r in rows
        ],
        assessment_id=assessmentId,
        is_synthetic=False,
    )


@agent_router.post("/agents/enroll", status_code=status.HTTP_201_CREATED)
def enroll_endpoint_agent(payload: CompleteEnrollmentInput, db: Session = Depends(get_db)):
    data = complete_enrollment(
        db,
        enrollment_token=payload.enrollmentToken,
        asset_uid=payload.assetUid,
        hostname=payload.hostname,
        os_family=payload.osFamily,
        os_name=payload.osName,
        agent_version=payload.agentVersion,
        public_key_pem=payload.publicKeyPem,
    )
    return envelope(data, assessment_id=data["assessmentId"], is_synthetic=False)


@agent_router.post("/agents/ingest", status_code=status.HTTP_201_CREATED)
@agent_router.post("/ingest/v3", status_code=status.HTTP_201_CREATED)
async def ingest_signed_v3_observation(request: Request, db: Session = Depends(get_db)):
    content_len = request.headers.get("content-length")
    if content_len and content_len.isdigit() and int(content_len) > MAX_V3_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Payload exceeds maximum allowed size of {MAX_V3_PAYLOAD_BYTES} bytes.",
        )
    raw_bytes = await request.body()
    result = process_signed_v3_ingestion(db, raw_bytes)
    return envelope(
        result,
        assessment_id=result["assessment_id"],
        revision=result["revision"],
        is_synthetic=False,
    )


@agent_router.get("/fleet/agents")
def list_enrolled_fleet_agents(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(EndpointAgent)
    if assessmentId:
        q = q.filter(EndpointAgent.assessment_id == assessmentId)
    rows = q.order_by(EndpointAgent.enrolled_at.desc()).all()
    return envelope(
        [serialize_endpoint_agent(db, r) for r in rows],
        assessment_id=assessmentId,
        is_synthetic=False,
    )


@agent_router.get("/agents/{agent_id}")
def get_enrolled_agent_detail(agent_id: str, db: Session = Depends(get_db)):
    ag = db.get(EndpointAgent, agent_id)
    if ag is None:
        raise HTTPException(status_code=404, detail=f"Enrolled agent '{agent_id}' not found.")
    return envelope(
        serialize_endpoint_agent(db, ag, include_details=True),
        assessment_id=ag.assessment_id,
        is_synthetic=False,
    )


@agent_router.post("/agents/{agent_id}/heartbeat")
async def post_agent_heartbeat(agent_id: str, request: Request, db: Session = Depends(get_db)):
    raw_bytes = await request.body()
    if len(raw_bytes) > 65536:
        raise HTTPException(status_code=413, detail="Heartbeat payload too large.")
    try:
        raw_doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid heartbeat JSON: {exc}") from exc
    if not isinstance(raw_doc, dict):
        raise HTTPException(status_code=422, detail="Heartbeat must be a JSON object.")
    data = record_agent_heartbeat(db, agent_id=agent_id, raw_doc=raw_doc)
    return envelope(data, is_synthetic=False)


@agent_router.get("/agents/{agent_id}/policy")
def get_agent_collection_policy(
    agent_id: str,
    x_agent_key_id: str | None = None,
    db: Session = Depends(get_db),
):
    ag = db.get(EndpointAgent, agent_id)
    if ag is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    if ag.status in ("Revoked", "Suspended"):
        raise HTTPException(status_code=403, detail=f"Agent '{ag.display_id}' is {ag.status.lower()}.")
    _ = x_agent_key_id
    pol = db.get(AgentPolicy, ag.policy_id) if ag.policy_id else _ensure_default_policy(db, ag.assessment_id)
    return envelope(serialize_policy(pol), assessment_id=ag.assessment_id, is_synthetic=False)


@agent_router.put("/agents/{agent_id}/policy")
def update_agent_collection_policy(
    agent_id: str,
    payload: UpdateAgentPolicyInput,
    db: Session = Depends(get_db),
):
    ag = db.get(EndpointAgent, agent_id)
    if ag is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    pol = db.get(AgentPolicy, ag.policy_id) if ag.policy_id else _ensure_default_policy(db, ag.assessment_id)
    if payload.name:
        pol.name = payload.name
    pol.collection_interval_seconds = payload.collectionIntervalSeconds
    if payload.categoryAllowlist is not None:
        pol.category_allowlist_json = payload.categoryAllowlist
    pol.heartbeat_online_seconds = payload.heartbeatOnlineSeconds
    pol.heartbeat_stale_seconds = max(payload.heartbeatOnlineSeconds + 30, payload.heartbeatStaleSeconds)
    pol.heartbeat_offline_seconds = max(pol.heartbeat_stale_seconds + 60, payload.heartbeatOfflineSeconds)
    pol.version += 1
    pol.updated_by = payload.updatedBy
    pol.updated_at = datetime.now(timezone.utc)
    ag.policy_id = pol.id
    ag.policy_version = pol.version
    record_audit(
        db,
        "AGENT_POLICY_UPDATED",
        payload.updatedBy,
        ag.assessment_id,
        "Success",
        f"Updated collection policy for {ag.display_id} to v{pol.version} (interval={pol.collection_interval_seconds}s).",
    )
    db.commit()
    return envelope(serialize_policy(pol), assessment_id=ag.assessment_id, is_synthetic=False)


@agent_router.post("/agents/{agent_id}/rotate-key")
def rotate_endpoint_agent_key(
    agent_id: str,
    payload: RotateAgentKeyInput,
    db: Session = Depends(get_db),
):
    data = rotate_agent_key(
        db,
        agent_id=agent_id,
        new_public_key_pem=payload.newPublicKeyPem,
        actor=payload.actor,
    )
    return envelope(data, is_synthetic=False)


@agent_router.post("/agents/{agent_id}/revoke")
def revoke_endpoint_agent(
    agent_id: str,
    payload: RevokeAgentInput,
    db: Session = Depends(get_db),
):
    data = revoke_agent(
        db,
        agent_id=agent_id,
        actor=payload.actor,
        reason=payload.reason,
    )
    return envelope(data, is_synthetic=False)
