"""Device enrollment, Ed25519 key lifecycle, replay defense, heartbeat, and policy management."""

from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
import time
import uuid

from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import (
    hash_one_time_token,
    validate_ed25519_public_key_pem,
    verify_ed25519_signature,
)
from app.intelligence.coverage_engine import EXPECTED_TELEMETRY_CATEGORIES
from app.models.db_models import (
    AgentEnrollment,
    AgentHeartbeat,
    AgentKey,
    AgentNonceRecord,
    AgentPolicy,
    Assessment,
    EndpointAgent,
    IngestionSubmission,
)
from app.schemas.ingestion import ObservationEnvelopeV3, v3_envelope_to_v2
from app.services.audit_service import next_sequence, record_audit
from app.services.ingestion_service import process_ingestion

MAX_V3_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MiB hard request body limit
_AGENT_RATE_BUCKETS: dict[str, deque[float]] = {}
_MAX_AGENT_REQUESTS_PER_MINUTE = 120


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    u = _utc(dt)
    return u.isoformat().replace("+00:00", "Z") if u else None


def _enforce_agent_rate_limit(agent_id: str) -> None:
    now = time.monotonic()
    q = _AGENT_RATE_BUCKETS.setdefault(agent_id, deque())
    while q and now - q[0] > 60.0:
        q.popleft()
    if len(q) >= _MAX_AGENT_REQUESTS_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for agent '{agent_id}'.",
        )
    q.append(now)


def _ensure_default_policy(db: Session, assessment_id: str) -> AgentPolicy:
    pol = (
        db.query(AgentPolicy)
        .filter(AgentPolicy.assessment_id == assessment_id)
        .order_by(AgentPolicy.version.desc())
        .first()
    )
    if pol is None:
        pol = AgentPolicy(
            id=f"POL-{uuid.uuid4().hex[:10].upper()}",
            assessment_id=assessment_id,
            name="Default Endpoint Collection Policy",
            version=1,
            collection_interval_seconds=300,
            category_allowlist_json=list(EXPECTED_TELEMETRY_CATEGORIES),
            heartbeat_online_seconds=300,
            heartbeat_stale_seconds=900,
            heartbeat_offline_seconds=3600,
            updated_by="System Default",
        )
        db.add(pol)
        db.flush()
    return pol


def serialize_policy(pol: AgentPolicy) -> dict:
    return {
        "id": pol.id,
        "assessmentId": pol.assessment_id,
        "name": pol.name,
        "version": pol.version,
        "collectionIntervalSeconds": pol.collection_interval_seconds,
        "categoryAllowlist": pol.category_allowlist_json,
        "heartbeatOnlineSeconds": pol.heartbeat_online_seconds,
        "heartbeatStaleSeconds": pol.heartbeat_stale_seconds,
        "heartbeatOfflineSeconds": pol.heartbeat_offline_seconds,
        "updatedBy": pol.updated_by,
        "updatedAt": _iso(pol.updated_at),
    }


def compute_agent_liveness(
    agent: EndpointAgent, policy: AgentPolicy | None, now: datetime | None = None
) -> str:
    if agent.status == "Revoked":
        return "revoked"
    if agent.status == "Suspended":
        return "suspended"
    if any(v == "Failed" for v in (agent.last_collector_statuses_json or {}).values()):
        # Distinguish unhealthy if collector failed recently
        hb = _utc(agent.last_heartbeat_at)
        ref_now = now or datetime.now(timezone.utc)
        offline_thresh = policy.heartbeat_offline_seconds if policy else 3600
        if hb is not None and (ref_now - hb).total_seconds() <= offline_thresh:
            return "unhealthy"

    hb = _utc(agent.last_heartbeat_at)
    if hb is None:
        return "enrolled" if agent.last_telemetry_at is None else "stale"

    ref_now = now or datetime.now(timezone.utc)
    age = (ref_now - hb).total_seconds()
    online_sec = policy.heartbeat_online_seconds if policy else 300
    stale_sec = policy.heartbeat_stale_seconds if policy else 900
    if age <= online_sec:
        return "online"
    if age <= stale_sec:
        return "stale"
    return "offline"


def create_enrollment_token(
    db: Session,
    *,
    assessment_id: str,
    issued_by: str,
    ttl_minutes: int = 30,
    allowed_segment_id: str | None = None,
    allowed_department: str | None = None,
) -> dict:
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    if assessment.status == "Archived":
        raise HTTPException(status_code=422, detail="Cannot issue enrollment tokens for archived assessments.")

    plaintext = f"rtr_enroll_{secrets.token_urlsafe(24)}"
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=max(1, min(1440, ttl_minutes)))
    rec = AgentEnrollment(
        id=f"ENR-{uuid.uuid4().hex[:12].upper()}",
        token_hash=hash_one_time_token(plaintext),
        organization_id=assessment.organization_id,
        assessment_id=assessment.id,
        allowed_segment_id=allowed_segment_id,
        allowed_department=allowed_department,
        issued_by=issued_by,
        issued_at=now,
        expires_at=expires,
        status="Pending",
    )
    db.add(rec)
    record_audit(
        db,
        "AGENT_ENROLLMENT_TOKEN_ISSUED",
        issued_by,
        assessment.id,
        "Success",
        f"Issued one-time enrollment token {rec.id} expiring at {_iso(expires)}.",
    )
    db.commit()
    return {
        "enrollmentId": rec.id,
        "enrollmentToken": plaintext,  # Returned once only; DB stores SHA-256 hash
        "assessmentId": rec.assessment_id,
        "allowedSegmentId": rec.allowed_segment_id,
        "allowedDepartment": rec.allowed_department,
        "expiresAt": _iso(expires),
        "status": rec.status,
    }


def complete_enrollment(
    db: Session,
    *,
    enrollment_token: str,
    asset_uid: str,
    hostname: str,
    os_family: str,
    os_name: str,
    agent_version: str,
    public_key_pem: str,
) -> dict:
    validate_ed25519_public_key_pem(public_key_pem)
    thash = hash_one_time_token(enrollment_token.strip())
    enr = db.query(AgentEnrollment).filter(AgentEnrollment.token_hash == thash).first()
    now = datetime.now(timezone.utc)

    if enr is None:
        record_audit(
            db,
            "AGENT_ENROLLMENT_REJECTED",
            hostname,
            "UNKNOWN",
            "Blocked",
            "Rejected agent enrollment attempt: invalid enrollment token.",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid enrollment token.")

    if enr.status != "Pending":
        record_audit(
            db,
            "AGENT_ENROLLMENT_REJECTED",
            hostname,
            enr.assessment_id,
            "Blocked",
            f"Rejected reuse of enrollment {enr.id} (status={enr.status}).",
        )
        db.commit()
        raise HTTPException(status_code=401, detail=f"Enrollment token already {enr.status.lower()}.")

    exp = _utc(enr.expires_at)
    if exp is not None and exp < now:
        enr.status = "Expired"
        record_audit(
            db,
            "AGENT_ENROLLMENT_REJECTED",
            hostname,
            enr.assessment_id,
            "Blocked",
            f"Rejected expired enrollment token {enr.id}.",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Enrollment token has expired.")

    existing = (
        db.query(EndpointAgent)
        .filter(
            EndpointAgent.assessment_id == enr.assessment_id,
            EndpointAgent.asset_uid == asset_uid,
            EndpointAgent.status != "Revoked",
        )
        .first()
    )
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail=f"An active agent ('{existing.id}') is already enrolled for asset_uid '{asset_uid}'.",
        )

    seq = next_sequence(db, "endpoint_agent_seq")
    agent_id = f"AGT-{uuid.uuid4().hex[:12].upper()}"
    display_id = f"AGT-{seq:04d}"
    policy = _ensure_default_policy(db, enr.assessment_id)

    agent = EndpointAgent(
        id=agent_id,
        display_id=display_id,
        organization_id=enr.organization_id,
        assessment_id=enr.assessment_id,
        asset_id=None,
        asset_uid=asset_uid,
        hostname=hostname,
        os_family=os_family,
        os_name=os_name,
        agent_version=agent_version,
        status="Enrolled",
        policy_id=policy.id,
        policy_version=policy.version,
        last_sequence_number=0,
        enrolled_at=now,
    )
    key_id = f"KEY-{uuid.uuid4().hex[:12].upper()}"
    agent_key = AgentKey(
        id=f"AK-{uuid.uuid4().hex[:12].upper()}",
        agent_id=agent_id,
        key_id=key_id,
        algorithm="Ed25519",
        public_key_pem=public_key_pem.strip(),
        status="Active",
        created_at=now,
    )
    enr.status = "Enrolled"
    enr.used_at = now
    enr.enrolled_agent_id = agent_id

    db.add(agent)
    # Flush parent EndpointAgent before inserting child AgentKey when SQLite PRAGMA foreign_keys=ON.
    db.flush()
    db.add(agent_key)
    record_audit(
        db,
        "AGENT_ENROLLED",
        agent_id,
        enr.assessment_id,
        "Success",
        f"Enrolled endpoint agent {display_id} ({hostname}) with Ed25519 key {key_id}.",
    )
    db.commit()

    return {
        "agentId": agent_id,
        "displayId": display_id,
        "assessmentId": agent.assessment_id,
        "assetUid": agent.asset_uid,
        "keyId": key_id,
        "status": agent.status,
        "enrolledAt": _iso(now),
        "policy": serialize_policy(policy),
    }


def verify_agent_signed_body(
    db: Session,
    *,
    agent_id: str,
    key_id: str,
    payload_without_integrity: dict,
    signature_b64: str,
) -> tuple[EndpointAgent, AgentKey]:
    agent = db.get(EndpointAgent, agent_id)
    if agent is None:
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent_id,
            "UNKNOWN",
            "Blocked",
            f"Rejected signed request from unknown agent '{agent_id}'.",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Unknown endpoint agent identity.")

    if agent.status in ("Revoked", "Suspended"):
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Rejected request from {agent.status.lower()} agent {agent.display_id}.",
        )
        db.commit()
        raise HTTPException(status_code=403, detail=f"Agent '{agent.display_id}' is {agent.status.lower()}.")

    key = (
        db.query(AgentKey)
        .filter(AgentKey.agent_id == agent.id, AgentKey.key_id == key_id)
        .first()
    )
    if key is None or key.status != "Active":
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Rejected request with non-active/unknown key '{key_id}' for agent {agent.display_id}.",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Agent key is missing, rotated, or revoked.")

    if not verify_ed25519_signature(key.public_key_pem, payload_without_integrity, signature_b64):
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Invalid Ed25519 signature for agent {agent.display_id} (key={key_id}).",
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid device signature.")

    return agent, key


def process_signed_v3_ingestion(db: Session, raw_bytes: bytes) -> dict:
    """Verify body size and Ed25519 signature BEFORE expensive full telemetry processing."""
    if len(raw_bytes) > MAX_V3_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Payload exceeds maximum allowed size of {MAX_V3_PAYLOAD_BYTES} bytes.",
        )
    try:
        raw_doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid JSON payload: {exc}") from exc

    if not isinstance(raw_doc, dict):
        raise HTTPException(status_code=422, detail="Payload must be a JSON object.")

    agent_id = str(raw_doc.get("agent_id") or "")
    integrity = raw_doc.get("integrity")
    if not agent_id or not isinstance(integrity, dict):
        raise HTTPException(status_code=401, detail="Missing agent_id or integrity signature envelope.")

    key_id = str(integrity.get("key_id") or "")
    signature_b64 = str(integrity.get("signature") or "")
    if not key_id or not signature_b64:
        raise HTTPException(status_code=401, detail="Missing integrity key_id or signature.")

    _enforce_agent_rate_limit(agent_id)

    unsigned_doc = {k: v for k, v in raw_doc.items() if k != "integrity"}
    agent, _key = verify_agent_signed_body(
        db,
        agent_id=agent_id,
        key_id=key_id,
        payload_without_integrity=unsigned_doc,
        signature_b64=signature_b64,
    )

    env = ObservationEnvelopeV3.model_validate(raw_doc)

    # Check tenant/assessment & asset binding before processing
    if env.assessment_id != agent.assessment_id:
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Assessment scope mismatch: agent bound to '{agent.assessment_id}', submitted '{env.assessment_id}'.",
        )
        db.commit()
        raise HTTPException(status_code=403, detail="Agent is not authorized for target assessment.")

    if env.asset_uid != agent.asset_uid:
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Asset UID mismatch: agent bound to '{agent.asset_uid}', submitted '{env.asset_uid}'.",
        )
        db.commit()
        raise HTTPException(status_code=403, detail="Asset UID does not match enrolled device identity.")

    # Idempotency check BEFORE sequence/nonce rejection so safe network retries succeed cleanly
    existing_sub = (
        db.query(IngestionSubmission)
        .filter(IngestionSubmission.submission_id == env.submission_id)
        .first()
    )
    if existing_sub is not None:
        v2_candidate = v3_envelope_to_v2(env, hostname=agent.hostname)
        incoming_hash = hashlib.sha256(
            json.dumps(v2_candidate.model_dump(mode="json"), sort_keys=True).encode("utf-8")
        ).hexdigest()
        if existing_sub.payload_hash == incoming_hash and existing_sub.assessment_id == env.assessment_id:
            return process_ingestion(db, v2_candidate)
        raise HTTPException(
            status_code=409,
            detail=f"Duplicate submission_id '{env.submission_id}' with modified payload or scope.",
        )

    # Replay & sequence rollback protection
    if env.sequence_number <= agent.last_sequence_number:
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Sequence rollback rejected for {agent.display_id}: received seq={env.sequence_number} <= last={agent.last_sequence_number}.",
        )
        db.commit()
        raise HTTPException(
            status_code=409,
            detail=f"Stale sequence_number {env.sequence_number} (expected > {agent.last_sequence_number}).",
        )

    now = datetime.now(timezone.utc)
    nonce_row = AgentNonceRecord(
        id=f"NONCE-{uuid.uuid4().hex[:12].upper()}",
        agent_id=agent.id,
        nonce=env.nonce,
        seen_at=now,
        expires_at=now + timedelta(hours=24),
    )
    db.add(nonce_row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        record_audit(
            db,
            "INGESTION_REJECTED",
            agent.id,
            agent.assessment_id,
            "Blocked",
            f"Replay detected for {agent.display_id}: repeated nonce '{env.nonce}'.",
        )
        db.commit()
        raise HTTPException(status_code=409, detail="Replay detected: nonce already used.") from exc

    v2_payload = v3_envelope_to_v2(env, hostname=agent.hostname)
    result = process_ingestion(db, v2_payload)

    agent.last_sequence_number = env.sequence_number
    agent.last_telemetry_at = env.collected_at
    agent.last_collector_statuses_json = dict(env.category_statuses)
    agent.agent_version = env.agent_version
    agent.asset_id = result.get("asset_id")
    agent.status = "Active"
    db.commit()
    return result


def record_agent_heartbeat(
    db: Session,
    *,
    agent_id: str,
    raw_doc: dict,
) -> dict:
    integrity = raw_doc.get("integrity")
    if not isinstance(integrity, dict):
        raise HTTPException(status_code=401, detail="Missing integrity signature on heartbeat.")
    key_id = str(integrity.get("key_id") or "")
    sig = str(integrity.get("signature") or "")
    unsigned = {k: v for k, v in raw_doc.items() if k != "integrity"}
    agent, _ = verify_agent_signed_body(
        db,
        agent_id=agent_id,
        key_id=key_id,
        payload_without_integrity=unsigned,
        signature_b64=sig,
    )

    now = datetime.now(timezone.utc)
    hb = AgentHeartbeat(
        id=f"HB-{uuid.uuid4().hex[:12].upper()}",
        agent_id=agent.id,
        assessment_id=agent.assessment_id,
        agent_version=str(raw_doc.get("agent_version") or agent.agent_version)[:32],
        os_name=str(raw_doc.get("os_name") or agent.os_name)[:160],
        policy_version=int(raw_doc.get("policy_version") or agent.policy_version),
        collector_statuses_json=dict(raw_doc.get("collector_statuses") or {}),
        pending_update_version=raw_doc.get("pending_update_version"),
        queue_depth=max(0, int(raw_doc.get("queue_depth") or 0)),
        received_at=now,
    )
    db.add(hb)
    agent.last_heartbeat_at = now
    agent.agent_version = hb.agent_version
    agent.os_name = hb.os_name
    if hb.collector_statuses_json:
        agent.last_collector_statuses_json = hb.collector_statuses_json
    agent.pending_update_version = hb.pending_update_version
    if agent.status == "Enrolled":
        agent.status = "Active"
    db.commit()

    policy = db.get(AgentPolicy, agent.policy_id) if agent.policy_id else _ensure_default_policy(db, agent.assessment_id)
    return {
        "agentId": agent.id,
        "displayId": agent.display_id,
        "liveness": compute_agent_liveness(agent, policy, now),
        "lastHeartbeatAt": _iso(agent.last_heartbeat_at),
        "lastTelemetryAt": _iso(agent.last_telemetry_at),
        "policy": serialize_policy(policy),
    }


def rotate_agent_key(
    db: Session,
    *,
    agent_id: str,
    new_public_key_pem: str,
    actor: str,
) -> dict:
    validate_ed25519_public_key_pem(new_public_key_pem)
    agent = db.get(EndpointAgent, agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")
    if agent.status == "Revoked":
        raise HTTPException(status_code=409, detail="Cannot rotate key for a revoked agent.")

    now = datetime.now(timezone.utc)
    db.query(AgentKey).filter(
        AgentKey.agent_id == agent.id, AgentKey.status == "Active"
    ).update({"status": "Rotated", "rotated_at": now}, synchronize_session=False)

    key_id = f"KEY-{uuid.uuid4().hex[:12].upper()}"
    new_key = AgentKey(
        id=f"AK-{uuid.uuid4().hex[:12].upper()}",
        agent_id=agent.id,
        key_id=key_id,
        algorithm="Ed25519",
        public_key_pem=new_public_key_pem.strip(),
        status="Active",
        created_at=now,
    )
    db.add(new_key)
    record_audit(
        db,
        "AGENT_KEY_ROTATED",
        actor,
        agent.assessment_id,
        "Success",
        f"Rotated Ed25519 key for agent {agent.display_id} -> new active key {key_id}.",
    )
    db.commit()
    return {"agentId": agent.id, "keyId": key_id, "status": "Active", "createdAt": _iso(now)}


def revoke_agent(
    db: Session,
    *,
    agent_id: str,
    actor: str,
    reason: str = "Revoked by administrator",
) -> dict:
    agent = db.get(EndpointAgent, agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail=f"Agent '{agent_id}' not found.")

    now = datetime.now(timezone.utc)
    agent.status = "Revoked"
    agent.revoked_at = now
    agent.revoked_by = actor
    agent.revoke_reason = reason
    db.query(AgentKey).filter(
        AgentKey.agent_id == agent.id, AgentKey.status == "Active"
    ).update({"status": "Revoked", "revoked_at": now}, synchronize_session=False)
    record_audit(
        db,
        "AGENT_REVOKED",
        actor,
        agent.assessment_id,
        "Success",
        f"Revoked agent {agent.display_id} ({agent.hostname}): {reason}",
    )
    db.commit()
    return {
        "agentId": agent.id,
        "displayId": agent.display_id,
        "status": agent.status,
        "revokedAt": _iso(now),
        "revokeReason": reason,
    }


def serialize_endpoint_agent(db: Session, ag: EndpointAgent, include_details: bool = False) -> dict:
    policy = db.get(AgentPolicy, ag.policy_id) if ag.policy_id else _ensure_default_policy(db, ag.assessment_id)
    active_key = (
        db.query(AgentKey)
        .filter(AgentKey.agent_id == ag.id, AgentKey.status == "Active")
        .order_by(AgentKey.created_at.desc())
        .first()
    )
    liveness = compute_agent_liveness(ag, policy)
    data = {
        "id": ag.id,
        "displayId": ag.display_id,
        "assessmentId": ag.assessment_id,
        "assetId": ag.asset_id,
        "assetUid": ag.asset_uid,
        "hostname": ag.hostname,
        "osFamily": ag.os_family,
        "osName": ag.os_name,
        "agentVersion": ag.agent_version,
        "status": ag.status,
        "livenessStatus": liveness,
        "policyVersion": ag.policy_version,
        "pendingUpdateVersion": ag.pending_update_version,
        "lastSequenceNumber": ag.last_sequence_number,
        "lastHeartbeatAt": _iso(ag.last_heartbeat_at),
        "lastTelemetryAt": _iso(ag.last_telemetry_at),
        "enrolledAt": _iso(ag.enrolled_at),
        "revokedAt": _iso(ag.revoked_at),
        "revokeReason": ag.revoke_reason,
        "activeKeyId": active_key.key_id if active_key else None,
        "keyStatus": active_key.status if active_key else "Revoked",
        "collectorStatuses": ag.last_collector_statuses_json,
        "isSynthetic": False,
        "collectorMode": "ENDPOINT_AGENT",
    }
    if include_details:
        keys = db.query(AgentKey).filter(AgentKey.agent_id == ag.id).order_by(AgentKey.created_at.desc()).all()
        hbs = (
            db.query(AgentHeartbeat)
            .filter(AgentHeartbeat.agent_id == ag.id)
            .order_by(AgentHeartbeat.received_at.desc())
            .limit(10)
            .all()
        )
        subs = (
            db.query(IngestionSubmission)
            .filter(IngestionSubmission.asset_id == ag.asset_id)
            .order_by(IngestionSubmission.received_at.desc())
            .limit(15)
            .all()
            if ag.asset_id
            else []
        )
        data["policy"] = serialize_policy(policy)
        data["keys"] = [
            {
                "id": k.id,
                "keyId": k.key_id,
                "algorithm": k.algorithm,
                "status": k.status,
                "createdAt": _iso(k.created_at),
                "rotatedAt": _iso(k.rotated_at),
                "revokedAt": _iso(k.revoked_at),
            }
            for k in keys
        ]
        data["recentHeartbeats"] = [
            {
                "id": h.id,
                "receivedAt": _iso(h.received_at),
                "agentVersion": h.agent_version,
                "policyVersion": h.policy_version,
                "queueDepth": h.queue_depth,
                "collectorStatuses": h.collector_statuses_json,
            }
            for h in hbs
        ]
        data["recentSubmissions"] = [
            {
                "submissionId": s.submission_id,
                "collectedAt": _iso(s.collected_at),
                "receivedAt": _iso(s.received_at),
                "ingestionStatus": s.ingestion_status,
                "analysisStatus": s.analysis_status,
                "schemaVersion": s.schema_version,
            }
            for s in subs
        ]
    return data
