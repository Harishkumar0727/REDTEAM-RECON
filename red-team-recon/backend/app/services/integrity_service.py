"""Phase 9 Integrity Signing Keys, Audit Checkpoints, Chain Verification, Manifest Signing & Retention Policy."""

import base64
from datetime import datetime, timezone
import hashlib
import uuid
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.security import canonical_json_bytes, verify_ed25519_signature
from app.models.db_models import (
    AuditCheckpoint,
    AuditEventRecord,
    IntegritySigningKey,
    ReportRecord,
    RetentionPolicy,
)
from app.services.audit_service import GENESIS_HASH, compute_audit_event_hash, record_audit


def _generate_signing_key_row(key_id: str) -> IntegritySigningKey:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return IntegritySigningKey(
        id=key_id,
        algorithm="Ed25519",
        public_key_pem=pub_pem,
        private_key_pem=priv_pem,
        status="Active",
        created_at=datetime.now(timezone.utc),
    )


def ensure_active_signing_key(db: Session) -> IntegritySigningKey:
    active = (
        db.query(IntegritySigningKey)
        .filter(IntegritySigningKey.status == "Active")
        .order_by(IntegritySigningKey.created_at.desc())
        .first()
    )
    if active is None:
        active = _generate_signing_key_row(f"KEY-{uuid.uuid4().hex[:10].upper()}")
        db.add(active)
        db.flush()
    return active


def rotate_integrity_signing_key(db: Session, *, actor: str) -> IntegritySigningKey:
    now = datetime.now(timezone.utc)
    active_keys = db.query(IntegritySigningKey).filter(IntegritySigningKey.status == "Active").all()
    for k in active_keys:
        k.status = "Retired"
        k.retired_at = now
    new_key = _generate_signing_key_row(f"KEY-{uuid.uuid4().hex[:10].upper()}")
    db.add(new_key)
    db.flush()
    record_audit(
        db,
        event_type="INTEGRITY_KEY_ROTATED",
        actor=actor,
        assessment_id="SYSTEM",
        result="Success",
        details=f"Rotated signing key to {new_key.id}; retained {len(active_keys)} retired public verification key(s).",
    )
    db.commit()
    db.refresh(new_key)
    return new_key


def _sign_canonical(private_key_pem: str, payload: dict) -> str:
    priv = serialization.load_pem_private_key(private_key_pem.encode("ascii"), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    sig = priv.sign(canonical_json_bytes(payload))
    return base64.b64encode(sig).decode("ascii")


def create_audit_checkpoint(db: Session, *, actor: str) -> AuditCheckpoint:
    key = ensure_active_signing_key(db)
    chained = (
        db.query(AuditEventRecord)
        .filter(AuditEventRecord.event_hash != "")
        .order_by(AuditEventRecord.id.asc())
        .all()
    )
    tip = chained[-1] if chained else None
    tip_id = tip.id if tip else "GENESIS"
    tip_hash = tip.event_hash if tip else GENESIS_HASH
    count = len(chained)
    body = {"tipEventId": tip_id, "tipEventHash": tip_hash, "eventCount": count, "keyId": key.id}
    cp = AuditCheckpoint(
        id=f"CHK-{uuid.uuid4().hex[:10].upper()}",
        tip_event_id=tip_id,
        tip_event_hash=tip_hash,
        event_count=count,
        key_id=key.id,
        signature_b64=_sign_canonical(key.private_key_pem, body),
        created_at=datetime.now(timezone.utc),
    )
    db.add(cp)
    db.commit()
    db.refresh(cp)
    return cp


def verify_audit_chain(db: Session) -> dict:
    events = (
        db.query(AuditEventRecord)
        .filter(AuditEventRecord.event_hash != "")
        .order_by(AuditEventRecord.id.asc())
        .all()
    )
    tampered: list[str] = []
    expected_prev = GENESIS_HASH
    for ev in events:
        if ev.previous_hash != expected_prev:
            tampered.append(ev.id)
        recomputed = compute_audit_event_hash(
            event_id=ev.id,
            timestamp=ev.timestamp,
            event_type=ev.event_type,
            actor=ev.actor,
            assessment_id=ev.assessment_id,
            result=ev.result,
            details=ev.details,
            previous_hash=ev.previous_hash,
        )
        if ev.event_hash != recomputed:
            if ev.id not in tampered:
                tampered.append(ev.id)
        expected_prev = ev.event_hash

    checkpoints = db.query(AuditCheckpoint).order_by(AuditCheckpoint.created_at.asc()).all()
    invalid_checkpoints: list[str] = []
    for cp in checkpoints:
        key = db.get(IntegritySigningKey, cp.key_id)
        body = {
            "tipEventId": cp.tip_event_id,
            "tipEventHash": cp.tip_event_hash,
            "eventCount": cp.event_count,
            "keyId": cp.key_id,
        }
        if key is None or not verify_ed25519_signature(key.public_key_pem, body, cp.signature_b64):
            invalid_checkpoints.append(cp.id)

    return {
        "valid": len(tampered) == 0 and len(invalid_checkpoints) == 0,
        "chainedEventCount": len(events),
        "tamperedEventIds": tampered,
        "checkpointCount": len(checkpoints),
        "invalidCheckpointIds": invalid_checkpoints,
        "tipHash": events[-1].event_hash if events else GENESIS_HASH,
    }


def build_signed_report_manifest(db: Session, *, report_id: str) -> dict:
    rep = db.get(ReportRecord, report_id)
    if rep is None:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")
    key = ensure_active_signing_key(db)
    db.commit()
    report_digest = hashlib.sha256(canonical_json_bytes(rep.structured_report_json)).hexdigest()
    tip_row = (
        db.query(AuditEventRecord)
        .filter(AuditEventRecord.event_hash != "")
        .order_by(AuditEventRecord.id.desc())
        .first()
    )
    manifest_body = {
        "manifestVersion": "rtr.manifest.v1",
        "reportId": rep.id,
        "assessmentId": rep.assessment_id,
        "snapshotId": rep.snapshot_id,
        "reportType": rep.report_type,
        "generatedAt": rep.generated_at.isoformat() if rep.generated_at else "",
        "reportContentHash": report_digest,
        "auditChainTipHash": tip_row.event_hash if tip_row else GENESIS_HASH,
        "keyId": key.id,
        "publicKeyPem": key.public_key_pem,
    }
    return {
        **manifest_body,
        "signatureB64": _sign_canonical(key.private_key_pem, manifest_body),
    }


def verify_manifest_bundle(manifest: dict, report_content: dict | None = None) -> dict:
    """Zero-DB offline signature + optional content digest verifier."""
    pub_pem = manifest.get("publicKeyPem", "")
    sig_b64 = manifest.get("signatureB64", "")
    unsigned = {k: v for k, v in manifest.items() if k != "signatureB64"}
    sig_ok = bool(pub_pem and sig_b64 and verify_ed25519_signature(pub_pem, unsigned, sig_b64))
    content_ok: bool | None = None
    if report_content is not None:
        actual = hashlib.sha256(canonical_json_bytes(report_content)).hexdigest()
        content_ok = actual == manifest.get("reportContentHash")
    return {
        "signatureValid": sig_ok,
        "contentHashValid": content_ok,
        "overallValid": sig_ok and (content_ok is not False),
        "keyId": manifest.get("keyId"),
        "reportId": manifest.get("reportId"),
    }


def upsert_retention_policy(
    db: Session,
    *,
    assessment_id: str,
    retention_days: int,
    legal_hold: bool,
    hold_reason: str,
    actor: str,
) -> RetentionPolicy:
    row = db.query(RetentionPolicy).filter(RetentionPolicy.assessment_id == assessment_id).first()
    if row is None:
        row = RetentionPolicy(
            id=f"RET-{uuid.uuid4().hex[:10].upper()}",
            assessment_id=assessment_id,
            retention_days=retention_days,
            legal_hold=legal_hold,
            hold_reason=hold_reason,
            updated_by=actor,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(row)
    else:
        row.retention_days = retention_days
        row.legal_hold = legal_hold
        row.hold_reason = hold_reason
        row.updated_by = actor
        row.updated_at = datetime.now(timezone.utc)
    record_audit(
        db,
        event_type="RETENTION_POLICY_UPDATED",
        actor=actor,
        assessment_id=assessment_id,
        result="Success",
        details=f"retentionDays={retention_days}, legalHold={legal_hold}",
    )
    db.commit()
    db.refresh(row)
    return row
