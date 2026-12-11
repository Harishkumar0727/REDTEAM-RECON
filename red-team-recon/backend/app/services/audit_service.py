"""Tamper-evident hash-chained audit logging (Phase 9)."""

from datetime import datetime, timezone
import hashlib
from sqlalchemy.orm import Session
from app.core.security import canonical_json_bytes
from app.models.db_models import AuditEventRecord, SequenceCounter

GENESIS_HASH = "0" * 64


def next_sequence(db: Session, name: str) -> int:
    counter = db.query(SequenceCounter).filter(SequenceCounter.name == name).with_for_update().first()
    if counter is None:
        counter = SequenceCounter(name=name, next_value=1)
        db.add(counter)
        db.flush()
    val = counter.next_value
    counter.next_value = val + 1
    db.flush()
    return val


def _utc_iso(dt: datetime) -> str:
    utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_audit_event_hash(
    *,
    event_id: str,
    timestamp: datetime,
    event_type: str,
    actor: str,
    assessment_id: str,
    result: str,
    details: str,
    previous_hash: str,
) -> str:
    payload = {
        "id": event_id,
        "timestamp": _utc_iso(timestamp),
        "event_type": event_type,
        "actor": actor,
        "assessment_id": assessment_id,
        "result": result,
        "details": details,
        "previous_hash": previous_hash,
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def record_audit(
    db: Session,
    event_type: str,
    actor: str,
    assessment_id: str | None,
    result: str,
    details: str,
) -> AuditEventRecord:
    seq = next_sequence(db, "audit_seq")
    event_id = f"AUD-{seq:05d}"
    ts = datetime.now(timezone.utc)
    eff_asm = assessment_id or "SYSTEM"

    prev_row = (
        db.query(AuditEventRecord)
        .filter(AuditEventRecord.event_hash != "")
        .order_by(AuditEventRecord.id.desc())
        .first()
    )
    prev_hash = prev_row.event_hash if prev_row else GENESIS_HASH
    ev_hash = compute_audit_event_hash(
        event_id=event_id,
        timestamp=ts,
        event_type=event_type,
        actor=actor,
        assessment_id=eff_asm,
        result=result,
        details=details,
        previous_hash=prev_hash,
    )

    event = AuditEventRecord(
        id=event_id,
        timestamp=ts,
        event_type=event_type,
        actor=actor,
        assessment_id=eff_asm,
        result=result,
        details=details,
        previous_hash=prev_hash,
        event_hash=ev_hash,
    )
    db.add(event)
    db.flush()
    return event
