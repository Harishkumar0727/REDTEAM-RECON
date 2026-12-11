from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.models.db_models import AuditEventRecord, SequenceCounter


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


def record_audit(
    db: Session,
    event_type: str,
    actor: str,
    assessment_id: str,
    result: str,
    details: str,
) -> AuditEventRecord:
    seq = next_sequence(db, "audit_seq")
    event = AuditEventRecord(
        id=f"AUD-{seq:05d}",
        timestamp=datetime.now(timezone.utc),
        event_type=event_type,
        actor=actor,
        assessment_id=assessment_id,
        result=result,
        details=details,
    )
    db.add(event)
    db.flush()
    return event
