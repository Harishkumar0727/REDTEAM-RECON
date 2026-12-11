from datetime import datetime
import hashlib
import re
import uuid
from sqlalchemy.orm import Session
from app.core.security import canonical_json_bytes
from app.intelligence.schemas import ANALYSIS_POLICY_VERSION
from app.models.db_models import EvidenceRecord

_SENSITIVE_PATTERN = re.compile(
    r"(password|secret|token|apikey|api_key|authorization)\s*[:=]\s*\S+",
    re.IGNORECASE,
)


def sanitize_observed_value(value: str) -> str:
    """Strip any accidental credential-like strings from persisted evidence text."""
    return _SENSITIVE_PATTERN.sub(r"\1=[REDACTED]", value.strip())[:500]


def record_evidence(
    db: Session,
    *,
    assessment_id: str,
    asset_id: str,
    observation_id: str,
    observation_category: str,
    observed_value: str,
    collected_at: datetime,
    data_source: str,
    reference_or_rule_id: str,
    analysis_version: str = ANALYSIS_POLICY_VERSION,
    is_current: bool = True,
    superseded_at: datetime | None = None,
) -> EvidenceRecord:
    sanitized = sanitize_observed_value(observed_value)
    canonical_digest = hashlib.sha256(
        canonical_json_bytes(
            {
                "assessment_id": assessment_id,
                "asset_id": asset_id,
                "observation_id": observation_id,
                "observation_category": observation_category,
                "observed_value": sanitized,
                "collected_at": collected_at.isoformat(),
                "data_source": data_source,
                "reference_or_rule_id": reference_or_rule_id,
                "analysis_version": analysis_version,
            }
        )
    ).hexdigest()
    ev = EvidenceRecord(
        id=f"EVD-{uuid.uuid4().hex[:12].upper()}",
        assessment_id=assessment_id,
        asset_id=asset_id,
        observation_id=observation_id,
        observation_category=observation_category,
        observed_value=sanitized,
        collected_at=collected_at,
        data_source=data_source,
        reference_or_rule_id=reference_or_rule_id,
        analysis_version=analysis_version,
        content_hash=canonical_digest,
        is_current=is_current,
        superseded_at=superseded_at,
    )
    db.add(ev)
    return ev
