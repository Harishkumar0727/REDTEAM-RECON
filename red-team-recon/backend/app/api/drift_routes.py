"""Phase 7 Drift Anomaly Alerts, Suppression, Analyst Feedback & Predictive Risk API routes."""

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.intelligence.drift_engine import compute_predictive_risk_trends
from app.models.db_models import Asset, DriftAlert, RiskTimeSeriesPoint
from app.services.audit_service import record_audit
from app.services.query_service import envelope

drift_router = APIRouter(prefix="/api/v1")


class DriftFeedbackInput(BaseModel):
    feedback: str = Field(pattern=r"^(true_positive|false_positive|expected_change)$")
    note: str = Field(default="", max_length=500)
    actor: str = Field(default="R. Chen (Lead Security Analyst)", min_length=2, max_length=120)


def _serialize_alert(db: Session, a: DriftAlert) -> dict:
    asset = db.get(Asset, a.asset_id)
    return {
        "id": a.id,
        "assessmentId": a.assessment_id,
        "assetId": a.asset_id,
        "assetHostname": asset.hostname if asset else a.asset_id,
        "dedupKey": a.dedup_key,
        "ruleCode": a.rule_code,
        "severity": a.severity,
        "title": a.title,
        "explanation": a.explanation,
        "historicalEventId": a.historical_event_id,
        "occurrenceCount": a.occurrence_count,
        "suppressionUntil": a.suppression_until.isoformat() if a.suppression_until else None,
        "analystFeedback": a.analyst_feedback,
        "feedbackNote": a.feedback_note,
        "feedbackBy": a.feedback_by,
        "firstSeenAt": a.first_seen_at.isoformat() if a.first_seen_at else None,
        "lastSeenAt": a.last_seen_at.isoformat() if a.last_seen_at else None,
    }


@drift_router.get("/drift/alerts")
def list_drift_alerts(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(DriftAlert)
        .filter(DriftAlert.assessment_id == assessmentId)
        .order_by(DriftAlert.last_seen_at.desc())
        .all()
    )
    return envelope([_serialize_alert(db, r) for r in rows], assessment_id=assessmentId, is_synthetic=False)


@drift_router.post("/drift/alerts/{alert_id}/feedback")
def submit_drift_feedback(
    alert_id: str,
    payload: DriftFeedbackInput,
    db: Session = Depends(get_db),
):
    alert = db.get(DriftAlert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Drift alert '{alert_id}' not found.")
    alert.analyst_feedback = payload.feedback
    alert.feedback_note = payload.note
    alert.feedback_by = payload.actor
    db.commit()
    db.refresh(alert)
    record_audit(
        db,
        event_type="DRIFT_ALERT_FEEDBACK",
        actor=payload.actor,
        assessment_id=alert.assessment_id,
        result="SUCCESS",
        details=f"Recorded {payload.feedback} on drift alert {alert.id} (original telemetry preserved)",
    )
    return envelope(_serialize_alert(db, alert), assessment_id=alert.assessment_id, is_synthetic=False)


@drift_router.get("/drift/timeseries")
def get_drift_timeseries(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    assetId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(RiskTimeSeriesPoint).filter(RiskTimeSeriesPoint.assessment_id == assessmentId)
    if assetId:
        q = q.filter(RiskTimeSeriesPoint.asset_id == assetId)
    rows = q.order_by(RiskTimeSeriesPoint.observed_at.asc()).all()
    return envelope(
        [
            {
                "id": p.id,
                "assetId": p.asset_id,
                "department": p.department,
                "observationId": p.observation_id,
                "riskScore": p.risk_score,
                "vulnCount": p.vuln_count,
                "configFailCount": p.config_fail_count,
                "coveragePct": p.coverage_pct,
                "observedAt": p.observed_at.isoformat(),
            }
            for p in rows
        ],
        assessment_id=assessmentId,
        is_synthetic=False,
    )


@drift_router.get("/drift/predictions")
def get_drift_predictions(
    assessmentId: str = Query(default="ASM-INTERNAL-BASELINE"),
    db: Session = Depends(get_db),
):
    return envelope(
        compute_predictive_risk_trends(db, assessment_id=assessmentId),
        assessment_id=assessmentId,
        is_synthetic=False,
    )
