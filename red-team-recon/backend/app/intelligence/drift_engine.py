"""Drift alert deduplication/suppression, time-series tracking, and gated risk predictions (Phase 7)."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import uuid
from sqlalchemy.orm import Session

from app.models.db_models import (
    Asset,
    AssetCoverageRecord,
    DriftAlert,
    HistoricalEvent,
    RiskTimeSeriesPoint,
    VulnerabilityFinding,
)

SUPPRESSION_WINDOW_MINUTES = 60
MIN_HISTORY_POINTS_FOR_FORECAST = 4
MIN_COVERAGE_PCT_FOR_FORECAST = 70


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def evaluate_drift_and_timeseries(
    db: Session,
    *,
    asset: Asset,
    observation_id: str,
    observed_at: datetime,
    change_events: list[HistoricalEvent],
    new_vulns: list[VulnerabilityFinding],
    new_configs_fail_count: int,
) -> dict:
    """Record time-series observation point and evaluate explainable drift/anomaly rules with suppression."""
    obs_utc = _as_utc(observed_at)
    cov_row = (
        db.query(AssetCoverageRecord)
        .filter(AssetCoverageRecord.asset_id == asset.id, AssetCoverageRecord.is_current.is_(True))
        .first()
    )
    cov_pct = cov_row.collection_coverage_pct if cov_row else 0

    prev_points = (
        db.query(RiskTimeSeriesPoint)
        .filter(RiskTimeSeriesPoint.asset_id == asset.id, RiskTimeSeriesPoint.observation_id != observation_id)
        .order_by(RiskTimeSeriesPoint.observed_at.asc())
        .all()
    )
    prev_score = prev_points[-1].risk_score if prev_points else None

    existing_pt = (
        db.query(RiskTimeSeriesPoint)
        .filter(RiskTimeSeriesPoint.asset_id == asset.id, RiskTimeSeriesPoint.observation_id == observation_id)
        .first()
    )
    if existing_pt is None:
        pt = RiskTimeSeriesPoint(
            id=f"RTS-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            department=asset.department,
            observation_id=observation_id,
            risk_score=asset.risk_score,
            vuln_count=len(new_vulns),
            config_fail_count=new_configs_fail_count,
            coverage_pct=cov_pct,
            observed_at=obs_utc,
        )
        db.add(pt)
    else:
        existing_pt.risk_score = asset.risk_score
        existing_pt.vuln_count = len(new_vulns)
        existing_pt.config_fail_count = new_configs_fail_count
        existing_pt.coverage_pct = cov_pct

    candidates: list[tuple[str, str, str, str, str | None]] = []
    # 1. Explainable anomaly rules from observation deltas
    for ev in change_events:
        if ev.change_category == "Configuration" and ev.before_value == "PASS" and ev.after_value == "FAIL":
            candidates.append(
                (
                    "SECURITY_CONTROL_DISABLED",
                    "HIGH",
                    f"Security control drifted PASS -> FAIL ({ev.attribute})",
                    f"{asset.hostname}: {ev.attribute} changed from PASS to FAIL ({ev.note})",
                    ev.id,
                )
            )
        elif ev.change_category == "Service" and ev.change_state == "NEWLY_OBSERVED" and (
            "AllInterfaces" in (ev.after_value or "") or "0.0.0.0" in (ev.after_value or "")
        ):
            candidates.append(
                (
                    "NEW_EXPOSURE_LISTENER",
                    "HIGH",
                    f"New wide-interface service listener ({ev.attribute})",
                    f"{asset.hostname}: {ev.attribute} newly observed with {ev.after_value}.",
                    ev.id,
                )
            )

    if any(vf.severity == "CRITICAL" and getattr(vf, "is_kev", False) for vf in new_vulns) and change_events:
        candidates.append(
            (
                "CRITICAL_FINDING_REGRESSION",
                "CRITICAL",
                f"Active KEV Critical exposure on {asset.hostname}",
                f"{asset.hostname} exhibits CISA KEV critical vulnerability findings requiring urgent triage.",
                change_events[0].id if change_events else None,
            )
        )

    if prev_score is not None and asset.risk_score is not None and (asset.risk_score - prev_score) >= 15:
        candidates.append(
            (
                "RISK_SPIKE",
                "HIGH",
                f"Risk score jumped +{asset.risk_score - prev_score} points on {asset.hostname}",
                f"Asset risk priority rose from {prev_score} to {asset.risk_score} across consecutive observations.",
                change_events[0].id if change_events else None,
            )
        )

    created_alerts = 0
    suppressed_alerts = 0
    for rule_code, severity, title, explanation, ev_id in candidates:
        dedup_key = f"{asset.id}:{rule_code}:{title[:60]}"
        active_sup = (
            db.query(DriftAlert)
            .filter(
                DriftAlert.assessment_id == asset.assessment_id,
                DriftAlert.dedup_key == dedup_key,
                DriftAlert.suppression_until > obs_utc,
            )
            .order_by(DriftAlert.last_seen_at.desc())
            .first()
        )
        if active_sup is not None:
            active_sup.occurrence_count += 1
            active_sup.last_seen_at = obs_utc
            suppressed_alerts += 1
            continue

        alert = DriftAlert(
            id=f"DRIFT-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            dedup_key=dedup_key,
            rule_code=rule_code,
            severity=severity,
            title=title,
            explanation=explanation,
            historical_event_id=ev_id,
            occurrence_count=1,
            suppression_until=obs_utc + timedelta(minutes=SUPPRESSION_WINDOW_MINUTES),
            first_seen_at=obs_utc,
            last_seen_at=obs_utc,
        )
        db.add(alert)
        created_alerts += 1

    return {"createdAlerts": created_alerts, "suppressedAlerts": suppressed_alerts}


def _linear_slope(values: list[float]) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    xs = list(range(n))
    mean_x = sum(xs) / n
    mean_y = sum(values) / n
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, values))
    den = sum((x - mean_x) ** 2 for x in xs)
    return (num / den) if den > 0 else 0.0


def compute_predictive_risk_trends(db: Session, *, assessment_id: str) -> dict:
    """Compute gated linear trend risk forecasts per asset and department.
    Hides forecasts until minimum history (>= 4 observations) and minimum coverage (>= 70%) are met.
    """
    assets = {a.id: a for a in db.query(Asset).filter(Asset.assessment_id == assessment_id).all()}
    points = (
        db.query(RiskTimeSeriesPoint)
        .filter(RiskTimeSeriesPoint.assessment_id == assessment_id)
        .order_by(RiskTimeSeriesPoint.observed_at.asc())
        .all()
    )

    by_asset: dict[str, list[RiskTimeSeriesPoint]] = defaultdict(list)
    by_dept: dict[str, list[RiskTimeSeriesPoint]] = defaultdict(list)
    for pt in points:
        by_asset[pt.asset_id].append(pt)
        by_dept[pt.department].append(pt)

    asset_forecasts: list[dict] = []
    for asset_id, asset in assets.items():
        pts = by_asset.get(asset_id, [])
        scored = [p for p in pts if p.risk_score is not None]
        avg_cov = round(sum(p.coverage_pct for p in pts) / len(pts)) if pts else 0
        if len(scored) < MIN_HISTORY_POINTS_FOR_FORECAST:
            asset_forecasts.append(
                {
                    "scopeType": "asset",
                    "assetId": asset_id,
                    "label": asset.hostname,
                    "isPredicted": True,
                    "forecastAvailable": False,
                    "observationCount": len(scored),
                    "requiredObservations": MIN_HISTORY_POINTS_FOR_FORECAST,
                    "averageCoveragePct": avg_cov,
                    "gateReason": f"Insufficient history ({len(scored)}/{MIN_HISTORY_POINTS_FOR_FORECAST} observations required before forecasting).",
                    "predictedNextScore": None,
                    "trendDirection": None,
                }
            )
            continue
        if avg_cov < MIN_COVERAGE_PCT_FOR_FORECAST:
            asset_forecasts.append(
                {
                    "scopeType": "asset",
                    "assetId": asset_id,
                    "label": asset.hostname,
                    "isPredicted": True,
                    "forecastAvailable": False,
                    "observationCount": len(scored),
                    "requiredObservations": MIN_HISTORY_POINTS_FOR_FORECAST,
                    "averageCoveragePct": avg_cov,
                    "gateReason": f"Telemetry coverage {avg_cov}% is below {MIN_COVERAGE_PCT_FOR_FORECAST}% forecasting threshold.",
                    "predictedNextScore": None,
                    "trendDirection": None,
                }
            )
            continue

        scores = [float(p.risk_score) for p in scored if p.risk_score is not None]
        slope = _linear_slope(scores)
        predicted = max(0, min(100, round(scores[-1] + slope)))
        direction = "Rising" if slope >= 2.0 else ("Improving" if slope <= -2.0 else "Stable")
        asset_forecasts.append(
            {
                "scopeType": "asset",
                "assetId": asset_id,
                "label": asset.hostname,
                "isPredicted": True,
                "estimateNotice": "Predicted Trend Estimate (Not Observed Fact)",
                "forecastAvailable": True,
                "observationCount": len(scored),
                "requiredObservations": MIN_HISTORY_POINTS_FOR_FORECAST,
                "averageCoveragePct": avg_cov,
                "gateReason": None,
                "latestObservedScore": round(scores[-1]),
                "slopePerObservation": round(slope, 2),
                "predictedNextScore": predicted,
                "trendDirection": direction,
            }
        )

    dept_forecasts: list[dict] = []
    for dept, pts in sorted(by_dept.items()):
        scored = [p for p in pts if p.risk_score is not None]
        avg_cov = round(sum(p.coverage_pct for p in pts) / len(pts)) if pts else 0
        if len(scored) < MIN_HISTORY_POINTS_FOR_FORECAST or avg_cov < MIN_COVERAGE_PCT_FOR_FORECAST:
            dept_forecasts.append(
                {
                    "scopeType": "department",
                    "department": dept,
                    "isPredicted": True,
                    "forecastAvailable": False,
                    "observationCount": len(scored),
                    "averageCoveragePct": avg_cov,
                    "gateReason": "Minimum history (>=4 points) and coverage (>=70%) gates not yet met.",
                    "predictedNextScore": None,
                }
            )
        else:
            scores = [float(p.risk_score) for p in scored if p.risk_score is not None]
            slope = _linear_slope(scores)
            dept_forecasts.append(
                {
                    "scopeType": "department",
                    "department": dept,
                    "isPredicted": True,
                    "estimateNotice": "Predicted Trend Estimate (Not Observed Fact)",
                    "forecastAvailable": True,
                    "observationCount": len(scored),
                    "averageCoveragePct": avg_cov,
                    "gateReason": None,
                    "latestObservedScore": round(scores[-1]),
                    "slopePerObservation": round(slope, 2),
                    "predictedNextScore": max(0, min(100, round(scores[-1] + slope))),
                    "trendDirection": "Rising" if slope >= 2.0 else ("Improving" if slope <= -2.0 else "Stable"),
                }
            )

    return {
        "assessmentId": assessment_id,
        "policy": {
            "minHistoryPoints": MIN_HISTORY_POINTS_FOR_FORECAST,
            "minCoveragePct": MIN_COVERAGE_PCT_FOR_FORECAST,
        },
        "assetForecasts": asset_forecasts,
        "departmentForecasts": dept_forecasts,
    }
