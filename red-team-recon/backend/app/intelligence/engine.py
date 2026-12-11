from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.intelligence.asset_priority import compute_asset_priority_rollup
from app.intelligence.attack_path_engine import persist_asset_graph_elements
from app.intelligence.attack_surface import analyze_attack_surface
from app.intelligence.configuration_engine import evaluate_configurations
from app.intelligence.correlation_engine import evaluate_correlations
from app.intelligence.coverage_engine import evaluate_asset_coverage
from app.intelligence.finding_lifecycle import sync_finding_lifecycles
from app.intelligence.normalizer import normalize_observation
from app.intelligence.relationship_engine import build_relationships
from app.intelligence.risk_engine import compute_weighted_score, evaluate_risks, score_to_priority_band
from app.intelligence.schemas import ANALYSIS_POLICY_VERSION, NormalizedObservation
from app.intelligence.vulnerability_engine import correlate_vulnerabilities
from app.models.db_models import (
    Asset,
    AssetObservation,
    AttackSurfaceExposure,
    ConfigurationFinding,
    EvidenceRecord,
    InfrastructureRelationship,
    LocalNetworkObservation,
    NetworkInterfaceObservation,
    NetworkSegment,
    OperatingSystemObservation,
    RiskAssessment,
    SecurityConfigObservation,
    ServiceObservation,
    SoftwareObservation,
    VulnerabilityFinding,
)
from app.schemas.ingestion import EndpointObservationIngestion


def _reconstruct_norm_from_db(db: Session, asset: Asset) -> tuple[NormalizedObservation, str]:
    latest_obs = (
        db.query(AssetObservation)
        .filter(
            AssetObservation.asset_id == asset.id,
            AssetObservation.is_superseded.is_(False),
        )
        .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
        .first()
    )
    if latest_obs is None:
        latest_obs = (
            db.query(AssetObservation)
            .filter(AssetObservation.asset_id == asset.id)
            .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
            .first()
        )
    if latest_obs is None or not latest_obs.raw_evidence_json:
        raise RuntimeError(f"No stored observation payload found for asset '{asset.id}'")
    payload = EndpointObservationIngestion.model_validate(latest_obs.raw_evidence_json)
    return normalize_observation(payload), latest_obs.id


def run_recon_intelligence_for_asset(
    db: Session,
    asset: Asset,
    norm: NormalizedObservation | None = None,
    observation_id: str | None = None,
    obs_time: datetime | None = None,
    collection_status: str | None = None,
) -> dict:
    """Execute deterministic end-to-end reconnaissance intelligence for an asset.

    Pipeline:
    1. Clear prior derived intelligence & evidence for idempotent processing/reprocessing.
    2. Evaluate OS-aware configuration baseline rules (12 rules, missing -> UNKNOWN).
    3. Analyze passive host-side attack surface listener exposures & evidence.
    4. Correlate software observations against verified CVE catalog (range + vendor + config context).
    5. Compute weighted investigation-priority risk assessments (40/25/20/15, no hidden fabrication).
    6. Generate evidence-backed infrastructure relationships (no invented host-to-host edges).
    7. Persist asset overall risk rollup & deterministic lifecycle state.
    """
    if norm is None or observation_id is None:
        reconstructed_norm, reconstructed_obs_id = _reconstruct_norm_from_db(db, asset)
        norm = norm or reconstructed_norm
        observation_id = observation_id or reconstructed_obs_id

    effective_obs_time = obs_time or norm.collected_at or datetime.now(timezone.utc)
    effective_collection_status = collection_status or norm.collection_status

    # Preserve historical derived artifacts & evidence from prior observations;
    # delete ONLY records belonging to the exact same observation_id (idempotent reprocessing).
    now = datetime.now(timezone.utc)
    for model in (
        RiskAssessment,
        InfrastructureRelationship,
        VulnerabilityFinding,
        ConfigurationFinding,
        AttackSurfaceExposure,
    ):
        db.query(model).filter(
            model.asset_id == asset.id,
            model.observation_id == observation_id,
        ).delete()
        db.query(model).filter(
            model.asset_id == asset.id,
            model.observation_id != observation_id,
            model.is_current.is_(True),
        ).update({"is_current": False}, synchronize_session=False)

    db.query(EvidenceRecord).filter(
        EvidenceRecord.asset_id == asset.id,
        EvidenceRecord.observation_id == observation_id,
    ).delete()
    db.query(EvidenceRecord).filter(
        EvidenceRecord.asset_id == asset.id,
        EvidenceRecord.observation_id != observation_id,
        EvidenceRecord.is_current.is_(True),
    ).update({"is_current": False, "superseded_at": now}, synchronize_session=False)
    db.flush()

    segment = db.get(NetworkSegment, asset.segment_id)
    software_rows = (
        db.query(SoftwareObservation)
        .filter(SoftwareObservation.asset_id == asset.id)
        .all()
    )
    service_rows = (
        db.query(ServiceObservation)
        .filter(ServiceObservation.asset_id == asset.id)
        .all()
    )
    local_net_rows = (
        db.query(LocalNetworkObservation)
        .filter(LocalNetworkObservation.asset_id == asset.id)
        .all()
    )
    interface_rows = (
        db.query(NetworkInterfaceObservation)
        .filter(NetworkInterfaceObservation.asset_id == asset.id)
        .all()
    )

    # 1. OS-aware configuration baseline analysis
    config_findings, firewall_enabled, unknown_cfg_count = evaluate_configurations(
        db,
        asset=asset,
        norm=norm,
        observation_id=observation_id,
    )

    # 2. Passive attack surface exposure analysis
    exposures, exposure_score, exposure_missing = analyze_attack_surface(
        db,
        asset=asset,
        norm=norm,
        observation_id=observation_id,
        service_rows=service_rows,
        local_net_rows=local_net_rows,
        segment=segment,
    )

    has_all_interfaces = any(e.listen_scope == "AllInterfaces" for e in exposures)

    # 3. Deterministic software-to-CVE vulnerability correlation
    vuln_result = correlate_vulnerabilities(
        db,
        asset=asset,
        norm=norm,
        observation_id=observation_id,
        software_rows=software_rows,
        firewall_enabled=firewall_enabled,
        has_all_interfaces=has_all_interfaces,
        exposure_score=exposure_score,
    )

    # 4. Weighted custom investigation priority scoring
    risks = evaluate_risks(
        db,
        asset=asset,
        observation_id=observation_id,
        vuln_findings=vuln_result.findings,
        threat_scores_by_vuln=vuln_result.threat_scores_by_finding,
        config_findings=config_findings,
        exposure_score=exposure_score,
        exposure_missing=exposure_missing,
    )

    # 5. Cross-engine correlation indicators
    correlated_findings = evaluate_correlations(
        db,
        asset=asset,
        norm=norm,
        observation_id=observation_id,
        vuln_findings=vuln_result.findings,
        config_findings=config_findings,
        exposures=exposures,
    )

    # 6. Evidence-backed relationship mapping & typed graph elements (Phase 6)
    relationships = build_relationships(
        db,
        asset=asset,
        norm=norm,
        observation_id=observation_id,
        interface_rows=interface_rows,
        software_rows=software_rows,
        service_rows=service_rows,
        local_net_rows=local_net_rows,
        vuln_findings=vuln_result.findings,
        config_findings=config_findings,
    )
    persist_asset_graph_elements(
        db,
        asset=asset,
        observation_id=observation_id,
        collected_at=effective_obs_time,
        segment=segment,
        software_rows=software_rows,
        service_rows=service_rows,
        exposures=exposures,
        vuln_findings=vuln_result.findings,
        config_findings=config_findings,
    )

    # 7. Separate multi-dimension assessment coverage & stable finding lifecycle sync
    coverage_rec = evaluate_asset_coverage(
        db,
        asset=asset,
        norm=norm,
        observation_id=observation_id,
        config_findings=config_findings,
        vuln_result=vuln_result,
        risks=risks,
    )
    lifecycles = sync_finding_lifecycles(
        db,
        asset=asset,
        observation_id=observation_id,
        observed_at=effective_obs_time,
        collection_status=effective_collection_status,
        vuln_findings=vuln_result.findings,
        config_findings=config_findings,
        software_names={s.normalized_name for s in norm.software},
    )

    # 8. Explainable asset-level priority rollup & posture separation
    config_failures = sum(1 for c in config_findings if c.result == "FAIL")
    has_incomplete_signals = (
        effective_collection_status != "Complete"
        or coverage_rec.collection_coverage_pct < 100
        or unknown_cfg_count > 0
        or vuln_result.has_insufficient_versions
        or any(s.version_status == "Invalid observation" for s in norm.software)
    )

    asset.vulnerability_count = len(vuln_result.findings)
    asset.config_failure_count = config_failures
    asset.findings_count = asset.vulnerability_count + config_failures

    final_score, priority_band, posture, rationale = compute_asset_priority_rollup(
        asset=asset,
        risks=risks,
        correlated_findings=correlated_findings,
        coverage=coverage_rec,
        has_incomplete_signals=has_incomplete_signals,
    )
    asset.risk_score = final_score
    asset.investigation_priority = priority_band
    asset.assessment_posture = posture
    asset.aggregation_rationale = rationale

    # Determine honest processing lifecycle state vs coverage gaps
    lifecycle_status = "COMPLETED"
    if (
        effective_collection_status != "Complete"
        or vuln_result.has_insufficient_versions
        or any(s.version_status == "Invalid observation" for s in norm.software)
    ):
        lifecycle_status = "PARTIALLY_COMPLETED"

    return {
        "policyVersion": ANALYSIS_POLICY_VERSION,
        "lifecycleStatus": lifecycle_status,
        "assessmentPosture": asset.assessment_posture,
        "vulnerabilities": len(vuln_result.findings),
        "configFailures": config_failures,
        "configUnknown": unknown_cfg_count,
        "exposures": len(exposures),
        "correlations": len(correlated_findings),
        "lifecyclesSynced": len(lifecycles),
        "riskScore": asset.risk_score,
        "investigationPriority": asset.investigation_priority,
        "relationships": len(relationships),
        "evaluationLog": vuln_result.evaluation_log,
        "normalizationWarnings": norm.normalization_warnings,
    }


__all__ = [
    "ANALYSIS_POLICY_VERSION",
    "compute_weighted_score",
    "run_recon_intelligence_for_asset",
    "score_to_priority_band",
]
