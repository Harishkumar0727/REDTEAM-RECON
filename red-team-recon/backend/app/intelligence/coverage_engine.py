from datetime import datetime, timezone
import uuid
from sqlalchemy.orm import Session

from app.intelligence.schemas import NormalizedObservation
from app.intelligence.vulnerability_engine import VulnerabilityEvaluationResult
from app.models.db_models import (
    Asset,
    AssetCoverageRecord,
    ConfigurationFinding,
    RiskAssessment,
    VulnerabilityReference,
)

EXPECTED_TELEMETRY_CATEGORIES = (
    "operating_system",
    "hardware",
    "network_interfaces",
    "installed_software",
    "running_processes",
    "system_services",
    "security_configuration",
    "access_policy",
)


def evaluate_asset_coverage(
    db: Session,
    *,
    asset: Asset,
    norm: NormalizedObservation,
    observation_id: str,
    config_findings: list[ConfigurationFinding],
    vuln_result: VulnerabilityEvaluationResult,
    risks: list[RiskAssessment],
) -> AssetCoverageRecord:
    """Compute explicit, separate coverage metrics with clear denominators across 5 dimensions:
    1. Collection Coverage (distinguishes collected empty results from missing/failed/unsupported)
    2. Configuration Assessment Coverage
    3. Software Version Availability & Parseability
    4. Vulnerability Catalog Coverage & Advisory Evaluation / Patch Context Availability
    5. Risk Factor Coverage (nullable / Not Applicable when 0 risk records exist)
    """
    db.query(AssetCoverageRecord).filter(
        AssetCoverageRecord.asset_id == asset.id,
        AssetCoverageRecord.observation_id == observation_id,
    ).delete()
    db.query(AssetCoverageRecord).filter(
        AssetCoverageRecord.asset_id == asset.id,
        AssetCoverageRecord.observation_id != observation_id,
        AssetCoverageRecord.is_current.is_(True),
    ).update({"is_current": False}, synchronize_session=False)
    db.flush()

    cat_statuses = dict(norm.category_statuses or {})
    if not cat_statuses:
        cat_statuses = {
            "operating_system": "Collected" if norm.os_name else "NotCollected",
            "hardware": "Collected" if norm.hardware else "NotCollected",
            "network_interfaces": "Collected" if norm.interfaces else "NotCollected",
            "installed_software": "Collected" if norm.software else ("Empty" if norm.collection_status == "Complete" else "NotCollected"),
            "running_processes": "Collected" if norm.processes else ("Empty" if norm.collection_status == "Complete" else "NotCollected"),
            "system_services": "Collected" if norm.services else ("Empty" if norm.collection_status == "Complete" else "NotCollected"),
            "security_configuration": "Collected" if norm.security_configs else ("Empty" if norm.collection_status == "Complete" else "NotCollected"),
            "access_policy": "Collected" if norm.access_policy else "NotCollected",
        }

    applicable_cats = [
        k for k in EXPECTED_TELEMETRY_CATEGORIES
        if cat_statuses.get(k, "NotCollected") not in ("NotApplicable", "Unsupported")
    ]
    collected_cats = [
        k for k in applicable_cats
        if cat_statuses.get(k) in ("Collected", "Complete", "Partial", "Empty")
    ]
    partial_cats = [k for k in applicable_cats if cat_statuses.get(k) == "Partial"]
    empty_collected_cats = [k for k in applicable_cats if cat_statuses.get(k) == "Empty"]
    missing_or_failed_cats = [
        k for k in applicable_cats if cat_statuses.get(k) in ("NotCollected", "Failed")
    ]
    collection_pct = (
        round((len(collected_cats) / len(applicable_cats)) * 100) if applicable_cats else 0
    )

    applicable_cfgs = [c for c in config_findings if c.result != "NOT_APPLICABLE"]
    evaluated_cfgs = [c for c in applicable_cfgs if c.result in ("PASS", "FAIL")]
    unknown_cfgs = [c for c in applicable_cfgs if c.result == "UNKNOWN"]
    config_pct = (
        round((len(evaluated_cfgs) / len(applicable_cfgs)) * 100)
        if applicable_cfgs
        else 0
    )

    total_sw = len(norm.software)
    available_sw = [s for s in norm.software if s.version_status != "Unknown"]
    valid_sw = [s for s in norm.software if s.version_valid]
    invalid_sw = [s for s in norm.software if not s.version_valid]

    catalog_refs = db.query(VulnerabilityReference).all()
    alias_set: set[str] = set()
    for ref in catalog_refs:
        alias_set.add(ref.product.lower())
        alias_set.update(a.lower() for a in (ref.product_aliases_json or []))

    in_catalog_all = [s for s in norm.software if s.normalized_name in alias_set]
    in_catalog_valid = [s for s in valid_sw if s.normalized_name in alias_set]

    sw_status = cat_statuses.get("installed_software", "NotCollected")
    if total_sw == 0:
        ver_avail_pct: int | None = None
        ver_parse_pct = 100 if sw_status == "Empty" else 0
        catalog_pct = 0
        advisory_eval_pct: int | None = None
    else:
        ver_avail_pct = round((len(available_sw) / total_sw) * 100)
        ver_parse_pct = round((len(valid_sw) / total_sw) * 100)
        catalog_pct = round((len(in_catalog_all) / total_sw) * 100)
        advisory_eval_pct = (
            round((len(in_catalog_valid) / len(in_catalog_all)) * 100)
            if in_catalog_all
            else None
        )

    matched_findings = vuln_result.findings
    patch_ctx_pct: int | None = (
        round((sum(1 for vf in matched_findings if bool((vf.patch_context or "").strip())) / len(matched_findings)) * 100)
        if matched_findings
        else None
    )

    if risks:
        risk_pct: int | None = round(sum(r.score_coverage_percent for r in risks) / len(risks))
        risk_status = "Evaluated"
    else:
        risk_pct = None
        risk_status = "Not Applicable (0 finding-level risk items)"

    details = {
        "collection": {
            "received": len(collected_cats),
            "expected": len(applicable_cats),
            "presentCategories": collected_cats,
            "partialCategories": partial_cats,
            "emptyCollectedCategories": empty_collected_cats,
            "missingOrFailedCategories": missing_or_failed_cats,
            "categoryStatuses": cat_statuses,
            "collectionStatus": norm.collection_status,
        },
        "configuration": {
            "evaluated": len(evaluated_cfgs),
            "applicable": len(applicable_cfgs),
            "unknownCount": len(unknown_cfgs),
            "notApplicableCount": len(config_findings) - len(applicable_cfgs),
        },
        "vulnerability": {
            "totalSoftware": total_sw,
            "versionAvailableSoftware": len(available_sw),
            "versionAvailabilityPercent": ver_avail_pct,
            "validVersionSoftware": len(valid_sw),
            "versionParseabilityPercent": ver_parse_pct,
            "unsupportedVersionCount": len(invalid_sw),
            "catalogTrackedProducts": len(in_catalog_all),
            "catalogProductCoveragePercent": catalog_pct,
            "catalogTrackedParseableProducts": len(in_catalog_valid),
            "advisoryEvaluationCoveragePercent": advisory_eval_pct,
            "patchContextAvailabilityPercent": patch_ctx_pct,
            "hasInsufficientVersions": vuln_result.has_insufficient_versions,
            "denominatorNote": (
                f"{len(valid_sw)}/{total_sw} software items have parseable versions ({ver_parse_pct}%); "
                f"{len(in_catalog_all)}/{total_sw} installed software products exist in local advisory catalog ({catalog_pct}%)."
            ),
        },
        "riskFactors": {
            "status": risk_status,
            "assessedFindings": len(risks),
            "averageCoveragePercent": risk_pct,
        },
    }

    rec = AssetCoverageRecord(
        id=f"COV-{uuid.uuid4().hex[:12].upper()}",
        assessment_id=asset.assessment_id,
        asset_id=asset.id,
        observation_id=observation_id,
        is_current=True,
        collection_coverage_pct=collection_pct,
        config_coverage_pct=config_pct,
        vulnerability_coverage_pct=ver_parse_pct,
        catalog_coverage_pct=catalog_pct,
        risk_factor_coverage_pct=risk_pct,
        details_json=details,
        evaluated_at=datetime.now(timezone.utc),
    )
    db.add(rec)
    return rec


def compute_assessment_coverage(db: Session, assessment_id: str) -> dict:
    """Aggregate asset coverage metrics cleanly without inflating or distorting unavailable metrics."""
    rows = (
        db.query(AssetCoverageRecord)
        .filter(
            AssetCoverageRecord.assessment_id == assessment_id,
            AssetCoverageRecord.is_current.is_(True),
        )
        .all()
    )
    if not rows:
        return {
            "assetCount": 0,
            "collectionCoveragePercent": 0,
            "configurationCoveragePercent": 0,
            "vulnerabilityVersionCoveragePercent": 0,
            "catalogProductCoveragePercent": 0,
            "riskFactorCoveragePercent": None,
            "riskFactorApplicableAssets": 0,
            "riskFactorNotApplicableAssets": 0,
            "assetsWithCoverageGaps": 0,
            "definition": "No current asset coverage records exist in this assessment.",
        }

    n = len(rows)
    risk_vals = [r.risk_factor_coverage_pct for r in rows if r.risk_factor_coverage_pct is not None]
    gaps = sum(
        1
        for r in rows
        if r.collection_coverage_pct < 100
        or r.config_coverage_pct < 100
        or r.vulnerability_coverage_pct < 100
        or (r.risk_factor_coverage_pct is not None and r.risk_factor_coverage_pct < 80)
    )
    return {
        "assetCount": n,
        "collectionCoveragePercent": round(sum(r.collection_coverage_pct for r in rows) / n),
        "configurationCoveragePercent": round(sum(r.config_coverage_pct for r in rows) / n),
        "vulnerabilityVersionCoveragePercent": round(sum(r.vulnerability_coverage_pct for r in rows) / n),
        "catalogProductCoveragePercent": round(sum(r.catalog_coverage_pct for r in rows) / n),
        "riskFactorCoveragePercent": round(sum(risk_vals) / len(risk_vals)) if risk_vals else None,
        "riskFactorApplicableAssets": len(risk_vals),
        "riskFactorNotApplicableAssets": n - len(risk_vals),
        "assetsWithCoverageGaps": gaps,
        "definition": (
            "Independent unweighted means distinguishing telemetry collection, config evaluation, "
            "software version parseability, local catalog product coverage, and applicable risk factor coverage."
        ),
    }
