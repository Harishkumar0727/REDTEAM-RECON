from app.intelligence.risk_engine import score_to_priority_band
from app.models.db_models import (
    Asset,
    AssetCoverageRecord,
    CorrelatedFinding,
    RiskAssessment,
)


def compute_asset_priority_rollup(
    *,
    asset: Asset,
    risks: list[RiskAssessment],
    correlated_findings: list[CorrelatedFinding],
    coverage: AssetCoverageRecord,
    has_incomplete_signals: bool,
) -> tuple[int | None, str, str, str]:
    """Compute explainable asset-level investigation priority without summing findings
    or inflating numeric scores with arbitrary double-counting correlation bonuses.
    Cross-layer correlations are surfaced transparently in triage rationale and ordering context.
    Returns: (risk_score, investigation_priority, assessment_posture, aggregation_rationale)
    """
    valid_scores = [r.composite_score for r in risks if r.composite_score is not None]
    if valid_scores:
        final_score = max(valid_scores)
        high_corr = [
            c for c in correlated_findings if c.investigation_priority in ("Critical", "High")
        ]
        priority_band = score_to_priority_band(final_score)
        posture = (
            "Partially Assessed" if has_incomplete_signals else "Assessed - Findings Identified"
        )
        corr_note = (
            f" ({len(high_corr)} high-priority correlation rule(s) active for triage ordering: "
            f"{', '.join(c.correlation_rule_id for c in high_corr)}; 0 artificial numeric uplift applied)"
            if high_corr
            else " (0 high-priority cross-engine correlation triggers)"
        )
        rationale = (
            f"Anchored on highest verified finding score {final_score}/100 across {len(valid_scores)} scored item(s)"
            f"{corr_note}. Assessment coverage: collection={coverage.collection_coverage_pct}%, "
            f"config={coverage.config_coverage_pct}%, versionParseability={coverage.vulnerability_coverage_pct}%, "
            f"catalogCoverage={coverage.catalog_coverage_pct}%, riskFactors="
            f"{f'{coverage.risk_factor_coverage_pct}%' if coverage.risk_factor_coverage_pct is not None else 'N/A (0 risks)'}."
        )
        return final_score, priority_band, posture, rationale

    if len(risks) > 0:
        rationale = (
            f"{len(risks)} finding(s) recorded on {asset.hostname}, but all input scoring factors were "
            "missing/unrecognized; composite asset risk score kept null (Insufficient Evidence)."
        )
        return None, "Insufficient Evidence", "Insufficient Evidence", rationale

    if coverage.collection_coverage_pct == 0:
        rationale = (
            f"No observation telemetry categories were collected for {asset.hostname}; asset has not been assessed."
        )
        return None, "Insufficient Evidence", "Not Assessed", rationale

    if has_incomplete_signals:
        rationale = (
            f"Zero findings identified on {asset.hostname}, but telemetry coverage is incomplete "
            f"(collection={coverage.collection_coverage_pct}%, config={coverage.config_coverage_pct}%, "
            f"versionParseability={coverage.vulnerability_coverage_pct}%); absence of findings does not prove security."
        )
        return None, "Insufficient Evidence", "Insufficient Evidence", rationale

    rationale = (
        f"Assessed with complete collection & baseline coverage (collection={coverage.collection_coverage_pct}%, "
        f"config={coverage.config_coverage_pct}%, catalogCoverage={coverage.catalog_coverage_pct}%) and 0 identified findings on {asset.hostname}."
    )
    return 0, "Low", "Assessed - No Identified Findings", rationale
