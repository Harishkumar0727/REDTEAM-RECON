import uuid
from sqlalchemy.orm import Session
from app.intelligence.schemas import RISK_POLICY_VERSION
from app.models.db_models import (
    Asset,
    ConfigurationFinding,
    ConfigurationRule,
    RiskAssessment,
    VulnerabilityFinding,
)

SEVERITY_SCORES = {
    "CRITICAL": 95,
    "HIGH": 78,
    "MEDIUM": 52,
    "LOW": 25,
    "INFO": 10,
}

CRITICALITY_SCORES = {
    "Critical": 95,
    "High": 75,
    "Medium": 50,
    "Low": 25,
}

BASE_WEIGHTS = {
    "severity": 0.40,
    "businessCriticality": 0.25,
    "observedExposure": 0.20,
    "threatContext": 0.15,
}


def score_to_priority_band(score: int) -> str:
    if score >= 85:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def _valid_unit_score(value: int | float | None) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        if value != value or value == float("inf") or value == float("-inf"):
            return None
        if 0 <= value <= 100:
            return round(value)
    return None


def compute_weighted_score(
    severity: str,
    criticality: str,
    exposure_score: int | None,
    threat_score: int | None,
) -> tuple[int | None, int, dict[str, float], dict[str, float], bool, str]:
    """Compute weighted priority score (40/25/20/15) preserving valid 0 and None factors.
    Unrecognized severity/criticality or out-of-range scores are excluded cleanly without
    hardcoded fallback guesses.
    Returns:
        (score, coverage_pct, original_weights, effective_weights, insufficient_evidence, note)
    """
    sev = SEVERITY_SCORES.get((severity or "").strip().upper())
    crit = CRITICALITY_SCORES.get((criticality or "").strip())
    exp = _valid_unit_score(exposure_score)
    thr = _valid_unit_score(threat_score)

    active: list[tuple[str, int, float]] = []
    omitted: list[str] = []
    if sev is not None:
        active.append(("severity", sev, BASE_WEIGHTS["severity"]))
    else:
        omitted.append("severity (40%)")
    if crit is not None:
        active.append(("businessCriticality", crit, BASE_WEIGHTS["businessCriticality"]))
    else:
        omitted.append("businessCriticality (25%)")
    if exp is not None:
        active.append(("observedExposure", exp, BASE_WEIGHTS["observedExposure"]))
    else:
        omitted.append("observedExposure (20%)")
    if thr is not None:
        active.append(("threatContext", thr, BASE_WEIGHTS["threatContext"]))
    else:
        omitted.append("threatContext (15%)")

    total_weight = sum(w for _, _, w in active)
    if total_weight <= 0:
        return (
            None,
            0,
            dict(BASE_WEIGHTS),
            {k: 0.0 for k in BASE_WEIGHTS},
            True,
            " All risk factors missing, unrecognized, or out of valid 0-100 range; score cannot be computed.",
        )

    raw = sum(val * w for _, val, w in active) / total_weight
    coverage_pct = round(total_weight * 100)

    effective_weights = {
        k: (round(w / total_weight, 4) if any(ak == k for ak, _, _ in active) else 0.0)
        for k, w in BASE_WEIGHTS.items()
    }
    insufficient_evidence = coverage_pct < 70

    note = ""
    if omitted:
        note = (
            f" Unknown/invalid factor(s) [{', '.join(omitted)}] preserved as null and excluded; "
            f"remaining factor weights normalized across {coverage_pct}% coverage."
        )
    return (
        round(raw),
        coverage_pct,
        dict(BASE_WEIGHTS),
        effective_weights,
        insufficient_evidence,
        note,
    )


def evaluate_risks(
    db: Session,
    *,
    asset: Asset,
    observation_id: str,
    vuln_findings: list[VulnerabilityFinding],
    threat_scores_by_vuln: dict[str, int | None],
    config_findings: list[ConfigurationFinding],
    exposure_score: int | None,
    exposure_missing: list[str],
) -> list[RiskAssessment]:
    """Generate explainable custom investigation-priority RiskAssessment items."""
    risks: list[RiskAssessment] = []
    rules = {r.rule_id: r for r in db.query(ConfigurationRule).all()}

    for vf in vuln_findings:
        threat_score = threat_scores_by_vuln.get(vf.id)
        missing_factors = list(exposure_missing)
        if threat_score is None:
            missing_factors.append("Verified threat applicability context")

        (
            comp_score,
            coverage_pct,
            orig_w,
            eff_w,
            insufficient_ev,
            redist_note,
        ) = compute_weighted_score(
            vf.severity, asset.business_criticality, exposure_score, threat_score
        )
        exp_desc = (
            "observedExposure=null"
            if exposure_score is None
            else f"observedExposure={exposure_score}/100 (eff={eff_w['observedExposure']:.2%})"
        )
        thr_desc = (
            "threatContext=null"
            if threat_score is None
            else f"threatContext={threat_score}/100 ['{vf.applicability_status}'] (eff={eff_w['threatContext']:.2%})"
        )
        sev_val = SEVERITY_SCORES.get((vf.severity or "").strip().upper())
        crit_val = CRITICALITY_SCORES.get((asset.business_criticality or "").strip())
        ra = RiskAssessment(
            id=f"RISK-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            finding_id=vf.id,
            evidence_id=vf.evidence_id,
            finding_title=f"{vf.reference_id}: {vf.affected_product} {vf.installed_version}",
            finding_type="Vulnerability",
            severity=vf.severity,
            business_criticality=asset.business_criticality,
            severity_score=sev_val,
            business_criticality_score=crit_val,
            observed_exposure_score=exposure_score,
            threat_context_score=threat_score,
            original_weights_json=orig_w,
            effective_weights_json=eff_w,
            composite_score=comp_score,
            priority_band=score_to_priority_band(comp_score) if comp_score is not None else "Insufficient Evidence",
            score_coverage_percent=coverage_pct,
            insufficient_evidence=insufficient_ev,
            policy_version=RISK_POLICY_VERSION,
            missing_factors_json=missing_factors,
            evidence_confidence=(
                "Limited"
                if coverage_pct < 85
                else "Moderate"
                if vf.applicability_status == "NEEDS_VERIFICATION"
                else "High"
            ),
            observation_id=observation_id,
            is_current=True,
            explanation=(
                f"Custom investigation priority {comp_score if comp_score is not None else 'Unassessed'}/100 "
                f"(internal prioritization score, not official CVSS; policy {RISK_POLICY_VERSION}): "
                f"severity={sev_val if sev_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['severity']:.2%}), criticality={crit_val if crit_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['businessCriticality']:.2%}), {exp_desc}, {thr_desc}.{redist_note}"
            ),
        )
        db.add(ra)
        risks.append(ra)

    failed_configs = [c for c in config_findings if c.result == "FAIL"]
    for cf in failed_configs:
        rule = rules.get(cf.rule_id)
        missing_factors = list(exposure_missing)
        # No arbitrary default threat context score for configuration rules; omit and renormalize cleanly.
        threat_score_cfg: int | None = None
        missing_factors.append("Baseline threat applicability context")
        (
            comp_score,
            coverage_pct,
            orig_w,
            eff_w,
            insufficient_ev,
            redist_note,
        ) = compute_weighted_score(
            cf.severity, asset.business_criticality, exposure_score, threat_score_cfg
        )
        sev_val = SEVERITY_SCORES.get((cf.severity or "").strip().upper())
        crit_val = CRITICALITY_SCORES.get((asset.business_criticality or "").strip())
        exp_desc = (
            "observedExposure=null"
            if exposure_score is None
            else f"observedExposure={exposure_score}/100 (eff={eff_w['observedExposure']:.2%})"
        )
        ra = RiskAssessment(
            id=f"RISK-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            finding_id=cf.id,
            evidence_id=cf.evidence_id,
            finding_title=f"{cf.rule_id}: {rule.rule_title if rule else cf.rule_id}",
            finding_type="Configuration",
            severity=cf.severity,
            business_criticality=asset.business_criticality,
            severity_score=sev_val,
            business_criticality_score=crit_val,
            observed_exposure_score=exposure_score,
            threat_context_score=threat_score_cfg,
            original_weights_json=orig_w,
            effective_weights_json=eff_w,
            composite_score=comp_score,
            priority_band=score_to_priority_band(comp_score) if comp_score is not None else "Insufficient Evidence",
            score_coverage_percent=coverage_pct,
            insufficient_evidence=insufficient_ev,
            policy_version=RISK_POLICY_VERSION,
            missing_factors_json=missing_factors,
            evidence_confidence="Moderate" if coverage_pct < 85 else "High",
            observation_id=observation_id,
            is_current=True,
            explanation=(
                f"Custom investigation priority {comp_score if comp_score is not None else 'Unassessed'}/100 "
                f"(internal prioritization score, not official CVSS; policy {RISK_POLICY_VERSION}): "
                f"failed rule {cf.rule_id} severity={sev_val if sev_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['severity']:.2%}), criticality={crit_val if crit_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['businessCriticality']:.2%}), {exp_desc}, threatContext=null (excluded).{redist_note}"
            ),
        )
        db.add(ra)
        risks.append(ra)

    return risks
