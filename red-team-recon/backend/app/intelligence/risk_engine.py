"""Explainable custom risk scoring, evidence-only threat intel modulation, and pure what-if simulation (Phase 5)."""

import uuid
from sqlalchemy.orm import Session
from app.intelligence.schemas import RISK_POLICY_VERSION
from app.models.db_models import (
    Asset,
    ConfigurationFinding,
    ConfigurationRule,
    RiskAssessment,
    RiskPolicy,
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

RISK_POLICY_V3 = "rtr.risk.v3.0"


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


def adjust_threat_context_with_intel(
    base_threat_score: int | None,
    *,
    is_kev: bool = False,
    epss_score: float | None = None,
) -> tuple[int | None, bool, str]:
    """Adjust threat context ONLY when verified KEV/EPSS evidence is present.
    Never fabricates threat context if both base score and advisory intel are missing.
    """
    valid_base = _valid_unit_score(base_threat_score)
    has_epss = epss_score is not None and isinstance(epss_score, (int, float)) and 0.0 <= epss_score <= 1.0
    if not is_kev and not (has_epss and epss_score >= 0.1):
        return valid_base, False, ""

    notes: list[str] = []
    # Never fabricate from scratch unless verified KEV confirms active exploitation
    if valid_base is None and not is_kev:
        return None, False, ""

    adjusted = valid_base if valid_base is not None else 75
    if is_kev:
        adjusted = max(adjusted + 15, 92)
        notes.append("CISA KEV confirmed exploited")
    if has_epss and epss_score >= 0.4:
        adjusted = max(adjusted, min(100, round(60 + epss_score * 35)))
        notes.append(f"EPSS={epss_score:.2f}")
    elif has_epss and epss_score >= 0.1:
        adjusted = min(100, adjusted + round(epss_score * 10))
        notes.append(f"EPSS={epss_score:.2f}")
    return min(100, adjusted), bool(notes), "; ".join(notes)


def compute_weighted_score(
    severity: str,
    criticality: str,
    exposure_score: int | None,
    threat_score: int | None,
    weights: dict[str, float] | None = None,
) -> tuple[int | None, int, dict[str, float], dict[str, float], bool, str]:
    """Compute weighted priority score preserving valid 0 and None factors.
    Unrecognized severity/criticality or out-of-range scores are excluded cleanly without
    hardcoded fallback guesses.
    """
    policy_weights = dict(weights or BASE_WEIGHTS)
    sev = SEVERITY_SCORES.get((severity or "").strip().upper())
    crit = CRITICALITY_SCORES.get((criticality or "").strip())
    exp = _valid_unit_score(exposure_score)
    thr = _valid_unit_score(threat_score)

    active: list[tuple[str, int, float]] = []
    omitted: list[str] = []
    if sev is not None:
        active.append(("severity", sev, policy_weights.get("severity", 0.40)))
    else:
        omitted.append(f"severity ({round(policy_weights.get('severity', 0.40) * 100)}%)")
    if crit is not None:
        active.append(("businessCriticality", crit, policy_weights.get("businessCriticality", 0.25)))
    else:
        omitted.append(f"businessCriticality ({round(policy_weights.get('businessCriticality', 0.25) * 100)}%)")
    if exp is not None:
        active.append(("observedExposure", exp, policy_weights.get("observedExposure", 0.20)))
    else:
        omitted.append(f"observedExposure ({round(policy_weights.get('observedExposure', 0.20) * 100)}%)")
    if thr is not None:
        active.append(("threatContext", thr, policy_weights.get("threatContext", 0.15)))
    else:
        omitted.append(f"threatContext ({round(policy_weights.get('threatContext', 0.15) * 100)}%)")

    total_weight = sum(w for _, _, w in active)
    if total_weight <= 0:
        return (
            None,
            0,
            dict(policy_weights),
            {k: 0.0 for k in policy_weights},
            True,
            " All risk factors missing, unrecognized, or out of valid 0-100 range; score cannot be computed.",
        )

    raw = sum(val * w for _, val, w in active) / total_weight
    coverage_pct = round(total_weight * 100)

    effective_weights = {
        k: (round(w / total_weight, 4) if any(ak == k for ak, _, _ in active) else 0.0)
        for k, w in policy_weights.items()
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
        dict(policy_weights),
        effective_weights,
        insufficient_evidence,
        note,
    )


def build_factor_breakdown(
    *,
    severity: str,
    severity_score: int | None,
    criticality: str,
    criticality_score: int | None,
    exposure_score: int | None,
    threat_score: int | None,
    orig_weights: dict[str, float],
    eff_weights: dict[str, float],
    intel_note: str = "",
) -> list[dict]:
    items = [
        ("severity", severity, severity_score, "Observed finding severity tier"),
        ("businessCriticality", criticality, criticality_score, "Asset operational criticality"),
        ("observedExposure", "Host listener scope", exposure_score, "Host interface exposure analysis"),
        (
            "threatContext",
            intel_note or "Threat intelligence applicability",
            threat_score,
            intel_note or "Verified CVE/KEV/EPSS and host posture alignment",
        ),
    ]
    out: list[dict] = []
    for key, raw_in, sc, rationale in items:
        bw = float(orig_weights.get(key, 0.0))
        ew = float(eff_weights.get(key, 0.0))
        contrib = round(sc * ew, 2) if sc is not None and ew > 0 else None
        out.append(
            {
                "factor": key,
                "rawInput": raw_in,
                "score": sc,
                "baseWeight": bw,
                "effectiveWeight": ew,
                "contribution": contrib,
                "status": "Observed" if sc is not None else "Missing/Excluded",
                "rationale": rationale,
            }
        )
    return out


def _resolve_risk_policy(db: Session, assessment_id: str) -> tuple[str, dict[str, float], int]:
    rp = db.query(RiskPolicy).filter(RiskPolicy.assessment_id == assessment_id).first()
    if rp is not None and isinstance(rp.weights_json, dict) and rp.weights_json:
        return rp.policy_version, dict(rp.weights_json), int(rp.risk_appetite_threshold)
    return RISK_POLICY_VERSION, dict(BASE_WEIGHTS), 70


def _appetite_status(score: int | None, threshold: int) -> str:
    if score is None:
        return "Unassessed"
    return "Above Tolerance" if score >= threshold else "Within Tolerance"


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
    policy_ver, policy_weights, appetite_threshold = _resolve_risk_policy(db, asset.assessment_id)

    for vf in vuln_findings:
        base_threat = threat_scores_by_vuln.get(vf.id)
        threat_score, kev_epss_applied, intel_note = adjust_threat_context_with_intel(
            base_threat,
            is_kev=bool(getattr(vf, "is_kev", False)),
            epss_score=getattr(vf, "epss_score", None),
        )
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
            vf.severity, asset.business_criticality, exposure_score, threat_score, weights=policy_weights
        )
        exp_desc = (
            "observedExposure=null"
            if exposure_score is None
            else f"observedExposure={exposure_score}/100 (eff={eff_w['observedExposure']:.2%})"
        )
        thr_desc = (
            "threatContext=null"
            if threat_score is None
            else f"threatContext={threat_score}/100 ['{vf.applicability_status}'{'; ' + intel_note if intel_note else ''}] (eff={eff_w['threatContext']:.2%})"
        )
        sev_val = SEVERITY_SCORES.get((vf.severity or "").strip().upper())
        crit_val = CRITICALITY_SCORES.get((asset.business_criticality or "").strip())
        breakdown = build_factor_breakdown(
            severity=vf.severity,
            severity_score=sev_val,
            criticality=asset.business_criticality,
            criticality_score=crit_val,
            exposure_score=exposure_score,
            threat_score=threat_score,
            orig_weights=orig_w,
            eff_weights=eff_w,
            intel_note=intel_note,
        )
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
            policy_version=policy_ver,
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
                f"(internal prioritization score, not official CVSS; policy {policy_ver}): "
                f"severity={sev_val if sev_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['severity']:.2%}), criticality={crit_val if crit_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['businessCriticality']:.2%}), {exp_desc}, {thr_desc}.{redist_note}"
            ),
            factor_breakdown_json=breakdown,
            kev_applied=bool(getattr(vf, "is_kev", False)) and kev_epss_applied,
            epss_signal=getattr(vf, "epss_score", None),
            appetite_status=_appetite_status(comp_score, appetite_threshold),
        )
        db.add(ra)
        risks.append(ra)

    failed_configs = [c for c in config_findings if c.result == "FAIL"]
    for cf in failed_configs:
        rule = rules.get(cf.rule_id)
        missing_factors = list(exposure_missing)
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
            cf.severity, asset.business_criticality, exposure_score, threat_score_cfg, weights=policy_weights
        )
        sev_val = SEVERITY_SCORES.get((cf.severity or "").strip().upper())
        crit_val = CRITICALITY_SCORES.get((asset.business_criticality or "").strip())
        exp_desc = (
            "observedExposure=null"
            if exposure_score is None
            else f"observedExposure={exposure_score}/100 (eff={eff_w['observedExposure']:.2%})"
        )
        exc_note = (
            f" Approved exception {cf.exception_id} documented (risk still scored until remediated)."
            if getattr(cf, "exception_status", None) == "Approved"
            else ""
        )
        breakdown = build_factor_breakdown(
            severity=cf.severity,
            severity_score=sev_val,
            criticality=asset.business_criticality,
            criticality_score=crit_val,
            exposure_score=exposure_score,
            threat_score=threat_score_cfg,
            orig_weights=orig_w,
            eff_weights=eff_w,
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
            policy_version=policy_ver,
            missing_factors_json=missing_factors,
            evidence_confidence="Moderate" if coverage_pct < 85 else "High",
            observation_id=observation_id,
            is_current=True,
            explanation=(
                f"Custom investigation priority {comp_score if comp_score is not None else 'Unassessed'}/100 "
                f"(internal prioritization score, not official CVSS; policy {policy_ver}): "
                f"failed rule {cf.rule_id} severity={sev_val if sev_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['severity']:.2%}), criticality={crit_val if crit_val is not None else 'Unknown'}/100 "
                f"(eff={eff_w['businessCriticality']:.2%}), {exp_desc}, threatContext=null (excluded).{redist_note}{exc_note}"
            ),
            factor_breakdown_json=breakdown,
            kev_applied=False,
            epss_signal=None,
            appetite_status=_appetite_status(comp_score, appetite_threshold),
        )
        db.add(ra)
        risks.append(ra)

    return risks


def run_what_if_simulation(
    risks_serialized: list[dict],
    *,
    weights: dict[str, float] | None = None,
    criticality_override: str | None = None,
    risk_appetite: int = 70,
    assume_patched_finding_ids: set[str] | None = None,
) -> dict:
    """Pure non-mutating what-if sensitivity analysis across serialized risk items."""
    patched = assume_patched_finding_ids or set()
    simulated_items: list[dict] = []
    total_before = 0
    count_before = 0
    total_after = 0
    count_after = 0
    above_before = 0
    above_after = 0

    for item in risks_serialized:
        orig_score = item.get("compositeScore")
        if isinstance(orig_score, int):
            total_before += orig_score
            count_before += 1
            if orig_score >= risk_appetite:
                above_before += 1

        if item.get("findingId") in patched:
            new_score = 0
            new_band = "Resolved (Simulated)"
            eff_w = dict(item.get("effectiveWeights") or BASE_WEIGHTS)
            cov_pct = item.get("scoreCoveragePercent", 0)
        else:
            crit = criticality_override or item.get("businessCriticality", "")
            new_score, cov_pct, _ow, eff_w, _insuf, _note = compute_weighted_score(
                severity=item.get("severity", ""),
                criticality=crit,
                exposure_score=item.get("observedExposureScore"),
                threat_score=item.get("threatContextScore"),
                weights=weights,
            )
            new_band = score_to_priority_band(new_score) if new_score is not None else "Insufficient Evidence"

        if isinstance(new_score, int):
            total_after += new_score
            count_after += 1
            if new_score >= risk_appetite:
                above_after += 1

        delta = (new_score - orig_score) if (isinstance(new_score, int) and isinstance(orig_score, int)) else None
        simulated_items.append(
            {
                "riskId": item["id"],
                "findingId": item["findingId"],
                "findingTitle": item["findingTitle"],
                "assetHostname": item.get("assetHostname", ""),
                "originalScore": orig_score,
                "originalBand": item.get("priorityBand"),
                "simulatedScore": new_score,
                "simulatedBand": new_band,
                "delta": delta,
                "coveragePercent": cov_pct,
                "effectiveWeights": eff_w,
                "appetiteStatus": _appetite_status(new_score, risk_appetite),
            }
        )

    return {
        "isSimulationOnly": True,
        "persistedChanges": False,
        "riskAppetiteThreshold": risk_appetite,
        "summary": {
            "averageScoreBefore": round(total_before / count_before, 1) if count_before else None,
            "averageScoreAfter": round(total_after / count_after, 1) if count_after else None,
            "aboveAppetiteBefore": above_before,
            "aboveAppetiteAfter": above_after,
            "itemsEvaluated": len(simulated_items),
        },
        "items": simulated_items,
    }
