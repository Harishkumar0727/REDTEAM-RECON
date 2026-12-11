from sqlalchemy.orm import Session

from app.models.db_models import (
    Asset,
    ConfigurationFinding,
    ConfigurationRule,
    VulnerabilityFinding,
    VulnerabilityReference,
)


def _norm_asset_dict(a) -> dict:
    if isinstance(a, dict):
        return a
    return {"id": a.id, "hostname": a.hostname}


def _norm_vuln_dict(v) -> dict:
    if isinstance(v, dict):
        return v
    return {
        "id": v.id,
        "assetId": v.asset_id,
        "referenceId": v.reference_id,
        "affectedProduct": v.affected_product,
        "installedVersion": v.installed_version,
        "investigationPriority": v.investigation_priority,
        "evidenceId": v.evidence_id,
        "softwareEvidenceId": v.software_evidence_id,
    }


def _norm_cfg_dict(c) -> dict:
    if isinstance(c, dict):
        return c
    return {
        "id": c.id,
        "assetId": c.asset_id,
        "ruleId": c.rule_id,
        "result": c.result,
        "severity": c.severity,
        "observedValue": c.observed_value,
        "expectedValue": c.expected_value,
        "evidenceId": c.evidence_id,
    }


def build_remediation_from_records(
    db: Session,
    assessment_id: str,
    *,
    assets: list,
    vulns: list,
    cfgs: list,
) -> dict:
    """Compute strictly defensive grouped & per-finding remediation from a pre-scoped
    (and optionally snapshot-frozen and report-filtered) list of assets, vulnerabilities, and configs.
    """
    assets_map = {item["id"]: item for item in (_norm_asset_dict(a) for a in assets)}
    refs_map = {r.reference_id: r for r in db.query(VulnerabilityReference).all()}
    rules_map = {r.rule_id: r for r in db.query(ConfigurationRule).all()}

    finding_actions: list[dict] = []
    grouped: dict[str, dict] = {}

    for raw_v in vulns:
        v = _norm_vuln_dict(raw_v)
        asset = assets_map.get(v["assetId"])
        if not asset:
            continue
        ref_id = v["referenceId"]
        ref = refs_map.get(ref_id)
        action_text = (
            ref.defensive_recommendation
            if ref
            else f"Verify package updates for {v['affectedProduct']} ({v['installedVersion']})."
        )
        verification = (
            f"Confirm {v['affectedProduct']} package meets patched version >= "
            f"{ref.patched_version if ref else 'latest vendor advisory'} or verified distribution security backport."
        )
        limitation = (
            ref.applicability_limitation
            if ref
            else "Passive version match does not prove active runtime exploitability."
        )
        item = {
            "findingId": v["id"],
            "findingType": "Vulnerability",
            "referenceOrRuleId": ref_id,
            "assetId": v["assetId"],
            "assetHostname": asset["hostname"],
            "observedIssue": f"{v['affectedProduct']} {v['installedVersion']} matched {ref_id}",
            "supportingEvidence": [e for e in (v.get("evidenceId"), v.get("softwareEvidenceId")) if e],
            "recommendedAction": action_text,
            "priority": v["investigationPriority"],
            "verificationGuidance": verification,
            "applicableReference": ref.reference_url if ref else ref_id,
            "limitations": limitation,
        }
        finding_actions.append(item)

        gkey = f"VULN::{ref_id}"
        grp = grouped.setdefault(
            gkey,
            {
                "groupKey": gkey,
                "category": "Software Patch & Backport Review",
                "referenceOrRuleId": ref_id,
                "title": f"Review vendor-supported updates for {v['affectedProduct']} ({ref_id})",
                "recommendedAction": action_text,
                "verificationGuidance": verification,
                "priority": v["investigationPriority"],
                "applicableReference": ref.reference_url if ref else ref_id,
                "limitations": limitation,
                "affectedAssetIds": [],
                "affectedHostnames": [],
                "findingIds": [],
                "evidenceReferences": [],
            },
        )
        if v["assetId"] not in grp["affectedAssetIds"]:
            grp["affectedAssetIds"].append(v["assetId"])
            grp["affectedHostnames"].append(asset["hostname"])
        grp["findingIds"].append(v["id"])
        for ev in item["supportingEvidence"]:
            if ev not in grp["evidenceReferences"]:
                grp["evidenceReferences"].append(ev)

    for raw_c in cfgs:
        c = _norm_cfg_dict(raw_c)
        if c.get("result") not in ("FAIL", "UNKNOWN"):
            continue
        asset = assets_map.get(c["assetId"])
        if not asset:
            continue
        rule_id = c["ruleId"]
        rule = rules_map.get(rule_id)
        is_unknown = c["result"] == "UNKNOWN"
        action_text = (
            f"Collect and verify missing telemetry for '{rule.setting_key if rule else rule_id}'."
            if is_unknown
            else (rule.recommendation if rule else f"Align {rule_id} to expected '{c['expectedValue']}'.")
        )
        verification = (
            f"Verify endpoint observation reports '{c['expectedValue']}' on next telemetry refresh."
        )
        priority = (
            "Medium"
            if is_unknown
            else ("Critical" if c["severity"] == "CRITICAL" else "High" if c["severity"] == "HIGH" else "Medium")
        )
        item = {
            "findingId": c["id"],
            "findingType": "Configuration",
            "referenceOrRuleId": rule_id,
            "assetId": c["assetId"],
            "assetHostname": asset["hostname"],
            "observedIssue": (
                f"{rule.rule_title if rule else rule_id} reported {c['result']} "
                f"(observed={c.get('observedValue') or 'Unknown'}, expected={c['expectedValue']})"
            ),
            "supportingEvidence": [c["evidenceId"]] if c.get("evidenceId") else [],
            "recommendedAction": action_text,
            "priority": priority,
            "verificationGuidance": verification,
            "applicableReference": rule.reference_doc if rule else rule_id,
            "limitations": "Automated execution is disabled; apply changes through approved configuration management workflows.",
        }
        finding_actions.append(item)

        gkey = f"CFG::{rule_id}::{c['result']}"
        grp = grouped.setdefault(
            gkey,
            {
                "groupKey": gkey,
                "category": "Telemetry Coverage Review" if is_unknown else "Security Baseline Hardening",
                "referenceOrRuleId": rule_id,
                "title": (
                    f"Collect unsupported telemetry for {rule.rule_title if rule else rule_id}"
                    if is_unknown
                    else f"Review {c['result'].lower()} baseline rule: {rule.rule_title if rule else rule_id}"
                ),
                "recommendedAction": action_text,
                "verificationGuidance": verification,
                "priority": priority,
                "applicableReference": rule.reference_doc if rule else rule_id,
                "limitations": "Advisory remediation guidance only; no automated endpoint modification performed.",
                "affectedAssetIds": [],
                "affectedHostnames": [],
                "findingIds": [],
                "evidenceReferences": [],
            },
        )
        if c["assetId"] not in grp["affectedAssetIds"]:
            grp["affectedAssetIds"].append(c["assetId"])
            grp["affectedHostnames"].append(asset["hostname"])
        grp["findingIds"].append(c["id"])
        if c.get("evidenceId") and c["evidenceId"] not in grp["evidenceReferences"]:
            grp["evidenceReferences"].append(c["evidenceId"])

    prio_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    grouped_list = sorted(
        grouped.values(),
        key=lambda g: (prio_rank.get(g["priority"], 0), len(g["affectedAssetIds"])),
        reverse=True,
    )
    return {
        "assessmentId": assessment_id,
        "groupedActions": grouped_list,
        "findingActions": finding_actions,
    }


def build_remediation_recommendations(
    db: Session,
    assessment_id: str,
    *,
    asset_id: str | None = None,
    snapshot_id: str = "current",
) -> dict:
    """Derive deterministic, strictly defensive remediation actions scoped cleanly to either
    'current' live DB rows or an immutable historical snapshot bundle.
    """
    if snapshot_id != "current":
        from app.services.query_service import _load_snapshot_bundle

        bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
        assets = [a for a in bundle["assets"] if not asset_id or a["id"] == asset_id]
        vulns = [v for v in bundle["vulnerabilities"] if not asset_id or v["assetId"] == asset_id]
        cfgs = [c for c in bundle["configurations"] if not asset_id or c["assetId"] == asset_id]
        return build_remediation_from_records(db, assessment_id, assets=assets, vulns=vulns, cfgs=cfgs)

    assets_q = db.query(Asset).filter(Asset.assessment_id == assessment_id)
    if asset_id:
        assets_q = assets_q.filter(Asset.id == asset_id)
    assets = assets_q.all()

    vuln_q = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.assessment_id == assessment_id,
        VulnerabilityFinding.is_current.is_(True),
    )
    cfg_q = db.query(ConfigurationFinding).filter(
        ConfigurationFinding.assessment_id == assessment_id,
        ConfigurationFinding.is_current.is_(True),
        ConfigurationFinding.result.in_(("FAIL", "UNKNOWN")),
    )
    if asset_id:
        vuln_q = vuln_q.filter(VulnerabilityFinding.asset_id == asset_id)
        cfg_q = cfg_q.filter(ConfigurationFinding.asset_id == asset_id)

    return build_remediation_from_records(
        db,
        assessment_id,
        assets=assets,
        vulns=vuln_q.all(),
        cfgs=cfg_q.all(),
    )
