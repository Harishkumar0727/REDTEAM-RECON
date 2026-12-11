import re
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.intelligence.remediation_engine import build_remediation_from_records
from app.intelligence.summary_engine import build_deterministic_assessment_summary
from app.models.db_models import (
    EvidenceRecord,
    FindingLifecycle,
)
from app.services.query_service import (
    _iso,
    _load_snapshot_bundle,
    compare_snapshots,
    get_snapshot_asset_detail,
    get_snapshot_correlations,
    get_snapshot_coverage,
    get_snapshots_for_assessment,
    resolve_snapshot,
    search_infrastructure,
)

_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)


def _require_scope(db: Session, assessment_id: str, snapshot_id: str = "current") -> None:
    resolve_snapshot(db, assessment_id, snapshot_id)


def get_assessment_summary(db: Session, assessment_id: str, snapshot_id: str = "current") -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    return build_deterministic_assessment_summary(db, assessment_id, snapshot_id)


def get_asset_details(
    db: Session, assessment_id: str, asset_id: str, snapshot_id: str = "current"
) -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    detail = get_snapshot_asset_detail(db, assessment_id, snapshot_id, asset_id)["data"]
    asset = detail["asset"]
    return {
        "asset": {
            "id": asset["id"],
            "displayId": asset.get("displayId"),
            "hostname": asset["hostname"],
            "deviceType": asset["deviceType"],
            "primaryIp": asset["primaryIp"],
            "department": asset["department"],
            "segmentId": asset["segmentId"],
            "businessCriticality": asset["businessCriticality"],
            "collectionStatus": asset["collectionStatus"],
            "assessmentPosture": asset.get("assessmentPosture"),
            "riskScore": asset.get("riskScore"),
            "investigationPriority": asset.get("investigationPriority"),
            "aggregationRationale": asset.get("aggregationRationale"),
            "operatingSystem": asset.get("operatingSystem"),
            "software": [
                {"id": s["id"], "name": s["name"], "version": s["version"]}
                for s in asset.get("software", [])[:25]
            ],
            "services": [
                {
                    "id": sv["id"],
                    "name": sv["name"],
                    "port": sv.get("boundPort"),
                    "listenScope": sv.get("listenScope"),
                }
                for sv in asset.get("services", [])[:20]
            ],
            "coverage": asset.get("coverage"),
        },
        "vulnerabilities": detail.get("vulnerabilities", [])[:20],
        "configurations": detail.get("configurations", [])[:20],
        "risks": detail.get("risks", [])[:20],
        "exposures": detail.get("exposures", [])[:20],
        "correlations": detail.get("correlations", [])[:15],
        "evidenceIds": [e["id"] for e in detail.get("evidence", [])[:40]],
    }


def search_assets(
    db: Session,
    assessment_id: str,
    query: str = "",
    snapshot_id: str = "current",
    priority: str | None = None,
) -> list[dict]:
    _require_scope(db, assessment_id, snapshot_id)
    items, _ = search_infrastructure(
        db, assessment_id, snapshot_id, q=query, priority=priority, page=1, page_size=25
    )
    return [
        {
            "id": a["id"],
            "displayId": a.get("displayId"),
            "hostname": a["hostname"],
            "primaryIp": a["primaryIp"],
            "deviceType": a["deviceType"],
            "operatingSystem": a.get("operatingSystem"),
            "riskScore": a.get("riskScore"),
            "investigationPriority": a.get("investigationPriority"),
            "assessmentPosture": a.get("assessmentPosture"),
            "unknownConfigCount": a.get("unknownConfigCount", 0),
            "findingsCount": a["findingsCount"],
        }
        for a in items
    ]


def get_asset_findings(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    finding_id: str | None = None,
    asset_id: str | None = None,
) -> dict:
    """Strictly snapshot-scoped finding lookup for current OR historical immutable snapshots."""
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    vulns = bundle.get("vulnerabilities", [])
    cfgs = bundle.get("configurations", [])

    if finding_id:
        vf = next(
            (v for v in vulns if v["id"] == finding_id or v["referenceId"] == finding_id),
            None,
        )
        if vf:
            return {
                "kind": "Vulnerability",
                "snapshotId": snapshot_id,
                "finding": {
                    "id": vf["id"],
                    "assetId": vf["assetId"],
                    "assetHostname": vf.get("assetHostname"),
                    "referenceId": vf["referenceId"],
                    "product": vf["affectedProduct"],
                    "version": vf["installedVersion"],
                    "severity": vf["severity"],
                    "cvssVersion": vf.get("cvssVersion"),
                    "cvssScore": vf.get("cvssScore"),
                    "applicabilityStatus": vf["applicabilityStatus"],
                    "matchingRationale": vf.get("matchingRationale", vf.get("description", "")),
                    "patchContext": vf.get("patchContext", ""),
                    "priority": vf["investigationPriority"],
                    "riskScore": vf.get("riskScore"),
                    "evidenceId": vf.get("evidenceId"),
                },
            }
        cf = next(
            (c for c in cfgs if c["id"] == finding_id or c["ruleId"] == finding_id),
            None,
        )
        if cf:
            return {
                "kind": "Configuration",
                "snapshotId": snapshot_id,
                "finding": {
                    "id": cf["id"],
                    "assetId": cf["assetId"],
                    "assetHostname": cf.get("assetHostname"),
                    "ruleId": cf["ruleId"],
                    "ruleTitle": cf.get("ruleTitle"),
                    "result": cf["result"],
                    "severity": cf["severity"],
                    "observedValue": cf.get("observedValue"),
                    "expectedValue": cf["expectedValue"],
                    "evidence": cf.get("evidence"),
                    "evidenceId": cf.get("evidenceId"),
                },
            }
        raise HTTPException(
            status_code=404,
            detail=f"Finding '{finding_id}' not found in assessment '{assessment_id}' snapshot '{snapshot_id}'.",
        )

    if asset_id:
        vulns = [v for v in vulns if v["assetId"] == asset_id]
        cfgs = [c for c in cfgs if c["assetId"] == asset_id]
    return {
        "snapshotId": snapshot_id,
        "vulnerabilities": [
            {
                "id": v["id"],
                "referenceId": v["referenceId"],
                "assetId": v["assetId"],
                "evidenceId": v.get("evidenceId"),
            }
            for v in vulns[:20]
        ],
        "configurations": [
            {
                "id": c["id"],
                "ruleId": c["ruleId"],
                "result": c["result"],
                "assetId": c["assetId"],
                "evidenceId": c.get("evidenceId"),
            }
            for c in cfgs[:30]
        ],
    }


def get_risk_explanation(
    db: Session,
    assessment_id: str,
    risk_id: str,
    snapshot_id: str = "current",
) -> dict:
    """Strictly snapshot-scoped risk breakdown lookup."""
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    r = next(
        (item for item in bundle.get("risks", []) if item["id"] == risk_id or item["findingId"] == risk_id),
        None,
    )
    if r is None:
        raise HTTPException(
            status_code=404,
            detail=f"Risk assessment '{risk_id}' not found in assessment '{assessment_id}' snapshot '{snapshot_id}'.",
        )
    return {
        "id": r["id"],
        "snapshotId": snapshot_id,
        "findingId": r["findingId"],
        "evidenceId": r.get("evidenceId"),
        "assetId": r["assetId"],
        "assetHostname": r.get("assetHostname"),
        "title": r["findingTitle"],
        "findingType": r["findingType"],
        "severity": r["severity"],
        "businessCriticality": r["businessCriticality"],
        "severityScore": r.get("severityScore"),
        "businessCriticalityScore": r.get("businessCriticalityScore"),
        "observedExposureScore": r.get("observedExposureScore"),
        "threatContextScore": r.get("threatContextScore"),
        "originalWeights": r.get("originalWeights"),
        "effectiveWeights": r.get("effectiveWeights"),
        "compositeScore": r.get("compositeScore"),
        "priorityBand": r["priorityBand"],
        "scoreCoveragePercent": r["scoreCoveragePercent"],
        "insufficientEvidence": r.get("insufficientEvidence"),
        "missingFactors": r.get("missingFactors", []),
        "policyVersion": r.get("policyVersion"),
        "explanation": r["explanation"],
    }


def get_firewall_evidence(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    *,
    asset_id: str | None = None,
    mode: str = "overview",
) -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets_map = {a["id"]: a for a in bundle.get("assets", [])}
    fw_cfgs = [
        c
        for c in bundle.get("configurations", [])
        if c["ruleId"] == "RTR-CFG-001" and (not asset_id or c["assetId"] == asset_id)
    ]

    if mode == "changes":
        snaps = get_snapshots_for_assessment(db, assessment_id)
        if len(snaps) >= 2:
            comp = compare_snapshots(db, assessment_id, snaps[-1]["id"], snapshot_id if snapshot_id != "current" else snaps[0]["id"])
            fw_changes = [
                ch
                for ch in comp.get("changes", [])
                if "firewall" in ch.get("attribute", "").lower() or "rtr-cfg-001" in ch.get("attribute", "").lower()
            ]
            return {"snapshotId": snapshot_id, "firewallChanges": fw_changes, "comparisonMeta": {"fromSnapshot": comp["fromSnapshot"]["id"], "toSnapshot": comp["toSnapshot"]["id"]}}
        return {"snapshotId": snapshot_id, "firewallChanges": [], "note": "At least 2 snapshots are needed to compare firewall state transitions."}

    records = []
    for cf in fw_cfgs:
        a = assets_map.get(cf["assetId"], {})
        records.append(
            {
                "findingId": cf["id"],
                "ruleId": cf["ruleId"],
                "assetId": cf["assetId"],
                "hostname": a.get("hostname", cf.get("assetHostname", cf["assetId"])),
                "result": cf["result"],
                "observedValue": cf.get("observedValue"),
                "expectedValue": cf.get("expectedValue"),
                "evidenceId": cf.get("evidenceId"),
            }
        )

    enabled = [r for r in records if r["result"] == "PASS"]
    disabled = [r for r in records if r["result"] == "FAIL"]
    unknown = [r for r in records if r["result"] == "UNKNOWN"]
    not_app = [r for r in records if r["result"] == "NOT_APPLICABLE"]
    applicable_total = len(enabled) + len(disabled) + len(unknown)
    fw_cov_pct = round(((len(enabled) + len(disabled)) / applicable_total) * 100) if applicable_total else 0

    return {
        "snapshotId": snapshot_id,
        "mode": mode,
        "firewallSummary": {
            "totalEndpoints": len(assets_map) if not asset_id else len(records),
            "enabledCount": len(enabled),
            "disabledCount": len(disabled),
            "unknownCount": len(unknown),
            "notApplicableCount": len(not_app),
            "firewallCoveragePercent": fw_cov_pct,
        },
        "enabledFirewalls": enabled,
        "disabledFirewalls": disabled,
        "unknownFirewalls": unknown,
    }


def get_software_cve_evidence(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    *,
    cve_id: str | None = None,
    software_name: str | None = None,
    version_hint: str | None = None,
    asset_id: str | None = None,
) -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets = [a for a in bundle.get("assets", []) if not asset_id or a["id"] == asset_id]
    vulns = [v for v in bundle.get("vulnerabilities", []) if not asset_id or v["assetId"] == asset_id]

    if cve_id:
        vulns = [v for v in vulns if v["referenceId"].upper() == cve_id.upper()]
    if software_name:
        sw_l = software_name.lower()
        vulns = [
            v
            for v in vulns
            if sw_l in v["affectedProduct"].lower() or sw_l in v.get("title", "").lower()
        ]
    if version_hint:
        vh = version_hint.lower().lstrip("v")
        vulns = [v for v in vulns if vh in v["installedVersion"].lower()]

    installed_matches = []
    for a in assets:
        for sw in a.get("software", []):
            name_ok = not software_name or software_name.lower() in sw["name"].lower()
            ver_ok = not version_hint or version_hint.lower().lstrip("v") in sw["version"].lower()
            if (software_name or version_hint) and name_ok and ver_ok:
                installed_matches.append(
                    {
                        "assetId": a["id"],
                        "hostname": a["hostname"],
                        "softwareName": sw["name"],
                        "version": sw["version"],
                        "vendor": sw["vendor"],
                    }
                )

    summary = build_deterministic_assessment_summary(db, assessment_id, snapshot_id)
    return {
        "snapshotId": snapshot_id,
        "filters": {"cveId": cve_id, "softwareName": software_name, "versionHint": version_hint},
        "matchedVulnerabilities": vulns[:25],
        "installedSoftwareMatches": installed_matches[:25],
        "vulnerabilityPatterns": summary.get("vulnerabilityPatterns", []),
    }


def get_os_and_count_evidence(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    *,
    os_filter: str | None = None,
) -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets = bundle.get("assets", [])
    os_dist: dict[str, int] = {}
    matched_assets = []
    for a in assets:
        os_info = a.get("operatingSystem") or {}
        label = f"{os_info.get('name', 'Unknown')} {os_info.get('version', '')}".strip()
        os_dist[label] = os_dist.get(label, 0) + 1
        if not os_filter or (
            os_filter.lower() in os_info.get("family", "").lower()
            or os_filter.lower() in os_info.get("name", "").lower()
        ):
            matched_assets.append(
                {
                    "id": a["id"],
                    "hostname": a["hostname"],
                    "osFamily": os_info.get("family"),
                    "osName": label,
                    "deviceType": a["deviceType"],
                    "riskScore": a.get("riskScore"),
                    "investigationPriority": a.get("investigationPriority"),
                }
            )
    return {
        "snapshotId": snapshot_id,
        "totalAssets": len(assets),
        "osFilter": os_filter,
        "osDistribution": os_dist,
        "matchedAssets": matched_assets[:25],
    }


def get_finding_lifecycle_evidence(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    *,
    asset_id: str | None = None,
) -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    scoped_ids = {a["id"] for a in bundle.get("assets", [])}
    q = db.query(FindingLifecycle).filter(FindingLifecycle.assessment_id == assessment_id)
    if asset_id:
        q = q.filter(FindingLifecycle.asset_id == asset_id)
    rows = [r for r in q.order_by(FindingLifecycle.last_observed_at.desc()).all() if r.asset_id in scoped_ids]
    return {
        "snapshotId": snapshot_id,
        "lifecycles": [
            {
                "id": r.id,
                "assetId": r.asset_id,
                "category": r.finding_category,
                "referenceOrRuleId": r.reference_or_rule_id,
                "autoStatus": r.auto_status,
                "analystStatus": r.analyst_status,
                "analystLocked": r.analyst_locked,
                "analystNotes": r.analyst_notes,
            }
            for r in rows[:30]
        ],
    }


def get_correlated_findings(
    db: Session, assessment_id: str, snapshot_id: str = "current", asset_id: str | None = None
) -> list[dict]:
    _require_scope(db, assessment_id, snapshot_id)
    return get_snapshot_correlations(db, assessment_id, snapshot_id, asset_id=asset_id)[:20]


def get_assessment_coverage(db: Session, assessment_id: str, snapshot_id: str = "current") -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    return get_snapshot_coverage(db, assessment_id, snapshot_id)


def get_snapshot_comparison(
    db: Session, assessment_id: str, from_snapshot_id: str, to_snapshot_id: str
) -> dict:
    return compare_snapshots(db, assessment_id, from_snapshot_id, to_snapshot_id)


def get_priority_intelligence_evidence(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    *,
    priority_filters: list[str] | None = None,
) -> dict:
    """Retrieve snapshot-scoped asset counts, evidence-backed asset summaries, and config weaknesses by priority band."""
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets = bundle.get("assets", [])
    vulns = bundle.get("vulnerabilities", [])
    cfgs = bundle.get("configurations", [])
    risks = bundle.get("risks", [])

    counts_by_band = {
        "Critical": sum(1 for a in assets if a.get("investigationPriority") == "Critical"),
        "High": sum(1 for a in assets if a.get("investigationPriority") == "High"),
        "Medium": sum(1 for a in assets if a.get("investigationPriority") == "Medium"),
        "Low": sum(1 for a in assets if a.get("investigationPriority") == "Low"),
        "Insufficient Evidence": sum(
            1
            for a in assets
            if a.get("investigationPriority") not in ("Critical", "High", "Medium", "Low")
        ),
    }

    filters = list(priority_filters or [])
    matched_assets = [
        a for a in assets if not filters or a.get("investigationPriority") in filters
    ]
    matched_assets = sorted(
        matched_assets,
        key=lambda a: (a.get("riskScore") if a.get("riskScore") is not None else -1, a.get("findingsCount", 0)),
        reverse=True,
    )
    matched_ids = {a["id"] for a in matched_assets}
    failed_cfgs = [
        {
            "findingId": c["id"],
            "ruleId": c["ruleId"],
            "ruleTitle": c.get("ruleTitle", c["ruleId"]),
            "assetId": c["assetId"],
            "assetHostname": c.get("assetHostname", c["assetId"]),
            "observedValue": c.get("observedValue"),
            "expectedValue": c.get("expectedValue"),
            "severity": c["severity"],
            "evidenceId": c.get("evidenceId"),
        }
        for c in cfgs
        if c["assetId"] in matched_ids and c.get("result") == "FAIL"
    ]
    top_risks = [
        {
            "riskId": r["id"],
            "assetId": r["assetId"],
            "assetHostname": r.get("assetHostname", r["assetId"]),
            "title": r["findingTitle"],
            "priorityBand": r["priorityBand"],
            "compositeScore": r.get("compositeScore"),
            "evidenceId": r.get("evidenceId"),
        }
        for r in sorted(
            (item for item in risks if item["assetId"] in matched_ids),
            key=lambda x: x.get("compositeScore") if x.get("compositeScore") is not None else -1,
            reverse=True,
        )[:15]
    ]
    matched_vulns = [v for v in vulns if v["assetId"] in matched_ids]
    evidence_ids = list(
        dict.fromkeys(
            [
                *(c["evidenceId"] for c in failed_cfgs if c.get("evidenceId")),
                *(v["evidenceId"] for v in matched_vulns if v.get("evidenceId")),
                *(r["evidenceId"] for r in top_risks if r.get("evidenceId")),
            ]
        )
    )[:20]

    return {
        "snapshotId": snapshot_id,
        "totalAssets": len(assets),
        "matchedAssetCount": len(matched_assets),
        "priorityFilters": filters,
        "countsByBand": counts_by_band,
        "matchedAssets": [
            {
                "assetId": a["id"],
                "displayId": a.get("displayId"),
                "hostname": a["hostname"],
                "primaryIp": a["primaryIp"],
                "osName": f"{a.get('operatingSystem', {}).get('name', '')} {a.get('operatingSystem', {}).get('version', '')}".strip(),
                "deviceType": a.get("deviceType"),
                "riskScore": a.get("riskScore"),
                "investigationPriority": a.get("investigationPriority"),
                "vulnerabilityCount": a.get("vulnerabilityCount", 0),
                "configFailureCount": a.get("configFailureCount", 0),
                "findingsCount": a.get("findingsCount", 0),
                "aggregationRationale": a.get("aggregationRationale", ""),
            }
            for a in matched_assets[:20]
        ],
        "failedConfigurations": failed_cfgs[:25],
        "topRisks": top_risks,
        "evidenceIds": evidence_ids,
    }


def get_remediation_recommendations(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    asset_id: str | None = None,
) -> dict:
    _require_scope(db, assessment_id, snapshot_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets = [a for a in bundle.get("assets", []) if not asset_id or a["id"] == asset_id]
    vulns = [v for v in bundle.get("vulnerabilities", []) if not asset_id or v["assetId"] == asset_id]
    cfgs = [c for c in bundle.get("configurations", []) if not asset_id or c["assetId"] == asset_id]
    res = build_remediation_from_records(db, assessment_id, assets=assets, vulns=vulns, cfgs=cfgs)
    return {
        "snapshotId": snapshot_id,
        "groupedActions": res["groupedActions"][:12],
        "totalFindingActions": len(res["findingActions"]),
    }


def enrich_evidence_items(
    db: Session,
    assessment_id: str,
    snapshot_id: str | None,
    refs: list[str],
) -> list[dict]:
    """Resolve cited EVD-*, VULN-*, CFGF-*, RISK-*, CORR-* IDs into inspectable UI evidence drawer objects."""
    if not refs:
        return []
    snap = snapshot_id or "current"
    bundle = _load_snapshot_bundle(db, assessment_id, snap)
    assets_map = {a["id"]: a for a in bundle.get("assets", [])}
    ev_map = {e["id"]: e for e in bundle.get("evidence", [])}
    vuln_map = {v["id"]: v for v in bundle.get("vulnerabilities", [])}
    cfg_map = {c["id"]: c for c in bundle.get("configurations", [])}
    risk_map = {r["id"]: r for r in bundle.get("risks", [])}
    corr_map = {c["id"]: c for c in bundle.get("correlations", [])}

    out: list[dict] = []
    seen: set[str] = set()
    for ref in refs:
        if ref in seen:
            continue
        seen.add(ref)
        if ref in ev_map:
            ev = ev_map[ref]
            asset = assets_map.get(ev["assetId"], {})
            out.append(
                {
                    "evidenceId": ev["id"],
                    "assetId": ev["assetId"],
                    "assetHostname": asset.get("hostname", ev["assetId"]),
                    "snapshotId": snap,
                    "observationCategory": ev["observationCategory"],
                    "observedValue": ev["observedValue"],
                    "collectedAt": ev["collectedAt"],
                    "dataSource": ev["dataSource"],
                    "referenceOrRuleId": ev["referenceOrRuleId"],
                    "historicalContext": f"Snapshot: {snap} | Current={ev.get('isCurrent', True)}",
                }
            )
            continue

        # Direct DB fallback if EVD row comes from historical observation provenance
        if ref.startswith("EVD-"):
            row = (
                db.query(EvidenceRecord)
                .filter(EvidenceRecord.assessment_id == assessment_id, EvidenceRecord.id == ref)
                .first()
            )
            if row:
                asset = assets_map.get(row.asset_id, {})
                out.append(
                    {
                        "evidenceId": row.id,
                        "assetId": row.asset_id,
                        "assetHostname": asset.get("hostname", row.asset_id),
                        "snapshotId": snap,
                        "observationCategory": row.observation_category,
                        "observedValue": row.observed_value,
                        "collectedAt": _iso(row.collected_at),
                        "dataSource": row.data_source,
                        "referenceOrRuleId": row.reference_or_rule_id,
                        "historicalContext": f"Observation {row.observation_id} | isCurrent={row.is_current}",
                    }
                )
                continue

        if ref in vuln_map:
            v = vuln_map[ref]
            out.append(
                {
                    "evidenceId": v.get("evidenceId") or v["id"],
                    "findingId": v["id"],
                    "assetId": v["assetId"],
                    "assetHostname": v.get("assetHostname", v["assetId"]),
                    "snapshotId": snap,
                    "observationCategory": "Software Vulnerability",
                    "observedValue": f"{v['affectedProduct']} {v['installedVersion']}",
                    "collectedAt": v.get("assessedAt", ""),
                    "dataSource": v.get("referenceSource", "Catalog Match"),
                    "referenceOrRuleId": v["referenceId"],
                    "historicalContext": f"Snapshot: {snap} | Applicability={v['applicabilityStatus']}",
                }
            )
        elif ref in cfg_map:
            c = cfg_map[ref]
            out.append(
                {
                    "evidenceId": c.get("evidenceId") or c["id"],
                    "findingId": c["id"],
                    "assetId": c["assetId"],
                    "assetHostname": c.get("assetHostname", c["assetId"]),
                    "snapshotId": snap,
                    "observationCategory": f"Configuration ({c['category']})",
                    "observedValue": c.get("observedValue") or "Unknown",
                    "collectedAt": c.get("evaluatedAt", ""),
                    "dataSource": "Configuration Engine",
                    "referenceOrRuleId": c["ruleId"],
                    "historicalContext": f"Snapshot: {snap} | Result={c['result']}",
                }
            )
        elif ref in risk_map:
            r = risk_map[ref]
            out.append(
                {
                    "evidenceId": r.get("evidenceId") or r["id"],
                    "findingId": r["findingId"],
                    "assetId": r["assetId"],
                    "assetHostname": r.get("assetHostname", r["assetId"]),
                    "snapshotId": snap,
                    "observationCategory": f"Risk Assessment ({r['findingType']})",
                    "observedValue": f"Composite={r.get('compositeScore')}/100 ({r['priorityBand']})",
                    "collectedAt": "",
                    "dataSource": r.get("policyVersion", "rtr.risk.v2.0"),
                    "referenceOrRuleId": r["id"],
                    "historicalContext": f"Snapshot: {snap} | Coverage={r['scoreCoveragePercent']}%",
                }
            )
        elif ref in corr_map:
            cr = corr_map[ref]
            out.append(
                {
                    "evidenceId": cr["id"],
                    "assetId": cr["assetId"],
                    "assetHostname": assets_map.get(cr["assetId"], {}).get("hostname", cr["assetId"]),
                    "snapshotId": snap,
                    "observationCategory": "Cross-Layer Correlation",
                    "observedValue": cr["title"],
                    "collectedAt": cr.get("createdAt", ""),
                    "dataSource": cr.get("analysisPolicyVersion", "rtr.intelligence.v2.0"),
                    "referenceOrRuleId": cr["correlationRuleId"],
                    "historicalContext": f"Snapshot: {snap} | Priority={cr['investigationPriority']}",
                }
            )

    return out


def extract_context_allowed_grounding(raw_context: dict) -> dict:
    """Recursively collect ONLY the asset IDs, evidence/finding/CVE/rule IDs, hostnames,
    and numeric scores/counts literally present in the exact evidence package supplied to this request.
    """
    asset_ids: set[str] = set()
    evidence_ids: set[str] = set()
    hostnames: set[str] = set()
    numeric_values: set[str] = set()

    def _walk(node, key_name: str = "") -> None:
        kl = key_name.lower()
        if isinstance(node, bool):
            return
        if isinstance(node, (int, float)):
            numeric_values.add(str(node))
            if isinstance(node, float):
                numeric_values.add(f"{node:.1f}")
            return
        if isinstance(node, str):
            s = node.strip()
            if not s:
                return
            if "assetid" in kl or (kl == "id" and _UUID_RE.match(s)):
                asset_ids.add(s)
            if "hostname" in kl:
                hostnames.add(s.upper())
            if (
                kl in {"id", "findingid", "evidenceid", "referenceid", "ruleid", "correlationruleid", "riskid", "referenceorruleid"}
                or s.startswith(("EVD-", "VULN-", "CFGF-", "RISK-", "CORR-", "FLC-", "CVE-", "RTR-CFG-", "RTR-CORR-", "SNAP-", "snap-"))
            ):
                evidence_ids.add(s)
            if _UUID_RE.match(s) and ("asset" in kl or kl == "id"):
                asset_ids.add(s)
            return
        if isinstance(node, list):
            for item in node:
                _walk(item, key_name)
        elif isinstance(node, dict):
            for k, v in node.items():
                _walk(v, str(k))

    _walk(raw_context.get("authoritative_data", {}))
    return {
        "asset_ids": asset_ids,
        "evidence_ids": evidence_ids,
        "hostnames": hostnames,
        "numeric_values": numeric_values,
    }
