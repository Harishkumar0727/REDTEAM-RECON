from sqlalchemy.orm import Session

from app.intelligence.remediation_engine import build_remediation_from_records
from app.models.db_models import (
    Assessment,
    ConfigurationRule,
    FindingLifecycle,
    HistoricalEvent,
)


def build_deterministic_assessment_summary(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
) -> dict:
    """Build a complete, authoritative deterministic intelligence summary strictly scoped
    to the requested assessment AND snapshot ('current' or immutable historical snapshot ID).
    """
    from app.services.query_service import _load_snapshot_bundle, get_snapshot_coverage

    assessment = db.get(Assessment, assessment_id)
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    coverage = get_snapshot_coverage(db, assessment_id, snapshot_id).get("assessment", {})

    assets = bundle.get("assets", [])
    vulns = bundle.get("vulnerabilities", [])
    cfgs = bundle.get("configurations", [])
    risks = bundle.get("risks", [])
    correlations = bundle.get("correlations", [])
    remediation = build_remediation_from_records(
        db, assessment_id, assets=assets, vulns=vulns, cfgs=cfgs
    )

    rules_map = {r.rule_id: r for r in db.query(ConfigurationRule).all()}
    lifecycles = (
        db.query(FindingLifecycle)
        .filter(FindingLifecycle.assessment_id == assessment_id)
        .all()
    )
    hist_q = db.query(HistoricalEvent).filter(HistoricalEvent.assessment_id == assessment_id)
    if bundle.get("capturedAt") is not None:
        hist_q = hist_q.filter(HistoricalEvent.observed_at <= bundle["capturedAt"])
    recent_changes = hist_q.order_by(HistoricalEvent.observed_at.desc()).limit(15).all()

    posture_counts: dict[str, int] = {}
    for a in assets:
        p = a.get("assessmentPosture") or "Unknown"
        posture_counts[p] = posture_counts.get(p, 0) + 1

    cfg_dev_map: dict[str, dict] = {}
    for c in cfgs:
        if c.get("result") not in ("FAIL", "UNKNOWN"):
            continue
        rule = rules_map.get(c["ruleId"])
        key = f"{c['ruleId']}::{c['result']}"
        entry = cfg_dev_map.setdefault(
            key,
            {
                "ruleId": c["ruleId"],
                "ruleTitle": rule.rule_title if rule else c.get("ruleTitle", c["ruleId"]),
                "result": c["result"],
                "severity": c["severity"],
                "assetCount": 0,
                "evidenceIds": [],
            },
        )
        entry["assetCount"] += 1
        if c.get("evidenceId") and c["evidenceId"] not in entry["evidenceIds"]:
            entry["evidenceIds"].append(c["evidenceId"])

    vuln_pat_map: dict[str, dict] = {}
    for v in vulns:
        ref_id = v["referenceId"]
        entry = vuln_pat_map.setdefault(
            ref_id,
            {
                "referenceId": ref_id,
                "product": v["affectedProduct"],
                "severity": v["severity"],
                "cvssScore": v.get("cvssScore"),
                "affectedAssetCount": 0,
                "evidenceIds": [],
            },
        )
        entry["affectedAssetCount"] += 1
        if v.get("evidenceId") and v["evidenceId"] not in entry["evidenceIds"]:
            entry["evidenceIds"].append(v["evidenceId"])

    sorted_assets = sorted(
        assets,
        key=lambda a: (a["riskScore"] if a.get("riskScore") is not None else -1, a.get("findingsCount", 0)),
        reverse=True,
    )
    sorted_risks = sorted(
        risks,
        key=lambda r: r["compositeScore"] if r.get("compositeScore") is not None else -1,
        reverse=True,
    )

    limitations = [
        "All infrastructure records originate from the local synthetic endpoint simulator over RFC 5737 test IP spaces.",
        "Passive host socket and service observations do not verify perimeter routing, firewall ACLs, or remote reachability.",
        "Software vulnerability matches reflect catalog version ranges and require OS distribution backport and runtime checks.",
        "Composite priority scores (40/25/20/15 weights) represent internal triage heuristics rather than official CVSS base scores.",
    ]
    if coverage.get("assetsWithCoverageGaps", 0) > 0:
        limitations.append(
            f"{coverage['assetsWithCoverageGaps']} asset(s) contain incomplete telemetry or unknown baseline/version attributes."
        )

    lifecycle_counts: dict[str, int] = {}
    for lc in lifecycles:
        lifecycle_counts[lc.analyst_status] = lifecycle_counts.get(lc.analyst_status, 0) + 1

    return {
        "assessmentId": assessment_id,
        "assessmentName": assessment.name if assessment else assessment_id,
        "snapshotId": snapshot_id,
        "assetCounts": {
            "total": len(assets),
            "workstations": sum(1 for a in assets if a.get("deviceType") == "Workstation"),
            "servers": sum(1 for a in assets if a.get("deviceType") == "Server"),
            "networkDevices": sum(1 for a in assets if a.get("deviceType") == "NetworkDevice"),
        },
        "postureCounts": posture_counts,
        "findingCounts": {
            "vulnerabilities": len(vulns),
            "configurationFailures": sum(1 for c in cfgs if c.get("result") == "FAIL"),
            "configurationUnknown": sum(1 for c in cfgs if c.get("result") == "UNKNOWN"),
            "correlatedIndicators": len(correlations),
            "highCriticalPriority": sum(1 for r in risks if r.get("priorityBand") in ("Critical", "High")),
        },
        "highestPriorityAssets": [
            {
                "assetId": a["id"],
                "displayId": a.get("displayId"),
                "hostname": a["hostname"],
                "primaryIp": a["primaryIp"],
                "riskScore": a.get("riskScore"),
                "priorityBand": a.get("investigationPriority"),
                "assessmentPosture": a.get("assessmentPosture"),
                "findingsCount": a.get("findingsCount", 0),
                "aggregationRationale": a.get("aggregationRationale"),
            }
            for a in sorted_assets[:8]
        ],
        "topFindings": [
            {
                "riskId": r["id"],
                "findingId": r["findingId"],
                "evidenceId": r.get("evidenceId"),
                "assetId": r["assetId"],
                "title": r["findingTitle"],
                "priorityBand": r["priorityBand"],
                "compositeScore": r.get("compositeScore"),
                "coveragePercent": r.get("scoreCoveragePercent"),
            }
            for r in sorted_risks[:10]
        ],
        "commonConfigDeviations": sorted(
            cfg_dev_map.values(), key=lambda x: x["assetCount"], reverse=True
        ),
        "vulnerabilityPatterns": sorted(
            vuln_pat_map.values(), key=lambda x: x["affectedAssetCount"], reverse=True
        ),
        "correlatedFindings": [
            {
                "id": c["id"],
                "assetId": c["assetId"],
                "ruleId": c.get("correlationRuleId"),
                "title": c["title"],
                "priority": c.get("investigationPriority"),
                "evidenceReferences": c.get("evidenceReferences", []),
                "explanation": c.get("explanation"),
                "limitations": c.get("limitations"),
            }
            for c in correlations
        ],
        "lifecycleSummary": lifecycle_counts,
        "coverageSummary": coverage,
        "remediationPriorities": remediation["groupedActions"][:8],
        "recentChanges": [
            {
                "id": ch.id,
                "assetId": ch.asset_id,
                "hostname": ch.asset_hostname,
                "category": ch.change_category,
                "state": ch.change_state,
                "attribute": ch.attribute,
                "beforeValue": ch.before_value,
                "afterValue": ch.after_value,
                "observedAt": ch.observed_at.isoformat(),
            }
            for ch in recent_changes
        ],
        "limitations": limitations,
    }
