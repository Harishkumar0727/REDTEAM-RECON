import csv
from datetime import datetime, timezone
from io import StringIO
import json
import re
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.ai.service import ai_summarize_assessment
from app.intelligence.remediation_engine import build_remediation_from_records
from app.intelligence.summary_engine import build_deterministic_assessment_summary
from app.models.db_models import Assessment, HistoricalEvent, Organization, ReportRecord
from app.services.audit_service import next_sequence, record_audit
from app.services.query_service import _iso, _load_snapshot_bundle, get_snapshot_coverage

_VALID_CATEGORIES = {"vulnerability", "configuration", "correlation"}
_VALID_PRIORITIES = {"critical", "high", "medium", "low", "insufficient evidence"}


def _sev_to_priority_band(sev: str) -> str:
    s = (sev or "").strip().upper()
    if s == "CRITICAL":
        return "critical"
    if s == "HIGH":
        return "high"
    if s == "MEDIUM":
        return "medium"
    return "low"


def sanitize_csv_cell(val: object) -> str:
    """Neutralize spreadsheet formula injection including leading whitespace or control chars."""
    if val is None:
        return ""
    s = str(val)
    stripped = s.lstrip(" \t\r\n\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f")
    if stripped.startswith(("=", "+", "-", "@")) or (s and ord(s[0]) < 32):
        return f"'{s}"
    return s


def safe_filename(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_") or "report"


def _compute_filtered_coverage(assets: list[dict]) -> dict:
    per_asset = [a.get("coverage") for a in assets if a.get("coverage")]
    n = len(per_asset)
    if n == 0:
        return {
            "assetCount": 0,
            "collectionCoveragePercent": 0,
            "configurationCoveragePercent": 0,
            "vulnerabilityVersionCoveragePercent": 0,
            "catalogProductCoveragePercent": 0,
            "riskFactorCoveragePercent": None,
            "assetsWithCoverageGaps": 0,
        }
    risk_vals = [c["riskFactorCoveragePercent"] for c in per_asset if c.get("riskFactorCoveragePercent") is not None]
    gaps = sum(
        1
        for c in per_asset
        if c.get("collectionCoveragePercent", 0) < 100
        or c.get("configurationCoveragePercent", 0) < 100
        or c.get("vulnerabilityCoveragePercent", 0) < 100
        or (c.get("riskFactorCoveragePercent") is not None and c["riskFactorCoveragePercent"] < 80)
    )
    return {
        "assetCount": n,
        "collectionCoveragePercent": round(sum(c["collectionCoveragePercent"] for c in per_asset) / n),
        "configurationCoveragePercent": round(sum(c["configurationCoveragePercent"] for c in per_asset) / n),
        "vulnerabilityVersionCoveragePercent": round(sum(c["vulnerabilityCoveragePercent"] for c in per_asset) / n),
        "catalogProductCoveragePercent": round(sum(c.get("catalogProductCoveragePercent", 0) for c in per_asset) / n),
        "riskFactorCoveragePercent": round(sum(risk_vals) / len(risk_vals)) if risk_vals else None,
        "assetsWithCoverageGaps": gaps,
    }


def create_structured_report(
    db: Session,
    *,
    title: str,
    report_type: str,
    assessment_id: str,
    snapshot_id: str = "current",
    asset_ids: list[str] | None = None,
    finding_categories: list[str] | None = None,
    priority_levels: list[str] | None = None,
    sections: list[str] | None = None,
    include_ai_narrative: bool = False,
    generated_by: str = "M. Vance (Backend Report Generator)",
) -> dict:
    """Create and persist an immutable, snapshot-consistent, filter-scoped structured report."""
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")

    allowed_cats = {c.strip().lower() for c in (finding_categories or []) if c and c.strip()}
    bad_cats = allowed_cats - _VALID_CATEGORIES
    if bad_cats:
        raise HTTPException(status_code=422, detail=f"Unsupported findingCategories filter value(s): {sorted(bad_cats)}")

    allowed_prios = {p.strip().lower() for p in (priority_levels or []) if p and p.strip()}
    bad_prios = allowed_prios - _VALID_PRIORITIES
    if bad_prios:
        raise HTTPException(status_code=422, detail=f"Unsupported priorityLevels filter value(s): {sorted(bad_prios)}")

    org = db.query(Organization).first()
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    summary = build_deterministic_assessment_summary(db, assessment_id, snapshot_id)

    selected_assets_set = set(asset_ids or [])
    if selected_assets_set:
        valid_ids = {a["id"] for a in bundle["assets"]}
        unknown = selected_assets_set - valid_ids
        if unknown:
            raise HTTPException(
                status_code=404,
                detail=f"Filtered assetId(s) not present in snapshot '{snapshot_id}': {sorted(unknown)}",
            )

    assets = [
        a for a in bundle["assets"] if not selected_assets_set or a["id"] in selected_assets_set
    ]
    allowed_asset_ids = {a["id"] for a in assets}

    cfg_risk_bands = {
        r["findingId"]: str(r.get("priorityBand", "")).lower()
        for r in bundle["risks"]
        if r.get("findingType") == "Configuration"
    }

    vulns = [
        v
        for v in bundle["vulnerabilities"]
        if v["assetId"] in allowed_asset_ids
        and (not allowed_cats or "vulnerability" in allowed_cats)
        and (not allowed_prios or str(v.get("investigationPriority", "")).lower() in allowed_prios)
    ]
    cfgs = [
        c
        for c in bundle["configurations"]
        if c["assetId"] in allowed_asset_ids
        and (not allowed_cats or "configuration" in allowed_cats)
        and (
            not allowed_prios
            or cfg_risk_bands.get(c["id"], _sev_to_priority_band(c.get("severity", ""))) in allowed_prios
        )
    ]
    risks = [
        r
        for r in bundle["risks"]
        if r["assetId"] in allowed_asset_ids
        and (not allowed_cats or str(r.get("findingType", "")).lower() in allowed_cats)
        and (not allowed_prios or str(r.get("priorityBand", "")).lower() in allowed_prios)
    ]
    correlations = [
        c
        for c in bundle.get("correlations", [])
        if c["assetId"] in allowed_asset_ids
        and (not allowed_cats or "correlation" in allowed_cats)
        and (not allowed_prios or str(c.get("investigationPriority", "")).lower() in allowed_prios)
    ]
    exposures = [e for e in bundle.get("exposures", []) if e["assetId"] in allowed_asset_ids]

    all_bundle_ev = bundle.get("evidence", [])
    if allowed_cats or allowed_prios:
        linked_ev_ids = (
            {v.get("evidenceId") for v in vulns if v.get("evidenceId")}
            | {c.get("evidenceId") for c in cfgs if c.get("evidenceId")}
            | {eid for cr in correlations for eid in cr.get("evidenceReferences", [])}
        )
        evidence = [e for e in all_bundle_ev if e["assetId"] in allowed_asset_ids and e["id"] in linked_ev_ids]
    else:
        evidence = [e for e in all_bundle_ev if e["assetId"] in allowed_asset_ids]

    hist_q = db.query(HistoricalEvent).filter(HistoricalEvent.assessment_id == assessment_id)
    if bundle.get("capturedAt") is not None:
        hist_q = hist_q.filter(HistoricalEvent.observed_at <= bundle["capturedAt"])
    history = [
        {
            "id": h.id,
            "assetId": h.asset_id,
            "assetHostname": h.asset_hostname,
            "changeCategory": h.change_category,
            "changeState": h.change_state,
            "attribute": h.attribute,
            "beforeValue": h.before_value,
            "afterValue": h.after_value,
            "observedAt": _iso(h.observed_at),
        }
        for h in hist_q.order_by(HistoricalEvent.observed_at.desc()).limit(100).all()
        if not selected_assets_set or h.asset_id in allowed_asset_ids
    ]

    # Build snapshot-consistent & filter-consistent remediation exclusively from included assets/findings
    remediation = build_remediation_from_records(
        db,
        assessment_id,
        assets=assets,
        vulns=vulns,
        cfgs=cfgs,
    )
    filtered_coverage = (
        _compute_filtered_coverage(assets)
        if selected_assets_set
        else get_snapshot_coverage(db, assessment_id, snapshot_id).get(
            "assessment", summary.get("coverageSummary", {})
        )
    )

    cfg_fails = sum(1 for c in cfgs if c["result"] == "FAIL")
    crit_prio = sum(1 for r in risks if r["priorityBand"] == "Critical")
    asset_risk_dist = {
        "low": sum(1 for a in assets if a.get("investigationPriority") == "Low"),
        "medium": sum(1 for a in assets if a.get("investigationPriority") == "Medium"),
        "high": sum(1 for a in assets if a.get("investigationPriority") == "High"),
        "critical": sum(1 for a in assets if a.get("investigationPriority") == "Critical"),
        "insufficientEvidence": sum(
            1
            for a in assets
            if a.get("investigationPriority") not in ("Low", "Medium", "High", "Critical")
        ),
    }
    if assets and not remediation.get("groupedActions"):
        remediation = {
            **remediation,
            "maintenanceGuidance": [
                "Maintain automated OS security patching and package version monitoring cadence.",
                "Preserve host firewall enforcement, full-disk encryption, and log forwarding baselines.",
                "Capture scheduled snapshots to verify zero posture drift across future observations.",
            ],
        }
    summary_metrics = {
        "assets": len(assets),
        "vulnerabilities": len(vulns),
        "configFailures": cfg_fails,
        "criticalPriority": crit_prio,
        "correlations": len(correlations),
        "assetRiskDistribution": asset_risk_dist,
    }

    report_limitations = [
        "All infrastructure records originate from the local synthetic endpoint simulator over RFC 5737 test IP spaces.",
        "Passive host socket and service observations do not verify perimeter routing, firewall ACLs, or remote reachability.",
        "Software vulnerability matches reflect catalog version ranges and require OS distribution backport and runtime checks.",
        "Composite priority scores (40/25/20/15 weights) represent internal triage heuristics rather than official CVSS base scores.",
    ]
    scoped_gaps = filtered_coverage.get("assetsWithCoverageGaps", 0)
    if scoped_gaps > 0:
        report_limitations.append(
            f"{scoped_gaps} asset(s) inside this report scope contain incomplete telemetry or unknown baseline/version attributes."
        )

    ai_narrative: dict = {}
    if include_ai_narrative:
        report_scoped_summary = {
            "assessmentId": assessment_id,
            "assessmentName": assessment.name,
            "snapshotId": snapshot_id,
            "assetCounts": {
                "total": len(assets),
                "workstations": sum(1 for a in assets if a.get("deviceType") == "Workstation"),
                "servers": sum(1 for a in assets if a.get("deviceType") == "Server"),
                "networkDevices": sum(1 for a in assets if a.get("deviceType") == "NetworkDevice"),
            },
            "findingCounts": {
                "vulnerabilities": len(vulns),
                "configurationFailures": cfg_fails,
                "configurationUnknown": sum(1 for c in cfgs if c["result"] == "UNKNOWN"),
                "correlatedIndicators": len(correlations),
                "highCriticalPriority": sum(1 for r in risks if r["priorityBand"] in ("Critical", "High")),
            },
            "highestPriorityAssets": [
                {
                    "assetId": a["id"],
                    "hostname": a["hostname"],
                    "primaryIp": a["primaryIp"],
                    "riskScore": a.get("riskScore"),
                    "priorityBand": a["investigationPriority"],
                    "assessmentPosture": a.get("assessmentPosture"),
                    "findingsCount": a["findingsCount"],
                }
                for a in sorted(assets, key=lambda x: x.get("riskScore") if x.get("riskScore") is not None else -1, reverse=True)[:8]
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
                }
                for r in sorted(risks, key=lambda x: x.get("compositeScore") if x.get("compositeScore") is not None else -1, reverse=True)[:10]
            ],
            "coverageSummary": filtered_coverage,
            "remediationPriorities": remediation["groupedActions"][:8],
            "limitations": report_limitations,
        }
        ai_narrative = ai_summarize_assessment(
            db,
            assessment_id=assessment_id,
            snapshot_id=snapshot_id,
            precomputed_summary=report_scoped_summary,
        )

    seq = next_sequence(db, "report_seq")
    now = datetime.now(timezone.utc)
    report_id = f"RPT-{seq:04d}"

    filter_params = {
        "assetIds": sorted(selected_assets_set),
        "findingCategories": sorted(allowed_cats),
        "priorityLevels": sorted(allowed_prios),
        "sections": list(sections or []),
        "includeAiNarrative": include_ai_narrative,
    }
    structured = {
        "metadata": {
            "id": report_id,
            "title": title,
            "reportType": report_type,
            "assessmentId": assessment_id,
            "snapshotId": snapshot_id,
            "dataRevision": assessment.revision,
            "generatedAt": _iso(now),
            "generatedBy": generated_by,
            "includesSyntheticDisclaimer": True,
        },
        "organization": {
            "id": org.id if org else "ORG-NEXORA",
            "name": org.name if org else "NEXORA TECHNOLOGIES",
            "domain": org.domain if org else "nexora-tech.internal.sim",
        },
        "assessment": {
            "id": assessment.id,
            "name": assessment.name,
            "objective": assessment.objective,
            "status": assessment.status,
            "responsibleAnalyst": assessment.responsible_analyst,
            "scope": {
                "departments": assessment.scope.departments_json if assessment.scope else [],
                "segmentIds": assessment.scope.segment_ids_json if assessment.scope else [],
                "excludedNotes": assessment.scope.excluded_notes if assessment.scope else "",
                "authorizedBoundary": assessment.scope.authorized_boundary if assessment.scope else "",
            },
        },
        "filters": filter_params,
        "sections": list(sections or []),
        "summaryMetrics": summary_metrics,
        "coverage": filtered_coverage,
        "assets": assets,
        "exposures": exposures,
        "vulnerabilities": vulns,
        "configurations": cfgs,
        "risks": risks,
        "correlations": correlations,
        "remediation": remediation,
        "history": history,
        "evidence": evidence,
        "aiNarrative": ai_narrative,
        "limitations": report_limitations,
    }

    rec = ReportRecord(
        id=report_id,
        title=title,
        report_type=report_type,
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
        generated_at=now,
        generated_by=generated_by,
        includes_synthetic_disclaimer=True,
        data_revision=assessment.revision,
        filter_params_json=filter_params,
        structured_report_json=structured,
        ai_narrative_json=ai_narrative,
        summary_metrics_json=summary_metrics,
    )
    db.add(rec)
    record_audit(
        db,
        "REPORT_GENERATED",
        generated_by,
        assessment_id,
        "Success",
        f"Generated immutable structured report '{title}' ({rec.id}, rev #{assessment.revision}) for snapshot '{snapshot_id}' covering {len(assets)} assets.",
    )
    db.commit()
    return serialize_report_record(rec)


def serialize_report_record(rec: ReportRecord, include_structured: bool = False) -> dict:
    out = {
        "id": rec.id,
        "title": rec.title,
        "reportType": rec.report_type,
        "assessmentId": rec.assessment_id,
        "snapshotId": rec.snapshot_id,
        "dataRevision": rec.data_revision,
        "generatedAt": _iso(rec.generated_at),
        "generatedBy": rec.generated_by,
        "includesSyntheticDisclaimer": rec.includes_synthetic_disclaimer,
        "summaryMetrics": rec.summary_metrics_json,
        "filters": rec.filter_params_json,
        "aiNarrative": rec.ai_narrative_json or None,
    }
    if include_structured:
        out["structuredReport"] = rec.structured_report_json
    return out


def export_report_dataset(report: ReportRecord, dataset: str, fmt: str = "csv") -> tuple[str, str, str]:
    """Export a filtered dataset from a frozen ReportRecord with CSV injection protection."""
    sr = report.structured_report_json or {}
    ds = dataset.strip().lower()

    if ds == "assets":
        headers = ["Asset ID", "Hostname", "Type", "Synthetic IP", "Department", "Segment", "Posture", "Priority", "Risk Score", "Collection Status"]
        rows = [
            [a["id"], a["hostname"], a["deviceType"], a["primaryIp"], a["department"], a["segmentId"], a.get("assessmentPosture"), a["investigationPriority"], a.get("riskScore"), a["collectionStatus"]]
            for a in sr.get("assets", [])
        ]
    elif ds == "software":
        headers = ["Asset ID", "Hostname", "Software", "Vendor", "Version", "Ecosystem", "Install Path"]
        rows = [
            [a["id"], a["hostname"], sw["name"], sw["vendor"], sw["version"], sw["ecosystem"], sw["installPath"]]
            for a in sr.get("assets", [])
            for sw in a.get("software", [])
        ]
    elif ds == "vulnerabilities":
        headers = ["Finding ID", "Reference ID", "Asset", "Product", "Installed Version", "Severity", "CVSS", "Applicability", "Priority Score", "Evidence ID"]
        rows = [
            [v["id"], v["referenceId"], v["assetHostname"], v["affectedProduct"], v["installedVersion"], v["severity"], v.get("cvssScore"), v["applicabilityStatus"], v.get("riskScore"), v.get("evidenceId")]
            for v in sr.get("vulnerabilities", [])
        ]
    elif ds == "configurations":
        headers = ["Finding ID", "Rule ID", "Rule Title", "Asset", "Result", "Observed", "Expected", "Severity", "Evidence ID"]
        rows = [
            [c["id"], c["ruleId"], c.get("ruleTitle"), c["assetHostname"], c["result"], c.get("observedValue") if c.get("observedValue") is not None else "Unknown", c["expectedValue"], c["severity"], c.get("evidenceId")]
            for c in sr.get("configurations", [])
        ]
    elif ds == "risks":
        headers = ["Risk ID", "Finding Title", "Asset", "Priority", "Score", "Coverage %", "Exposure Score", "Threat Score", "Missing Factors"]
        rows = [
            [r["id"], r["findingTitle"], r["assetHostname"], r["priorityBand"], r.get("compositeScore"), r["scoreCoveragePercent"], r.get("observedExposureScore"), r.get("threatContextScore"), "; ".join(r.get("missingFactors") or [])]
            for r in sr.get("risks", [])
        ]
    elif ds == "history":
        headers = ["Event ID", "Asset", "Category", "State", "Attribute", "Before", "After", "Observed At"]
        rows = [
            [h["id"], h["assetHostname"], h["changeCategory"], h["changeState"], h["attribute"], h.get("beforeValue"), h.get("afterValue"), h["observedAt"]]
            for h in sr.get("history", [])
        ]
    elif ds == "correlations":
        headers = ["Correlation ID", "Rule ID", "Title", "Asset ID", "Priority", "Evidence Coverage %", "Evidence IDs"]
        rows = [
            [c["id"], c["correlationRuleId"], c["title"], c["assetId"], c["investigationPriority"], c["evidenceCoverage"], "; ".join(c.get("evidenceReferences", []))]
            for c in sr.get("correlations", [])
        ]
    else:
        raise HTTPException(
            status_code=422,
            detail="Unsupported export dataset. Choose assets, software, vulnerabilities, configurations, risks, history, or correlations.",
        )

    base_name = safe_filename(f"{report.id}_{ds}")
    if fmt.lower() == "json":
        payload = {
            "notice": "SYNTHETIC DEMONSTRATION REPORT EXPORT — RED TEAM RECON",
            "reportId": report.id,
            "assessmentId": report.assessment_id,
            "snapshotId": report.snapshot_id,
            "dataset": ds,
            "recordCount": len(rows),
            "records": [dict(zip(headers, r)) for r in rows],
        }
        return json.dumps(payload, indent=2), "application/json", f"{base_name}.json"

    sio = StringIO()
    writer = csv.writer(sio, quoting=csv.QUOTE_MINIMAL)
    writer.writerow([f"# RED TEAM RECON — SYNTHETIC REPORT EXPORT ({report.id} / {report.snapshot_id})"])
    writer.writerow(headers)
    for row in rows:
        writer.writerow([sanitize_csv_cell(cell) for cell in row])
    return sio.getvalue(), "text/csv; charset=utf-8", f"{base_name}.csv"
