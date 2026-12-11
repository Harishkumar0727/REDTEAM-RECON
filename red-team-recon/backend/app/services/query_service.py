from datetime import datetime, timezone
import uuid
from fastapi import HTTPException, status
from sqlalchemy.orm import Session
from app.intelligence.coverage_engine import compute_assessment_coverage
from app.intelligence.remediation_engine import build_remediation_recommendations
from app.intelligence.summary_engine import build_deterministic_assessment_summary
from app.models.db_models import (
    AccessPolicyObservation,
    Assessment,
    Asset,
    AssetCoverageRecord,
    AssetObservation,
    AssetSnapshot,
    AttackSurfaceExposure,
    ConfigurationFinding,
    ConfigurationRule,
    CorrelatedFinding,
    EvidenceRecord,
    FindingLifecycle,
    HardwareObservation,
    HistoricalEvent,
    InfrastructureRelationship,
    IngestionSubmission,
    LocalNetworkObservation,
    NetworkInterfaceObservation,
    NetworkSegment,
    OperatingSystemObservation,
    Organization,
    ProcessObservation,
    ReportRecord,
    RiskAssessment,
    ServiceObservation,
    SnapshotAssetRecord,
    SoftwareObservation,
    VulnerabilityFinding,
    VulnerabilityReference,
)
from app.services.audit_service import next_sequence, record_audit


def _iso(dt: datetime | None) -> str:
    if dt is None:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def envelope(
    data: object,
    assessment_id: str | None = None,
    snapshot_id: str | None = None,
    revision: int | None = None,
    pagination: dict | None = None,
    is_synthetic: bool = True,
) -> dict:
    meta: dict = {
        "mode": "api",
        "isSynthetic": is_synthetic,
        "generatedAt": _iso(datetime.now(timezone.utc)),
    }
    if assessment_id is not None:
        meta["assessmentId"] = assessment_id
    if snapshot_id is not None:
        meta["snapshotId"] = snapshot_id
    if revision is not None:
        meta["revision"] = revision
    if pagination is not None:
        meta["pagination"] = pagination
    return {"data": data, "meta": meta}


def serialize_assessment(db: Session, a: Assessment) -> dict:
    scope = a.scope
    asset_ids = [
        row[0] for row in db.query(Asset.id).filter(Asset.assessment_id == a.id).all()
    ]
    snap_ids = [
        row[0]
        for row in db.query(AssetSnapshot.id)
        .filter(AssetSnapshot.assessment_id == a.id)
        .order_by(AssetSnapshot.captured_at.desc())
        .all()
    ]
    return {
        "id": a.id,
        "organizationId": a.organization_id,
        "name": a.name,
        "objective": a.objective,
        "status": a.status,
        "startDate": a.start_date,
        "endDate": a.end_date,
        "policyProfile": getattr(a, "policy_profile", "baseline"),
        "policyVersion": getattr(a, "policy_version", "2.1.0"),
        "snapshotIds": ["current", *snap_ids],
        "responsibleAnalyst": a.responsible_analyst,
        "scope": {
            "departments": scope.departments_json if scope else [],
            "segmentIds": scope.segment_ids_json if scope else [],
            "includedAssetIds": asset_ids,
            "excludedNotes": scope.excluded_notes if scope else "",
            "authorizedBoundary": scope.authorized_boundary if scope else "",
        },
        "isSynthetic": (
            all(
                row[0]
                for row in db.query(Asset.is_synthetic).filter(Asset.assessment_id == a.id).all()
            )
            if asset_ids
            else a.is_synthetic
        ),
    }


def _serialize_snapshot_row(s: AssetSnapshot) -> dict:
    return {
        "id": s.id,
        "assessmentId": s.assessment_id,
        "label": s.label,
        "capturedAt": _iso(s.captured_at),
        "assetCount": s.asset_count,
        "workstationCount": s.workstation_count,
        "serverCount": s.server_count,
        "networkDeviceCount": s.network_device_count,
        "importBatchId": s.submission_id or s.id,
        "sourceLabel": s.source_label,
        "isImmutable": s.is_immutable,
        "isSynthetic": s.is_synthetic,
    }


def resolve_snapshot(
    db: Session,
    assessment_id: str,
    snapshot_id: str,
    allow_baseline: bool = False,
) -> tuple[str, AssetSnapshot | None]:
    """Validate snapshot_id strictly belongs to assessment_id. Raises 404 otherwise."""
    if snapshot_id == "current":
        return "current", None
    if allow_baseline and snapshot_id == "baseline":
        return "baseline", None

    snap = db.get(AssetSnapshot, snapshot_id)
    if snap is None or snap.assessment_id != assessment_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Snapshot '{snapshot_id}' does not exist in assessment '{assessment_id}'.",
        )
    return "stored", snap


def get_snapshots_for_assessment(db: Session, assessment_id: str | None) -> list[dict]:
    if not assessment_id:
        return []
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        return []

    assets = db.query(Asset).filter(Asset.assessment_id == assessment_id).all()
    latest_ts = max((a.last_observed_at for a in assets), default=assessment.created_at)
    current_summary = {
        "id": "current",
        "assessmentId": assessment_id,
        "label": "Current Inventory (Live DB)",
        "capturedAt": _iso(latest_ts),
        "assetCount": len(assets),
        "workstationCount": sum(1 for a in assets if a.device_type == "Workstation"),
        "serverCount": sum(1 for a in assets if a.device_type == "Server"),
        "networkDeviceCount": sum(1 for a in assets if a.device_type == "NetworkDevice"),
        "importBatchId": "CURRENT-ACCUMULATED",
        "sourceLabel": "Backend Persistent Inventory" if assets else "Awaiting Endpoint Ingestion",
        "isImmutable": False,
        "isSynthetic": all(a.is_synthetic for a in assets) if assets else assessment.is_synthetic,
    }

    stored = (
        db.query(AssetSnapshot)
        .filter(AssetSnapshot.assessment_id == assessment_id)
        .order_by(AssetSnapshot.captured_at.desc())
        .all()
    )
    items = [current_summary]
    for s in stored:
        items.append(_serialize_snapshot_row(s))
    return items


def serialize_asset(db: Session, asset: Asset) -> dict:
    seg = db.get(NetworkSegment, asset.segment_id)
    os_obs = (
        db.query(OperatingSystemObservation)
        .filter(OperatingSystemObservation.asset_id == asset.id)
        .first()
    )
    hw_obs = db.query(HardwareObservation).filter(HardwareObservation.asset_id == asset.id).first()
    nics = (
        db.query(NetworkInterfaceObservation)
        .filter(NetworkInterfaceObservation.asset_id == asset.id)
        .all()
    )
    sw_list = (
        db.query(SoftwareObservation).filter(SoftwareObservation.asset_id == asset.id).all()
    )
    procs = db.query(ProcessObservation).filter(ProcessObservation.asset_id == asset.id).all()
    svcs = db.query(ServiceObservation).filter(ServiceObservation.asset_id == asset.id).all()
    local_nets = (
        db.query(LocalNetworkObservation)
        .filter(LocalNetworkObservation.asset_id == asset.id)
        .all()
    )
    access_pol = (
        db.query(AccessPolicyObservation)
        .filter(AccessPolicyObservation.asset_id == asset.id)
        .first()
    )
    cfg_findings = (
        db.query(ConfigurationFinding)
        .filter(
            ConfigurationFinding.asset_id == asset.id,
            ConfigurationFinding.is_current.is_(True),
        )
        .all()
    )
    vulns = (
        db.query(VulnerabilityFinding)
        .filter(
            VulnerabilityFinding.asset_id == asset.id,
            VulnerabilityFinding.is_current.is_(True),
        )
        .all()
    )
    rules_map = {r.rule_id: r for r in db.query(ConfigurationRule).all()}
    vuln_by_sw: dict[str, list[str]] = {}
    for v in vulns:
        vuln_by_sw.setdefault(v.software_evidence_id, []).append(v.reference_id)

    unknown_cfg_count = sum(1 for c in cfg_findings if c.result == "UNKNOWN")
    insufficient_coverage = (
        asset.collection_status != "Complete" or unknown_cfg_count > 0
    )
    latest_obs = (
        db.query(AssetObservation)
        .filter(AssetObservation.asset_id == asset.id)
        .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
        .first()
    )
    col_meta = (
        (latest_obs.raw_evidence_json or {}).get("collection_metadata", {})
        if latest_obs is not None
        else {}
    )
    req_prof = col_meta.get("requested_profile")
    prof_mismatch = (
        bool(req_prof and asset.investigation_priority.upper() != str(req_prof).upper())
    )
    provenance_meta = (
        {
            "requestedProfile": req_prof,
            "profileTemplateId": col_meta.get("profile_template_id"),
            "profileTemplateVersion": col_meta.get("profile_template_version"),
            "simulatorExecutionTimestamp": col_meta.get("simulator_execution_timestamp"),
            "syntheticSourceIdentifier": asset.data_source,
            "profileMismatch": prof_mismatch,
        }
        if req_prof
        else None
    )

    return {
        "id": asset.id,
        "displayId": asset.display_id,
        "hostname": asset.hostname,
        "deviceType": asset.device_type,
        "primaryIp": asset.primary_ip,
        "department": asset.department,
        "segmentId": asset.segment_id,
        "segmentName": seg.name if seg else asset.segment_id,
        "businessCriticality": asset.business_criticality,
        "isCrownJewel": bool(getattr(asset, "is_crown_jewel", False)),
        "collectionStatus": asset.collection_status,
        "insufficientCoverage": insufficient_coverage,
        "unknownConfigCount": unknown_cfg_count,
        "assessmentPosture": asset.assessment_posture,
        "aggregationRationale": asset.aggregation_rationale,
        "coverage": serialize_coverage(
            db.query(AssetCoverageRecord)
            .filter(
                AssetCoverageRecord.asset_id == asset.id,
                AssetCoverageRecord.is_current.is_(True),
            )
            .first()
        ),
        "dataSource": asset.data_source,
        "isSynthetic": asset.is_synthetic,
        "collectorMode": "SYNTHETIC_SIMULATOR" if asset.is_synthetic else "ENDPOINT_AGENT",
        "firstSeenAt": _iso(asset.first_seen_at),
        "lastObservedAt": _iso(asset.last_observed_at),
        "operatingSystem": {
            "family": os_obs.family if os_obs else "Linux",
            "name": os_obs.name if os_obs else "Unknown OS",
            "version": os_obs.version if os_obs else "Unknown",
            "build": os_obs.build if os_obs else "Unknown",
            "architecture": os_obs.architecture if os_obs else "x86_64",
            "uptimeHours": os_obs.uptime_hours if os_obs else None,
        },
        "hardware": {
            "manufacturer": hw_obs.manufacturer if hw_obs else "Unknown",
            "model": hw_obs.model if hw_obs else "Unknown",
            "cpu": hw_obs.cpu if hw_obs else "Unknown",
            "cpuCores": hw_obs.cpu_cores if hw_obs else 1,
            "ramGb": hw_obs.ram_gb if hw_obs else 1,
            "availableRamGb": hw_obs.available_ram_gb if hw_obs else None,
            "storageGb": hw_obs.storage_gb if hw_obs else 1,
            "availableStorageGb": hw_obs.available_storage_gb if hw_obs else None,
            "chassis": hw_obs.chassis if hw_obs else "Workstation",
        },
        "interfaces": [
            {
                "id": nic.id,
                "name": nic.name,
                "ipAddress": nic.ip_address,
                "subnetCidr": nic.subnet_cidr,
                "macSynthetic": nic.mac_synthetic,
                "vlanId": nic.vlan_id,
                "status": nic.status,
            }
            for nic in nics
        ],
        "software": [
            {
                "id": sw.id,
                "assetId": asset.id,
                "name": sw.name,
                "vendor": sw.vendor,
                "version": sw.version,
                "ecosystem": sw.ecosystem,
                "installPath": sw.install_path,
                "observedAt": _iso(sw.observed_at),
                "potentialFindingIds": vuln_by_sw.get(sw.id, []),
            }
            for sw in sw_list
        ],
        "processes": [
            {
                "id": p.id,
                "assetId": asset.id,
                "pid": p.pid,
                "name": p.name,
                "userContext": p.user_context,
                "status": p.status,
                "cpuPercent": p.cpu_percent,
                "memoryMb": p.memory_mb,
            }
            for p in procs
        ],
        "services": [
            {
                "id": s.id,
                "assetId": asset.id,
                "name": s.name,
                "displayName": s.display_name,
                "status": s.status,
                "startupType": s.startup_type,
                "boundPort": s.bound_port,
                "protocol": s.protocol,
                "listenScope": s.listen_scope,
                "associatedProduct": s.associated_product,
            }
            for s in svcs
        ],
        "securityConfigurations": [
            {
                "id": cf.id,
                "assetId": asset.id,
                "settingKey": rules_map[cf.rule_id].rule_title if cf.rule_id in rules_map else cf.rule_id,
                "category": rules_map[cf.rule_id].category if cf.rule_id in rules_map else "EndpointHardening",
                "observedValue": cf.observed_value,
                "expectedValue": cf.expected_value,
                "result": cf.result,
                "observedAt": _iso(cf.evaluated_at),
            }
            for cf in cfg_findings
        ],
        "localNetworkObservations": [
            {
                "id": ln.id,
                "protocol": ln.protocol,
                "localPort": ln.local_port,
                "bindAddress": ln.bind_address,
                "processName": ln.process_name,
                "listenScope": ln.listen_scope,
            }
            for ln in local_nets
        ],
        "accessPolicy": (
            {
                "privilegeModel": access_pol.privilege_model,
                "mfaEnforced": access_pol.mfa_enforced,
                "remoteAdminPolicy": access_pol.remote_admin_policy,
                "notes": access_pol.notes,
            }
            if access_pol
            else None
        ),
        "vulnerabilityCount": asset.vulnerability_count,
        "configFailureCount": asset.config_failure_count,
        "findingsCount": asset.findings_count,
        "riskScore": asset.risk_score,
        "investigationPriority": asset.investigation_priority,
        "schemaVersion": asset.schema_version,
        "syntheticProfileProvenance": provenance_meta,
        "rawEvidenceExcerpt": {
            "assetId": asset.id,
            "displayId": asset.display_id,
            "hostname": asset.hostname,
            "primaryIp": asset.primary_ip,
            "softwareCount": len(sw_list),
            "serviceCount": len(svcs),
            "localNetworkObservationCount": len(local_nets),
            "schemaVersion": asset.schema_version,
            **({"syntheticProfileProvenance": provenance_meta} if provenance_meta else {}),
        },
    }


def serialize_exposure(exp: AttackSurfaceExposure, snapshot_id: str = "current") -> dict:
    return {
        "id": exp.id,
        "snapshotId": snapshot_id,
        "assetId": exp.asset_id,
        "serviceId": exp.service_id,
        "serviceName": exp.service_name,
        "protocol": exp.protocol,
        "localPort": exp.local_port,
        "bindAddress": exp.bind_address,
        "listenScope": exp.listen_scope,
        "serviceCategory": exp.service_category,
        "exposureClassification": exp.exposure_classification,
        "confidenceCoverage": exp.confidence_coverage,
        "limitations": exp.limitations,
        "observedAt": _iso(exp.observed_at),
        "evidenceId": exp.evidence_id,
    }


def serialize_evidence(ev: EvidenceRecord) -> dict:
    return {
        "id": ev.id,
        "assessmentId": ev.assessment_id,
        "assetId": ev.asset_id,
        "observationId": ev.observation_id,
        "observationCategory": ev.observation_category,
        "observedValue": ev.observed_value,
        "collectedAt": _iso(ev.collected_at),
        "dataSource": ev.data_source,
        "referenceOrRuleId": ev.reference_or_rule_id,
        "analysisVersion": ev.analysis_version,
        "isCurrent": ev.is_current,
        "supersededAt": _iso(ev.superseded_at) if ev.superseded_at else None,
    }


def serialize_correlation(c: CorrelatedFinding, snapshot_id: str = "current") -> dict:
    return {
        "id": c.id,
        "snapshotId": snapshot_id,
        "assessmentId": c.assessment_id,
        "assetId": c.asset_id,
        "correlationRuleId": c.correlation_rule_id,
        "title": c.title,
        "relatedFindingIds": c.related_finding_ids_json,
        "evidenceReferences": c.evidence_references_json,
        "explanation": c.explanation,
        "investigationPriority": c.investigation_priority,
        "evidenceCoverage": c.evidence_coverage,
        "limitations": c.limitations,
        "analysisPolicyVersion": c.analysis_policy_version,
        "createdAt": _iso(c.created_at),
    }


def serialize_coverage(cov: AssetCoverageRecord | None) -> dict | None:
    if cov is None:
        return None
    return {
        "id": cov.id,
        "assetId": cov.asset_id,
        "collectionCoveragePercent": cov.collection_coverage_pct,
        "configurationCoveragePercent": cov.config_coverage_pct,
        "vulnerabilityCoveragePercent": cov.vulnerability_coverage_pct,
        "catalogProductCoveragePercent": cov.catalog_coverage_pct,
        "riskFactorCoveragePercent": cov.risk_factor_coverage_pct,
        "details": cov.details_json,
        "evaluatedAt": _iso(cov.evaluated_at),
    }


def serialize_lifecycle(lc: FindingLifecycle) -> dict:
    return {
        "id": lc.id,
        "stableKey": lc.stable_key,
        "assessmentId": lc.assessment_id,
        "assetId": lc.asset_id,
        "findingCategory": lc.finding_category,
        "referenceOrRuleId": lc.reference_or_rule_id,
        "currentFindingId": lc.current_finding_id,
        "autoStatus": lc.auto_status,
        "analystStatus": lc.analyst_status,
        "analystLocked": lc.analyst_locked,
        "analystNotes": lc.analyst_notes,
        "resolutionEvidence": lc.resolution_evidence,
        "firstObservedAt": _iso(lc.first_observed_at),
        "lastObservedAt": _iso(lc.last_observed_at),
        "historicalObservations": lc.historical_observations_json,
        "statusHistory": lc.status_history_json,
        "updatedBy": lc.updated_by,
        "updatedAt": _iso(lc.updated_at),
    }


def serialize_vulnerability(
    db: Session, v: VulnerabilityFinding, snapshot_id: str = "current"
) -> dict:
    from app.models.db_models import Advisory

    asset = db.get(Asset, v.asset_id)
    ref = db.get(VulnerabilityReference, v.reference_id)
    adv = db.get(Advisory, v.advisory_id) if v.advisory_id else None
    return {
        "id": v.id,
        "snapshotId": snapshot_id,
        "assetId": v.asset_id,
        "assetHostname": asset.hostname if asset else v.asset_id,
        "department": asset.department if asset else "Unknown",
        "referenceId": v.reference_id,
        "advisoryId": v.advisory_id,
        "isVerifiedCve": ref.is_verified_cve if ref else bool(adv and adv.cve_id),
        "title": ref.title if ref else (adv.title if adv else v.reference_id),
        "description": ref.description if ref else (adv.description if adv else ""),
        "affectedProduct": v.affected_product,
        "installedVersion": v.installed_version,
        "severity": v.severity,
        "cvssVersion": v.cvss_version or (ref.cvss_version if ref else (adv.cvss_version if adv else None)),
        "cvssScore": (
            v.cvss_score
            if v.cvss_score is not None
            else (ref.cvss_score if ref else (adv.cvss_score if adv else None))
        ),
        "epssScore": v.epss_score if v.epss_score is not None else (adv.epss_score if adv else None),
        "isKev": bool(v.is_kev or (adv.is_kev if adv else False)),
        "vendorPatchStatus": v.vendor_patch_status,
        "fixedVersionHint": v.fixed_version_hint,
        "applicabilityStatus": v.applicability_status,
        "applicabilityLimitation": (
            ref.applicability_limitation
            if ref
            else "Advisory correlation from synchronized feed; verify distro backports and runtime usage."
        ),
        "matchingRationale": v.matching_rationale,
        "patchContext": v.patch_context or (ref.patch_context if ref else ""),
        "investigationPriority": v.investigation_priority,
        "riskScore": v.risk_score,
        "referenceSource": ref.reference_source if ref else (adv.source_id if adv else "Verified Reference Catalog"),
        "referenceUrl": ref.reference_url if ref else (adv.reference_url if adv else ""),
        "softwareEvidenceId": v.software_evidence_id,
        "evidenceId": v.evidence_id,
        "assessedAt": _iso(v.created_at),
        "defensiveRecommendation": (
            ref.defensive_recommendation
            if ref
            else f"Verify vendor-patched release >= {v.fixed_version_hint or 'latest advisory'} for {v.affected_product}."
        ),
        "isSimulated": asset.is_synthetic if asset else False,
    }


def serialize_configuration(
    db: Session, cf: ConfigurationFinding, snapshot_id: str = "current"
) -> dict:
    asset = db.get(Asset, cf.asset_id)
    rule = db.get(ConfigurationRule, cf.rule_id)
    return {
        "id": cf.id,
        "snapshotId": snapshot_id,
        "ruleId": cf.rule_id,
        "ruleVersion": cf.rule_version,
        "ruleFamily": getattr(cf, "rule_family", None) or (rule.category if rule else "EndpointHardening"),
        "policyPackId": getattr(cf, "policy_pack_id", "baseline"),
        "policyVersion": getattr(cf, "policy_version", "2.1.0"),
        "ruleTitle": rule.rule_title if rule else cf.rule_id,
        "ruleDescription": rule.rule_description if rule else "",
        "category": rule.category if rule else "EndpointHardening",
        "applicableSystems": rule.applicable_systems if rule else "All",
        "assetId": cf.asset_id,
        "assetHostname": asset.hostname if asset else cf.asset_id,
        "department": asset.department if asset else "Unknown",
        "observedValue": cf.observed_value,
        "expectedValue": cf.expected_value,
        "result": cf.result,
        "unknownReason": getattr(cf, "unknown_reason", None),
        "severity": cf.severity,
        "evidence": cf.evidence,
        "evidenceId": cf.evidence_id,
        "exceptionId": getattr(cf, "exception_id", None),
        "exceptionStatus": getattr(cf, "exception_status", None),
        "benchmarkRef": getattr(cf, "benchmark_ref", None) or (rule.reference_doc if rule else "Project Security Baseline"),
        "rationale": rule.rationale if rule else "",
        "referenceDoc": rule.reference_doc if rule else "Project Security Baseline",
        "recommendation": rule.recommendation if rule else "",
        "evaluatedAt": _iso(cf.evaluated_at),
        "isSimulated": False,
    }


def serialize_risk(db: Session, r: RiskAssessment, snapshot_id: str = "current") -> dict:
    asset = db.get(Asset, r.asset_id)
    return {
        "id": r.id,
        "snapshotId": snapshot_id,
        "findingId": r.finding_id,
        "evidenceId": r.evidence_id,
        "findingTitle": r.finding_title,
        "findingType": r.finding_type,
        "assetId": r.asset_id,
        "assetHostname": asset.hostname if asset else r.asset_id,
        "department": asset.department if asset else "Unknown",
        "severity": r.severity,
        "businessCriticality": r.business_criticality,
        "severityScore": r.severity_score,
        "businessCriticalityScore": r.business_criticality_score,
        "observedExposureScore": r.observed_exposure_score,
        "threatContextScore": r.threat_context_score,
        "originalWeights": r.original_weights_json,
        "effectiveWeights": r.effective_weights_json,
        "compositeScore": r.composite_score,
        "priorityBand": r.priority_band,
        "scoreCoveragePercent": r.score_coverage_percent,
        "insufficientEvidence": r.insufficient_evidence,
        "policyVersion": r.policy_version,
        "missingFactors": r.missing_factors_json,
        "evidenceConfidence": r.evidence_confidence,
        "explanation": r.explanation,
        "factorBreakdown": getattr(r, "factor_breakdown_json", []) or [],
        "kevApplied": getattr(r, "kev_applied", False),
        "epssSignal": getattr(r, "epss_signal", None),
        "appetiteStatus": getattr(r, "appetite_status", "Within Tolerance"),
        "isSimulated": False,
    }


def serialize_relationship(
    rel: InfrastructureRelationship, snapshot_id: str = "current"
) -> dict:
    return {
        "id": rel.id,
        "snapshotId": snapshot_id,
        "sourceId": rel.source_id,
        "sourceType": rel.source_type,
        "targetId": rel.target_id,
        "targetType": rel.target_type,
        "relationshipType": rel.relationship_type,
        "observedAt": _iso(rel.observed_at),
        "evidenceId": rel.evidence_id,
        "evidenceRef": rel.evidence_ref,
        "confidenceStatus": rel.confidence_status,
        "note": rel.note,
    }


def serialize_historical_event(ev: HistoricalEvent) -> dict:
    return {
        "id": ev.id,
        "fromSnapshotId": "baseline",
        "toSnapshotId": ev.snapshot_id,
        "assetId": ev.asset_id,
        "observationId": ev.observation_id,
        "evidenceId": ev.evidence_id,
        "assetHostname": ev.asset_hostname,
        "department": ev.department,
        "changeCategory": ev.change_category,
        "changeState": ev.change_state,
        "attribute": ev.attribute,
        "beforeValue": ev.before_value,
        "afterValue": ev.after_value,
        "observedAt": _iso(ev.observed_at),
        "note": ev.note,
    }


def create_immutable_snapshot(
    db: Session,
    assessment_id: str,
    label: str | None = None,
) -> dict:
    """Capture an immutable point-in-time snapshot freezing asset membership and observation versions."""
    seq = next_sequence(db, "snapshot_seq")
    now = datetime.now(timezone.utc)
    snap_id = f"snap-{seq:04d}-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"

    assets = (
        db.query(Asset)
        .filter(Asset.assessment_id == assessment_id)
        .order_by(Asset.first_seen_at.asc())
        .all()
    )
    subs = (
        db.query(IngestionSubmission)
        .filter(IngestionSubmission.assessment_id == assessment_id)
        .order_by(IngestionSubmission.received_at.desc())
        .all()
    )

    snap = AssetSnapshot(
        id=snap_id,
        assessment_id=assessment_id,
        label=label or f"Checkpoint #{seq} ({len(assets)} assets)",
        captured_at=now,
        is_immutable=True,
        is_synthetic=all(a.is_synthetic for a in assets) if assets else True,
        asset_count=len(assets),
        workstation_count=sum(1 for a in assets if a.device_type == "Workstation"),
        server_count=sum(1 for a in assets if a.device_type == "Server"),
        network_device_count=sum(1 for a in assets if a.device_type == "NetworkDevice"),
        received_submissions=len(subs),
        latest_ingestion_at=subs[0].received_at if subs else None,
        source_label="Backend Checkpoint Snapshot",
        submission_id=subs[0].submission_id if subs else None,
    )
    db.add(snap)
    db.flush()

    for asset in assets:
        latest_obs = (
            db.query(AssetObservation)
            .filter(
                AssetObservation.asset_id == asset.id,
                AssetObservation.is_superseded.is_(False),
            )
            .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
            .first()
        )
        vulns = (
            db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.asset_id == asset.id,
                VulnerabilityFinding.is_current.is_(True),
            )
            .all()
        )
        cfgs = (
            db.query(ConfigurationFinding)
            .filter(
                ConfigurationFinding.asset_id == asset.id,
                ConfigurationFinding.is_current.is_(True),
            )
            .all()
        )
        risks = (
            db.query(RiskAssessment)
            .filter(
                RiskAssessment.asset_id == asset.id,
                RiskAssessment.is_current.is_(True),
            )
            .all()
        )
        rels = (
            db.query(InfrastructureRelationship)
            .filter(
                InfrastructureRelationship.asset_id == asset.id,
                InfrastructureRelationship.is_current.is_(True),
            )
            .all()
        )
        exposures = (
            db.query(AttackSurfaceExposure)
            .filter(
                AttackSurfaceExposure.asset_id == asset.id,
                AttackSurfaceExposure.is_current.is_(True),
            )
            .all()
        )
        ev_rows = (
            db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.asset_id == asset.id,
                EvidenceRecord.is_current.is_(True),
            )
            .all()
        )
        corr_rows = (
            db.query(CorrelatedFinding)
            .filter(
                CorrelatedFinding.asset_id == asset.id,
                CorrelatedFinding.is_current.is_(True),
            )
            .all()
        )
        cov_row = (
            db.query(AssetCoverageRecord)
            .filter(
                AssetCoverageRecord.asset_id == asset.id,
                AssetCoverageRecord.is_current.is_(True),
            )
            .first()
        )

        db.add(
            SnapshotAssetRecord(
                id=f"SAR-{uuid.uuid4().hex[:12].upper()}",
                snapshot_id=snap.id,
                assessment_id=assessment_id,
                asset_id=asset.id,
                observation_id=latest_obs.id if latest_obs else None,
                hostname=asset.hostname,
                device_type=asset.device_type,
                department=asset.department,
                asset_json=serialize_asset(db, asset),
                vulnerabilities_json=[
                    serialize_vulnerability(db, v, snapshot_id=snap.id) for v in vulns
                ],
                configurations_json=[
                    serialize_configuration(db, c, snapshot_id=snap.id) for c in cfgs
                ],
                risks_json=[serialize_risk(db, r, snapshot_id=snap.id) for r in risks],
                relationships_json=[serialize_relationship(r, snapshot_id=snap.id) for r in rels],
                exposures_json=[serialize_exposure(e, snapshot_id=snap.id) for e in exposures],
                evidence_json=[serialize_evidence(ev) for ev in ev_rows],
                correlations_json=[serialize_correlation(c, snapshot_id=snap.id) for c in corr_rows],
                coverage_json=serialize_coverage(cov_row) or {},
            )
        )

    record_audit(
        db,
        "SNAPSHOT_CREATED",
        "Analyst Checkpoint",
        assessment_id,
        "Success",
        f"Recorded immutable snapshot {snap.id} ({snap.label}) with {len(assets)} frozen assets.",
    )
    db.commit()
    return _serialize_snapshot_row(snap)


def _load_snapshot_bundle(db: Session, assessment_id: str, snapshot_id: str) -> dict:
    """Return consistent, isolated data bundle for either 'current' or an immutable AssetSnapshot."""
    mode, snap = resolve_snapshot(db, assessment_id, snapshot_id)
    if mode == "current":
        assets = (
            db.query(Asset)
            .filter(Asset.assessment_id == assessment_id)
            .order_by(Asset.first_seen_at.asc())
            .all()
        )
        serialized_assets = [serialize_asset(db, a) for a in assets]
        vulns = [
            serialize_vulnerability(db, v, "current")
            for v in db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.assessment_id == assessment_id,
                VulnerabilityFinding.is_current.is_(True),
            )
            .all()
        ]
        cfgs = [
            serialize_configuration(db, c, "current")
            for c in db.query(ConfigurationFinding)
            .filter(
                ConfigurationFinding.assessment_id == assessment_id,
                ConfigurationFinding.is_current.is_(True),
            )
            .all()
        ]
        risks = [
            serialize_risk(db, r, "current")
            for r in db.query(RiskAssessment)
            .filter(
                RiskAssessment.assessment_id == assessment_id,
                RiskAssessment.is_current.is_(True),
            )
            .all()
        ]
        rels = [
            serialize_relationship(r, "current")
            for r in db.query(InfrastructureRelationship)
            .filter(
                InfrastructureRelationship.assessment_id == assessment_id,
                InfrastructureRelationship.is_current.is_(True),
            )
            .all()
        ]
        exposures = [
            serialize_exposure(e, "current")
            for e in db.query(AttackSurfaceExposure)
            .filter(
                AttackSurfaceExposure.assessment_id == assessment_id,
                AttackSurfaceExposure.is_current.is_(True),
            )
            .all()
        ]
        ev_rows = [
            serialize_evidence(ev)
            for ev in db.query(EvidenceRecord)
            .filter(
                EvidenceRecord.assessment_id == assessment_id,
                EvidenceRecord.is_current.is_(True),
            )
            .all()
        ]
        corr_rows = [
            serialize_correlation(c, "current")
            for c in db.query(CorrelatedFinding)
            .filter(
                CorrelatedFinding.assessment_id == assessment_id,
                CorrelatedFinding.is_current.is_(True),
            )
            .all()
        ]
        subs = (
            db.query(IngestionSubmission)
            .filter(IngestionSubmission.assessment_id == assessment_id)
            .order_by(IngestionSubmission.received_at.desc())
            .all()
        )
        return {
            "snapshot": get_snapshots_for_assessment(db, assessment_id)[0],
            "assets": serialized_assets,
            "vulnerabilities": vulns,
            "configurations": cfgs,
            "risks": risks,
            "relationships": rels,
            "exposures": exposures,
            "evidence": ev_rows,
            "correlations": corr_rows,
            "receivedSubmissions": len(subs),
            "latestIngestionAt": subs[0].received_at if subs else None,
            "capturedAt": None,
        }

    assert snap is not None
    records = (
        db.query(SnapshotAssetRecord)
        .filter(
            SnapshotAssetRecord.snapshot_id == snap.id,
            SnapshotAssetRecord.assessment_id == assessment_id,
        )
        .all()
    )
    assets_list: list[dict] = []
    vulns_list: list[dict] = []
    cfgs_list: list[dict] = []
    risks_list: list[dict] = []
    rels_list: list[dict] = []
    exposures_list: list[dict] = []
    evidence_list: list[dict] = []
    correlations_list: list[dict] = []
    for rec in records:
        assets_list.append(rec.asset_json)
        vulns_list.extend(rec.vulnerabilities_json)
        cfgs_list.extend(rec.configurations_json)
        risks_list.extend(rec.risks_json)
        rels_list.extend(rec.relationships_json)
        exposures_list.extend(rec.exposures_json or [])
        evidence_list.extend(rec.evidence_json or [])
        correlations_list.extend(rec.correlations_json or [])

    return {
        "snapshot": _serialize_snapshot_row(snap),
        "assets": assets_list,
        "vulnerabilities": vulns_list,
        "configurations": cfgs_list,
        "risks": risks_list,
        "relationships": rels_list,
        "exposures": exposures_list,
        "evidence": evidence_list,
        "correlations": correlations_list,
        "receivedSubmissions": snap.received_submissions,
        "latestIngestionAt": snap.latest_ingestion_at,
        "capturedAt": snap.captured_at,
    }


def get_snapshot_assets(db: Session, assessment_id: str, snapshot_id: str) -> list[dict]:
    return _load_snapshot_bundle(db, assessment_id, snapshot_id)["assets"]


def get_snapshot_asset_detail(
    db: Session,
    assessment_id: str | None,
    snapshot_id: str,
    asset_id: str,
) -> dict:
    if snapshot_id == "current":
        asset = db.get(Asset, asset_id)
        if asset is None:
            q = db.query(Asset).filter(Asset.display_id == asset_id)
            if assessment_id:
                q = q.filter(Asset.assessment_id == assessment_id)
            asset = q.first()
        if asset is None:
            raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
        if assessment_id and asset.assessment_id != assessment_id:
            raise HTTPException(
                status_code=404,
                detail=f"Asset '{asset_id}' does not belong to assessment '{assessment_id}'.",
            )

        vulns = (
            db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.asset_id == asset.id,
                VulnerabilityFinding.is_current.is_(True),
            )
            .all()
        )
        cfgs = (
            db.query(ConfigurationFinding)
            .filter(
                ConfigurationFinding.asset_id == asset.id,
                ConfigurationFinding.is_current.is_(True),
            )
            .all()
        )
        risks = (
            db.query(RiskAssessment)
            .filter(
                RiskAssessment.asset_id == asset.id,
                RiskAssessment.is_current.is_(True),
            )
            .all()
        )
        rels = (
            db.query(InfrastructureRelationship)
            .filter(
                InfrastructureRelationship.asset_id == asset.id,
                InfrastructureRelationship.is_current.is_(True),
            )
            .all()
        )
        exposures = (
            db.query(AttackSurfaceExposure)
            .filter(
                AttackSurfaceExposure.asset_id == asset.id,
                AttackSurfaceExposure.is_current.is_(True),
            )
            .all()
        )
        ev_rows = (
            db.query(EvidenceRecord)
            .filter(EvidenceRecord.asset_id == asset.id)
            .order_by(EvidenceRecord.is_current.desc(), EvidenceRecord.collected_at.desc())
            .all()
        )
        corr_rows = (
            db.query(CorrelatedFinding)
            .filter(
                CorrelatedFinding.asset_id == asset.id,
                CorrelatedFinding.is_current.is_(True),
            )
            .all()
        )
        lifecycle_rows = (
            db.query(FindingLifecycle)
            .filter(FindingLifecycle.asset_id == asset.id)
            .order_by(FindingLifecycle.last_observed_at.desc())
            .all()
        )
        hist = (
            db.query(HistoricalEvent)
            .filter(HistoricalEvent.asset_id == asset.id)
            .order_by(HistoricalEvent.observed_at.desc())
            .all()
        )
        return {
            "assessmentId": asset.assessment_id,
            "data": {
                "asset": serialize_asset(db, asset),
                "vulnerabilities": [serialize_vulnerability(db, v, "current") for v in vulns],
                "configurations": [serialize_configuration(db, c, "current") for c in cfgs],
                "risks": [serialize_risk(db, r, "current") for r in risks],
                "relationships": [serialize_relationship(r, "current") for r in rels],
                "exposures": [serialize_exposure(e, "current") for e in exposures],
                "evidence": [serialize_evidence(ev) for ev in ev_rows],
                "correlations": [serialize_correlation(c, "current") for c in corr_rows],
                "lifecycles": [serialize_lifecycle(lc) for lc in lifecycle_rows],
                "remediation": build_remediation_recommendations(
                    db, asset.assessment_id, asset_id=asset.id
                ),
                "history": [serialize_historical_event(h) for h in hist],
            },
        }

    # Historical snapshot mode requires valid assessment + immutable snapshot membership
    if not assessment_id:
        snap = db.get(AssetSnapshot, snapshot_id)
        if snap is None:
            raise HTTPException(status_code=404, detail=f"Snapshot '{snapshot_id}' not found.")
        assessment_id = snap.assessment_id

    _, snap = resolve_snapshot(db, assessment_id, snapshot_id)
    assert snap is not None
    records = (
        db.query(SnapshotAssetRecord)
        .filter(
            SnapshotAssetRecord.snapshot_id == snap.id,
            SnapshotAssetRecord.assessment_id == assessment_id,
        )
        .all()
    )
    matched = next(
        (
            r
            for r in records
            if r.asset_id == asset_id or r.asset_json.get("displayId") == asset_id
        ),
        None,
    )
    if matched is None:
        raise HTTPException(
            status_code=404,
            detail=f"Asset '{asset_id}' was not present in immutable snapshot '{snapshot_id}'.",
        )

    hist = (
        db.query(HistoricalEvent)
        .filter(
            HistoricalEvent.asset_id == matched.asset_id,
            HistoricalEvent.assessment_id == assessment_id,
            HistoricalEvent.observed_at <= snap.captured_at,
        )
        .order_by(HistoricalEvent.observed_at.desc())
        .all()
    )
    return {
        "assessmentId": assessment_id,
        "data": {
            "asset": matched.asset_json,
            "vulnerabilities": matched.vulnerabilities_json,
            "configurations": matched.configurations_json,
            "risks": matched.risks_json,
            "relationships": matched.relationships_json,
            "exposures": matched.exposures_json or [],
            "evidence": matched.evidence_json or [],
            "correlations": matched.correlations_json or [],
            "coverage": matched.coverage_json or {},
            "history": [serialize_historical_event(h) for h in hist],
        },
    }


def get_snapshot_correlations(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    asset_id: str | None = None,
) -> list[dict]:
    items = _load_snapshot_bundle(db, assessment_id, snapshot_id).get("correlations", [])
    if asset_id:
        return [item for item in items if item.get("assetId") == asset_id]
    return items


def get_snapshot_coverage(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    asset_id: str | None = None,
) -> dict:
    resolve_snapshot(db, assessment_id, snapshot_id)
    if snapshot_id == "current":
        if asset_id:
            row = (
                db.query(AssetCoverageRecord)
                .filter(
                    AssetCoverageRecord.assessment_id == assessment_id,
                    AssetCoverageRecord.asset_id == asset_id,
                    AssetCoverageRecord.is_current.is_(True),
                )
                .first()
            )
            return {"assessment": compute_assessment_coverage(db, assessment_id), "asset": serialize_coverage(row)}
        rows = (
            db.query(AssetCoverageRecord)
            .filter(
                AssetCoverageRecord.assessment_id == assessment_id,
                AssetCoverageRecord.is_current.is_(True),
            )
            .all()
        )
        return {
            "assessment": compute_assessment_coverage(db, assessment_id),
            "assets": [serialize_coverage(r) for r in rows],
        }
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    per_asset = [a.get("coverage") for a in bundle["assets"] if a.get("coverage")]
    if asset_id:
        per_asset = [c for c in per_asset if c.get("assetId") == asset_id]
    n = len(per_asset)
    risk_vals = [
        c["riskFactorCoveragePercent"]
        for c in per_asset
        if c.get("riskFactorCoveragePercent") is not None
    ]
    gaps = sum(
        1
        for c in per_asset
        if c.get("collectionCoveragePercent", 0) < 100
        or c.get("configurationCoveragePercent", 0) < 100
        or c.get("vulnerabilityCoveragePercent", 0) < 100
        or (c.get("riskFactorCoveragePercent") is not None and c["riskFactorCoveragePercent"] < 80)
    )
    return {
        "assessment": {
            "assetCount": n,
            "collectionCoveragePercent": round(sum(c["collectionCoveragePercent"] for c in per_asset) / n) if n else 0,
            "configurationCoveragePercent": round(sum(c["configurationCoveragePercent"] for c in per_asset) / n) if n else 0,
            "vulnerabilityVersionCoveragePercent": round(sum(c["vulnerabilityCoveragePercent"] for c in per_asset) / n) if n else 0,
            "catalogProductCoveragePercent": round(sum(c.get("catalogProductCoveragePercent", 0) for c in per_asset) / n) if n else 0,
            "riskFactorCoveragePercent": round(sum(risk_vals) / len(risk_vals)) if risk_vals else None,
            "riskFactorApplicableAssets": len(risk_vals),
            "riskFactorNotApplicableAssets": n - len(risk_vals),
            "assetsWithCoverageGaps": gaps,
        },
        "assets": per_asset,
    }


def search_infrastructure(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    *,
    q: str = "",
    device_type: str | None = None,
    os_family: str | None = None,
    department: str | None = None,
    segment_id: str | None = None,
    priority: str | None = None,
    lifecycle_status: str | None = None,
    min_coverage: int | None = None,
    sort_by: str = "riskScore",
    sort_dir: str = "desc",
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[dict], dict]:
    """Parameterized assessment-scoped search across assets, software, services,
    ports, CVEs, config rules, and lifecycle status.
    """
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets = bundle["assets"]
    vulns_by_asset: dict[str, list[dict]] = {}
    for v in bundle["vulnerabilities"]:
        vulns_by_asset.setdefault(v["assetId"], []).append(v)
    cfgs_by_asset: dict[str, list[dict]] = {}
    for c in bundle["configurations"]:
        cfgs_by_asset.setdefault(c["assetId"], []).append(c)
    lcs_by_asset: dict[str, list[str]] = {}
    for lc in db.query(FindingLifecycle).filter(FindingLifecycle.assessment_id == assessment_id).all():
        lcs_by_asset.setdefault(lc.asset_id, []).append(lc.analyst_status)

    needle = q.strip().lower()
    matched: list[dict] = []
    for a in assets:
        if device_type and device_type != "ALL" and a["deviceType"] != device_type:
            continue
        if os_family and os_family != "ALL" and a.get("operatingSystem", {}).get("family") != os_family:
            continue
        if department and department != "ALL" and a["department"] != department:
            continue
        if segment_id and segment_id != "ALL" and a["segmentId"] != segment_id:
            continue
        if priority and priority != "ALL" and a["investigationPriority"] != priority:
            continue
        if lifecycle_status and lifecycle_status != "ALL":
            if lifecycle_status not in lcs_by_asset.get(a["id"], []):
                continue
        if min_coverage is not None:
            cov = (a.get("coverage") or {}).get("collectionCoveragePercent", 0)
            if cov < min_coverage:
                continue

        if needle:
            a_vulns = vulns_by_asset.get(a["id"], [])
            a_cfgs = cfgs_by_asset.get(a["id"], [])
            haystack_parts = [
                a["id"],
                a.get("displayId") or "",
                a["hostname"],
                a["primaryIp"],
                a["department"],
                a["segmentId"],
                a.get("operatingSystem", {}).get("name", ""),
                a.get("operatingSystem", {}).get("version", ""),
                *[f"{s['name']} {s['version']}" for s in a.get("software", [])],
                *[f"{sv['name']} {sv.get('boundPort') or ''}" for sv in a.get("services", [])],
                *[f"{ln['processName']} {ln['localPort']}" for ln in a.get("localNetworkObservations", [])],
                *[f"{v['referenceId']} {v['affectedProduct']}" for v in a_vulns],
                *[f"{c['ruleId']} {c['ruleTitle']}" for c in a_cfgs],
            ]
            if not any(needle in part.lower() for part in haystack_parts):
                continue
        matched.append(a)

    reverse = sort_dir.lower() != "asc"
    if sort_by == "hostname":
        matched.sort(key=lambda x: x["hostname"].lower(), reverse=reverse)
    elif sort_by == "findingsCount":
        matched.sort(key=lambda x: x["findingsCount"], reverse=reverse)
    else:
        matched.sort(key=lambda x: (x["riskScore"] if x["riskScore"] is not None else -1), reverse=reverse)

    total = len(matched)
    page = max(1, page)
    page_size = max(1, min(100, page_size))
    total_pages = max(1, (total + page_size - 1) // page_size)
    start = (page - 1) * page_size
    paginated = matched[start : start + page_size]
    pagination = {
        "page": page,
        "pageSize": page_size,
        "totalItems": total,
        "totalPages": total_pages,
    }
    return paginated, pagination


def get_assessment_summary(db: Session, assessment_id: str, snapshot_id: str = "current") -> dict:
    resolve_snapshot(db, assessment_id, snapshot_id)
    return build_deterministic_assessment_summary(db, assessment_id, snapshot_id)


def get_remediation_guidance(
    db: Session, assessment_id: str, asset_id: str | None = None
) -> dict:
    resolve_snapshot(db, assessment_id, "current")
    return build_remediation_recommendations(db, assessment_id, asset_id=asset_id)


def get_snapshot_attack_surface(db: Session, assessment_id: str, snapshot_id: str) -> dict:
    segs = db.query(NetworkSegment).all()
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    return {
        "segments": [
            {
                "id": s.id,
                "name": s.name,
                "cidr": s.cidr,
                "vlan": s.vlan,
                "purpose": s.purpose,
                "isolationLevel": s.isolation_level,
            }
            for s in segs
        ],
        "assets": bundle["assets"],
        "relationships": bundle["relationships"],
        "exposures": bundle.get("exposures", []),
        "vulnerabilities": bundle["vulnerabilities"],
        "configurations": bundle["configurations"],
    }


def get_snapshot_exposures(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    asset_id: str | None = None,
) -> list[dict]:
    items = _load_snapshot_bundle(db, assessment_id, snapshot_id).get("exposures", [])
    if asset_id:
        return [item for item in items if item.get("assetId") == asset_id]
    return items


def get_snapshot_evidence(
    db: Session,
    assessment_id: str,
    snapshot_id: str = "current",
    asset_id: str | None = None,
    include_historical: bool = False,
) -> list[dict]:
    if snapshot_id == "current" and include_historical:
        resolve_snapshot(db, assessment_id, snapshot_id)
        q = db.query(EvidenceRecord).filter(EvidenceRecord.assessment_id == assessment_id)
        if asset_id:
            q = q.filter(EvidenceRecord.asset_id == asset_id)
        rows = q.order_by(EvidenceRecord.is_current.desc(), EvidenceRecord.collected_at.desc()).all()
        return [serialize_evidence(ev) for ev in rows]

    items = _load_snapshot_bundle(db, assessment_id, snapshot_id).get("evidence", [])
    if asset_id:
        return [item for item in items if item.get("assetId") == asset_id]
    return items


def get_snapshot_vulnerabilities(db: Session, assessment_id: str, snapshot_id: str) -> list[dict]:
    return _load_snapshot_bundle(db, assessment_id, snapshot_id)["vulnerabilities"]


def get_snapshot_configurations(db: Session, assessment_id: str, snapshot_id: str) -> list[dict]:
    return _load_snapshot_bundle(db, assessment_id, snapshot_id)["configurations"]


def get_snapshot_risks(db: Session, assessment_id: str, snapshot_id: str) -> list[dict]:
    return _load_snapshot_bundle(db, assessment_id, snapshot_id)["risks"]


def build_overview(db: Session, assessment_id: str, snapshot_id: str = "current") -> dict:
    org = db.query(Organization).first()
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")

    bundle = _load_snapshot_bundle(db, assessment.id, snapshot_id)
    serialized_assets = bundle["assets"]
    vulns = bundle["vulnerabilities"]
    cfgs = bundle["configurations"]
    risks = bundle["risks"]
    captured_cutoff = bundle["capturedAt"]

    sw_count = sum(len(a.get("software", [])) for a in serialized_assets)
    svc_count = sum(len(a.get("services", [])) for a in serialized_assets)
    failed_cfgs = [c for c in cfgs if c["result"] == "FAIL"]
    high_priority = [r for r in risks if r["priorityBand"] in ("Critical", "High")]

    type_counts: dict[str, int] = {}
    os_counts: dict[str, int] = {}
    dept_map: dict[str, dict[str, int]] = {}
    for a in serialized_assets:
        dt = a["deviceType"]
        tlabel = "Network Devices" if dt == "NetworkDevice" else f"{dt}s"
        type_counts[tlabel] = type_counts.get(tlabel, 0) + 1
        os_name = a.get("operatingSystem", {}).get("name", "Unknown")
        os_counts[os_name] = os_counts.get(os_name, 0) + 1
        dept = a["department"]
        d = dept_map.setdefault(dept, {"assets": 0, "findings": 0})
        d["assets"] += 1
        d["findings"] += a["findingsCount"]

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for v in vulns:
        if v["severity"] in sev_counts:
            sev_counts[v["severity"]] += 1
    for c in failed_cfgs:
        if c["severity"] in sev_counts:
            sev_counts[c["severity"]] += 1

    sub_q = db.query(IngestionSubmission).filter(
        IngestionSubmission.assessment_id == assessment.id
    )
    hist_q = db.query(HistoricalEvent).filter(HistoricalEvent.assessment_id == assessment.id)
    if captured_cutoff is not None:
        sub_q = sub_q.filter(IngestionSubmission.received_at <= captured_cutoff)
        hist_q = hist_q.filter(HistoricalEvent.observed_at <= captured_cutoff)

    subs = sub_q.order_by(IngestionSubmission.received_at.desc()).all()
    history = hist_q.order_by(HistoricalEvent.observed_at.desc()).limit(10).all()

    trend_points = []
    for idx, sub in enumerate(reversed(subs), start=1):
        trend_points.append(
            {
                "snapshotId": sub.submission_id,
                "label": f"#{idx} {sub.hostname}",
                "assets": min(idx, len(serialized_assets)) if serialized_assets else idx,
                "vulnerabilities": len(vulns) if idx == len(subs) else 0,
                "configFailures": len(failed_cfgs) if idx == len(subs) else 0,
                "criticalHighPriority": len(high_priority) if idx == len(subs) else 0,
            }
        )

    serialized_assets_sorted = sorted(
        serialized_assets,
        key=lambda x: (x["findingsCount"], x["riskScore"] if x["riskScore"] is not None else -1),
        reverse=True,
    )
    serialized_risks = sorted(
        risks,
        key=lambda x: x["compositeScore"] if x["compositeScore"] is not None else -1,
        reverse=True,
    )
    latest_ing_at = bundle["latestIngestionAt"]

    return {
        "organization": {
            "id": org.id if org else "ORG-NEXORA",
            "name": org.name if org else "NEXORA TECHNOLOGIES",
            "industry": org.industry if org else "",
            "domain": org.domain if org else "",
            "isSynthetic": True,
        },
        "assessment": serialize_assessment(db, assessment),
        "snapshot": bundle["snapshot"],
        "metrics": {
            "totalAssets": len(serialized_assets),
            "installedSoftwareRecords": sw_count,
            "observedServices": svc_count,
            "potentialVulnerabilityMatches": len(vulns),
            "configurationFindings": len(failed_cfgs),
            "failedConfigurationChecks": len(failed_cfgs),
            "highPriorityFindings": len(high_priority),
            "receivedSubmissions": bundle["receivedSubmissions"],
            "latestIngestionAt": _iso(latest_ing_at) if latest_ing_at else None,
        },
        "assetTypeDistribution": [{"name": k, "value": v} for k, v in type_counts.items()],
        "severityDistribution": [{"name": k, "value": v} for k, v in sev_counts.items()],
        "osDistribution": sorted(
            [{"name": k, "value": v} for k, v in os_counts.items()],
            key=lambda x: x["value"],
            reverse=True,
        ),
        "departmentDistribution": [
            {"name": k, "assets": v["assets"], "findings": v["findings"]}
            for k, v in dept_map.items()
        ],
        "configSummary": {
            "PASS": sum(1 for c in cfgs if c["result"] == "PASS"),
            "FAIL": len(failed_cfgs),
            "UNKNOWN": sum(1 for c in cfgs if c["result"] == "UNKNOWN"),
            "NOT_APPLICABLE": sum(1 for c in cfgs if c["result"] == "NOT_APPLICABLE"),
        },
        "historicalTrend": trend_points,
        "priorityFindings": serialized_risks[:10],
        "mostAffectedAssets": serialized_assets_sorted[:8],
        "recentChanges": [serialize_historical_event(h) for h in history],
    }


def compare_snapshots(
    db: Session,
    assessment_id: str,
    from_snapshot_id: str,
    to_snapshot_id: str,
) -> dict:
    """Compare two validated snapshots within assessment_id chronologically."""
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")

    from_mode, from_snap_row = resolve_snapshot(
        db, assessment_id, from_snapshot_id, allow_baseline=True
    )
    to_mode, to_snap_row = resolve_snapshot(
        db, assessment_id, to_snapshot_id, allow_baseline=True
    )

    def _baseline_meta() -> dict:
        return {
            "id": "baseline",
            "assessmentId": assessment_id,
            "label": "Initial Empty Baseline (0 assets)",
            "capturedAt": _iso(assessment.created_at),
            "assetCount": 0,
            "workstationCount": 0,
            "serverCount": 0,
            "networkDeviceCount": 0,
            "importBatchId": "BASELINE-0",
            "sourceLabel": "Assessment Creation Baseline",
            "isImmutable": True,
            "isSynthetic": True,
        }

    def _order_key(mode: str, row: AssetSnapshot | None) -> tuple[int, datetime]:
        if mode == "baseline":
            ts = assessment.created_at
            return (0, ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc))
        if mode == "current":
            return (2, datetime.max.replace(tzinfo=timezone.utc))
        assert row is not None
        ts = row.captured_at
        return (1, ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc))

    if from_snapshot_id != to_snapshot_id:
        if _order_key(from_mode, from_snap_row) > _order_key(to_mode, to_snap_row):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Reverse chronological comparison ('{from_snapshot_id}' -> '{to_snapshot_id}') "
                    "is not supported. Select an earlier previous snapshot."
                ),
            )

    if from_mode == "baseline":
        from_meta = _baseline_meta()
        from_assets_map: dict[str, dict] = {}
        from_cfgs_by_asset: dict[str, dict[str, str]] = {}
        from_vulns_by_asset: dict[str, set[str]] = {}
    else:
        from_bundle = _load_snapshot_bundle(db, assessment_id, from_snapshot_id)
        from_meta = from_bundle["snapshot"]
        from_assets_map = {a["id"]: a for a in from_bundle["assets"]}
        from_cfgs_by_asset = {}
        for c in from_bundle["configurations"]:
            from_cfgs_by_asset.setdefault(c["assetId"], {})[c["ruleId"]] = c["result"]
        from_vulns_by_asset = {}
        for v in from_bundle["vulnerabilities"]:
            from_vulns_by_asset.setdefault(v["assetId"], set()).add(
                f"{v['referenceId']}:{v['affectedProduct']}:{v['installedVersion']}"
            )

    if to_mode == "baseline":
        to_meta = _baseline_meta()
        to_assets_map: dict[str, dict] = {}
        to_cfgs_by_asset: dict[str, dict[str, str]] = {}
        to_vulns_by_asset: dict[str, set[str]] = {}
    else:
        to_bundle = _load_snapshot_bundle(db, assessment_id, to_snapshot_id)
        to_meta = to_bundle["snapshot"]
        to_assets_map = {a["id"]: a for a in to_bundle["assets"]}
        to_cfgs_by_asset = {}
        for c in to_bundle["configurations"]:
            to_cfgs_by_asset.setdefault(c["assetId"], {})[c["ruleId"]] = c["result"]
        to_vulns_by_asset = {}
        for v in to_bundle["vulnerabilities"]:
            to_vulns_by_asset.setdefault(v["assetId"], set()).add(
                f"{v['referenceId']}:{v['affectedProduct']}:{v['installedVersion']}"
            )

    changes: list[dict] = []
    if from_snapshot_id == to_snapshot_id:
        return {
            "fromSnapshot": from_meta,
            "toSnapshot": to_meta,
            "changes": [],
        }

    # 1. Newly observed assets in target snapshot
    for aid, to_asset in to_assets_map.items():
        if aid not in from_assets_map:
            changes.append(
                {
                    "id": f"DIFF-{aid[:8]}-NEW",
                    "fromSnapshotId": from_snapshot_id,
                    "toSnapshotId": to_snapshot_id,
                    "assetId": aid,
                    "assetHostname": to_asset["hostname"],
                    "department": to_asset["department"],
                    "changeCategory": "Asset",
                    "changeState": "NEWLY_OBSERVED",
                    "attribute": "Asset Registration",
                    "beforeValue": None,
                    "afterValue": f"{to_asset['hostname']} ({to_asset['primaryIp']})",
                    "observedAt": to_asset["lastObservedAt"],
                    "note": f"Asset first observed between {from_snapshot_id} and {to_snapshot_id}.",
                }
            )
            continue

        # 2. Both snapshots contain this asset -> compare observations & derived state
        from_asset = from_assets_map[aid]
        obs_at = to_asset["lastObservedAt"]

        if from_asset["primaryIp"] != to_asset["primaryIp"]:
            changes.append(
                {
                    "id": f"DIFF-{aid[:8]}-IP",
                    "fromSnapshotId": from_snapshot_id,
                    "toSnapshotId": to_snapshot_id,
                    "assetId": aid,
                    "assetHostname": to_asset["hostname"],
                    "department": to_asset["department"],
                    "changeCategory": "Asset",
                    "changeState": "CHANGED",
                    "attribute": "Primary IP Address",
                    "beforeValue": from_asset["primaryIp"],
                    "afterValue": to_asset["primaryIp"],
                    "observedAt": obs_at,
                    "note": "Primary IP address changed between compared snapshots.",
                }
            )

        from_os = f"{from_asset['operatingSystem']['name']} {from_asset['operatingSystem']['version']} ({from_asset['operatingSystem']['build']})"
        to_os = f"{to_asset['operatingSystem']['name']} {to_asset['operatingSystem']['version']} ({to_asset['operatingSystem']['build']})"
        if from_os != to_os:
            changes.append(
                {
                    "id": f"DIFF-{aid[:8]}-OS",
                    "fromSnapshotId": from_snapshot_id,
                    "toSnapshotId": to_snapshot_id,
                    "assetId": aid,
                    "assetHostname": to_asset["hostname"],
                    "department": to_asset["department"],
                    "changeCategory": "Asset",
                    "changeState": "CHANGED",
                    "attribute": "Operating System",
                    "beforeValue": from_os,
                    "afterValue": to_os,
                    "observedAt": obs_at,
                    "note": "Observed OS version/build changed.",
                }
            )

        from_sw = {s["name"]: s["version"] for s in from_asset.get("software", [])}
        to_sw = {s["name"]: s["version"] for s in to_asset.get("software", [])}
        for sw_name in sorted(set(from_sw.keys()) | set(to_sw.keys())):
            if sw_name not in from_sw:
                changes.append(
                    {
                        "id": f"DIFF-{aid[:8]}-SW-ADD-{sw_name}",
                        "fromSnapshotId": from_snapshot_id,
                        "toSnapshotId": to_snapshot_id,
                        "assetId": aid,
                        "assetHostname": to_asset["hostname"],
                        "department": to_asset["department"],
                        "changeCategory": "Software",
                        "changeState": "NEWLY_OBSERVED",
                        "attribute": f"Package: {sw_name}",
                        "beforeValue": None,
                        "afterValue": to_sw[sw_name],
                        "observedAt": obs_at,
                        "note": f"Software '{sw_name}' newly observed.",
                    }
                )
            elif sw_name not in to_sw:
                changes.append(
                    {
                        "id": f"DIFF-{aid[:8]}-SW-REM-{sw_name}",
                        "fromSnapshotId": from_snapshot_id,
                        "toSnapshotId": to_snapshot_id,
                        "assetId": aid,
                        "assetHostname": to_asset["hostname"],
                        "department": to_asset["department"],
                        "changeCategory": "Software",
                        "changeState": "NOT_OBSERVED",
                        "attribute": f"Package: {sw_name}",
                        "beforeValue": from_sw[sw_name],
                        "afterValue": None,
                        "observedAt": obs_at,
                        "note": f"Software '{sw_name}' not observed in target snapshot.",
                    }
                )
            elif from_sw[sw_name] != to_sw[sw_name]:
                changes.append(
                    {
                        "id": f"DIFF-{aid[:8]}-SW-UPD-{sw_name}",
                        "fromSnapshotId": from_snapshot_id,
                        "toSnapshotId": to_snapshot_id,
                        "assetId": aid,
                        "assetHostname": to_asset["hostname"],
                        "department": to_asset["department"],
                        "changeCategory": "Software",
                        "changeState": "CHANGED",
                        "attribute": f"Package: {sw_name}",
                        "beforeValue": from_sw[sw_name],
                        "afterValue": to_sw[sw_name],
                        "observedAt": obs_at,
                        "note": f"Package version changed from {from_sw[sw_name]} to {to_sw[sw_name]}.",
                    }
                )

        from_cfg = from_cfgs_by_asset.get(aid, {})
        to_cfg = to_cfgs_by_asset.get(aid, {})
        for rule_id in sorted(set(from_cfg.keys()) | set(to_cfg.keys())):
            b_val = from_cfg.get(rule_id)
            a_val = to_cfg.get(rule_id)
            if b_val != a_val:
                changes.append(
                    {
                        "id": f"DIFF-{aid[:8]}-CFG-{rule_id}",
                        "fromSnapshotId": from_snapshot_id,
                        "toSnapshotId": to_snapshot_id,
                        "assetId": aid,
                        "assetHostname": to_asset["hostname"],
                        "department": to_asset["department"],
                        "changeCategory": "Configuration",
                        "changeState": "CHANGED",
                        "attribute": f"Rule {rule_id}",
                        "beforeValue": b_val,
                        "afterValue": a_val,
                        "observedAt": obs_at,
                        "note": f"Configuration rule {rule_id} state changed from {b_val} to {a_val}.",
                    }
                )

        from_v = from_vulns_by_asset.get(aid, set())
        to_v = to_vulns_by_asset.get(aid, set())
        if from_v != to_v or from_asset["riskScore"] != to_asset["riskScore"]:
            changes.append(
                {
                    "id": f"DIFF-{aid[:8]}-PRIORITY",
                    "fromSnapshotId": from_snapshot_id,
                    "toSnapshotId": to_snapshot_id,
                    "assetId": aid,
                    "assetHostname": to_asset["hostname"],
                    "department": to_asset["department"],
                    "changeCategory": "Priority",
                    "changeState": "CHANGED",
                    "attribute": "Findings / Risk Score",
                    "beforeValue": f"{len(from_v)} vulns · score {from_asset['riskScore']}",
                    "afterValue": f"{len(to_v)} vulns · score {to_asset['riskScore']}",
                    "observedAt": obs_at,
                    "note": "Matched findings or composite investigation priority updated.",
                }
            )

    # 3. Assets present in 'from' snapshot and absent in 'to' snapshot
    for aid, from_asset in from_assets_map.items():
        if aid not in to_assets_map:
            changes.append(
                {
                    "id": f"DIFF-{aid[:8]}-NOTOBS",
                    "fromSnapshotId": from_snapshot_id,
                    "toSnapshotId": to_snapshot_id,
                    "assetId": aid,
                    "assetHostname": from_asset["hostname"],
                    "department": from_asset["department"],
                    "changeCategory": "Asset",
                    "changeState": "NOT_OBSERVED",
                    "attribute": "Snapshot Membership",
                    "beforeValue": f"{from_asset['hostname']} ({from_asset['primaryIp']})",
                    "afterValue": None,
                    "observedAt": to_meta["capturedAt"],
                    "note": f"Endpoint present in '{from_snapshot_id}' was not included/observed in '{to_snapshot_id}'.",
                }
            )

    return {
        "fromSnapshot": from_meta,
        "toSnapshot": to_meta,
        "changes": changes,
    }


def create_report(
    db: Session,
    title: str,
    report_type: str,
    assessment_id: str,
    snapshot_id: str,
    generated_by: str = "M. Vance (Backend Report Generator)",
) -> dict:
    bundle = _load_snapshot_bundle(db, assessment_id, snapshot_id)
    assets = bundle["assets"]
    vulns = bundle["vulnerabilities"]
    cfg_fails = sum(1 for c in bundle["configurations"] if c["result"] == "FAIL")
    crit_prio = sum(1 for r in bundle["risks"] if r["priorityBand"] == "Critical")

    seq = next_sequence(db, "report_seq")
    rec = ReportRecord(
        id=f"RPT-{seq:04d}",
        title=title,
        report_type=report_type,
        assessment_id=assessment_id,
        snapshot_id=snapshot_id,
        generated_at=datetime.now(timezone.utc),
        generated_by=generated_by,
        includes_synthetic_disclaimer=True,
        summary_metrics_json={
            "assets": len(assets),
            "vulnerabilities": len(vulns),
            "configFailures": cfg_fails,
            "criticalPriority": crit_prio,
        },
    )
    db.add(rec)
    record_audit(
        db,
        "REPORT_GENERATED",
        generated_by,
        assessment_id,
        "Success",
        f"Generated report '{title}' ({rec.id}) for snapshot '{snapshot_id}' covering {len(assets)} assets.",
    )
    db.commit()
    return {
        "id": rec.id,
        "title": rec.title,
        "reportType": rec.report_type,
        "assessmentId": rec.assessment_id,
        "snapshotId": rec.snapshot_id,
        "generatedAt": _iso(rec.generated_at),
        "generatedBy": rec.generated_by,
        "includesSyntheticDisclaimer": rec.includes_synthetic_disclaimer,
        "summaryMetrics": rec.summary_metrics_json,
    }
