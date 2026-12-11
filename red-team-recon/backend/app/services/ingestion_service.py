from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import threading
import uuid
from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.intelligence.asset_correlation import correlate_asset_and_agent
from app.intelligence.change_engine import detect_observation_changes
from app.intelligence.drift_engine import evaluate_drift_and_timeseries
from app.intelligence.engine import run_recon_intelligence_for_asset
from app.intelligence.evidence_service import record_evidence
from app.intelligence.normalizer import normalize_observation
from app.intelligence.schemas import ANALYSIS_POLICY_VERSION, NormalizedObservation
from app.models.db_models import (
    AccessPolicyObservation,
    Assessment,
    Asset,
    AssetObservation,
    ConfigurationFinding,
    EvidenceRecord,
    HardwareObservation,
    HistoricalEvent,
    IngestionSubmission,
    IpReservation,
    LocalNetworkObservation,
    NetworkInterfaceObservation,
    NetworkSegment,
    OperatingSystemObservation,
    ProcessObservation,
    SecurityConfigObservation,
    ServiceObservation,
    SimulatedAgent,
    SimulatorConfig,
    SoftwareObservation,
    VulnerabilityFinding,
)
from app.schemas.ingestion import EndpointObservationIngestion
from app.services.audit_service import next_sequence, record_audit


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _payload_hash(payload: EndpointObservationIngestion) -> str:
    raw = json.dumps(payload.model_dump(mode="json"), sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


_INGESTION_LOCK = threading.Lock()
_RESERVED_IPS: dict[tuple[str, str], float] = {}
_RESERVATION_TTL_SECONDS = 30.0


def get_simulator_target_assessment(db: Session) -> Assessment:
    cfg = db.get(SimulatorConfig, "default")
    target_id = cfg.target_assessment_id if cfg else "ASM-INTERNAL-BASELINE"
    assessment = db.get(Assessment, target_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Configured simulator target assessment '{target_id}' does not exist.",
        )
    return assessment


def set_simulator_target_assessment(
    db: Session, assessment_id: str, updated_by: str = "Analyst"
) -> dict:
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{assessment_id}' not found.",
        )
    if assessment.status == "Archived":
        raise HTTPException(
            status_code=422,
            detail=f"Cannot target archived assessment '{assessment_id}' for simulator ingestion.",
        )
    cfg = db.get(SimulatorConfig, "default")
    if cfg is None:
        cfg = SimulatorConfig(
            id="default",
            target_assessment_id=assessment.id,
            updated_by=updated_by,
        )
        db.add(cfg)
    else:
        cfg.target_assessment_id = assessment.id
        cfg.updated_at = datetime.now(timezone.utc)
        cfg.updated_by = updated_by
    record_audit(
        db,
        "SIMULATOR_TARGET_UPDATED",
        updated_by,
        assessment.id,
        "Success",
        f"Configured simulator ingestion target assessment to {assessment.id} ({assessment.name}).",
    )
    db.commit()
    return {
        "targetAssessmentId": assessment.id,
        "assessmentName": assessment.name,
        "assessmentStatus": assessment.status,
        "updatedAt": cfg.updated_at.isoformat().replace("+00:00", "Z"),
        "updatedBy": cfg.updated_by,
    }


def allocate_simulator_identity(
    db: Session,
    requested_assessment_id: str | None = None,
    *,
    risk_profile: str | None = None,
    preferred_segment: str | None = None,
    preferred_department: str | None = None,
    hostname_prefix: str | None = None,
) -> dict:
    """Thread-safely allocate a unique sequential hostname, RFC 5737 synthetic IP, and UUIDs
    for one synthetic endpoint submission in the configured target assessment.
    """
    with _INGESTION_LOCK:
        assessment = (
            db.get(Assessment, requested_assessment_id)
            if requested_assessment_id
            else get_simulator_target_assessment(db)
        )
        if assessment is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Target assessment '{requested_assessment_id}' does not exist.",
            )
        if assessment.status == "Archived":
            raise HTTPException(
                status_code=422,
                detail=f"Target assessment '{assessment.id}' is archived and cannot accept observations.",
            )

        scope = assessment.scope
        allowed_segments = list(scope.segment_ids_json) if scope else []
        allowed_depts = list(scope.departments_json) if scope else []

        # Default template rotation mapped to segment + department
        templates = [
            (0, "SEG-ENG-DEV", "Software Development"),
            (1, "SEG-ENG-DEV", "Software Development"),
            (2, "SEG-CORP-WS", "Administration"),
            (3, "SEG-INFRA-CORE", "IT Infrastructure"),
        ]
        compatible = [
            t
            for t in templates
            if (not allowed_segments or t[1] in allowed_segments)
            and (not allowed_depts or t[2] in allowed_depts)
        ]
        if not compatible:
            # Fallback to first allowed segment/department in scope if customized
            if allowed_segments and allowed_depts:
                compatible = [(0, allowed_segments[0], allowed_depts[0])]
            else:
                raise HTTPException(
                    status_code=422,
                    detail=f"Target assessment '{assessment.id}' scope has no usable segments or departments.",
                )

        prefix = (hostname_prefix or "LAPTOP").strip().upper()
        if prefix not in ("LAPTOP", "DESKTOP", "SRV"):
            prefix = "LAPTOP"

        seq = next_sequence(db, "sim_host_seq")
        existing_hostnames = {
            row[0] for row in db.query(Asset.hostname).filter(Asset.assessment_id == assessment.id).all()
        }
        while f"{prefix}-{seq:03d}" in existing_hostnames:
            seq = next_sequence(db, "sim_host_seq")

        profile_idx, seg_id, dept = compatible[(seq - 1) % len(compatible)]
        if preferred_segment and (not allowed_segments or preferred_segment in allowed_segments):
            seg_id = preferred_segment
        if preferred_department and (not allowed_depts or preferred_department in allowed_depts):
            dept = preferred_department
        seg = db.get(NetworkSegment, seg_id)
        if seg is None:
            raise HTTPException(
                status_code=422,
                detail=f"Segment '{seg_id}' does not exist in network_segments table.",
            )

        network = ipaddress.ip_network(seg.cidr, strict=False)
        used_ips = {
            row[0] for row in db.query(Asset.primary_ip).filter(Asset.assessment_id == assessment.id).all()
        }
        now_utc = datetime.now(timezone.utc)
        db.query(IpReservation).filter(IpReservation.expires_at <= now_utc).delete()
        db.flush()
        db_reserved_ips = {
            row[0]
            for row in db.query(IpReservation.ip_address)
            .filter(
                IpReservation.assessment_id == assessment.id,
                IpReservation.expires_at > now_utc,
            )
            .all()
        }
        unavailable_ips = used_ips | db_reserved_ips

        # Reserve low gateway offsets (.1-.9) when /26+, otherwise allocate all usable host IPs
        allocated_ip: str | None = None
        hosts = list(network.hosts())
        if network.num_addresses >= 64:
            candidate_hosts = [h for h in hosts if int(str(h).split(".")[-1]) % 64 >= 10]
        else:
            candidate_hosts = hosts
        for host in candidate_hosts:
            candidate = str(host)
            if candidate not in unavailable_ips:
                allocated_ip = candidate
                break

        if allocated_ip is None:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Synthetic IP address pool exhausted for segment '{seg.id}' ({seg.cidr}) in assessment '{assessment.id}'.",
            )

        db.add(
            IpReservation(
                id=f"RES-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=assessment.id,
                segment_id=seg.id,
                ip_address=allocated_ip,
                expires_at=now_utc + timedelta(seconds=_RESERVATION_TTL_SECONDS),
            )
        )
        db.commit()
        return {
            "sequenceNumber": seq,
            "profileIndex": profile_idx,
            "riskProfile": risk_profile.upper() if risk_profile else None,
            "assessmentId": assessment.id,
            "assetUid": str(uuid.uuid4()),
            "agentUid": str(uuid.uuid4()),
            "submissionId": str(uuid.uuid4()),
            "hostname": f"{prefix}-{seq:03d}",
            "segmentId": seg.id,
            "subnetCidr": seg.cidr,
            "vlanId": seg.vlan,
            "department": dept,
            "ipAddress": allocated_ip,
        }


def process_ingestion(db: Session, payload: EndpointObservationIngestion) -> dict:
    with _INGESTION_LOCK:
        return _process_ingestion_locked(db, payload)


def _process_ingestion_locked(db: Session, payload: EndpointObservationIngestion) -> dict:
    incoming_hash = _payload_hash(payload)

    # 1. Check idempotency / duplicate submission BEFORE modifying state
    existing_sub = (
        db.query(IngestionSubmission)
        .filter(IngestionSubmission.submission_id == payload.submission_id)
        .first()
    )
    if existing_sub is not None:
        if existing_sub.assessment_id != payload.assessment_id:
            record_audit(
                db,
                "INGESTION_REJECTED",
                payload.data_source,
                payload.assessment_id,
                "Blocked",
                f"Rejected duplicate submission '{payload.submission_id}': belongs to assessment '{existing_sub.assessment_id}', not '{payload.assessment_id}'.",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Submission ID '{payload.submission_id}' already belongs to another assessment ('{existing_sub.assessment_id}').",
            )
        if existing_sub.payload_hash != incoming_hash:
            record_audit(
                db,
                "INGESTION_REJECTED",
                payload.data_source,
                payload.assessment_id,
                "Blocked",
                f"Rejected modified duplicate submission '{payload.submission_id}' (payload hash mismatch).",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Duplicate submission_id '{payload.submission_id}' received with a modified payload.",
            )

        record_audit(
            db,
            "DUPLICATE_SUBMISSION",
            payload.data_source,
            existing_sub.assessment_id,
            "Warning" if existing_sub.analysis_status != "FAILED" else "Warning",
            f"Idempotent retry for submission '{payload.submission_id}' ({existing_sub.hostname}); preserved original status ({existing_sub.analysis_status}).",
        )
        db.commit()
        assessment = db.get(Assessment, existing_sub.assessment_id)
        total_assets = db.query(Asset).filter(Asset.assessment_id == existing_sub.assessment_id).count()
        existing_asset = db.get(Asset, existing_sub.asset_id) if existing_sub.asset_id else None
        existing_agent = db.get(SimulatedAgent, existing_sub.agent_id) if existing_sub.agent_id else None
        return {
            "submission_id": existing_sub.submission_id,
            "duplicate": True,
            "ingestion_status": existing_sub.ingestion_status,
            "analysis_status": existing_sub.analysis_status,
            "asset_id": existing_sub.asset_id,
            "asset_display_id": existing_asset.display_id if existing_asset else None,
            "hostname": existing_sub.hostname,
            "agent_id": existing_sub.agent_id,
            "agent_display_id": existing_agent.display_id if existing_agent else None,
            "assessment_id": existing_sub.assessment_id,
            "total_assets_in_assessment": total_assets,
            "revision": assessment.revision if assessment else 1,
            "error_message": existing_sub.error_message,
        }

    # 2. Validate target assessment and scope
    assessment = db.get(Assessment, payload.assessment_id)
    if assessment is None:
        record_audit(
            db,
            "INGESTION_REJECTED",
            payload.data_source,
            payload.assessment_id,
            "Blocked",
            f"Rejected submission {payload.submission_id}: assessment '{payload.assessment_id}' not found.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Assessment '{payload.assessment_id}' does not exist.",
        )

    if assessment.status == "Archived":
        record_audit(
            db,
            "INGESTION_REJECTED",
            payload.data_source,
            assessment.id,
            "Blocked",
            f"Rejected submission {payload.submission_id}: assessment '{assessment.id}' is archived.",
        )
        db.commit()
        raise HTTPException(
            status_code=422,
            detail=f"Assessment '{assessment.id}' is archived and cannot accept observations.",
        )

    if db.get(NetworkSegment, payload.identity.segment_id) is None:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown network segment '{payload.identity.segment_id}'.",
        )

    scope = assessment.scope
    if scope is not None:
        if payload.identity.segment_id not in scope.segment_ids_json:
            record_audit(
                db,
                "INGESTION_REJECTED",
                payload.data_source,
                assessment.id,
                "Blocked",
                f"Scope rejection for {payload.identity.hostname}: segment '{payload.identity.segment_id}' not in authorized scope.",
            )
            db.commit()
            raise HTTPException(
                status_code=422,
                detail=f"Segment '{payload.identity.segment_id}' is outside authorized assessment scope.",
            )
        if payload.identity.department not in scope.departments_json:
            record_audit(
                db,
                "INGESTION_REJECTED",
                payload.data_source,
                assessment.id,
                "Blocked",
                f"Scope rejection for {payload.identity.hostname}: department '{payload.identity.department}' not in authorized scope.",
            )
            db.commit()
            raise HTTPException(
                status_code=422,
                detail=f"Department '{payload.identity.department}' is outside authorized assessment scope.",
            )

    # 3. Normalize raw payload, check chronological observation order, & correlate Asset/Agent
    now = datetime.now(timezone.utc)
    norm = normalize_observation(payload)
    primary_ip = norm.interfaces[0].ip_address

    latest_prior_obs = (
        db.query(AssetObservation)
        .filter(AssetObservation.asset_id == norm.asset_uid)
        .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
        .first()
    )
    is_out_of_order = (
        latest_prior_obs is not None
        and _utc(payload.collected_at) < _utc(latest_prior_obs.observed_at)
    )

    asset, agent, is_new_asset = correlate_asset_and_agent(
        db,
        assessment,
        norm,
        now,
        update_current_state=not is_out_of_order,
    )

    prior_payload: dict | None = None
    prior_vulns: list[dict] = []
    prior_configs: list[dict] = []
    if not is_new_asset and not is_out_of_order:
        prior_payload = latest_prior_obs.raw_evidence_json if latest_prior_obs else None
        prior_vulns = [
            {
                "reference_id": vf.reference_id,
                "affected_product": vf.affected_product,
                "installed_version": vf.installed_version,
                "applicability_status": vf.applicability_status,
            }
            for vf in db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.asset_id == asset.id,
                VulnerabilityFinding.is_current.is_(True),
            )
            .all()
        ]
        prior_configs = [
            {"rule_id": cf.rule_id, "result": cf.result, "observed_value": cf.observed_value}
            for cf in db.query(ConfigurationFinding)
            .filter(
                ConfigurationFinding.asset_id == asset.id,
                ConfigurationFinding.is_current.is_(True),
            )
            .all()
        ]

    obs_count = (
        1  # OS
        + 1  # Hardware
        + len(norm.interfaces)
        + len(norm.software)
        + len(norm.processes)
        + len(norm.services)
        + len(norm.local_network)
        + len(norm.security_configs)
        + 1  # AccessPolicy
    )

    sub_record = IngestionSubmission(
        id=f"SUB-{uuid.uuid4().hex[:12].upper()}",
        submission_id=payload.submission_id,
        assessment_id=assessment.id,
        data_source_id=(
            "DS-RTR-AGENT"
            if payload.collection_metadata.collector_mode == "ENDPOINT_AGENT"
            else "DS-SIM-AGENT"
        ),
        agent_id=agent.id,
        asset_id=asset.id,
        hostname=asset.hostname,
        source_type=payload.collection_metadata.collector_mode,
        schema_version=payload.schema_version,
        collected_at=payload.collected_at,
        received_at=now,
        ingestion_status="VALIDATED",
        analysis_status="PROCESSING",
        analysis_policy_version=ANALYSIS_POLICY_VERSION,
        observation_order_status="HISTORICAL_OUT_OF_ORDER" if is_out_of_order else "CURRENT",
        accepted_observations=obs_count,
        rejected_observations=0,
        validation_errors_json=[],
        payload_hash=incoming_hash,
        raw_payload_json=payload.model_dump(mode="json"),
        is_synthetic=payload.collection_metadata.is_synthetic,
    )
    db.add(sub_record)
    db.flush()

    if not is_out_of_order:
        db.query(AssetObservation).filter(
            AssetObservation.asset_id == asset.id,
            AssetObservation.is_superseded.is_(False),
        ).update({"is_superseded": True}, synchronize_session=False)

    # Always append raw observation record so historical evidence is preserved
    obs_record = AssetObservation(
        id=f"OBS-{uuid.uuid4().hex[:12].upper()}",
        submission_id=payload.submission_id,
        asset_id=asset.id,
        assessment_id=assessment.id,
        observed_at=payload.collected_at,
        collection_status=payload.collection_metadata.collection_status,
        is_superseded=is_out_of_order,
        raw_evidence_json=payload.model_dump(mode="json"),
    )
    db.add(obs_record)
    db.flush()

    if is_out_of_order:
        # Preserve late-arriving historical evidence without overwriting newer current inventory
        record_evidence(
            db,
            assessment_id=assessment.id,
            asset_id=asset.id,
            observation_id=obs_record.id,
            observation_category="HistoricalObservation",
            observed_value=(
                f"Late-arriving historical submission {payload.submission_id} "
                f"(collected_at={payload.collected_at.isoformat()}) preserved without overwriting newer state."
            ),
            collected_at=payload.collected_at,
            data_source=payload.data_source,
            reference_or_rule_id="ORD-HISTORICAL",
            is_current=False,
            superseded_at=now,
        )
        db.add(
            HistoricalEvent(
                id=f"CHG-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=assessment.id,
                asset_id=asset.id,
                observation_id=obs_record.id,
                asset_hostname=asset.hostname,
                department=asset.department,
                snapshot_id="current",
                change_category="Asset",
                change_state="CHANGED",
                attribute="Historical Observation Preserved",
                before_value=str(latest_prior_obs.observed_at) if latest_prior_obs else None,
                after_value=payload.collected_at.isoformat(),
                observed_at=payload.collected_at,
                note=(
                    f"Older submission {payload.submission_id} recorded in historical evidence ledger "
                    "without overwriting newer current inventory."
                ),
            )
        )
        sub_record.analysis_status = (
            "COMPLETED" if payload.collection_metadata.collection_status == "Complete" else "PARTIALLY_COMPLETED"
        )
        sub_record.analyzed_at = datetime.now(timezone.utc)
        record_audit(
            db,
            "HISTORICAL_OBSERVATION_LOGGED",
            payload.data_source,
            assessment.id,
            "Success",
            f"Preserved out-of-order historical submission {payload.submission_id} for {asset.hostname}.",
        )
        db.query(IpReservation).filter(
            IpReservation.assessment_id == assessment.id,
            IpReservation.ip_address == primary_ip,
        ).delete()
        assessment.revision += 1
        db.commit()
        total_assets = db.query(Asset).filter(Asset.assessment_id == assessment.id).count()
        return {
            "submission_id": sub_record.submission_id,
            "duplicate": False,
            "ingestion_status": sub_record.ingestion_status,
            "analysis_status": sub_record.analysis_status,
            "observation_order_status": sub_record.observation_order_status,
            "analysis_policy_version": sub_record.analysis_policy_version,
            "asset_id": asset.id,
            "asset_display_id": asset.display_id,
            "hostname": asset.hostname,
            "agent_id": agent.id,
            "agent_display_id": agent.display_id,
            "assessment_id": assessment.id,
            "total_assets_in_assessment": total_assets,
            "revision": assessment.revision,
            "engine_summary": {"policyVersion": ANALYSIS_POLICY_VERSION, "lifecycleStatus": sub_record.analysis_status, "superseded": True},
            "error_message": sub_record.error_message,
        }

    _replace_normalized_observations(db, asset, payload, norm)

    record_audit(
        db,
        "INGESTION_ACCEPTED",
        payload.data_source,
        assessment.id,
        "Success",
        f"Accepted submission {payload.submission_id} for {asset.hostname} ({asset.display_id}).",
    )
    if is_new_asset:
        record_audit(
            db,
            "ASSET_REGISTERED",
            payload.data_source,
            assessment.id,
            "Success",
            f"Registered new asset {asset.hostname} ({asset.display_id}, {asset.primary_ip}).",
        )

    # 4. Run Recon Intelligence Engine inside nested savepoint
    engine_summary = {
        "policyVersion": ANALYSIS_POLICY_VERSION,
        "lifecycleStatus": "PROCESSING",
        "vulnerabilities": 0,
        "configFailures": 0,
        "exposures": 0,
    }
    try:
        with db.begin_nested():
            engine_summary = run_recon_intelligence_for_asset(
                db,
                asset,
                norm=norm,
                observation_id=obs_record.id,
                obs_time=payload.collected_at,
                collection_status=payload.collection_metadata.collection_status,
            )
        new_vulns = (
            db.query(VulnerabilityFinding)
            .filter(
                VulnerabilityFinding.asset_id == asset.id,
                VulnerabilityFinding.is_current.is_(True),
            )
            .all()
        )
        new_configs = (
            db.query(ConfigurationFinding)
            .filter(
                ConfigurationFinding.asset_id == asset.id,
                ConfigurationFinding.is_current.is_(True),
            )
            .all()
        )
        chg_events = detect_observation_changes(
            db,
            asset=asset,
            is_new_asset=is_new_asset,
            prior_payload=prior_payload,
            prior_vulns=prior_vulns,
            prior_configs=prior_configs,
            new_norm=norm,
            new_vulns=new_vulns,
            new_configs=new_configs,
            observation_id=obs_record.id,
        )
        evaluate_drift_and_timeseries(
            db,
            asset=asset,
            observation_id=obs_record.id,
            observed_at=payload.collected_at,
            change_events=chg_events,
            new_vulns=new_vulns,
            new_configs_fail_count=sum(1 for c in new_configs if c.result == "FAIL"),
        )
        sub_record.analysis_status = engine_summary.get("lifecycleStatus", "COMPLETED")
        sub_record.analyzed_at = datetime.now(timezone.utc)
        record_audit(
            db,
            "ANALYSIS_COMPLETED",
            "Recon Intelligence Engine",
            assessment.id,
            "Success",
            (
                f"Processed {asset.hostname} ({sub_record.analysis_status}): "
                f"{engine_summary.get('vulnerabilities', 0)} vulnerability matches, "
                f"{engine_summary.get('configFailures', 0)} config failures, "
                f"{engine_summary.get('exposures', 0)} exposure indicators."
            ),
        )
        requested_profile = payload.collection_metadata.requested_profile
        calculated_priority = asset.investigation_priority
        profile_match: bool | None = (
            calculated_priority.upper() == requested_profile
            if requested_profile is not None
            else None
        )
        if profile_match is False:
            record_audit(
                db,
                "SIMULATOR_PROFILE_MISMATCH",
                "Recon Intelligence Engine",
                assessment.id,
                "Warning",
                (
                    f"Requested synthetic profile {requested_profile} for {asset.hostname}, "
                    f"but deterministic intelligence calculated {calculated_priority} "
                    f"({asset.risk_score}/100)."
                ),
            )
    except Exception as exc:
        sub_record.analysis_status = "FAILED"
        sub_record.analyzed_at = datetime.now(timezone.utc)
        sub_record.error_message = str(exc)
        agent.last_ingestion_status = "ANALYSIS_FAILED"
        record_audit(
            db,
            "ANALYSIS_FAILED",
            "Recon Intelligence Engine",
            assessment.id,
            "Warning",
            f"Observation accepted for {asset.hostname}, but Recon Intelligence Engine failed: {exc}",
        )

    assessment.revision += 1
    db.query(IpReservation).filter(
        IpReservation.assessment_id == assessment.id,
        IpReservation.ip_address == primary_ip,
    ).delete()
    db.commit()
    _RESERVED_IPS.pop((assessment.id, primary_ip), None)

    requested_profile = payload.collection_metadata.requested_profile
    profile_match_val: bool | None = (
        asset.investigation_priority.upper() == requested_profile
        if requested_profile is not None and sub_record.analysis_status != "FAILED"
        else None
    )
    total_assets = db.query(Asset).filter(Asset.assessment_id == assessment.id).count()
    return {
        "submission_id": sub_record.submission_id,
        "duplicate": False,
        "ingestion_status": sub_record.ingestion_status,
        "analysis_status": sub_record.analysis_status,
        "observation_order_status": sub_record.observation_order_status,
        "analysis_policy_version": sub_record.analysis_policy_version,
        "asset_id": asset.id,
        "asset_display_id": asset.display_id,
        "hostname": asset.hostname,
        "agent_id": agent.id,
        "agent_display_id": agent.display_id,
        "assessment_id": assessment.id,
        "total_assets_in_assessment": total_assets,
        "revision": assessment.revision,
        "calculated_score": asset.risk_score,
        "calculated_priority": asset.investigation_priority,
        "requested_profile": requested_profile,
        "profile_match": profile_match_val,
        "engine_summary": engine_summary,
        "error_message": sub_record.error_message,
    }


def _replace_normalized_observations(
    db: Session,
    asset: Asset,
    payload: EndpointObservationIngestion,
    norm: NormalizedObservation,
) -> None:
    """Replace current normalized observation state for an asset from raw payload."""
    db.query(OperatingSystemObservation).filter(
        OperatingSystemObservation.asset_id == asset.id
    ).delete()
    db.query(HardwareObservation).filter(HardwareObservation.asset_id == asset.id).delete()
    db.query(NetworkInterfaceObservation).filter(
        NetworkInterfaceObservation.asset_id == asset.id
    ).delete()
    db.query(SoftwareObservation).filter(SoftwareObservation.asset_id == asset.id).delete()
    db.query(ProcessObservation).filter(ProcessObservation.asset_id == asset.id).delete()
    db.query(ServiceObservation).filter(ServiceObservation.asset_id == asset.id).delete()
    db.query(LocalNetworkObservation).filter(
        LocalNetworkObservation.asset_id == asset.id
    ).delete()
    db.query(SecurityConfigObservation).filter(
        SecurityConfigObservation.asset_id == asset.id
    ).delete()
    db.query(AccessPolicyObservation).filter(AccessPolicyObservation.asset_id == asset.id).delete()
    db.flush()

    db.add(
        OperatingSystemObservation(
            id=f"OS-{uuid.uuid4().hex[:10].upper()}",
            asset_id=asset.id,
            family=norm.os_family,
            name=norm.os_name,
            version=norm.os_version,
            build=norm.os_build,
            architecture=norm.os_architecture,
            uptime_hours=norm.os_uptime_hours,
        )
    )
    db.add(
        HardwareObservation(
            id=f"HW-{uuid.uuid4().hex[:10].upper()}",
            asset_id=asset.id,
            manufacturer=payload.hardware.manufacturer,
            model=payload.hardware.model,
            cpu=payload.hardware.cpu,
            cpu_cores=payload.hardware.cpu_cores,
            ram_gb=payload.hardware.ram_gb,
            available_ram_gb=payload.hardware.available_ram_gb,
            storage_gb=payload.hardware.storage_gb,
            available_storage_gb=payload.hardware.available_storage_gb,
            chassis=payload.hardware.chassis,
        )
    )
    for nic in norm.interfaces:
        db.add(
            NetworkInterfaceObservation(
                id=f"NIC-{uuid.uuid4().hex[:10].upper()}",
                asset_id=asset.id,
                name=nic.name,
                ip_address=nic.ip_address,
                subnet_cidr=nic.subnet_cidr,
                mac_synthetic=nic.mac_synthetic,
                vlan_id=nic.vlan_id,
                status=nic.status,
            )
        )
    for sw in norm.software:
        db.add(
            SoftwareObservation(
                id=f"SW-{uuid.uuid4().hex[:10].upper()}",
                asset_id=asset.id,
                name=sw.name,
                vendor=sw.vendor,
                version=sw.version,
                ecosystem=sw.ecosystem,
                install_path=sw.install_path,
                observed_at=payload.collected_at,
            )
        )
    for proc in payload.running_processes:
        db.add(
            ProcessObservation(
                id=f"PROC-{uuid.uuid4().hex[:10].upper()}",
                asset_id=asset.id,
                pid=proc.pid,
                name=proc.name,
                user_context=proc.user_context,
                status=proc.status,
                cpu_percent=proc.cpu_percent,
                memory_mb=proc.memory_mb,
            )
        )
    for svc in norm.services:
        db.add(
            ServiceObservation(
                id=f"SVC-{uuid.uuid4().hex[:10].upper()}",
                asset_id=asset.id,
                name=svc.name,
                display_name=svc.display_name,
                status=svc.status,
                startup_type=svc.startup_type,
                bound_port=svc.bound_port,
                protocol=svc.protocol,
                listen_scope=svc.listen_scope,
                associated_product=svc.associated_product,
            )
        )
    for ln in norm.local_network:
        db.add(
            LocalNetworkObservation(
                id=f"LNET-{uuid.uuid4().hex[:10].upper()}",
                asset_id=asset.id,
                protocol=ln.protocol,
                local_port=ln.local_port,
                bind_address=ln.bind_address,
                process_name=ln.process_name,
                listen_scope=ln.listen_scope,
            )
        )
    for cfg in norm.security_configs.values():
        db.add(
            SecurityConfigObservation(
                id=f"SCFG-{uuid.uuid4().hex[:10].upper()}",
                asset_id=asset.id,
                setting_key=cfg.setting_key,
                category=cfg.category,
                observed_value=cfg.observed_value or cfg.status,
                observed_at=payload.collected_at,
            )
        )
    db.add(
        AccessPolicyObservation(
            id=f"ACP-{uuid.uuid4().hex[:10].upper()}",
            asset_id=asset.id,
            privilege_model=payload.access_policy.privilege_model,
            mfa_enforced=payload.access_policy.mfa_enforced,
            remote_admin_policy=payload.access_policy.remote_admin_policy,
            notes=payload.access_policy.notes,
        )
    )
    db.flush()


def reprocess_submission(db: Session, submission_id: str) -> dict:
    """Safely re-execute deterministic reconnaissance intelligence from stored raw submission."""
    with _INGESTION_LOCK:
        sub_record = (
            db.query(IngestionSubmission)
            .filter(
                (IngestionSubmission.submission_id == submission_id)
                | (IngestionSubmission.id == submission_id)
            )
            .first()
        )
        if sub_record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Ingestion submission '{submission_id}' not found.",
            )
        if not sub_record.raw_payload_json:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Submission '{submission_id}' has no stored raw payload to reprocess.",
            )

        assessment = db.get(Assessment, sub_record.assessment_id)
        asset = db.get(Asset, sub_record.asset_id) if sub_record.asset_id else None
        if assessment is None or asset is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Asset or assessment for submission '{submission_id}' no longer exists.",
            )

        obs_record = (
            db.query(AssetObservation)
            .filter(AssetObservation.submission_id == sub_record.submission_id)
            .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
            .first()
        )
        latest_current_obs = (
            db.query(AssetObservation)
            .filter(
                AssetObservation.asset_id == asset.id,
                AssetObservation.is_superseded.is_(False),
            )
            .order_by(AssetObservation.observed_at.desc(), AssetObservation.id.desc())
            .first()
        )
        payload = EndpointObservationIngestion.model_validate(sub_record.raw_payload_json)
        norm = normalize_observation(payload)

        sub_record.analysis_status = "PROCESSING"
        sub_record.analysis_policy_version = ANALYSIS_POLICY_VERSION
        db.flush()

        obs_id = obs_record.id if obs_record else f"REPROC-{sub_record.id}"
        is_latest_obs = (
            latest_current_obs is None
            or (obs_record is not None and latest_current_obs.id == obs_record.id)
        )

        try:
            if is_latest_obs:
                _replace_normalized_observations(db, asset, payload, norm)
                with db.begin_nested():
                    engine_summary = run_recon_intelligence_for_asset(
                        db,
                        asset,
                        norm=norm,
                        observation_id=obs_id,
                        obs_time=payload.collected_at,
                        collection_status=payload.collection_metadata.collection_status,
                    )
            else:
                # Reprocessing a historical submission must NOT overwrite current normalized inventory
                with db.begin_nested():
                    now_utc = datetime.now(timezone.utc)
                    db.query(EvidenceRecord).filter(
                        EvidenceRecord.asset_id == asset.id,
                        EvidenceRecord.observation_id == obs_id,
                    ).delete()
                    record_evidence(
                        db,
                        assessment_id=assessment.id,
                        asset_id=asset.id,
                        observation_id=obs_id,
                        observation_category="HistoricalReprocess",
                        observed_value=(
                            f"Reprocessed historical submission {sub_record.submission_id}: "
                            f"{len(norm.software)} software, {len(norm.services)} services, "
                            f"status={norm.collection_status}."
                        ),
                        collected_at=payload.collected_at,
                        data_source=payload.data_source,
                        reference_or_rule_id="REPROCESS-HISTORICAL",
                        is_current=False,
                        superseded_at=now_utc,
                    )
                    engine_summary = {
                        "policyVersion": ANALYSIS_POLICY_VERSION,
                        "lifecycleStatus": (
                            "COMPLETED"
                            if payload.collection_metadata.collection_status == "Complete"
                            else "PARTIALLY_COMPLETED"
                        ),
                        "historicalOnly": True,
                    }

            sub_record.analysis_status = engine_summary.get("lifecycleStatus", "COMPLETED")
            sub_record.error_message = None
            sub_record.analyzed_at = datetime.now(timezone.utc)
            if is_latest_obs:
                agent = db.get(SimulatedAgent, sub_record.agent_id) if sub_record.agent_id else None
                if agent is not None:
                    agent.last_ingestion_status = "ACCEPTED"
            record_audit(
                db,
                "SUBMISSION_REPROCESSED",
                "Recon Intelligence Engine",
                assessment.id,
                "Success",
                (
                    f"Reprocessed {'current' if is_latest_obs else 'historical'} submission "
                    f"{sub_record.submission_id} for {asset.hostname} "
                    f"({sub_record.analysis_status}, policy {ANALYSIS_POLICY_VERSION})."
                ),
            )
        except Exception as exc:
            sub_record.analysis_status = "FAILED"
            sub_record.error_message = str(exc)
            sub_record.analyzed_at = datetime.now(timezone.utc)
            agent = db.get(SimulatedAgent, sub_record.agent_id) if sub_record.agent_id else None
            if agent is not None:
                agent.last_ingestion_status = "ANALYSIS_FAILED"
            record_audit(
                db,
                "REPROCESS_FAILED",
                "Recon Intelligence Engine",
                assessment.id,
                "Warning",
                f"Reprocess failed for {sub_record.submission_id}: {exc}",
            )
            assessment.revision += 1
            db.commit()
            return {
                "submissionId": sub_record.submission_id,
                "assetId": asset.id,
                "analysisStatus": sub_record.analysis_status,
                "analysisPolicyVersion": sub_record.analysis_policy_version,
                "analyzedAt": sub_record.analyzed_at.isoformat() if sub_record.analyzed_at else None,
                "errorMessage": sub_record.error_message,
            }

        assessment.revision += 1
        db.commit()
        return {
            "submissionId": sub_record.submission_id,
            "assetId": asset.id,
            "hostname": asset.hostname,
            "analysisStatus": sub_record.analysis_status,
            "analysisPolicyVersion": sub_record.analysis_policy_version,
            "analyzedAt": sub_record.analyzed_at.isoformat() if sub_record.analyzed_at else None,
            "revision": assessment.revision,
            "engineSummary": engine_summary,
        }
