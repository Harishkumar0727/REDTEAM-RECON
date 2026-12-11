from datetime import datetime
from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from app.intelligence.schemas import NormalizedObservation
from app.models.db_models import Assessment, Asset, SimulatedAgent
from app.services.audit_service import next_sequence, record_audit


def correlate_asset_and_agent(
    db: Session,
    assessment: Assessment,
    norm: NormalizedObservation,
    now: datetime,
    *,
    update_current_state: bool = True,
) -> tuple[Asset, SimulatedAgent, bool]:
    """Identify or register an Asset and SimulatedAgent using stable UUIDs,
    strictly isolating assessments and preventing duplicate asset records.
    """
    primary_ip = norm.interfaces[0].ip_address
    asset = db.get(Asset, norm.asset_uid)
    if asset is not None and asset.assessment_id != assessment.id:
        record_audit(
            db,
            "INGESTION_REJECTED",
            norm.data_source,
            assessment.id,
            "Blocked",
            f"Cross-assessment conflict: asset UID '{asset.id}' belongs to assessment '{asset.assessment_id}', rejected for '{assessment.id}'.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset UID '{asset.id}' belongs to another assessment ('{asset.assessment_id}').",
        )

    existing_agent = db.get(SimulatedAgent, norm.agent_uid)
    if existing_agent is not None:
        if existing_agent.assessment_id != assessment.id:
            record_audit(
                db,
                "INGESTION_REJECTED",
                norm.data_source,
                assessment.id,
                "Blocked",
                f"Cross-assessment conflict: agent UID '{existing_agent.id}' belongs to '{existing_agent.assessment_id}', rejected for '{assessment.id}'.",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent UID '{existing_agent.id}' belongs to another assessment ('{existing_agent.assessment_id}').",
            )
        if asset is not None and existing_agent.asset_id != asset.id:
            record_audit(
                db,
                "INGESTION_REJECTED",
                norm.data_source,
                assessment.id,
                "Blocked",
                f"Agent/asset identity mismatch: agent '{existing_agent.id}' is bound to asset '{existing_agent.asset_id}', not '{norm.asset_uid}'.",
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent UID '{existing_agent.id}' is already bound to a different asset.",
            )

    is_new_asset = asset is None
    if asset is None:
        seq = next_sequence(db, "asset_seq")
        asset = Asset(
            id=norm.asset_uid,
            display_id=f"AST-{seq:04d}",
            assessment_id=assessment.id,
            hostname=norm.hostname,
            device_type=norm.device_type,
            primary_ip=primary_ip,
            department=norm.department,
            segment_id=norm.segment_id,
            business_criticality=norm.business_criticality,
            collection_status=norm.collection_status,
            data_source=norm.data_source,
            schema_version=norm.schema_version,
            first_seen_at=now,
            last_observed_at=norm.collected_at,
            is_synthetic=norm.is_synthetic,
        )
        db.add(asset)
    else:
        if update_current_state:
            asset.hostname = norm.hostname
            asset.device_type = norm.device_type
            asset.primary_ip = primary_ip
            asset.department = norm.department
            asset.segment_id = norm.segment_id
            asset.business_criticality = norm.business_criticality
            asset.collection_status = norm.collection_status
            asset.data_source = norm.data_source
            asset.schema_version = norm.schema_version
            asset.last_observed_at = norm.collected_at

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        record_audit(
            db,
            "INGESTION_REJECTED",
            norm.data_source,
            assessment.id,
            "Blocked",
            f"Identity conflict for hostname '{norm.hostname}' or IP '{primary_ip}' in assessment '{assessment.id}'.",
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Duplicate hostname '{norm.hostname}' or IP '{primary_ip}' detected in assessment '{assessment.id}'.",
        ) from exc

    if existing_agent is None:
        agent_seq = next_sequence(db, "agent_seq")
        prefix = "SIM-AGENT" if norm.is_synthetic else "AGT"
        agent = SimulatedAgent(
            id=norm.agent_uid,
            display_id=f"{prefix}-{agent_seq:03d}",
            assessment_id=assessment.id,
            asset_id=asset.id,
            hostname=asset.hostname,
            os_name=f"{norm.os_name} {norm.os_version}".strip(),
            data_source=norm.data_source,
            first_received_at=now,
            last_received_at=now,
            submission_count=1,
            last_ingestion_status="ACCEPTED",
        )
        db.add(agent)
    else:
        agent = existing_agent
        agent.last_received_at = now
        agent.submission_count += 1
        if update_current_state:
            agent.hostname = asset.hostname
            agent.os_name = f"{norm.os_name} {norm.os_version}".strip()
            agent.last_ingestion_status = "ACCEPTED"

    return asset, agent, is_new_asset
