from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
import uuid
from app.ai.schemas import (
    AiAskInput,
    AiCompareSnapshotsInput,
    AiExplainFindingInput,
    AiExplainRiskInput,
    AiSummarizeInput,
)
from app.ai.service import (
    ai_compare_snapshots,
    ai_explain_finding,
    ai_explain_risk,
    ai_summarize_assessment,
    ask_ai_assistant,
    get_ai_status,
)
from app.core.security import verify_ingestion_token
from app.database.seed import DEFAULT_ASSESSMENT_ID
from app.database.session import get_db
from app.intelligence.finding_lifecycle import update_lifecycle_status
from app.models.db_models import (
    Assessment,
    AssessmentScope,
    Asset,
    AuditEventRecord,
    FindingLifecycle,
    IngestionSubmission,
    NetworkSegment,
    Organization,
    ReportRecord,
    SimulatedAgent,
)
from app.schemas.ingestion import EndpointObservationIngestion
from app.services.audit_service import record_audit
from app.services.auth_service import Principal, enforce_tenant_assessment_scope, get_current_principal
from app.services.ingestion_service import (
    allocate_simulator_identity,
    get_simulator_target_assessment,
    process_ingestion,
    reprocess_submission,
    set_simulator_target_assessment,
)
from app.services.pdf_generator import build_assessment_pdf_bytes
from app.services.report_service import (
    create_structured_report,
    export_report_dataset,
    safe_filename,
    serialize_report_record,
)
from app.services.query_service import (
    _iso,
    build_overview,
    compare_snapshots,
    create_immutable_snapshot,
    create_report,
    envelope,
    get_assessment_summary,
    get_remediation_guidance,
    get_snapshot_asset_detail,
    get_snapshot_assets,
    get_snapshot_attack_surface,
    get_snapshot_configurations,
    get_snapshot_correlations,
    get_snapshot_coverage,
    get_snapshot_evidence,
    get_snapshot_exposures,
    get_snapshot_risks,
    get_snapshot_vulnerabilities,
    get_snapshots_for_assessment,
    search_infrastructure,
    serialize_assessment,
    serialize_lifecycle,
)

router = APIRouter(prefix="/api/v1")


class AssessmentScopeInput(BaseModel):
    departments: list[str]
    segmentIds: list[str]
    includedAssetIds: list[str] = Field(default_factory=list)
    excludedNotes: str = ""
    authorizedBoundary: str


class CreateAssessmentInput(BaseModel):
    name: str = Field(min_length=4, max_length=200)
    objective: str = Field(min_length=10)
    status: str = "Scheduled"
    startDate: str
    endDate: str
    responsibleAnalyst: str
    scope: AssessmentScopeInput


class UpdateAssessmentInput(BaseModel):
    name: str | None = None
    objective: str | None = None
    status: str | None = None
    startDate: str | None = None
    endDate: str | None = None
    responsibleAnalyst: str | None = None
    scope: AssessmentScopeInput | None = None


class CreateReportInput(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    reportType: str
    assessmentId: str
    snapshotId: str = "current"
    assetIds: list[str] = Field(default_factory=list)
    findingCategories: list[str] = Field(default_factory=list)
    priorityLevels: list[str] = Field(default_factory=list)
    sections: list[str] = Field(default_factory=list)
    includeAiNarrative: bool = False


class CreateSnapshotInput(BaseModel):
    assessmentId: str
    label: str | None = None


class UpdateSimulatorConfigInput(BaseModel):
    targetAssessmentId: str
    updatedBy: str = "Analyst"


class AllocateSimulatorInput(BaseModel):
    assessmentId: str | None = None
    riskProfile: str | None = None
    preferredSegment: str | None = None
    preferredDepartment: str | None = None
    hostnamePrefix: str | None = None


def _resolve_assessment_id(db: Session, assessment_id: str | None) -> str:
    if assessment_id:
        found = db.get(Assessment, assessment_id)
        if found is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Assessment '{assessment_id}' not found.",
            )
        return found.id
    first = db.get(Assessment, DEFAULT_ASSESSMENT_ID) or db.query(Assessment).first()
    if first is None:
        raise HTTPException(status_code=404, detail="No assessment exists in database.")
    return first.id


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    asset_count = db.query(Asset).count()
    synthetic_count = db.query(Asset).filter(Asset.is_synthetic.is_(True)).count()
    real_count = asset_count - synthetic_count
    sub_count = db.query(IngestionSubmission).count()
    target = get_simulator_target_assessment(db)
    return envelope(
        {
            "status": "ok",
            "database": "connected",
            "assetCount": asset_count,
            "syntheticAssetCount": synthetic_count,
            "realAssetCount": real_count,
            "submissionCount": sub_count,
            "simulatorTargetAssessmentId": target.id,
        }
    )


@router.get("/ready")
def readiness_check(db: Session = Depends(get_db)):
    """Deep readiness check verifying DB queryability, signing keys, and config posture."""
    from sqlalchemy import text
    from app.core.config import settings
    from app.models.db_models import IntegritySigningKey

    db.execute(text("SELECT 1"))
    active_keys = db.query(IntegritySigningKey).filter(IntegritySigningKey.status == "Active").count()
    prod_violations = settings.validate_production_profile()
    return envelope(
        {
            "status": "ready" if not prod_violations else "degraded",
            "environment": settings.rtr_env,
            "database": "connected",
            "authEnforced": settings.rtr_require_auth,
            "activeSigningKeys": active_keys,
            "productionPolicyViolations": prod_violations,
        },
        is_synthetic=False,
    )


@router.get("/organization")
def get_organization(db: Session = Depends(get_db)):
    org = db.query(Organization).first()
    if org is None:
        raise HTTPException(status_code=404, detail="Organization not initialized.")
    return envelope(
        {
            "id": org.id,
            "name": org.name,
            "industry": org.industry,
            "domain": org.domain,
            "isSynthetic": org.is_synthetic,
        }
    )


@router.get("/segments")
def get_segments(db: Session = Depends(get_db)):
    segs = db.query(NetworkSegment).all()
    return envelope(
        [
            {
                "id": s.id,
                "name": s.name,
                "cidr": s.cidr,
                "vlan": s.vlan,
                "purpose": s.purpose,
                "isolationLevel": s.isolation_level,
            }
            for s in segs
        ]
    )


@router.get("/assessments")
def get_assessments(
    db: Session = Depends(get_db),
    principal: Principal = Depends(get_current_principal),
):
    enforce_tenant_assessment_scope(db, principal, required_perm="assessment:read")
    q = db.query(Assessment)
    if principal.is_authenticated and principal.role != "PlatformAdmin":
        q = q.filter(Assessment.organization_id == principal.organization_id)
    rows = q.order_by(Assessment.created_at.desc()).all()
    if principal.is_authenticated and principal.role != "PlatformAdmin" and principal.allowed_assessment_ids:
        rows = [a for a in rows if a.id in principal.allowed_assessment_ids]
    return envelope([serialize_assessment(db, a) for a in rows])


@router.post("/assessments", status_code=status.HTTP_201_CREATED)
def create_assessment(payload: CreateAssessmentInput, db: Session = Depends(get_db)):
    new_id = f"ASM-{uuid.uuid4().hex[:8].upper()}"
    assessment = Assessment(
        id=new_id,
        organization_id="ORG-NEXORA",
        name=payload.name,
        objective=payload.objective,
        status=payload.status,
        start_date=payload.startDate,
        end_date=payload.endDate,
        responsible_analyst=payload.responsibleAnalyst,
        is_synthetic=True,
        revision=1,
    )
    scope = AssessmentScope(
        assessment_id=new_id,
        departments_json=payload.scope.departments,
        segment_ids_json=payload.scope.segmentIds,
        excluded_notes=payload.scope.excludedNotes,
        authorized_boundary=payload.scope.authorizedBoundary,
    )
    db.add(assessment)
    db.flush()
    db.add(scope)
    record_audit(
        db,
        "ASSESSMENT_CREATED",
        payload.responsibleAnalyst,
        new_id,
        "Success",
        f"Created assessment '{payload.name}' ({new_id}).",
    )
    db.commit()
    return envelope(serialize_assessment(db, assessment), assessment_id=new_id)


@router.patch("/assessments/{assessment_id}")
def update_assessment(
    assessment_id: str, payload: UpdateAssessmentInput, db: Session = Depends(get_db)
):
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")

    if payload.name is not None:
        assessment.name = payload.name
    if payload.objective is not None:
        assessment.objective = payload.objective
    if payload.status is not None:
        assessment.status = payload.status
    if payload.startDate is not None:
        assessment.start_date = payload.startDate
    if payload.endDate is not None:
        assessment.end_date = payload.endDate
    if payload.responsibleAnalyst is not None:
        assessment.responsible_analyst = payload.responsibleAnalyst
    if payload.scope is not None and assessment.scope is not None:
        assessment.scope.departments_json = payload.scope.departments
        assessment.scope.segment_ids_json = payload.scope.segmentIds
        assessment.scope.excluded_notes = payload.scope.excludedNotes
        assessment.scope.authorized_boundary = payload.scope.authorizedBoundary

    assessment.revision += 1
    record_audit(
        db,
        "ASSESSMENT_UPDATED",
        assessment.responsible_analyst,
        assessment.id,
        "Success",
        f"Updated assessment '{assessment.name}' ({assessment.id}).",
    )
    db.commit()
    return envelope(serialize_assessment(db, assessment), assessment_id=assessment.id)


@router.post("/assessments/{assessment_id}/archive")
def archive_assessment(assessment_id: str, db: Session = Depends(get_db)):
    assessment = db.get(Assessment, assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail=f"Assessment '{assessment_id}' not found.")
    assessment.status = "Archived"
    assessment.revision += 1
    record_audit(
        db,
        "ASSESSMENT_ARCHIVED",
        assessment.responsible_analyst,
        assessment.id,
        "Success",
        f"Archived assessment {assessment.id}.",
    )
    db.commit()
    return envelope(serialize_assessment(db, assessment), assessment_id=assessment.id)


@router.get("/simulator/config")
def get_simulator_config(db: Session = Depends(get_db)):
    target = get_simulator_target_assessment(db)
    return envelope(
        {
            "targetAssessmentId": target.id,
            "assessmentName": target.name,
            "assessmentStatus": target.status,
            "acceptsObservations": target.status != "Archived",
        },
        assessment_id=target.id,
    )


@router.put("/simulator/config")
def update_simulator_config(payload: UpdateSimulatorConfigInput, db: Session = Depends(get_db)):
    updated = set_simulator_target_assessment(db, payload.targetAssessmentId, payload.updatedBy)
    return envelope(updated, assessment_id=updated["targetAssessmentId"])


@router.post("/simulator/allocate")
def allocate_simulator_endpoint(
    payload: AllocateSimulatorInput | None = None,
    _token: str = Depends(verify_ingestion_token),
    db: Session = Depends(get_db),
):
    allocated = allocate_simulator_identity(
        db,
        requested_assessment_id=payload.assessmentId if payload else None,
        risk_profile=payload.riskProfile if payload else None,
        preferred_segment=payload.preferredSegment if payload else None,
        preferred_department=payload.preferredDepartment if payload else None,
        hostname_prefix=payload.hostnamePrefix if payload else None,
    )
    return envelope(allocated, assessment_id=allocated["assessmentId"])


@router.get("/snapshots")
def get_snapshots(assessmentId: str | None = Query(default=None), db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(get_snapshots_for_assessment(db, aid), assessment_id=aid)


@router.post("/snapshots", status_code=status.HTTP_201_CREATED)
def create_snapshot(payload: CreateSnapshotInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    snap_data = create_immutable_snapshot(db, aid, payload.label)
    return envelope(snap_data, assessment_id=aid, snapshot_id=snap_data["id"])


@router.get("/overview")
def get_overview(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    assessment = db.get(Assessment, aid)
    data = build_overview(db, aid, snapshotId)
    return envelope(
        data,
        assessment_id=aid,
        snapshot_id=snapshotId,
        revision=assessment.revision if assessment else 1,
    )


@router.get("/assets")
def get_assets(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    serialized = get_snapshot_assets(db, aid, snapshotId)
    return envelope(
        serialized,
        assessment_id=aid,
        snapshot_id=snapshotId,
        pagination={
            "page": 1,
            "pageSize": len(serialized),
            "totalItems": len(serialized),
            "totalPages": 1,
        },
    )


@router.get("/assets/{asset_id}")
def get_asset_by_id(
    asset_id: str,
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    resolved_aid = _resolve_assessment_id(db, assessmentId) if assessmentId else None
    result = get_snapshot_asset_detail(db, resolved_aid, snapshotId, asset_id)
    return envelope(
        result["data"],
        assessment_id=result["assessmentId"],
        snapshot_id=snapshotId,
    )


@router.get("/attack-surface")
def get_attack_surface(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    data = get_snapshot_attack_surface(db, aid, snapshotId)
    return envelope(data, assessment_id=aid, snapshot_id=snapshotId)


@router.get("/vulnerabilities")
def get_vulnerabilities(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    rows = get_snapshot_vulnerabilities(db, aid, snapshotId)
    return envelope(rows, assessment_id=aid, snapshot_id=snapshotId)


@router.get("/configurations")
def get_configurations(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    rows = get_snapshot_configurations(db, aid, snapshotId)
    return envelope(rows, assessment_id=aid, snapshot_id=snapshotId)


@router.get("/risks")
def get_risks(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    rows = get_snapshot_risks(db, aid, snapshotId)
    return envelope(rows, assessment_id=aid, snapshot_id=snapshotId)


@router.get("/history/compare")
def get_history_compare(
    assessmentId: str | None = Query(default=None),
    fromSnapshotId: str = Query(default="baseline"),
    toSnapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    data = compare_snapshots(db, aid, fromSnapshotId, toSnapshotId)
    return envelope(data, assessment_id=aid)


@router.get("/imports")
def get_imports(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    subs = (
        db.query(IngestionSubmission)
        .filter(IngestionSubmission.assessment_id == aid)
        .order_by(IngestionSubmission.received_at.desc())
        .all()
    )
    return envelope(
        [
            {
                "id": s.submission_id,
                "snapshotId": "current",
                "assessmentId": s.assessment_id,
                "sourceName": s.hostname,
                "format": s.source_type,
                "importedAt": _iso(s.received_at),
                "actor": s.agent_id or "Simulator",
                "totalRecords": s.accepted_observations + s.rejected_observations,
                "acceptedRecords": s.accepted_observations,
                "rejectedRecords": s.rejected_observations,
                "schemaVersion": s.schema_version,
                "status": s.ingestion_status,
                "notes": s.error_message or f"Analysis: {s.analysis_status}",
                "isDemoOnly": False,
            }
            for s in subs
        ],
        assessment_id=aid,
    )


@router.get("/ingestion/submissions")
def get_ingestion_submissions(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    subs = (
        db.query(IngestionSubmission)
        .filter(IngestionSubmission.assessment_id == aid)
        .order_by(IngestionSubmission.received_at.desc())
        .all()
    )
    return envelope(
        [
            {
                "id": s.id,
                "submissionId": s.submission_id,
                "assessmentId": s.assessment_id,
                "agentId": s.agent_id,
                "assetId": s.asset_id,
                "hostname": s.hostname,
                "sourceType": s.source_type,
                "schemaVersion": s.schema_version,
                "collectedAt": _iso(s.collected_at),
                "receivedAt": _iso(s.received_at),
                "ingestionStatus": s.ingestion_status,
                "analysisStatus": s.analysis_status,
                "analysisPolicyVersion": s.analysis_policy_version,
                "analyzedAt": _iso(s.analyzed_at) if s.analyzed_at else None,
                "observationOrderStatus": s.observation_order_status,
                "acceptedObservations": s.accepted_observations,
                "rejectedObservations": s.rejected_observations,
                "validationErrors": s.validation_errors_json,
                "errorMessage": s.error_message,
                "isSynthetic": s.is_synthetic,
            }
            for s in subs
        ],
        assessment_id=aid,
    )


@router.post("/ingestion/submissions/{submission_id}/reprocess")
def reprocess_ingestion_submission(
    submission_id: str,
    db: Session = Depends(get_db),
):
    result = reprocess_submission(db, submission_id)
    return envelope(
        result,
        assessment_id=None,
        revision=result.get("revision"),
    )


@router.get("/evidence")
def get_evidence_records(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    assetId: str | None = Query(default=None),
    includeHistorical: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(
        get_snapshot_evidence(
            db, aid, snapshotId, asset_id=assetId, include_historical=includeHistorical
        ),
        assessment_id=aid,
    )


@router.get("/exposures")
def get_attack_surface_exposures(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    assetId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(
        get_snapshot_exposures(db, aid, snapshotId, asset_id=assetId),
        assessment_id=aid,
    )


@router.get("/ingestion/status")
def get_ingestion_status(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    assessment = db.get(Assessment, aid)
    asset_count = db.query(Asset).filter(Asset.assessment_id == aid).count()
    sub_count = db.query(IngestionSubmission).filter(IngestionSubmission.assessment_id == aid).count()
    latest = (
        db.query(IngestionSubmission)
        .filter(IngestionSubmission.assessment_id == aid)
        .order_by(IngestionSubmission.received_at.desc())
        .first()
    )
    return envelope(
        {
            "assessmentId": aid,
            "revision": assessment.revision if assessment else 1,
            "assetCount": asset_count,
            "submissionCount": sub_count,
            "latestSubmissionId": latest.submission_id if latest else None,
            "latestSubmissionAt": _iso(latest.received_at) if latest else None,
            "lastIngestionStatus": latest.ingestion_status if latest else None,
            "lastAnalysisStatus": latest.analysis_status if latest else None,
        },
        assessment_id=aid,
        revision=assessment.revision if assessment else 1,
    )


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
def ingest_observation(
    payload: EndpointObservationIngestion,
    _token: str = Depends(verify_ingestion_token),
    db: Session = Depends(get_db),
):
    result = process_ingestion(db, payload)
    return envelope(
        result,
        assessment_id=result["assessment_id"],
        revision=result["revision"],
    )


@router.get("/agents")
def get_simulated_agents(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    agents = (
        db.query(SimulatedAgent)
        .filter(SimulatedAgent.assessment_id == aid)
        .order_by(SimulatedAgent.first_received_at.asc())
        .all()
    )
    asset_synth_map = {
        row[0]: row[1]
        for row in db.query(Asset.id, Asset.is_synthetic).filter(Asset.assessment_id == aid).all()
    }
    return envelope(
        [
            {
                "id": ag.id,
                "displayId": ag.display_id,
                "assessmentId": ag.assessment_id,
                "assetId": ag.asset_id,
                "hostname": ag.hostname,
                "osName": ag.os_name,
                "dataSource": ag.data_source,
                "isSynthetic": asset_synth_map.get(ag.asset_id, True),
                "collectorMode": (
                    "SYNTHETIC_SIMULATOR" if asset_synth_map.get(ag.asset_id, True) else "ENDPOINT_AGENT"
                ),
                "firstReceivedAt": _iso(ag.first_received_at),
                "lastReceivedAt": _iso(ag.last_received_at),
                "submissionCount": ag.submission_count,
                "lastIngestionStatus": ag.last_ingestion_status,
            }
            for ag in agents
        ],
        assessment_id=aid,
    )


@router.get("/reports")
def get_reports(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    rows = (
        db.query(ReportRecord)
        .filter(ReportRecord.assessment_id == aid)
        .order_by(ReportRecord.generated_at.desc())
        .all()
    )
    return envelope(
        [serialize_report_record(r, include_structured=False) for r in rows],
        assessment_id=aid,
    )


@router.post("/reports", status_code=status.HTTP_201_CREATED)
def generate_report(payload: CreateReportInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    report = create_structured_report(
        db,
        title=payload.title,
        report_type=payload.reportType,
        assessment_id=aid,
        snapshot_id=payload.snapshotId,
        asset_ids=payload.assetIds,
        finding_categories=payload.findingCategories,
        priority_levels=payload.priorityLevels,
        sections=payload.sections,
        include_ai_narrative=payload.includeAiNarrative,
    )
    return envelope(report, assessment_id=aid, snapshot_id=payload.snapshotId)


@router.get("/reports/{report_id}")
def get_report_detail(
    report_id: str,
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    rec = db.get(ReportRecord, report_id)
    if rec is None or (assessmentId and rec.assessment_id != assessmentId):
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")
    return envelope(
        serialize_report_record(rec, include_structured=True),
        assessment_id=rec.assessment_id,
        snapshot_id=rec.snapshot_id,
    )


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    fmt: str = Query(default="pdf", alias="format"),
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    rec = db.get(ReportRecord, report_id)
    if rec is None or (assessmentId and rec.assessment_id != assessmentId):
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")

    fname = safe_filename(f"{rec.id}_{rec.snapshot_id}_red_team_recon")
    if fmt.lower() == "json":
        import json as _json

        content = _json.dumps(rec.structured_report_json, indent=2)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{fname}.json"'},
        )
    if fmt.lower() != "pdf":
        raise HTTPException(status_code=422, detail="Supported download formats are 'pdf' and 'json'.")

    pdf_bytes = build_assessment_pdf_bytes(rec.structured_report_json or {})
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fname}.pdf"'},
    )


@router.get("/reports/{report_id}/export")
def export_report_data(
    report_id: str,
    dataset: str = Query(default="risks"),
    fmt: str = Query(default="csv", alias="format"),
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    rec = db.get(ReportRecord, report_id)
    if rec is None or (assessmentId and rec.assessment_id != assessmentId):
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found.")
    body, media_type, fname = export_report_dataset(rec, dataset=dataset, fmt=fmt)
    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/audit-logs")
def get_audit_logs(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    q = db.query(AuditEventRecord)
    if assessmentId:
        q = q.filter(AuditEventRecord.assessment_id == assessmentId)
    rows = q.order_by(AuditEventRecord.timestamp.desc()).limit(250).all()
    return envelope(
        [
            {
                "id": e.id,
                "timestamp": _iso(e.timestamp),
                "eventType": e.event_type,
                "actor": e.actor,
                "assessmentId": e.assessment_id,
                "result": e.result,
                "details": e.details,
                "isLocalDemo": False,
            }
            for e in rows
        ],
        assessment_id=assessmentId,
    )


class UpdateLifecycleInput(BaseModel):
    analystStatus: str
    analystNotes: str | None = None
    actor: str = "M. Vance (Lead Analyst)"


@router.get("/correlations")
def get_correlated_findings(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    assetId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(
        get_snapshot_correlations(db, aid, snapshotId, asset_id=assetId),
        assessment_id=aid,
        snapshot_id=snapshotId,
    )


@router.get("/coverage")
def get_coverage_metrics(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    assetId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(
        get_snapshot_coverage(db, aid, snapshotId, asset_id=assetId),
        assessment_id=aid,
        snapshot_id=snapshotId,
    )


@router.get("/finding-lifecycles")
def get_finding_lifecycles(
    assessmentId: str | None = Query(default=None),
    assetId: str | None = Query(default=None),
    statusFilter: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    q = db.query(FindingLifecycle).filter(FindingLifecycle.assessment_id == aid)
    if assetId:
        q = q.filter(FindingLifecycle.asset_id == assetId)
    if statusFilter:
        q = q.filter(FindingLifecycle.analyst_status == statusFilter)
    rows = q.order_by(FindingLifecycle.last_observed_at.desc()).all()
    return envelope([serialize_lifecycle(r) for r in rows], assessment_id=aid)


@router.patch("/finding-lifecycles/{lifecycle_id}")
def patch_finding_lifecycle(
    lifecycle_id: str,
    payload: UpdateLifecycleInput,
    db: Session = Depends(get_db),
):
    row = update_lifecycle_status(
        db,
        lifecycle_id,
        payload.analystStatus,
        analyst_notes=payload.analystNotes,
        actor=payload.actor,
    )
    return envelope(serialize_lifecycle(row), assessment_id=row.assessment_id)


@router.get("/remediation")
def get_remediation(
    assessmentId: str | None = Query(default=None),
    assetId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(get_remediation_guidance(db, aid, asset_id=assetId), assessment_id=aid)


@router.get("/summary")
def get_deterministic_summary(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(get_assessment_summary(db, aid, snapshotId), assessment_id=aid, snapshot_id=snapshotId)


@router.get("/investigate/search")
def search_assessment_infrastructure(
    assessmentId: str | None = Query(default=None),
    snapshotId: str = Query(default="current"),
    q: str = Query(default=""),
    deviceType: str | None = Query(default=None),
    osFamily: str | None = Query(default=None),
    department: str | None = Query(default=None),
    segmentId: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    lifecycleStatus: str | None = Query(default=None),
    minCoverage: int | None = Query(default=None, ge=0, le=100),
    sortBy: str = Query(default="riskScore"),
    sortDir: str = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    pageSize: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
):
    aid = _resolve_assessment_id(db, assessmentId)
    items, pagination = search_infrastructure(
        db,
        aid,
        snapshotId,
        q=q,
        device_type=deviceType,
        os_family=osFamily,
        department=department,
        segment_id=segmentId,
        priority=priority,
        lifecycle_status=lifecycleStatus,
        min_coverage=minCoverage,
        sort_by=sortBy,
        sort_dir=sortDir,
        page=page,
        page_size=pageSize,
    )
    return envelope(items, assessment_id=aid, snapshot_id=snapshotId, pagination=pagination)


@router.get("/ai/status")
def ai_provider_status():
    return envelope(get_ai_status())


@router.get("/ai/policy")
def get_ai_policy(db: Session = Depends(get_db)):
    from app.models.db_models import AiRuntimePolicy
    pol = db.get(AiRuntimePolicy, "default")
    return envelope(
        {
            "externalTransmissionAllowed": pol.external_transmission_allowed if pol else True,
            "requireStrictCitations": pol.require_strict_citations if pol else True,
            "updatedBy": pol.updated_by if pol else "System Default",
        }
    )


@router.put("/ai/policy")
def update_ai_policy(payload: dict, db: Session = Depends(get_db)):
    from datetime import datetime, timezone
    from app.models.db_models import AiRuntimePolicy
    allowed = bool(payload.get("externalTransmissionAllowed", False))
    strict_cit = bool(payload.get("requireStrictCitations", True))
    actor = str(payload.get("actor", "M. Vance (Platform Admin)"))
    pol = db.get(AiRuntimePolicy, "default")
    if pol is None:
        pol = AiRuntimePolicy(
            id="default",
            external_transmission_allowed=allowed,
            require_strict_citations=strict_cit,
            updated_by=actor,
            updated_at=datetime.now(timezone.utc),
        )
        db.add(pol)
    else:
        pol.external_transmission_allowed = allowed
        pol.require_strict_citations = strict_cit
        pol.updated_by = actor
        pol.updated_at = datetime.now(timezone.utc)
    record_audit(
        db,
        "AI_POLICY_UPDATED",
        actor,
        "SYSTEM",
        "Success",
        f"AI externalTransmissionAllowed={allowed}, requireStrictCitations={strict_cit}",
    )
    db.commit()
    return envelope(
        {
            "externalTransmissionAllowed": pol.external_transmission_allowed,
            "requireStrictCitations": pol.require_strict_citations,
            "updatedBy": pol.updated_by,
        }
    )


@router.get("/ai/eval")
def run_ai_evaluation(
    assessmentId: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    from app.ai.eval_harness import run_ai_evaluation_corpus
    aid = _resolve_assessment_id(db, assessmentId)
    return envelope(run_ai_evaluation_corpus(db, assessment_id=aid), assessment_id=aid)


@router.post("/ai/ask")
def ai_ask(payload: AiAskInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    res = ask_ai_assistant(
        db,
        assessment_id=aid,
        question=payload.question,
        snapshot_id=payload.snapshotId,
        asset_id=payload.assetId,
    )
    return envelope(res, assessment_id=aid, snapshot_id=payload.snapshotId)


@router.post("/ai/summarize-assessment")
def ai_summarize(payload: AiSummarizeInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    res = ai_summarize_assessment(db, assessment_id=aid, snapshot_id=payload.snapshotId)
    return envelope(res, assessment_id=aid, snapshot_id=payload.snapshotId)


@router.post("/ai/explain-finding")
def ai_finding(payload: AiExplainFindingInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    res = ai_explain_finding(
        db, assessment_id=aid, finding_id=payload.findingId, snapshot_id=payload.snapshotId
    )
    return envelope(res, assessment_id=aid, snapshot_id=payload.snapshotId)


@router.post("/ai/explain-risk")
def ai_risk(payload: AiExplainRiskInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    res = ai_explain_risk(
        db, assessment_id=aid, risk_id=payload.riskId, snapshot_id=payload.snapshotId
    )
    return envelope(res, assessment_id=aid, snapshot_id=payload.snapshotId)


@router.post("/ai/compare-snapshots")
def ai_compare(payload: AiCompareSnapshotsInput, db: Session = Depends(get_db)):
    aid = _resolve_assessment_id(db, payload.assessmentId)
    res = ai_compare_snapshots(
        db,
        assessment_id=aid,
        from_snapshot_id=payload.fromSnapshotId,
        to_snapshot_id=payload.toSnapshotId,
    )
    return envelope(res, assessment_id=aid, snapshot_id=payload.toSnapshotId)
