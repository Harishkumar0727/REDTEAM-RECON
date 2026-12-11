"""Phase 12 SIEM, ITSM, Notification & Read-Only Cloud Connector routes."""

import uuid
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.integrations.connectors import (
    ItsmConnectorAdapter,
    execute_connector_sync,
    get_connector_adapter,
    mask_secret,
    serialize_connector,
)
from app.models.db_models import IntegrationConnector, IntegrationSyncRun, RemediationTask
from app.services.audit_service import record_audit
from app.services.query_service import envelope

integration_router = APIRouter(prefix="/api/v1")


class RegisterConnectorInput(BaseModel):
    organizationId: str = "ORG-NEXORA"
    connectorType: str = Field(pattern=r"^(siem|itsm|notification|cloud)$")
    provider: str = Field(min_length=2, max_length=32)
    name: str = Field(min_length=2, max_length=160)
    endpointUrl: str = Field(default="", max_length=300)
    apiKeyOrSecret: str = Field(default="", max_length=400)
    credentialRef: str = Field(default="ENV_SECRET_REF", max_length=120)
    config: dict = Field(default_factory=dict)


class SyncConnectorInput(BaseModel):
    idempotencyKey: str | None = Field(default=None, max_length=160)
    payload: dict = Field(default_factory=dict)


class DryRunTicketInput(BaseModel):
    taskId: str


@integration_router.get("/integrations")
def list_integrations(db: Session = Depends(get_db)):
    rows = db.query(IntegrationConnector).order_by(IntegrationConnector.created_at.desc()).all()
    return envelope([serialize_connector(r) for r in rows], is_synthetic=False)


@integration_router.post("/integrations", status_code=201)
def register_integration(payload: RegisterConnectorInput, db: Session = Depends(get_db)):
    adapter = get_connector_adapter(payload.connectorType)
    adapter.validate_config(payload.provider.lower(), payload.endpointUrl, payload.config)
    conn = IntegrationConnector(
        id=f"CONN-{uuid.uuid4().hex[:10].upper()}",
        organization_id=payload.organizationId,
        connector_type=payload.connectorType,
        provider=payload.provider.lower(),
        name=payload.name,
        endpoint_url=payload.endpointUrl,
        credential_ref=payload.credentialRef,
        secret_masked=mask_secret(payload.apiKeyOrSecret),
        config_json=payload.config,
        checkpoint_json={},
        health_status="Configured",
        read_only=(payload.connectorType != "itsm"),
        is_enabled=True,
    )
    db.add(conn)
    record_audit(
        db,
        event_type="INTEGRATION_REGISTERED",
        actor="Platform Admin",
        assessment_id=payload.organizationId,
        result="Success",
        details=f"Registered {conn.connector_type}/{conn.provider} connector '{conn.name}' ({conn.id})",
    )
    db.commit()
    db.refresh(conn)
    return envelope(serialize_connector(conn), is_synthetic=False)


@integration_router.post("/integrations/{connector_id}/test")
def test_integration(connector_id: str, db: Session = Depends(get_db)):
    conn = db.get(IntegrationConnector, connector_id)
    if conn is None:
        raise HTTPException(status_code=404, detail=f"Connector '{connector_id}' not found.")
    adapter = get_connector_adapter(conn.connector_type)
    return envelope(adapter.test_connection(conn), is_synthetic=False)


@integration_router.post("/integrations/{connector_id}/sync")
def sync_integration(
    connector_id: str,
    body: SyncConnectorInput | None = None,
    db: Session = Depends(get_db),
):
    conn = db.get(IntegrationConnector, connector_id)
    if conn is None:
        raise HTTPException(status_code=404, detail=f"Connector '{connector_id}' not found.")
    run = execute_connector_sync(
        db,
        conn,
        payload=body.payload if body else None,
        idempotency_key=body.idempotencyKey if body else None,
    )
    return envelope(
        {
            "runId": run.id,
            "connectorId": run.connector_id,
            "status": run.status,
            "httpStatus": run.http_status,
            "recordsProcessed": run.records_processed,
            "summary": run.summary_json,
            "checkpoint": conn.checkpoint_json,
        },
        is_synthetic=False,
    )


@integration_router.post("/integrations/{connector_id}/dry-run-ticket")
def dry_run_itsm_ticket(
    connector_id: str,
    body: DryRunTicketInput,
    db: Session = Depends(get_db),
):
    conn = db.get(IntegrationConnector, connector_id)
    if conn is None or conn.connector_type != "itsm":
        raise HTTPException(status_code=404, detail=f"ITSM connector '{connector_id}' not found.")
    task = db.get(RemediationTask, body.taskId)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Remediation task '{body.taskId}' not found.")
    preview = ItsmConnectorAdapter().build_ticket_preview(conn, task)
    return envelope(preview, is_synthetic=False)


@integration_router.get("/integrations/{connector_id}/runs")
def list_connector_runs(connector_id: str, db: Session = Depends(get_db)):
    runs = (
        db.query(IntegrationSyncRun)
        .filter(IntegrationSyncRun.connector_id == connector_id)
        .order_by(IntegrationSyncRun.started_at.desc())
        .limit(20)
        .all()
    )
    return envelope(
        [
            {
                "id": r.id,
                "status": r.status,
                "mode": r.mode,
                "recordsProcessed": r.records_processed,
                "httpStatus": r.http_status,
                "startedAt": r.started_at.isoformat() if r.started_at else None,
            }
            for r in runs
        ],
        is_synthetic=False,
    )
