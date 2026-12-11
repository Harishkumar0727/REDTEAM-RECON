"""Phase 12 Connector Contract, Registry, Secret Redaction & Idempotent Execution."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import hashlib
import uuid
from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models.db_models import IntegrationConnector, IntegrationSyncRun, RemediationTask
from app.services.audit_service import record_audit


def mask_secret(raw: str | None) -> str:
    if not raw or not raw.strip():
        return "****"
    cleaned = raw.strip()
    if len(cleaned) <= 4:
        return "****"
    return f"****{cleaned[-4:]}"


class BaseSecurityConnector(ABC):
    connector_type: str = "generic"
    supported_providers: set[str] = set()

    @abstractmethod
    def validate_config(self, provider: str, endpoint_url: str, config: dict) -> None:
        ...

    @abstractmethod
    def test_connection(self, connector: IntegrationConnector) -> dict:
        ...

    @abstractmethod
    def sync(self, connector: IntegrationConnector, payload: dict | None = None) -> dict:
        ...

    @abstractmethod
    def normalize(self, provider: str, raw_records: list[dict]) -> list[dict]:
        ...


class SiemConnectorAdapter(BaseSecurityConnector):
    connector_type = "siem"
    supported_providers = {"wazuh", "splunk", "elastic", "sentinel"}

    def validate_config(self, provider: str, endpoint_url: str, config: dict) -> None:
        if provider not in self.supported_providers:
            raise HTTPException(status_code=422, detail=f"Unsupported SIEM provider '{provider}'.")

    def test_connection(self, connector: IntegrationConnector) -> dict:
        return {"reachable": bool(connector.endpoint_url), "provider": connector.provider, "readOnly": True}

    def normalize(self, provider: str, raw_records: list[dict]) -> list[dict]:
        return [
            {
                "sourceProvider": provider,
                "externalEventId": str(r.get("id") or r.get("event_id") or uuid.uuid4().hex[:8]),
                "agentHint": str(r.get("agent") or r.get("host") or "unknown"),
                "severity": str(r.get("severity") or "MEDIUM").upper(),
                "summary": str(r.get("message") or r.get("rule_description") or "SIEM security signal"),
                "observedAt": str(r.get("timestamp") or datetime.now(timezone.utc).isoformat()),
            }
            for r in raw_records
        ]

    def sync(self, connector: IntegrationConnector, payload: dict | None = None) -> dict:
        if payload and payload.get("simulateRateLimit"):
            return {"status": "RateLimited", "httpStatus": 429, "retryAfterSeconds": 30, "normalized": []}
        events = list((payload or {}).get("events", []))
        norm = self.normalize(connector.provider, events)
        cursor = norm[-1]["externalEventId"] if norm else connector.checkpoint_json.get("cursor")
        return {
            "status": "Succeeded",
            "httpStatus": 200,
            "normalized": norm,
            "checkpoint": {"cursor": cursor, "lastSyncedAt": datetime.now(timezone.utc).isoformat()},
        }


class ItsmConnectorAdapter(BaseSecurityConnector):
    connector_type = "itsm"
    supported_providers = {"jira", "servicenow"}

    def validate_config(self, provider: str, endpoint_url: str, config: dict) -> None:
        if provider not in self.supported_providers:
            raise HTTPException(status_code=422, detail=f"Unsupported ITSM provider '{provider}'.")

    def test_connection(self, connector: IntegrationConnector) -> dict:
        return {"reachable": bool(connector.endpoint_url), "provider": connector.provider, "project": connector.config_json.get("project", "SEC")}

    def normalize(self, provider: str, raw_records: list[dict]) -> list[dict]:
        return [
            {
                "provider": provider,
                "ticketSummary": r.get("title", "Remediation Task"),
                "priority": r.get("severity", "HIGH"),
                "dryRun": True,
            }
            for r in raw_records
        ]

    def build_ticket_preview(self, connector: IntegrationConnector, task: RemediationTask) -> dict:
        if connector.provider == "jira":
            return {
                "provider": "jira",
                "dryRun": True,
                "fields": {
                    "project": {"key": connector.config_json.get("project", "SEC")},
                    "summary": f"[{task.severity}] {task.title}",
                    "description": f"Asset: {task.asset_id} | Rule/CVE: {task.reference_or_rule_id} | {task.recommended_action}",
                    "issuetype": {"name": "Task"},
                },
            }
        return {
            "provider": "servicenow",
            "dryRun": True,
            "table": "sn_vul_vulnerable_item",
            "payload": {
                "short_description": f"[{task.severity}] {task.title}",
                "assignment_group": task.team,
                "u_external_ref": task.id,
                "comments": task.recommended_action,
            },
        }

    def sync(self, connector: IntegrationConnector, payload: dict | None = None) -> dict:
        return {
            "status": "DryRun" if (payload or {}).get("dryRun", True) else "Succeeded",
            "httpStatus": 200,
            "normalized": self.normalize(connector.provider, list((payload or {}).get("tasks", []))),
            "checkpoint": {"lastSyncedAt": datetime.now(timezone.utc).isoformat()},
        }


class NotificationConnectorAdapter(BaseSecurityConnector):
    connector_type = "notification"
    supported_providers = {"slack", "teams", "email"}

    def validate_config(self, provider: str, endpoint_url: str, config: dict) -> None:
        if provider not in self.supported_providers:
            raise HTTPException(status_code=422, detail=f"Unsupported notification provider '{provider}'.")

    def test_connection(self, connector: IntegrationConnector) -> dict:
        return {"reachable": bool(connector.endpoint_url), "channel": connector.config_json.get("channel", "#secops")}

    def normalize(self, provider: str, raw_records: list[dict]) -> list[dict]:
        return [{"provider": provider, "text": str(r.get("title", "Alert"))} for r in raw_records]

    def sync(self, connector: IntegrationConnector, payload: dict | None = None) -> dict:
        alerts = list((payload or {}).get("alerts", []))
        return {
            "status": "Succeeded",
            "httpStatus": 200,
            "normalized": self.normalize(connector.provider, alerts),
            "checkpoint": {"deliveredCount": len(alerts)},
        }


class CloudPostureConnectorAdapter(BaseSecurityConnector):
    connector_type = "cloud"
    supported_providers = {"aws", "azure", "gcp"}

    def validate_config(self, provider: str, endpoint_url: str, config: dict) -> None:
        if provider not in self.supported_providers:
            raise HTTPException(status_code=422, detail=f"Unsupported cloud provider '{provider}'.")
        if config.get("allowWriteOperations") is True:
            raise HTTPException(status_code=422, detail="Cloud posture connectors must remain strictly read-only.")

    def test_connection(self, connector: IntegrationConnector) -> dict:
        return {"provider": connector.provider, "readOnly": True}

    def normalize(self, provider: str, raw_records: list[dict]) -> list[dict]:
        return [
            {
                "cloudProvider": provider,
                "resourceId": str(r.get("resourceId") or r.get("arn") or "unknown"),
                "resourceType": str(r.get("resourceType") or "cloud_resource"),
                "posture": str(r.get("status") or "UNKNOWN"),
            }
            for r in raw_records
        ]

    def sync(self, connector: IntegrationConnector, payload: dict | None = None) -> dict:
        findings = list((payload or {}).get("resources", []))
        norm = self.normalize(connector.provider, findings)
        return {
            "status": "Succeeded",
            "httpStatus": 200,
            "normalized": norm,
            "checkpoint": {"resourceCount": len(norm), "readOnly": True},
        }


_ADAPTERS: dict[str, BaseSecurityConnector] = {
    "siem": SiemConnectorAdapter(),
    "itsm": ItsmConnectorAdapter(),
    "notification": NotificationConnectorAdapter(),
    "cloud": CloudPostureConnectorAdapter(),
}


def get_connector_adapter(connector_type: str) -> BaseSecurityConnector:
    adapter = _ADAPTERS.get(connector_type)
    if adapter is None:
        raise HTTPException(status_code=422, detail=f"Unsupported connectorType '{connector_type}'.")
    return adapter


def serialize_connector(c: IntegrationConnector) -> dict:
    """Serialize connector metadata WITHOUT ever returning plain API credentials."""
    return {
        "id": c.id,
        "organizationId": c.organization_id,
        "connectorType": c.connector_type,
        "provider": c.provider,
        "name": c.name,
        "endpointUrl": c.endpoint_url,
        "credentialRef": c.credential_ref,
        "secretMasked": c.secret_masked,
        "config": c.config_json,
        "checkpoint": c.checkpoint_json,
        "healthStatus": c.health_status,
        "readOnly": c.read_only,
        "isEnabled": c.is_enabled,
        "lastSyncAt": c.last_sync_at.isoformat() if c.last_sync_at else None,
        "lastError": c.last_error,
    }


def execute_connector_sync(
    db: Session,
    connector: IntegrationConnector,
    *,
    payload: dict | None = None,
    idempotency_key: str | None = None,
    actor: str = "Platform Admin",
) -> IntegrationSyncRun:
    idem = idempotency_key or hashlib.sha256(
        f"{connector.id}:{datetime.now(timezone.utc).isoformat()}:{uuid.uuid4().hex}".encode("utf-8")
    ).hexdigest()
    existing = db.query(IntegrationSyncRun).filter(IntegrationSyncRun.idempotency_key == idem).first()
    if existing is not None:
        return existing

    adapter = get_connector_adapter(connector.connector_type)
    outcome = adapter.sync(connector, payload=payload)
    now = datetime.now(timezone.utc)
    if outcome["status"] == "RateLimited":
        connector.health_status = "RateLimited"
        connector.last_error = f"HTTP 429 rate limited; retry after {outcome.get('retryAfterSeconds', 30)}s"
    else:
        connector.health_status = "Healthy"
        connector.last_sync_at = now
        connector.last_error = ""
        if outcome.get("checkpoint"):
            connector.checkpoint_json = outcome["checkpoint"]

    run = IntegrationSyncRun(
        id=f"SYNC-{uuid.uuid4().hex[:10].upper()}",
        connector_id=connector.id,
        idempotency_key=idem,
        mode="dry_run" if outcome["status"] == "DryRun" else "sync",
        status=outcome["status"],
        records_processed=len(outcome.get("normalized", [])),
        http_status=outcome.get("httpStatus"),
        summary_json={"normalizedCount": len(outcome.get("normalized", [])), "sample": outcome.get("normalized", [])[:5]},
        started_at=now,
    )
    db.add(run)
    record_audit(
        db,
        event_type="INTEGRATION_SYNC",
        actor=actor,
        assessment_id=connector.organization_id,
        result="Warning" if outcome["status"] == "RateLimited" else "Success",
        details=f"Connector {connector.id} ({connector.provider}) status={outcome['status']} records={run.records_processed}",
    )
    db.commit()
    db.refresh(run)
    return run
