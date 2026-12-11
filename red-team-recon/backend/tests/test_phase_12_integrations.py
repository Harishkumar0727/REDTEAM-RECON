"""Phase 12 tests: SIEM/ITSM/Notification/Cloud connectors, secret masking, dry-run tickets, idempotency, and 429 handling."""

from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app


def _make_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    initialize_database(db, target_engine=engine)
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_connectors_secret_redaction_idempotency_rate_limit_and_dry_run():
    client = _make_client()
    try:
        # 1. Register SIEM connector with secret; verify secret is NEVER echoed in response
        siem = client.post(
            "/api/v1/integrations",
            json={
                "connectorType": "siem",
                "provider": "wazuh",
                "name": "Wazuh SOC Manager",
                "endpointUrl": "https://wazuh.internal.local:55000",
                "apiKeyOrSecret": "super-secret-wazuh-key-9876",
            },
        )
        assert siem.status_code == 201
        assert "super-secret-wazuh-key-9876" not in siem.text
        assert siem.json()["data"]["secretMasked"] == "****9876"
        siem_id = siem.json()["data"]["id"]

        # 2. Idempotent sync normalizes SIEM alerts & updates checkpoint
        sync1 = client.post(
            f"/api/v1/integrations/{siem_id}/sync",
            json={
                "idempotencyKey": "SYNC-KEY-001",
                "payload": {
                    "events": [
                        {"id": "EVT-101", "agent": "SRV-001", "severity": "high", "message": "SSH brute-force burst"}
                    ]
                },
            },
        )
        assert sync1.status_code == 200
        assert sync1.json()["data"]["recordsProcessed"] == 1
        assert sync1.json()["data"]["checkpoint"]["cursor"] == "EVT-101"

        # Duplicate idempotencyKey returns original run without double-processing
        sync_dup = client.post(
            f"/api/v1/integrations/{siem_id}/sync",
            json={"idempotencyKey": "SYNC-KEY-001", "payload": {}},
        )
        assert sync_dup.status_code == 200
        assert sync_dup.json()["data"]["runId"] == sync1.json()["data"]["runId"]

        # 3. Rate-limit HTTP 429 handling preserves RateLimited health status
        rl = client.post(
            f"/api/v1/integrations/{siem_id}/sync",
            json={"payload": {"simulateRateLimit": True}},
        )
        assert rl.status_code == 200
        assert rl.json()["data"]["status"] == "RateLimited"
        assert rl.json()["data"]["httpStatus"] == 429
        listed = client.get("/api/v1/integrations").json()["data"]
        assert next(c for c in listed if c["id"] == siem_id)["healthStatus"] == "RateLimited"

        # 4. Register cloud connector rejecting allowWriteOperations=True
        bad_cloud = client.post(
            "/api/v1/integrations",
            json={
                "connectorType": "cloud",
                "provider": "aws",
                "name": "AWS Security Hub",
                "config": {"allowWriteOperations": True},
            },
        )
        assert bad_cloud.status_code == 422

        # 5. Jira ITSM connector dry-run ticket preview for a real RemediationTask
        ing = client.post(
            "/api/v1/ingest",
            json={
                "schema_version": "rtr.observation.v2",
                "submission_id": "SUB-P12-001",
                "assessment_id": "ASM-INTERNAL-BASELINE",
                "data_source": "RTR Endpoint Agent (Windows)",
                "collected_at": datetime.now(timezone.utc).isoformat(),
                "identity": {
                    "asset_uid": "bbbbbbbb-1111-2222-3333-444444444412",
                    "agent_uid": "bbbbbbbb-1111-2222-3333-444444444413",
                    "hostname": "ITSM-WIN-01",
                    "device_type": "Server",
                    "department": "IT Infrastructure",
                    "segment_id": "SEG-INFRA-CORE",
                    "business_criticality": "High",
                },
                "operating_system": {"family": "Windows", "name": "Windows Server 2022", "version": "10.0.20348", "build": "20348", "architecture": "x86_64", "uptime_hours": 5},
                "hardware": {"manufacturer": "Dell", "model": "PowerEdge", "cpu": "Xeon", "cpu_cores": 8, "ram_gb": 32, "storage_gb": 500, "chassis": "Server"},
                "network_interfaces": [{"name": "eth0", "ip_address": "10.60.0.112", "subnet_cidr": "10.60.0.0/24", "mac_synthetic": "00:11:22:33:44:12", "vlan_id": 130, "status": "Up"}],
                "installed_software": [],
                "running_processes": [],
                "system_services": [],
                "local_network_observations": [],
                "security_configuration": [{"setting_key": "smb_signing", "category": "Authentication", "observed_value": "optional"}],
                "access_policy": {"privilege_model": "AD", "mfa_enforced": "Enabled", "remote_admin_policy": "WinRM", "notes": ""},
                "collection_metadata": {"collection_status": "Complete", "collector_mode": "ENDPOINT_AGENT", "is_synthetic": False},
            },
            headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN},
        )
        asset_id = ing.json()["data"]["asset_id"]
        task = client.post(
            "/api/v1/remediation-tasks",
            json={
                "assessmentId": "ASM-INTERNAL-BASELINE",
                "assetId": asset_id,
                "findingId": "FIND-P12",
                "findingType": "Configuration",
                "referenceOrRuleId": "RTR-CFG-002",
                "title": "Enforce SMB Signing",
                "severity": "CRITICAL",
            },
        ).json()["data"]
        jira = client.post(
            "/api/v1/integrations",
            json={"connectorType": "itsm", "provider": "jira", "name": "SecOps Jira", "config": {"project": "SEC"}},
        ).json()["data"]
        preview = client.post(
            f"/api/v1/integrations/{jira['id']}/dry-run-ticket",
            json={"taskId": task["id"]},
        )
        assert preview.status_code == 200
        assert preview.json()["data"]["dryRun"] is True
        assert preview.json()["data"]["fields"]["project"]["key"] == "SEC"
    finally:
        app.dependency_overrides.clear()
