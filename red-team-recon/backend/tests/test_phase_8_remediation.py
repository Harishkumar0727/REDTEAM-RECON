"""Phase 8 tests: remediation task state machine, SLA tracking, outbox, and post-change fresh telemetry gate."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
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
    return TestClient(app), TestingSessionLocal


def test_remediation_state_machine_partial_block_and_fresh_complete_verification():
    client, _SessionLocal = _make_client()
    try:
        t0 = datetime.now(timezone.utc) - timedelta(hours=2)
        base_payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P8-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Windows)",
            "collected_at": t0.isoformat(),
            "identity": {
                "asset_uid": "99999999-1111-2222-3333-444444444401",
                "agent_uid": "99999999-1111-2222-3333-444444444402",
                "hostname": "REM-WIN-01",
                "device_type": "Workstation",
                "department": "IT Infrastructure",
                "segment_id": "SEG-INFRA-CORE",
                "business_criticality": "High",
            },
            "operating_system": {
                "family": "Windows",
                "name": "Windows 11",
                "version": "10.0.22631",
                "build": "22631",
                "architecture": "x86_64",
                "uptime_hours": 10,
            },
            "hardware": {
                "manufacturer": "Dell",
                "model": "Latitude",
                "cpu": "i7",
                "cpu_cores": 8,
                "ram_gb": 16,
                "storage_gb": 512,
                "chassis": "Workstation",
            },
            "network_interfaces": [
                {
                    "name": "Ethernet",
                    "ip_address": "10.60.0.91",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "00:11:22:33:44:91",
                    "vlan_id": 130,
                    "status": "Up",
                }
            ],
            "installed_software": [],
            "running_processes": [],
            "system_services": [],
            "local_network_observations": [],
            "security_configuration": [
                {"setting_key": "smb_signing", "category": "Authentication", "observed_value": "optional"},
            ],
            "access_policy": {
                "privilege_model": "AD Domain",
                "mfa_enforced": "Enabled",
                "remote_admin_policy": "WinRM",
                "notes": "",
            },
            "collection_metadata": {"collection_status": "Complete", "collector_mode": "ENDPOINT_AGENT", "is_synthetic": False},
        }
        r1 = client.post("/api/v1/ingest", json=base_payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r1.status_code == 201
        asset_id = r1.json()["data"]["asset_id"]
        cfgs = client.get("/api/v1/configurations").json()["data"]
        smb_cfg = next(c for c in cfgs if c["ruleId"] == "RTR-CFG-002")
        assert smb_cfg["result"] == "FAIL"

        # 1. Propose remediation task
        t_resp = client.post(
            "/api/v1/remediation-tasks",
            json={
                "assessmentId": "ASM-INTERNAL-BASELINE",
                "assetId": asset_id,
                "findingId": smb_cfg["id"],
                "findingType": "Configuration",
                "referenceOrRuleId": "RTR-CFG-002",
                "title": "Enforce SMB Signing on REM-WIN-01",
                "severity": "CRITICAL",
                "owner": "Endpoint Engineering",
            },
        )
        assert t_resp.status_code == 201
        task_id = t_resp.json()["data"]["id"]
        assert t_resp.json()["data"]["status"] == "Proposed"

        # 2. Direct jump Proposed -> Verified Resolved MUST fail (422)
        bad_jump = client.post(
            f"/api/v1/remediation-tasks/{task_id}/transition",
            json={"toStatus": "Verified Resolved"},
        )
        assert bad_jump.status_code == 422

        # 3. Walk workflow: Proposed -> Assigned -> In Progress -> Awaiting Verification
        for next_state in ("Assigned", "In Progress", "Awaiting Verification"):
            tr = client.post(
                f"/api/v1/remediation-tasks/{task_id}/transition",
                json={"toStatus": next_state, "reason": f"Moved to {next_state}"},
            )
            assert tr.status_code == 200

        # 4. Partial telemetry claiming pass CANNOT verify closure (422)
        p_partial = deepcopy(base_payload)
        p_partial["submission_id"] = "SUB-P8-PARTIAL"
        p_partial["collected_at"] = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        p_partial["security_configuration"][0]["observed_value"] = "required"
        p_partial["collection_metadata"] = {
            "collection_status": "Partial",
            "collector_mode": "ENDPOINT_AGENT",
            "is_synthetic": False,
        }
        client.post("/api/v1/ingest", json=p_partial, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        v_partial = client.post(f"/api/v1/remediation-tasks/{task_id}/verify", json={})
        assert v_partial.status_code == 422
        assert "Partial" in v_partial.json()["detail"]

        # 5. Fresh Complete telemetry confirming PASS resolves task with new evidence ID!
        p_complete = deepcopy(p_partial)
        p_complete["submission_id"] = "SUB-P8-COMPLETE"
        p_complete["collected_at"] = datetime.now(timezone.utc).isoformat()
        p_complete["collection_metadata"] = {
            "collection_status": "Complete",
            "collector_mode": "ENDPOINT_AGENT",
            "is_synthetic": False,
        }
        client.post("/api/v1/ingest", json=p_complete, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        v_ok = client.post(f"/api/v1/remediation-tasks/{task_id}/verify", json={"notes": "GPO applied and verified"})
        assert v_ok.status_code == 200
        assert v_ok.json()["data"]["status"] == "Verified Resolved"
        assert v_ok.json()["data"]["verificationEvidenceId"].startswith("EVD-")
        assert len(v_ok.json()["data"]["transitions"]) == 5

        # 6. SLA summary & outbox tracking
        sla = client.get("/api/v1/remediation-tasks/sla-summary?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        assert sla["verifiedResolvedTasks"] == 1
        assert sla["outboxPendingEvents"] >= 5
    finally:
        app.dependency_overrides.clear()
