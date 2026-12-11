"""Phase 4 tests: declarative policy packs, OS/version applicability, unknown reasons, exceptions, and snapshot pinning."""

from datetime import datetime, timedelta, timezone
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.intelligence.policy_schema import PolicyPackSchema
from app.main import app
from app.models.db_models import RuleException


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


def test_policy_pack_schema_validation_rejects_malformed_rules():
    with pytest.raises(ValidationError):
        PolicyPackSchema.model_validate(
            {
                "pack_id": "bad-pack",
                "name": "Bad Pack",
                "profile": "baseline",
                "version": "1.0.0",
                "description": "Invalid rule ID and operator",
                "rules": [
                    {
                        "id": "BAD-RULE",
                        "version": "1.0",
                        "family": "Network",
                        "title": "Bad",
                        "rationale": "Rationale text",
                        "applicability": {"os_families": ["Linux"], "device_types": ["Server"]},
                        "severity": "HIGH",
                        "check_logic": {
                            "setting_key": "firewall_status",
                            "operator": "regex_exec",
                            "expected_value": "enabled",
                        },
                        "expected_evidence": "firewall state",
                        "remediation": "enable firewall",
                        "profiles": ["baseline"],
                    }
                ],
            }
        )


def test_hardened_policy_unknown_reasons_exceptions_and_snapshot_preservation():
    client, SessionLocal = _make_client()
    try:
        # 1. Policy packs seeded
        packs_resp = client.get("/api/v1/policies")
        assert packs_resp.status_code == 200
        pack_ids = {p["id"] for p in packs_resp.json()["data"]}
        assert {"baseline", "hardened"}.issubset(pack_ids)

        # 2. Switch assessment to hardened profile
        sw = client.put(
            "/api/v1/assessments/ASM-INTERNAL-BASELINE/policy-profile",
            json={"policyProfile": "hardened"},
            headers={"X-Analyst-Token": DEV_DEFAULT_TOKEN},
        )
        assert sw.status_code == 200
        assert sw.json()["data"]["policyProfile"] == "hardened"

        # 3. Create + approve rule exception for RTR-CFG-002 (smb_signing)
        exc_create = client.post(
            "/api/v1/rule-exceptions",
            json={
                "assessmentId": "ASM-INTERNAL-BASELINE",
                "ruleId": "RTR-CFG-002",
                "owner": "IT Windows Ops",
                "reason": "Legacy build server isolated in lab VLAN during migration",
                "expiresDays": 10,
            },
            headers={"X-Analyst-Token": DEV_DEFAULT_TOKEN},
        )
        assert exc_create.status_code == 201 or exc_create.status_code == 200
        exc_id = exc_create.json()["data"]["id"]
        assert exc_create.json()["data"]["expiringSoon"] is False  # Pending until approved

        exc_app = client.post(
            f"/api/v1/rule-exceptions/{exc_id}/approve",
            json={"actor": "M. Vance (Security Lead)"},
            headers={"X-Analyst-Token": DEV_DEFAULT_TOKEN},
        )
        assert exc_app.status_code == 200
        assert exc_app.json()["data"]["status"] == "Approved"
        assert exc_app.json()["data"]["expiringSoon"] is True

        # 4. Ingest Windows 11 host with FAIL (smb_signing), PASS (lsa_protection >= 10.0),
        #    missing_telemetry (disk_encryption omitted), parser_failure, and unsupported_platform
        payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P4-WIN-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Windows)",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "identity": {
                "asset_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee1",
                "agent_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee2",
                "hostname": "WIN11-P4-01",
                "device_type": "Workstation",
                "department": "IT Infrastructure",
                "segment_id": "SEG-INFRA-CORE",
                "business_criticality": "High",
            },
            "operating_system": {
                "family": "Windows",
                "name": "Windows 11 Enterprise",
                "version": "10.0.22631",
                "build": "22631",
                "architecture": "x86_64",
                "uptime_hours": 14,
            },
            "hardware": {
                "manufacturer": "Dell",
                "model": "Latitude",
                "cpu": "i7",
                "cpu_cores": 8,
                "ram_gb": 32,
                "storage_gb": 512,
                "chassis": "Workstation",
            },
            "network_interfaces": [
                {
                    "name": "Ethernet",
                    "ip_address": "10.60.0.55",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "00:11:22:33:44:55",
                    "vlan_id": 130,
                    "status": "Up",
                }
            ],
            "installed_software": [],
            "running_processes": [],
            "system_services": [],
            "local_network_observations": [],
            "security_configuration": [
                {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
                {"setting_key": "smb_signing", "category": "Authentication", "observed_value": "optional"},
                {"setting_key": "lsa_protection", "category": "EndpointHardening", "observed_value": "enabled"},
                {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "parse_error"},
                {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "unsupported"},
            ],
            "access_policy": {
                "privilege_model": "AD Domain",
                "mfa_enforced": "Enabled",
                "remote_admin_policy": "WinRM HTTPS",
                "notes": "",
            },
            "collection_metadata": {
                "collection_status": "Partial",
                "collector_mode": "ENDPOINT_AGENT",
                "is_synthetic": False,
                "category_statuses": {"security_configuration": "Partial"},
            },
        }
        r_ing = client.post("/api/v1/ingest", json=payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r_ing.status_code == 201

        cfgs = client.get("/api/v1/configurations").json()["data"]
        by_rule = {c["ruleId"]: c for c in cfgs}
        # Hardened Windows rule RTR-CFG-101 passed via OS version 10.0.22631 >= 10.0
        assert by_rule["RTR-CFG-101"]["result"] == "PASS"
        assert by_rule["RTR-CFG-101"]["policyPackId"] == "hardened"
        assert by_rule["RTR-CFG-101"]["evidenceId"]
        # Linux hardened rule RTR-CFG-102 is NOT_APPLICABLE on Windows
        assert by_rule["RTR-CFG-102"]["result"] == "NOT_APPLICABLE"
        # SMB signing FAIL still carries Approved exception linkage
        assert by_rule["RTR-CFG-002"]["result"] == "FAIL"
        assert by_rule["RTR-CFG-002"]["exceptionId"] == exc_id
        assert by_rule["RTR-CFG-002"]["exceptionStatus"] == "Approved"
        # Unknown reasons remain distinct from FAIL
        assert by_rule["RTR-CFG-004"]["result"] == "UNKNOWN"
        assert by_rule["RTR-CFG-004"]["unknownReason"] == "missing_telemetry"
        assert by_rule["RTR-CFG-005"]["result"] == "UNKNOWN"
        assert by_rule["RTR-CFG-005"]["unknownReason"] == "parser_failure"
        assert by_rule["RTR-CFG-006"]["result"] == "UNKNOWN"
        assert by_rule["RTR-CFG-006"]["unknownReason"] == "unsupported_platform"

        # 5. Stale telemetry yields stale_evidence UNKNOWN (never FAIL)
        from copy import deepcopy
        stale_payload = deepcopy(payload)
        stale_payload["submission_id"] = "SUB-P4-WIN-STALE"
        stale_payload["identity"]["asset_uid"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee3"
        stale_payload["identity"]["agent_uid"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeee4"
        stale_payload["identity"]["hostname"] = "WIN11-P4-STALE"
        stale_payload["network_interfaces"][0]["ip_address"] = "10.60.0.56"
        stale_payload["collected_at"] = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        stale_payload["collection_metadata"] = {
            "collection_status": "Stale",
            "collector_mode": "ENDPOINT_AGENT",
            "is_synthetic": False,
        }
        r_stale = client.post("/api/v1/ingest", json=stale_payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r_stale.status_code == 201
        stale_cfgs = {
            c["ruleId"]: c
            for c in client.get("/api/v1/configurations").json()["data"]
            if c["assetHostname"] == "WIN11-P4-STALE"
        }
        assert stale_cfgs["RTR-CFG-001"]["result"] == "UNKNOWN"
        assert stale_cfgs["RTR-CFG-001"]["unknownReason"] == "stale_evidence"

        # 6. Capture snapshot under hardened profile, then switch profile to baseline; snapshot stays hardened
        snap = client.post(
            "/api/v1/snapshots",
            json={"assessmentId": "ASM-INTERNAL-BASELINE", "label": "Hardened Freeze"},
            headers={"X-Analyst-Token": DEV_DEFAULT_TOKEN},
        )
        assert snap.status_code == 201
        snap_id = snap.json()["data"]["id"]

        client.put(
            "/api/v1/assessments/ASM-INTERNAL-BASELINE/policy-profile",
            json={"policyProfile": "baseline"},
            headers={"X-Analyst-Token": DEV_DEFAULT_TOKEN},
        )
        snap_cfgs = client.get(f"/api/v1/configurations?snapshotId={snap_id}").json()["data"]
        assert any(c["ruleId"] == "RTR-CFG-101" and c["policyPackId"] == "hardened" for c in snap_cfgs)

        # 7. Exception expiry check transitions past-due Approved exceptions to Expired
        s = SessionLocal()
        row = s.get(RuleException, exc_id)
        row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
        s.commit()
        s.close()

        exp_resp = client.post(
            "/api/v1/rule-exceptions/expire-check",
            headers={"X-Analyst-Token": DEV_DEFAULT_TOKEN},
        )
        assert exp_resp.status_code == 200
        assert exc_id in exp_resp.json()["data"]["expiredIds"]
    finally:
        app.dependency_overrides.clear()
