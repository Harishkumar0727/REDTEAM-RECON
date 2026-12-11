"""Phase 5 tests: Risk Engine v2 reproducibility, KEV/EPSS evidence gating, strict enum rejection, and non-mutating what-if simulation."""

from datetime import datetime, timezone
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.intelligence.risk_engine import adjust_threat_context_with_intel, compute_weighted_score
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


def test_risk_v2_reproducibility_unknown_enum_rejection_and_kev_epss_gating():
    # Unknown enum values are strictly rejected/excluded without fallback guess
    score, cov, _ow, _ew, insuf, note = compute_weighted_score(
        severity="UNKNOWN_ENUM",
        criticality="UNKNOWN_CRIT",
        exposure_score=80,
        threat_score=None,
    )
    assert score == 80
    assert cov == 20
    assert insuf is True
    assert "Unknown/invalid factor(s)" in note

    # Evidence-only KEV/EPSS: missing base threat and no KEV stays None
    adj_none, applied_none, _ = adjust_threat_context_with_intel(None, is_kev=False, epss_score=0.02)
    assert adj_none is None
    assert applied_none is False

    # Verified KEV + high EPSS boosts score deterministically
    adj_kev_a, applied_a, note_a = adjust_threat_context_with_intel(65, is_kev=True, epss_score=0.92)
    adj_kev_b, applied_b, note_b = adjust_threat_context_with_intel(65, is_kev=True, epss_score=0.92)
    assert adj_kev_a == adj_kev_b >= 92
    assert applied_a is True and applied_b is True
    assert "CISA KEV" in note_a and "EPSS=0.92" in note_b


def test_risk_policy_update_and_non_mutating_what_if():
    client, _SessionLocal = _make_client()
    try:
        # Bad weights not summing to 1.0 are rejected
        bad_rp = client.put(
            "/api/v1/risk-policies/ASM-INTERNAL-BASELINE",
            json={
                "policyVersion": "rtr.risk.v3.0",
                "weights": {
                    "severity": 0.90,
                    "businessCriticality": 0.90,
                    "observedExposure": 0.10,
                    "threatContext": 0.10,
                },
                "riskAppetiteThreshold": 75,
            },
        )
        assert bad_rp.status_code == 422

        # Valid RiskPolicy update
        ok_rp = client.put(
            "/api/v1/risk-policies/ASM-INTERNAL-BASELINE",
            json={
                "policyVersion": "rtr.risk.v3.0",
                "weights": {
                    "severity": 0.35,
                    "businessCriticality": 0.25,
                    "observedExposure": 0.25,
                    "threatContext": 0.15,
                },
                "riskAppetiteThreshold": 65,
                "updatedBy": "M. Vance",
            },
        )
        assert ok_rp.status_code == 200
        assert ok_rp.json()["data"]["policyVersion"] == "rtr.risk.v3.0"

        # Ingest Windows host with known findings
        payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P5-RISK-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Windows)",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "identity": {
                "asset_uid": "55555555-6666-7777-8888-999999999991",
                "agent_uid": "55555555-6666-7777-8888-999999999992",
                "hostname": "APP-RISK-01",
                "device_type": "Server",
                "department": "Finance",
                "segment_id": "SEG-INFRA-CORE",
                "business_criticality": "Medium",
            },
            "operating_system": {
                "family": "Windows",
                "name": "Windows Server 2022",
                "version": "10.0.20348",
                "build": "20348",
                "architecture": "x86_64",
                "uptime_hours": 80,
            },
            "hardware": {
                "manufacturer": "Dell",
                "model": "PowerEdge",
                "cpu": "Xeon",
                "cpu_cores": 8,
                "ram_gb": 64,
                "storage_gb": 1000,
                "chassis": "Server",
            },
            "network_interfaces": [
                {
                    "name": "eth0",
                    "ip_address": "10.60.0.88",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "00:22:33:44:55:66",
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
                {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
            ],
            "access_policy": {
                "privilege_model": "AD Domain",
                "mfa_enforced": "Enabled",
                "remote_admin_policy": "WinRM",
                "notes": "",
            },
            "collection_metadata": {"collection_status": "Complete", "collector_mode": "ENDPOINT_AGENT", "is_synthetic": False},
        }
        r_ing = client.post("/api/v1/ingest", json=payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r_ing.status_code == 201

        before_risks = client.get("/api/v1/risks?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        assert len(before_risks) >= 1
        assert before_risks[0]["policyVersion"] == "rtr.risk.v3.0"
        assert len(before_risks[0]["factorBreakdown"]) == 4
        orig_scores = {r["id"]: r["compositeScore"] for r in before_risks}

        # Invalid enum in what-if is rejected (422)
        bad_sim = client.post(
            "/api/v1/risks/what-if",
            json={"assessmentId": "ASM-INTERNAL-BASELINE", "criticalityOverride": "NOT_A_CRITICALITY"},
        )
        assert bad_sim.status_code == 422

        # Valid non-mutating what-if simulation raises simulated scores under Critical override
        sim = client.post(
            "/api/v1/risks/what-if",
            json={
                "assessmentId": "ASM-INTERNAL-BASELINE",
                "criticalityOverride": "Critical",
                "riskAppetite": 65,
            },
        )
        assert sim.status_code == 200
        sim_data = sim.json()["data"]
        assert sim_data["isSimulationOnly"] is True
        assert sim_data["persistedChanges"] is False
        assert sim_data["summary"]["averageScoreAfter"] > sim_data["summary"]["averageScoreBefore"]

        # Persisted database scores remain 100% unchanged after what-if simulation
        after_risks = client.get("/api/v1/risks?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        assert {r["id"]: r["compositeScore"] for r in after_risks} == orig_scores
    finally:
        app.dependency_overrides.clear()
