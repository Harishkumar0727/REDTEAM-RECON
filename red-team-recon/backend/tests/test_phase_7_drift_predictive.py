"""Phase 7 tests: drift anomaly rules, suppression/dedup windows, analyst feedback preservation, and gated predictions."""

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


def test_drift_suppression_feedback_preservation_and_forecast_gating():
    client, _SessionLocal = _make_client()
    try:
        t0 = datetime.now(timezone.utc) - timedelta(hours=4)
        base_payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P7-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Linux)",
            "collected_at": t0.isoformat(),
            "identity": {
                "asset_uid": "88888888-1111-2222-3333-444444444401",
                "agent_uid": "88888888-1111-2222-3333-444444444402",
                "hostname": "DRIFT-SRV-01",
                "device_type": "Server",
                "department": "IT Infrastructure",
                "segment_id": "SEG-INFRA-CORE",
                "business_criticality": "High",
            },
            "operating_system": {
                "family": "Linux",
                "name": "Ubuntu",
                "version": "24.04",
                "build": "6.8",
                "architecture": "x86_64",
                "uptime_hours": 100,
            },
            "hardware": {
                "manufacturer": "QEMU",
                "model": "Standard PC",
                "cpu": "EPYC",
                "cpu_cores": 4,
                "ram_gb": 16,
                "storage_gb": 120,
                "chassis": "Server",
            },
            "network_interfaces": [
                {
                    "name": "eth0",
                    "ip_address": "10.60.0.70",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "52:54:00:cc:dd:01",
                    "vlan_id": 130,
                    "status": "Up",
                }
            ],
            "installed_software": [
                {
                    "name": "OpenSSH",
                    "vendor": "OpenBSD",
                    "version": "9.6p1",
                    "ecosystem": "OS Package",
                    "install_path": "/usr/sbin/sshd",
                }
            ],
            "running_processes": [
                {"pid": 100, "name": "sshd", "user_context": "root", "status": "Running"}
            ],
            "system_services": [],
            "local_network_observations": [],
            "security_configuration": [
                {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
                {"setting_key": "ssh_password_auth", "category": "Authentication", "observed_value": "disabled"},
                {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
                {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "enabled"},
                {"setting_key": "realtime_protection", "category": "EndpointHardening", "observed_value": "enabled"},
                {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
                {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced"},
            ],
            "access_policy": {
                "privilege_model": "POSIX",
                "mfa_enforced": "Enabled",
                "remote_admin_policy": "SSH Key",
                "notes": "",
            },
            "collection_metadata": {"collection_status": "Complete", "collector_mode": "ENDPOINT_AGENT", "is_synthetic": False},
        }
        r1 = client.post("/api/v1/ingest", json=base_payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r1.status_code == 201
        asset_id = r1.json()["data"]["asset_id"]

        # Forecasts MUST be gated when < 4 observations exist
        pred1 = client.get("/api/v1/drift/predictions?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        assert pred1["assetForecasts"][0]["forecastAvailable"] is False
        assert "Insufficient history" in pred1["assetForecasts"][0]["gateReason"]

        # Obs 2: Security control PASS -> FAIL triggers SECURITY_CONTROL_DISABLED alert
        p2 = deepcopy(base_payload)
        p2["submission_id"] = "SUB-P7-002"
        p2["collected_at"] = (t0 + timedelta(minutes=10)).isoformat()
        p2["security_configuration"][0]["observed_value"] = "disabled"
        client.post("/api/v1/ingest", json=p2, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})

        alerts2 = client.get("/api/v1/drift/alerts?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        assert len(alerts2) >= 1
        ctrl_alert = next(a for a in alerts2 if a["ruleCode"] == "SECURITY_CONTROL_DISABLED")
        assert ctrl_alert["occurrenceCount"] == 1

        # Obs 3 (20 mins later, inside 60m window) flaps back/forth -> re-triggers same rule within suppression window -> deduplicated!
        p3 = deepcopy(p2)
        p3["submission_id"] = "SUB-P7-003"
        p3["collected_at"] = (t0 + timedelta(minutes=20)).isoformat()
        p3["security_configuration"][0]["observed_value"] = "enabled"
        client.post("/api/v1/ingest", json=p3, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})

        p4 = deepcopy(p2)
        p4["submission_id"] = "SUB-P7-004"
        p4["collected_at"] = (t0 + timedelta(minutes=30)).isoformat()
        p4["security_configuration"][0]["observed_value"] = "disabled"
        p4["system_services"] = [
            {
                "name": "nginx",
                "display_name": "Nginx",
                "status": "Running",
                "startup_type": "Automatic",
                "bound_port": 8080,
                "protocol": "TCP",
                "listen_scope": "AllInterfaces",
                "associated_product": "nginx",
            }
        ]
        client.post("/api/v1/ingest", json=p4, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})

        alerts4 = client.get("/api/v1/drift/alerts?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        same_rule_alerts = [a for a in alerts4 if a["dedupKey"] == ctrl_alert["dedupKey"]]
        assert len(same_rule_alerts) == 1
        assert same_rule_alerts[0]["occurrenceCount"] == 2
        assert any(a["ruleCode"] == "NEW_EXPOSURE_LISTENER" for a in alerts4)

        # Analyst marks false_positive without deleting underlying HistoricalEvent telemetry
        fb = client.post(
            f"/api/v1/drift/alerts/{ctrl_alert['id']}/feedback",
            json={"feedback": "false_positive", "note": "Planned firewall maintenance test"},
        )
        assert fb.status_code == 200
        assert fb.json()["data"]["analystFeedback"] == "false_positive"
        asset_hist = client.get(f"/api/v1/assets/{asset_id}").json()["data"]["history"]
        assert len(asset_hist) >= 3

        # Now 4+ observations with high coverage unlock strictly labeled Predicted Trend Estimate
        ts = client.get(f"/api/v1/drift/timeseries?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}").json()["data"]
        assert len(ts) == 4
        pred4 = client.get("/api/v1/drift/predictions?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        fc = pred4["assetForecasts"][0]
        assert fc["forecastAvailable"] is True
        assert fc["isPredicted"] is True
        assert "Predicted Trend Estimate" in fc["estimateNotice"]
        assert fc["predictedNextScore"] is not None
    finally:
        app.dependency_overrides.clear()
