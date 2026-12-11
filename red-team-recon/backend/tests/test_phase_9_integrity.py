"""Phase 9 tests: canonical evidence hashing, audit hash chain tamper detection, key rotation, signed manifests, and offline verifier CLI."""

from datetime import datetime, timezone
import json
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app
from app.models.db_models import AuditEventRecord, EvidenceRecord
from verify_export import main as verify_cli_main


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


def test_audit_hash_chain_tamper_detection_key_rotation_and_signed_manifest(tmp_path):
    client, SessionLocal = _make_client()
    try:
        # 1. Generate signed checkpoint under Key #1, then rotate to Key #2 retaining Key #1 public key
        cp1 = client.post("/api/v1/integrity/checkpoints", json={"actor": "Auditor"}).json()["data"]
        rot = client.post("/api/v1/integrity/keys/rotate", json={"actor": "Admin"}).json()["data"]
        keys = client.get("/api/v1/integrity/keys").json()["data"]
        assert any(k["id"] == cp1["keyId"] and k["status"] == "Retired" for k in keys)
        assert any(k["id"] == rot["id"] and k["status"] == "Active" for k in keys)

        # Verify chain + historical checkpoint under retired Key #1 passes!
        ver_ok = client.get("/api/v1/integrity/audit-verify").json()["data"]
        assert ver_ok["valid"] is True
        assert ver_ok["chainedEventCount"] >= 1
        assert ver_ok["invalidCheckpointIds"] == []

        # 2. Ingest observation & verify EvidenceRecord has 64-char SHA-256 content_hash
        payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P9-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Linux)",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "identity": {
                "asset_uid": "aaaaaaaa-9999-8888-7777-666655554444",
                "agent_uid": "aaaaaaaa-9999-8888-7777-666655554445",
                "hostname": "AUD-LINUX-01",
                "device_type": "Server",
                "department": "Security Operations",
                "segment_id": "SEG-SEC-OPS",
                "business_criticality": "High",
            },
            "operating_system": {
                "family": "Linux",
                "name": "Ubuntu",
                "version": "24.04",
                "build": "6.8",
                "architecture": "x86_64",
                "uptime_hours": 12,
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
                    "ip_address": "10.70.0.15",
                    "subnet_cidr": "10.70.0.0/24",
                    "mac_synthetic": "52:54:00:99:88:15",
                    "vlan_id": 140,
                    "status": "Up",
                }
            ],
            "installed_software": [],
            "running_processes": [],
            "system_services": [],
            "local_network_observations": [],
            "security_configuration": [
                {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"}
            ],
            "access_policy": {
                "privilege_model": "POSIX",
                "mfa_enforced": "Enabled",
                "remote_admin_policy": "SSH Key",
                "notes": "",
            },
            "collection_metadata": {"collection_status": "Complete", "collector_mode": "ENDPOINT_AGENT", "is_synthetic": False},
        }
        r_ing = client.post("/api/v1/ingest", json=payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r_ing.status_code == 201

        s = SessionLocal()
        ev = s.query(EvidenceRecord).first()
        assert ev is not None and len(ev.content_hash) == 64

        # 3. Create report & signed manifest, then run offline CLI verifier (valid vs tampered)
        rep = client.post(
            "/api/v1/reports",
            json={
                "title": "Signed Integrity Test Report",
                "reportType": "Executive Summary",
                "assessmentId": "ASM-INTERNAL-BASELINE",
                "snapshotId": "current",
            },
        ).json()["data"]
        rep_full = client.get(f"/api/v1/reports/{rep['id']}").json()["data"]["structuredReport"]
        manifest = client.get(f"/api/v1/reports/{rep['id']}/manifest").json()["data"]
        assert manifest["keyId"] == rot["id"]

        m_path = tmp_path / "manifest.json"
        r_path = tmp_path / "report.json"
        m_path.write_text(json.dumps(manifest), encoding="utf-8")
        r_path.write_text(json.dumps(rep_full), encoding="utf-8")
        assert verify_cli_main(["--manifest", str(m_path), "--report", str(r_path)]) == 0

        # Tamper report JSON -> CLI rejects (exit 1)
        tampered_rep = dict(rep_full)
        tampered_rep["tampered"] = True
        r_path.write_text(json.dumps(tampered_rep), encoding="utf-8")
        assert verify_cli_main(["--manifest", str(m_path), "--report", str(r_path)]) == 1

        # 4. Retention & legal hold policy
        ret = client.put(
            "/api/v1/retention-policies/ASM-INTERNAL-BASELINE",
            json={"retentionDays": 730, "legalHold": True, "holdReason": "Audit Hold"},
        )
        assert ret.status_code == 200
        assert ret.json()["data"]["legalHold"] is True

        # 5. Tamper with an audit row directly -> verify_audit_chain detects tampered event!
        aud = s.query(AuditEventRecord).filter(AuditEventRecord.event_hash != "").first()
        assert aud is not None
        tampered_id = aud.id
        aud.details = "TAMPERED_BY_ATTACKER"
        s.commit()
        s.close()

        ver_bad = client.get("/api/v1/integrity/audit-verify").json()["data"]
        assert ver_bad["valid"] is False
        assert tampered_id in ver_bad["tamperedEventIds"]
    finally:
        app.dependency_overrides.clear()
