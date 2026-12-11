"""Phase 6 tests: multi-asset typed graph nodes/edges, provenance separation, unknown controls, crown jewels, and bounded paths."""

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
    return TestClient(app), TestingSessionLocal


def test_multi_asset_graph_provenance_unknown_controls_and_bounded_paths():
    client, _SessionLocal = _make_client()
    try:
        # 1. Ingest Internet-segment gateway listening on 0.0.0.0:443 + same-segment target DB server
        gateway_payload = {
            "schema_version": "rtr.observation.v2",
            "submission_id": "SUB-P6-GW-001",
            "assessment_id": "ASM-INTERNAL-BASELINE",
            "data_source": "RTR Endpoint Agent (Linux)",
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "identity": {
                "asset_uid": "77777777-1111-2222-3333-444444444401",
                "agent_uid": "77777777-1111-2222-3333-444444444402",
                "hostname": "EDGE-PROXY-01",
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
                "uptime_hours": 50,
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
                    "ip_address": "10.60.0.20",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "52:54:00:aa:bb:01",
                    "vlan_id": 130,
                    "status": "Up",
                }
            ],
            "installed_software": [],
            "running_processes": [],
            "system_services": [
                {
                    "name": "nginx",
                    "display_name": "Nginx Reverse Proxy",
                    "status": "Running",
                    "startup_type": "Automatic",
                    "bound_port": 443,
                    "protocol": "TCP",
                    "listen_scope": "AllInterfaces",
                    "associated_product": "nginx",
                }
            ],
            "local_network_observations": [
                {
                    "protocol": "TCP",
                    "local_port": 443,
                    "bind_address": "0.0.0.0",
                    "process_name": "nginx",
                    "listen_scope": "AllInterfaces",
                }
            ],
            "security_configuration": [
                {"setting_key": "firewall_status", "category": "Network", "observed_value": "disabled"},
                {"setting_key": "ssh_password_auth", "category": "Authentication", "observed_value": "disabled"},
            ],
            "access_policy": {
                "privilege_model": "POSIX",
                "mfa_enforced": "Enabled",
                "remote_admin_policy": "SSH Key Only",
                "notes": "",
            },
            "collection_metadata": {"collection_status": "Complete", "collector_mode": "ENDPOINT_AGENT", "is_synthetic": False},
        }
        r1 = client.post("/api/v1/ingest", json=gateway_payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r1.status_code == 201
        gw_asset_id = r1.json()["data"]["asset_id"]

        db_payload = {
            **gateway_payload,
            "submission_id": "SUB-P6-DB-001",
            "identity": {
                "asset_uid": "77777777-1111-2222-3333-444444444403",
                "agent_uid": "77777777-1111-2222-3333-444444444404",
                "hostname": "CROWN-DB-01",
                "device_type": "Server",
                "department": "Finance",
                "segment_id": "SEG-INFRA-CORE",
                "business_criticality": "Critical",
            },
            "network_interfaces": [
                {
                    "name": "eth0",
                    "ip_address": "10.60.0.21",
                    "subnet_cidr": "10.60.0.0/24",
                    "mac_synthetic": "52:54:00:aa:bb:02",
                    "vlan_id": 130,
                    "status": "Up",
                }
            ],
            "system_services": [],
            "local_network_observations": [],
        }
        r2 = client.post("/api/v1/ingest", json=db_payload, headers={"X-Ingestion-Token": DEV_DEFAULT_TOKEN})
        assert r2.status_code == 201
        db_asset_id = r2.json()["data"]["asset_id"]

        # 2. Verify typed graph elements distinguish observed vs inferred vs unknown_control
        elems = client.get("/api/v1/graph/elements?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
        node_types = {n["nodeType"] for n in elems["nodes"]}
        assert {"asset", "network_segment", "service", "finding", "unknown_control"}.issubset(node_types)
        edge_provs = {e["provenance"] for e in elems["edges"]}
        assert {"observed", "inferred", "unknown_control"}.issubset(edge_provs)

        # 3. Bounded attack paths discover segment -> unknown_ctrl -> service -> proxy -> crown-jewel DB
        ap_all = client.get("/api/v1/attack-paths?assessmentId=ASM-INTERNAL-BASELINE&maxDepth=5").json()["data"]
        assert ap_all["summary"]["crownJewelCount"] >= 1
        assert ap_all["summary"]["unknownControlNodes"] >= 1
        assert ap_all["summary"]["attackPathCount"] >= 1
        assert any(p["targetAssetId"] == db_asset_id and p["isCrownJewel"] for p in ap_all["paths"])
        assert len(ap_all["remediationBreakpoints"]) >= 1

        # 4. Bounded depth check (maxDepth=1 prevents multi-hop paths past direct segment containment)
        ap_depth1 = client.get("/api/v1/attack-paths?assessmentId=ASM-INTERNAL-BASELINE&maxDepth=1").json()["data"]
        assert all(p["hopCount"] <= 1 for p in ap_depth1["paths"])

        # 5. Crown jewel toggle endpoint works + audits
        cj = client.put(
            f"/api/v1/assets/{gw_asset_id}/crown-jewel",
            json={"isCrownJewel": True},
        )
        assert cj.status_code == 200
        assert cj.json()["data"]["isCrownJewel"] is True
    finally:
        app.dependency_overrides.clear()
