from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
import uuid
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, settings
from app.database.seed import DEFAULT_ASSESSMENT_ID, initialize_database
from app.database.session import Base, get_db
from app.intelligence.version_utils import is_valid_version_format, is_version_in_range
from app.main import app
from app.models.db_models import (
    Asset,
    AssetSnapshot,
    NetworkSegment,
    OperatingSystemObservation,
    ReportRecord,
    RiskAssessment,
    VulnerabilityReference,
)
from reset_demo import reset_synthetic_data
from simulator.generator import generate_synthetic_endpoint
from simulator.payload_builder import build_ingestion_payload


@pytest.fixture()
def test_db_env(tmp_path):
    db_file = tmp_path / "test_recon.db"
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _fk(dbapi_conn, _rec):
        c = dbapi_conn.cursor()
        c.execute("PRAGMA foreign_keys=ON")
        c.close()

    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    db = TestingSession()
    try:
        initialize_database(db, target_engine=engine)
    finally:
        db.close()

    def override_get_db():
        s = TestingSession()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, TestingSession, db_file
    app.dependency_overrides.clear()
    engine.dispose()
    from app.services.ingestion_service import _RESERVED_IPS

    _RESERVED_IPS.clear()


@pytest.fixture()
def test_client(test_db_env):
    client, _session, _db_file = test_db_env
    return client


HEADERS = {"X-Ingestion-Token": settings.rtr_ingestion_token}


def _create_assessment(client: TestClient, name: str, departments=None, segments=None) -> dict:
    return client.post(
        "/api/v1/assessments",
        json={
            "name": name,
            "objective": "Isolated assessment testing for security verification.",
            "status": "Active",
            "startDate": "2026-12-06",
            "endDate": "2026-12-20",
            "responsibleAnalyst": "M. Vance",
            "scope": {
                "departments": departments
                or ["Software Development", "IT Infrastructure", "Administration"],
                "segmentIds": segments or ["SEG-ENG-DEV", "SEG-CORP-WS", "SEG-INFRA-CORE"],
                "excludedNotes": "",
                "authorizedBoundary": "192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24",
            },
        },
    ).json()["data"]


def _ingest_allocated(client: TestClient, assessment_id: str | None = None) -> tuple[dict, dict]:
    alloc_res = client.post(
        "/api/v1/simulator/allocate",
        json={"assessmentId": assessment_id} if assessment_id else {},
        headers=HEADERS,
    )
    assert alloc_res.status_code == 200
    alloc = alloc_res.json()["data"]
    ep = generate_synthetic_endpoint(alloc["sequenceNumber"], allocated=alloc)
    payload = build_ingestion_payload(ep, assessment_id=alloc["assessmentId"])
    ingest_res = client.post("/api/v1/ingest", json=payload, headers=HEADERS)
    assert ingest_res.status_code == 201
    return payload, ingest_res.json()["data"]


def test_empty_database_initialization(test_client: TestClient):
    ov = test_client.get(f"/api/v1/overview?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert ov["metrics"]["totalAssets"] == 0
    assert ov["metrics"]["installedSoftwareRecords"] == 0
    assert ov["metrics"]["receivedSubmissions"] == 0
    assets = test_client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert assets == []


def test_non_development_token_enforcement():
    with pytest.raises(ValueError):
        Settings(rtr_env="production", rtr_ingestion_token="rtr-dev-ingest-token-2026")
    with pytest.raises(ValueError):
        Settings(rtr_env="staging", rtr_ingestion_token="short")
    valid = Settings(rtr_env="production", rtr_ingestion_token="prod-secret-token-xyz-987654")
    assert valid.rtr_env == "production"


def test_authentication_and_payload_validation(test_client: TestClient):
    payload = build_ingestion_payload(generate_synthetic_endpoint(1), DEFAULT_ASSESSMENT_ID)
    assert test_client.post("/api/v1/ingest", json=payload).status_code == 401

    bad_payload = build_ingestion_payload(generate_synthetic_endpoint(1), DEFAULT_ASSESSMENT_ID)
    bad_payload["hardware"]["available_ram_gb"] = 999
    assert test_client.post("/api/v1/ingest", json=bad_payload, headers=HEADERS).status_code == 422


def test_scope_rejection(test_client: TestClient):
    created = _create_assessment(
        test_client,
        "Restricted Admin Only",
        departments=["Administration"],
        segments=["SEG-CORP-WS"],
    )
    payload = build_ingestion_payload(generate_synthetic_endpoint(1), created["id"])
    r = test_client.post("/api/v1/ingest", json=payload, headers=HEADERS)
    assert r.status_code == 422
    logs = test_client.get(f"/api/v1/audit-logs?assessmentId={created['id']}").json()["data"]
    assert any(e["eventType"] == "INGESTION_REJECTED" for e in logs)


def test_historical_snapshot_immutability_and_comparison(test_client: TestClient):
    # 1. Register two endpoints
    p1, _ = _ingest_allocated(test_client, DEFAULT_ASSESSMENT_ID)
    _ingest_allocated(test_client, DEFAULT_ASSESSMENT_ID)

    # 2. Create Snapshot A (2 assets)
    snap_a_res = test_client.post(
        "/api/v1/snapshots",
        json={"assessmentId": DEFAULT_ASSESSMENT_ID, "label": "Snapshot A"},
    )
    assert snap_a_res.status_code == 201
    snap_a = snap_a_res.json()["data"]
    snap_a_id = snap_a["id"]
    assert snap_a["assetCount"] == 2

    # 3. Register three additional endpoints AND mutate p1 software version
    for _ in range(3):
        _ingest_allocated(test_client, DEFAULT_ASSESSMENT_ID)

    mutated_p1 = deepcopy(p1)
    mutated_p1["submission_id"] = str(uuid.uuid4())
    mutated_p1["installed_software"] = [
        sw for sw in mutated_p1["installed_software"] if sw["name"] != "curl"
    ]
    assert test_client.post("/api/v1/ingest", json=mutated_p1, headers=HEADERS).status_code == 201

    # 4. Create Snapshot B (5 assets)
    snap_b = test_client.post(
        "/api/v1/snapshots",
        json={"assessmentId": DEFAULT_ASSESSMENT_ID, "label": "Snapshot B"},
    ).json()["data"]
    snap_b_id = snap_b["id"]
    assert snap_b_id != snap_a_id
    assert snap_b["assetCount"] == 5

    # 5-8. Verify live = 5, Snapshot A = exactly 2 & frozen, Snapshot B = 5
    curr_assets = test_client.get(
        f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId=current"
    ).json()["data"]
    snap_a_assets = test_client.get(
        f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId={snap_a_id}"
    ).json()["data"]
    snap_b_assets = test_client.get(
        f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId={snap_b_id}"
    ).json()["data"]
    assert len(curr_assets) == 5
    assert len(snap_a_assets) == 2
    assert len(snap_b_assets) == 5

    # Verify Snapshot A detail preserves historical curl observation even after curl removed in current!
    p1_id = p1["identity"]["asset_uid"]
    snap_a_detail = test_client.get(
        f"/api/v1/assets/{p1_id}?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId={snap_a_id}"
    ).json()["data"]
    curr_detail = test_client.get(
        f"/api/v1/assets/{p1_id}?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId=current"
    ).json()["data"]
    assert any(sw["name"] == "curl" for sw in snap_a_detail["asset"]["software"])
    assert not any(sw["name"] == "curl" for sw in curr_detail["asset"]["software"])

    ov_a = test_client.get(
        f"/api/v1/overview?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId={snap_a_id}"
    ).json()["data"]
    assert ov_a["metrics"]["totalAssets"] == 2

    # Invalid snapshot rejection
    assert (
        test_client.get(
            f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}&snapshotId=snap-does-not-exist"
        ).status_code
        == 404
    )

    # Accurate comparison between Snapshot A and Snapshot B
    diff = test_client.get(
        f"/api/v1/history/compare?assessmentId={DEFAULT_ASSESSMENT_ID}&fromSnapshotId={snap_a_id}&toSnapshotId={snap_b_id}"
    ).json()["data"]
    newly_obs = [c for c in diff["changes"] if c["changeState"] == "NEWLY_OBSERVED" and c["changeCategory"] == "Asset"]
    sw_removed = [c for c in diff["changes"] if c["attribute"] == "Package: curl" and c["changeState"] == "NOT_OBSERVED"]
    assert len(newly_obs) == 3
    assert len(sw_removed) == 1
    assert not any(c["changeCategory"] == "Asset" and c["changeState"] == "NOT_OBSERVED" for c in diff["changes"])

    # Identical snapshots -> 0 deltas
    same = test_client.get(
        f"/api/v1/history/compare?assessmentId={DEFAULT_ASSESSMENT_ID}&fromSnapshotId={snap_a_id}&toSnapshotId={snap_a_id}"
    ).json()["data"]
    assert same["changes"] == []

    # Reverse chronological comparison explicitly rejected (422)
    rev = test_client.get(
        f"/api/v1/history/compare?assessmentId={DEFAULT_ASSESSMENT_ID}&fromSnapshotId={snap_b_id}&toSnapshotId={snap_a_id}"
    )
    assert rev.status_code == 422


def test_cross_assessment_isolation(test_client: TestClient):
    other = _create_assessment(test_client, "Secondary Assessment")
    p1, _ = _ingest_allocated(test_client, DEFAULT_ASSESSMENT_ID)
    snap_default = test_client.post(
        "/api/v1/snapshots",
        json={"assessmentId": DEFAULT_ASSESSMENT_ID, "label": "Default Snap"},
    ).json()["data"]["id"]

    # Reuse asset_uid in another assessment -> 409
    cross_asset = deepcopy(p1)
    cross_asset["submission_id"] = str(uuid.uuid4())
    cross_asset["assessment_id"] = other["id"]
    cross_asset["identity"]["agent_uid"] = str(uuid.uuid4())
    r_cross_asset = test_client.post("/api/v1/ingest", json=cross_asset, headers=HEADERS)
    assert r_cross_asset.status_code == 409

    # Reuse agent_uid in another assessment -> 409
    cross_agent = build_ingestion_payload(generate_synthetic_endpoint(99), other["id"])
    cross_agent["identity"]["agent_uid"] = p1["identity"]["agent_uid"]
    r_cross_agent = test_client.post("/api/v1/ingest", json=cross_agent, headers=HEADERS)
    assert r_cross_agent.status_code == 409

    # Cross-assessment snapshot queries & report generation -> 404
    assert (
        test_client.get(
            f"/api/v1/overview?assessmentId={other['id']}&snapshotId={snap_default}"
        ).status_code
        == 404
    )
    assert (
        test_client.get(
            f"/api/v1/history/compare?assessmentId={other['id']}&fromSnapshotId={snap_default}&toSnapshotId=current"
        ).status_code
        == 404
    )
    assert (
        test_client.post(
            "/api/v1/reports",
            json={
                "title": "Cross Report",
                "reportType": "Executive Assessment",
                "assessmentId": other["id"],
                "snapshotId": snap_default,
            },
        ).status_code
        == 404
    )


def test_idempotency_payload_validation_and_failed_retry(test_client: TestClient, monkeypatch):
    p1, _ = _ingest_allocated(test_client, DEFAULT_ASSESSMENT_ID)

    # Identical retry -> 201 duplicate=True, status preserved
    r_ok_dup = test_client.post("/api/v1/ingest", json=p1, headers=HEADERS)
    assert r_ok_dup.status_code == 201
    assert r_ok_dup.json()["data"]["duplicate"] is True
    assert r_ok_dup.json()["data"]["analysis_status"] == "COMPLETED"

    # Modified duplicate payload with same submission_id -> 409 Conflict
    modified = deepcopy(p1)
    modified["identity"]["hostname"] = "TAMPERED-HOST"
    r_mod = test_client.post("/api/v1/ingest", json=modified, headers=HEADERS)
    assert r_mod.status_code == 409

    # Duplicate submission_id on a different assessment -> 409 Conflict
    other = _create_assessment(test_client, "Other Duplicate Target")
    cross_dup = deepcopy(p1)
    cross_dup["assessment_id"] = other["id"]
    assert test_client.post("/api/v1/ingest", json=cross_dup, headers=HEADERS).status_code == 409

    # Analysis failure must stay FAILED on idempotent retry (never falsely report COMPLETED)
    from app.services import ingestion_service

    def boom(*_args, **_kwargs):
        raise RuntimeError("Simulated engine failure")

    monkeypatch.setattr(ingestion_service, "run_recon_intelligence_for_asset", boom)
    ep_fail = generate_synthetic_endpoint(55)
    p_fail = build_ingestion_payload(ep_fail, DEFAULT_ASSESSMENT_ID)
    r_fail = test_client.post("/api/v1/ingest", json=p_fail, headers=HEADERS)
    assert r_fail.status_code == 201
    assert r_fail.json()["data"]["analysis_status"] == "FAILED"

    r_fail_retry = test_client.post("/api/v1/ingest", json=p_fail, headers=HEADERS)
    assert r_fail_retry.status_code == 201
    assert r_fail_retry.json()["data"]["duplicate"] is True
    assert r_fail_retry.json()["data"]["analysis_status"] == "FAILED"


def test_simulator_target_configuration_and_pool_exhaustion(test_db_env):
    client, TestingSession, _ = test_db_env

    # Target active custom assessment
    custom = _create_assessment(
        client,
        "Target Switching Assessment",
        departments=["Administration"],
        segments=["SEG-CORP-WS"],
    )
    assert (
        client.put(
            "/api/v1/simulator/config",
            json={"targetAssessmentId": custom["id"], "updatedBy": "QA Tester"},
        ).status_code
        == 200
    )

    _, res = _ingest_allocated(client)  # uses configured target, no manual assessment arg!
    assert res["assessment_id"] == custom["id"]

    # Archived assessment cannot be targeted
    client.post(f"/api/v1/assessments/{custom['id']}/archive")
    assert (
        client.put(
            "/api/v1/simulator/config",
            json={"targetAssessmentId": custom["id"], "updatedBy": "QA Tester"},
        ).status_code
        == 422
    )

    # Pool exhaustion on a tiny /29 synthetic segment returns clear 409 instead of duplicate IPs
    tiny_seg_assess = _create_assessment(
        client, "Exhaustion Scope", departments=["Administration"], segments=["SEG-TINY"]
    )
    with TestingSession() as db:
        db.add(
            NetworkSegment(
                id="SEG-TINY",
                name="Tiny Test Pool",
                cidr="192.0.2.248/30",  # Only 2 usable hosts (.249, .250)
                vlan=199,
                purpose="Pool exhaustion test",
                isolation_level="Restricted",
            )
        )
        db.commit()

    client.put(
        "/api/v1/simulator/config",
        json={"targetAssessmentId": tiny_seg_assess["id"]},
    )
    _ingest_allocated(client)
    _ingest_allocated(client)
    r_exhausted = client.post("/api/v1/simulator/allocate", json={}, headers=HEADERS)
    assert r_exhausted.status_code == 409
    assert "exhausted" in r_exhausted.json()["detail"].lower()


def test_concurrent_simulator_registrations_unique_ips(test_client: TestClient):
    def run_one(_idx: int):
        _, res = _ingest_allocated(test_client, DEFAULT_ASSESSMENT_ID)
        return res

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run_one, range(6)))

    assert len({r["asset_id"] for r in results}) == 6
    assets = test_client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert len(assets) == 6
    assert len({a["primaryIp"] for a in assets}) == 6
    assert len({a["hostname"] for a in assets}) == 6


def test_risk_zero_exposure_unknown_exposure_and_zero_findings(test_db_env):
    client, TestingSession, _ = test_db_env

    # 1. Valid ZERO exposure: Restricted segment (SEG-INFRA-CORE) + Localhost-only listeners + Complete collection
    ep_zero = generate_synthetic_endpoint(70)
    p_zero = build_ingestion_payload(ep_zero, DEFAULT_ASSESSMENT_ID)
    p_zero["identity"]["segment_id"] = "SEG-INFRA-CORE"
    p_zero["identity"]["department"] = "IT Infrastructure"
    p_zero["network_interfaces"][0]["ip_address"] = "203.0.113.11"
    p_zero["system_services"] = [
        {
            "name": "sshd",
            "display_name": "SSH Local",
            "status": "Running",
            "startup_type": "Automatic",
            "bound_port": 22,
            "protocol": "TCP",
            "listen_scope": "Localhost",
            "associated_product": "OpenSSH Server",
        }
    ]
    p_zero["local_network_observations"] = []
    assert client.post("/api/v1/ingest", json=p_zero, headers=HEADERS).status_code == 201
    risks_zero = client.get(f"/api/v1/risks?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert len(risks_zero) > 0
    # Preserved exact 0 (never coerced to 50!)
    assert all(r["observedExposureScore"] == 0 for r in risks_zero)
    # Vulnerabilities retain 100% factor coverage when threat score is evaluated; Config findings exclude unknown threat context (85%)
    assert all(
        r["scoreCoveragePercent"] == (100 if r["findingType"] == "Vulnerability" else 85)
        for r in risks_zero
    )

    # 2. UNKNOWN exposure (Partial collection + empty services/local sockets): observedExposureScore must be None
    ep_unk = generate_synthetic_endpoint(71)
    p_unk = build_ingestion_payload(ep_unk, DEFAULT_ASSESSMENT_ID)
    p_unk["collection_metadata"]["collection_status"] = "Partial"
    p_unk["system_services"] = []
    p_unk["local_network_observations"] = []
    assert client.post("/api/v1/ingest", json=p_unk, headers=HEADERS).status_code == 201
    risks_all = client.get(f"/api/v1/risks?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    unk_risks = [r for r in risks_all if r["assetId"] == ep_unk.asset_uid]
    assert len(unk_risks) > 0
    assert all(r["observedExposureScore"] is None for r in unk_risks)
    assert all(
        r["scoreCoveragePercent"] == (80 if r["findingType"] == "Vulnerability" else 65)
        for r in unk_risks
    )
    assert all("CVSS" in r["explanation"] and "not official CVSS" in r["explanation"] for r in unk_risks)

    # 3. Missing threat context via PARTIAL_EVIDENCE unverified reference -> threatContextScore None (85% or 65%)
    with TestingSession() as db:
        db.add(
            VulnerabilityReference(
                reference_id="ADV-LOCAL-CUSTOM",
                is_verified_cve=False,
                vendor="TestVendor",
                product="CustomPkg",
                product_aliases_json=["custompkg"],
                ecosystem="Application",
                affected_min="1.0.0",
                affected_max="1.5.0",
                patched_version="1.6.0",
                severity="MEDIUM",
                title="Unverified Local Advisory",
                description="Test unverified advisory",
                applicability_limitation="Requires manual validation.",
                reference_source="Internal Advisory",
                reference_url="https://example.invalid/advisory",
                defensive_recommendation="Upgrade to 1.6.0.",
            )
        )
        db.commit()

    ep_clean = generate_synthetic_endpoint(72)
    p_clean = build_ingestion_payload(ep_clean, DEFAULT_ASSESSMENT_ID)
    p_clean["installed_software"] = [
        {"name": "CustomPkg", "vendor": "TestVendor", "version": "1.2.0", "ecosystem": "Application", "install_path": "/opt/custom"}
    ]
    p_clean["security_configuration"] = [
        {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
        {"setting_key": "smb_signing", "category": "Authentication", "observed_value": "required"},
        {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
        {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
        {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "enabled"},
    ]
    assert client.post("/api/v1/ingest", json=p_clean, headers=HEADERS).status_code == 201
    risks_partial = [
        r
        for r in client.get(f"/api/v1/risks?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
        if r["assetId"] == ep_clean.asset_uid
    ]
    assert len(risks_partial) == 1
    assert risks_partial[0]["threatContextScore"] is None
    assert risks_partial[0]["scoreCoveragePercent"] == 85

    # 4. Asset with NO findings + unknown config -> riskScore is None AND insufficientCoverage=True
    ep_none = generate_synthetic_endpoint(73)
    p_none = build_ingestion_payload(ep_none, DEFAULT_ASSESSMENT_ID)
    p_none["installed_software"] = []
    p_none["security_configuration"] = []  # yields UNKNOWN config checks
    assert client.post("/api/v1/ingest", json=p_none, headers=HEADERS).status_code == 201
    none_detail = client.get(
        f"/api/v1/assets/{ep_none.asset_uid}?assessmentId={DEFAULT_ASSESSMENT_ID}"
    ).json()["data"]["asset"]
    assert none_detail["riskScore"] is None
    assert none_detail["investigationPriority"] == "Insufficient Evidence"
    assert none_detail["assessmentPosture"] == "Insufficient Evidence"
    assert none_detail["findingsCount"] == 0
    assert none_detail["insufficientCoverage"] is True


def test_vulnerability_version_boundaries_and_config_applicability(test_client: TestClient):
    # Direct version range & edge-format boundary checks
    assert is_version_in_range("8.5p1", "8.5p1", "9.7p1") is True
    assert is_version_in_range("9.7p1", "8.5p1", "9.7p1") is True
    assert is_version_in_range("8.4p1", "8.5p1", "9.7p1") is False  # below
    assert is_version_in_range("9.8p1", "8.5p1", "9.7p1") is False  # patched / above
    assert is_valid_version_format("unknown") is False
    assert is_valid_version_format("latest") is False
    assert is_version_in_range("unknown", "0.1.0", "9.9.9") is False

    # Server device_type must still evaluate "All Workstations & Servers" (RTR-CFG-001) and vendor mismatch must skip CVE
    ep = generate_synthetic_endpoint(80)
    p = build_ingestion_payload(ep, DEFAULT_ASSESSMENT_ID)
    p["identity"]["device_type"] = "Server"
    p["operating_system"]["family"] = "Linux"
    p["installed_software"] = [
        {"name": "OpenSSH Server", "vendor": "WrongVendor Corp", "version": "9.0p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
        {"name": "curl", "vendor": "curl Project", "version": "unknown", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
    ]
    p["security_configuration"] = [
        {"setting_key": "firewall_status", "category": "Network", "observed_value": "disabled"},
        {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
    ]
    assert test_client.post("/api/v1/ingest", json=p, headers=HEADERS).status_code == 201
    detail = test_client.get(
        f"/api/v1/assets/{ep.asset_uid}?assessmentId={DEFAULT_ASSESSMENT_ID}"
    ).json()["data"]
    assert detail["vulnerabilities"] == []  # Vendor mismatch + 'unknown' skipped
    cfg_by_rule = {c["ruleId"]: c for c in detail["configurations"]}
    assert cfg_by_rule["RTR-CFG-001"]["result"] == "FAIL"  # Server evaluated R-001!
    assert cfg_by_rule["RTR-CFG-002"]["result"] == "NOT_APPLICABLE"  # Windows rule on Linux
    assert cfg_by_rule["RTR-CFG-003"]["result"] == "UNKNOWN"  # missing telemetry is UNKNOWN, not FAIL

    # Re-ingest with fixed firewall -> stale FAIL finding replaced by PASS
    p_fixed = deepcopy(p)
    p_fixed["submission_id"] = str(uuid.uuid4())
    p_fixed["security_configuration"][0]["observed_value"] = "enabled"
    assert test_client.post("/api/v1/ingest", json=p_fixed, headers=HEADERS).status_code == 201
    detail_fixed = test_client.get(
        f"/api/v1/assets/{ep.asset_uid}?assessmentId={DEFAULT_ASSESSMENT_ID}"
    ).json()["data"]
    cfg_fixed = {c["ruleId"]: c for c in detail_fixed["configurations"]}
    assert cfg_fixed["RTR-CFG-001"]["result"] == "PASS"


def test_safe_isolated_reset_preserves_non_synthetic_and_reports(test_db_env):
    client, TestingSession, db_file = test_db_env

    # Ingest 2 synthetic assets + capture snapshot + generate report
    _ingest_allocated(client, DEFAULT_ASSESSMENT_ID)
    _ingest_allocated(client, DEFAULT_ASSESSMENT_ID)
    client.post("/api/v1/reports", json={
        "title": "Preserved Report",
        "reportType": "Executive Assessment",
        "assessmentId": DEFAULT_ASSESSMENT_ID,
        "snapshotId": "current",
    })

    # Insert 1 non-synthetic asset directly in DB to simulate mixed environment
    with TestingSession() as db:
        non_synth = Asset(
            id="NON-SYNTH-ASSET-1",
            display_id="EXT-0001",
            assessment_id=DEFAULT_ASSESSMENT_ID,
            hostname="PROD-REAL-HOST",
            device_type="Server",
            primary_ip="203.0.113.55",
            department="IT Infrastructure",
            segment_id="SEG-INFRA-CORE",
            business_criticality="Critical",
            collection_status="Complete",
            data_source="Manual Authorized Import",
            schema_version="rtr.observation.v2",
            is_synthetic=False,
        )
        db.add(non_synth)
        db.add(
            OperatingSystemObservation(
                id="OS-NON-SYNTH",
                asset_id=non_synth.id,
                family="Linux",
                name="Debian",
                version="12",
                build="6.1",
                architecture="x86_64",
            )
        )
        db.commit()

    # Wrong confirmation must NOT wipe anything
    assert reset_synthetic_data(db_file, confirm_token="NOPE") == 0
    assert client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"].__len__() == 3

    # Exact confirmation wipes ONLY synthetic rows, preserving non-synthetic asset + reports + audit trail
    assert reset_synthetic_data(db_file, confirm_token="RESET SYNTHETIC DATA") == 0
    remaining = client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert len(remaining) == 1
    assert remaining[0]["id"] == "NON-SYNTH-ASSET-1"
    reports = client.get(f"/api/v1/reports?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert len(reports) == 1
    logs = client.get("/api/v1/audit-logs").json()["data"]
    assert any(e["eventType"] == "DEMO_DATA_RESET" for e in logs)
