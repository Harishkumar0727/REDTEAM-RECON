from copy import deepcopy
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app
from simulator.generator import generate_synthetic_endpoint
from simulator.payload_builder import build_ingestion_payload

HEADERS = {"X-Ingestion-Token": settings.rtr_ingestion_token}


@pytest.fixture
def adv_client(tmp_path):
    db_file = tmp_path / "test_phase_b.db"
    eng = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15.0},
        future=True,
    )

    @event.listens_for(eng, "connect")
    def _fk(dbapi_conn, _rec):
        c = dbapi_conn.cursor()
        c.execute("PRAGMA foreign_keys=ON")
        c.close()

    Base.metadata.create_all(bind=eng)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=eng)
    db = TestingSession()
    try:
        initialize_database(db, target_engine=eng)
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
        yield client
    app.dependency_overrides.clear()
    eng.dispose()


def test_phase_b_correlations_coverage_priority_lifecycle_remediation_search(adv_client: TestClient):
    # Sequence 1 is Windows Dev workstation (High criticality + Git 2.44.0 CVE + Segment port 445)
    ep = generate_synthetic_endpoint(1)
    p1 = build_ingestion_payload(ep, "ASM-INTERNAL-BASELINE")
    p1["collected_at"] = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()
    for cfg in p1["security_configuration"]:
        if cfg["setting_key"] == "firewall_status":
            cfg["observed_value"] = "disabled"
    res1 = adv_client.post("/api/v1/ingest", json=p1, headers=HEADERS)
    assert res1.status_code == 201, res1.text
    asset_id = res1.json()["data"]["asset_id"]

    # 1. Cross-engine correlation triggers RTR-CORR-001 (Vuln + Exposed Listener + Disabled Firewall)
    corr_res = adv_client.get(
        f"/api/v1/correlations?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}"
    )
    assert corr_res.status_code == 200
    corrs = corr_res.json()["data"]
    assert len(corrs) >= 1
    assert any(c["correlationRuleId"] == "RTR-CORR-001" for c in corrs)
    rule1 = next(c for c in corrs if c["correlationRuleId"] == "RTR-CORR-001")
    # Deduplicated evidence refs & explicit reachability limitation
    assert len(rule1["evidenceReferences"]) == len(set(rule1["evidenceReferences"]))
    assert "Does not verify perimeter routing" in rule1["limitations"]

    # Reprocessing same submission must not duplicate correlations
    rep = adv_client.post(f"/api/v1/ingestion/submissions/{p1['submission_id']}/reprocess")
    assert rep.status_code == 200
    corrs_after = adv_client.get(
        f"/api/v1/correlations?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}"
    ).json()["data"]
    assert len(corrs_after) == len(corrs)

    # 2. Assessment & Asset Coverage metrics (4 separate dimensions)
    cov_res = adv_client.get(f"/api/v1/coverage?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}")
    assert cov_res.status_code == 200
    cov_data = cov_res.json()["data"]
    assert cov_data["asset"]["collectionCoveragePercent"] == 100
    assert cov_data["assessment"]["collectionCoveragePercent"] == 100
    assert "configurationCoveragePercent" in cov_data["asset"]
    assert "vulnerabilityCoveragePercent" in cov_data["asset"]
    assert "riskFactorCoveragePercent" in cov_data["asset"]

    # 3. Asset priority aggregation rationale stored accurately without blind summation
    detail = adv_client.get(f"/api/v1/assets/{asset_id}?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
    assert "Anchored on highest verified finding score" in detail["asset"]["aggregationRationale"]
    assert "0 artificial numeric uplift" in detail["asset"]["aggregationRationale"]
    assert "RTR-CORR-001" in detail["asset"]["aggregationRationale"]

    # 4. Finding Lifecycle persistence & analyst lock protection
    lcs = adv_client.get(f"/api/v1/finding-lifecycles?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}").json()["data"]
    assert len(lcs) >= 2
    git_lc = next(lc for lc in lcs if "CVE-2024-32002" in lc["referenceOrRuleId"])
    fw_lc = next(lc for lc in lcs if lc["referenceOrRuleId"] == "RTR-CFG-001")

    # Analyst marks Git CVE as "Accepted risk" -> must NOT be overwritten when next observation arrives
    patch_res = adv_client.patch(
        f"/api/v1/finding-lifecycles/{git_lc['id']}",
        json={"analystStatus": "Accepted risk", "analystNotes": "Compensating isolation verified"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["data"]["analystStatus"] == "Accepted risk"
    assert patch_res.json()["data"]["analystLocked"] is True

    # New observation enables firewall (RTR-CFG-001 PASS -> auto Resolved based on evidence), keeps Git vulnerable
    p2 = deepcopy(p1)
    p2["submission_id"] = "SUB-PHASEB-002"
    p2["collected_at"] = datetime.now(timezone.utc).isoformat()
    for cfg in p2["security_configuration"]:
        if cfg["setting_key"] == "firewall_status":
            cfg["observed_value"] = "enabled"
    assert adv_client.post("/api/v1/ingest", json=p2, headers=HEADERS).status_code == 201

    lcs_after = adv_client.get(
        f"/api/v1/finding-lifecycles?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}"
    ).json()["data"]
    git_after = next(lc for lc in lcs_after if lc["id"] == git_lc["id"])
    fw_after = next(lc for lc in lcs_after if lc["id"] == fw_lc["id"])
    assert git_after["analystStatus"] == "Accepted risk"
    assert fw_after["autoStatus"] == "Resolved based on evidence"
    assert fw_after["analystStatus"] == "Resolved based on evidence"

    # 5. Deterministic summary & remediation grouping
    sum_res = adv_client.get("/api/v1/summary?assessmentId=ASM-INTERNAL-BASELINE")
    assert sum_res.status_code == 200
    summary = sum_res.json()["data"]
    assert summary["assetCounts"]["total"] == 1
    assert len(summary["remediationPriorities"]) >= 1

    # 6. Parameterized search across software/ports/CVE
    srch = adv_client.get("/api/v1/investigate/search?assessmentId=ASM-INTERNAL-BASELINE&q=CVE-2024-32002")
    assert srch.status_code == 200
    assert len(srch.json()["data"]) == 1
    assert srch.json()["meta"]["pagination"]["totalItems"] == 1
