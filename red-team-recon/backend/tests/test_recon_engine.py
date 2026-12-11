from copy import deepcopy
from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.intelligence.evidence_service import sanitize_observed_value
from app.intelligence.normalizer import normalize_observation
from app.intelligence.risk_engine import compute_weighted_score
from app.main import app
from app.schemas.ingestion import EndpointObservationIngestion
from simulator.generator import generate_synthetic_endpoint
from simulator.payload_builder import build_ingestion_payload

HEADERS = {"X-Ingestion-Token": settings.rtr_ingestion_token}


@pytest.fixture
def engine_client(tmp_path):
    db_file = tmp_path / "test_recon_engine.db"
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
    from app.services.ingestion_service import _RESERVED_IPS

    _RESERVED_IPS.clear()


def _make_payload(seq: int, assessment_id: str = "ASM-INTERNAL-BASELINE") -> dict:
    ep = generate_synthetic_endpoint(sequence_num=seq)
    return build_ingestion_payload(ep, assessment_id)


def _ingest(client: TestClient, payload: dict) -> dict:
    res = client.post("/api/v1/ingest", json=payload, headers=HEADERS)
    assert res.status_code == 201, res.text
    return res.json()["data"]


def test_normalizer_and_evidence_secret_sanitization():
    raw = _make_payload(seq=1)
    raw["collection_metadata"]["collection_status"] = "Partial"
    raw["installed_software"].append(
        {
            "name": "CustomTool",
            "vendor": "Unknown",
            "version": "not-a-semver!!",
            "ecosystem": "Application",
            "install_path": "/opt/custom",
        }
    )
    model = EndpointObservationIngestion.model_validate(raw)
    norm = normalize_observation(model)

    invalid_sw = next(s for s in norm.software if s.name == "CustomTool")
    assert invalid_sw.version_valid is False
    assert invalid_sw.version_status == "Invalid observation"
    assert any("Unsupported version format" in w for w in norm.normalization_warnings)

    redacted = sanitize_observed_value("token=supersecretvalue123 host=LAPTOP-001")
    assert "supersecretvalue123" not in redacted
    assert "token=[REDACTED]" in redacted


def test_weighted_risk_formula_and_effective_weights():
    score, cov, orig_w, eff_w, insuf, _ = compute_weighted_score(
        severity="CRITICAL", criticality="High", exposure_score=0, threat_score=85
    )
    assert cov == 100
    assert insuf is False
    assert orig_w == eff_w
    assert round(sum(eff_w.values()), 4) == 1.0
    assert score == round(95 * 0.40 + 75 * 0.25 + 0 * 0.20 + 85 * 0.15)

    score_m, cov_m, orig_m, eff_m, insuf_m, _ = compute_weighted_score(
        severity="HIGH", criticality="Medium", exposure_score=None, threat_score=None
    )
    assert cov_m == 65
    assert insuf_m is True
    assert orig_m["observedExposure"] == 0.20
    assert eff_m["observedExposure"] == 0.0
    assert eff_m["threatContext"] == 0.0
    assert round(eff_m["severity"], 4) == round(0.40 / 0.65, 4)
    assert round(eff_m["businessCriticality"], 4) == round(0.25 / 0.65, 4)
    assert score_m == round((78 * 0.40 + 50 * 0.25) / 0.65)


def test_full_intelligence_pipeline_evidence_exposures_and_configs(engine_client: TestClient):
    payload = _make_payload(seq=2)
    data = _ingest(engine_client, payload)
    asset_id = data["asset_id"]
    assert data["analysis_status"] == "COMPLETED"
    assert data["analysis_policy_version"] == "rtr.intelligence.v2.0"

    exp_res = engine_client.get(
        f"/api/v1/exposures?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}"
    )
    assert exp_res.status_code == 200
    exposures = exp_res.json()["data"]
    assert len(exposures) >= 1
    assert any(e["listenScope"] == "AllInterfaces" for e in exposures)
    assert all("does not confirm remote network reachability" in e["limitations"] for e in exposures)

    ev_res = engine_client.get(
        f"/api/v1/evidence?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}"
    )
    assert ev_res.status_code == 200
    evidence = ev_res.json()["data"]
    assert len(evidence) >= 12
    assert any(
        e["observationCategory"] == "Software" and e["referenceOrRuleId"] == "CVE-2024-6387"
        for e in evidence
    )
    assert any(e["observationCategory"] == "SecurityConfiguration" for e in evidence)

    vuln_res = engine_client.get("/api/v1/vulnerabilities?assessmentId=ASM-INTERNAL-BASELINE")
    assert vuln_res.status_code == 200
    vulns = vuln_res.json()["data"]
    ssh_vuln = next(v for v in vulns if v["referenceId"] == "CVE-2024-6387")
    assert ssh_vuln["cvssVersion"] == "3.1"
    assert ssh_vuln["cvssScore"] == 8.1
    assert ssh_vuln["evidenceId"].startswith("EVD-")
    assert "9.6p1" in ssh_vuln["matchingRationale"]
    assert "9.8p1" in ssh_vuln["patchContext"]

    cfg_res = engine_client.get("/api/v1/configurations?assessmentId=ASM-INTERNAL-BASELINE")
    assert cfg_res.status_code == 200
    cfgs = cfg_res.json()["data"]
    assert len(cfgs) == 12
    smb_rule = next(c for c in cfgs if c["ruleId"] == "RTR-CFG-002")
    rt_rule = next(c for c in cfgs if c["ruleId"] == "RTR-CFG-008")
    assert smb_rule["result"] == "NOT_APPLICABLE"
    assert rt_rule["result"] == "UNKNOWN"
    assert all(c["ruleVersion"] == "2.0" and c["evidenceId"].startswith("EVD-") for c in cfgs)

    risk_res = engine_client.get("/api/v1/risks?assessmentId=ASM-INTERNAL-BASELINE")
    assert risk_res.status_code == 200
    risks = risk_res.json()["data"]
    assert len(risks) >= 1
    assert risks[0]["policyVersion"] == "rtr.risk.v2.0"
    assert "observedExposure" in risks[0]["effectiveWeights"]
    assert isinstance(risks[0]["insufficientEvidence"], bool)


def test_observation_change_detection_partially_completed_and_reprocess(engine_client: TestClient):
    p1 = _make_payload(seq=1)
    r1 = _ingest(engine_client, p1)
    asset_id = r1["asset_id"]
    sub1 = r1["submission_id"]

    p2 = deepcopy(p1)
    p2["submission_id"] = "SUB-CHANGE-TEST-002"
    p2["collected_at"] = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    p2["collection_metadata"]["collection_status"] = "Partial"
    p2["operating_system"]["build"] = "26100.9999"
    for sw in p2["installed_software"]:
        if sw["name"] == "Git":
            sw["version"] = "2.46.0"
    p2["installed_software"].append(
        {
            "name": "7-Zip",
            "vendor": "Igor Pavlov",
            "version": "24.08",
            "ecosystem": "Application",
            "install_path": "C:\\Program Files\\7-Zip",
        }
    )
    for cfg in p2["security_configuration"]:
        if cfg["setting_key"] == "smb_signing":
            cfg["observed_value"] = "required"

    r2 = _ingest(engine_client, p2)
    assert r2["asset_id"] == asset_id
    assert r2["analysis_status"] == "PARTIALLY_COMPLETED"

    detail = engine_client.get(
        f"/api/v1/assets/{asset_id}?assessmentId=ASM-INTERNAL-BASELINE&snapshotId=current"
    ).json()["data"]
    history_attrs = {(h["attribute"], h["changeState"]) for h in detail["history"]}
    assert ("Operating System", "CHANGED") in history_attrs
    assert ("Package: 7-Zip", "NEWLY_OBSERVED") in history_attrs
    assert ("Package: Git", "CHANGED") in history_attrs
    assert ("CVE-2024-32002 (Git)", "CHANGED") in history_attrs
    assert ("Rule RTR-CFG-002", "CHANGED") in history_attrs

    before_vulns = len(
        engine_client.get("/api/v1/vulnerabilities?assessmentId=ASM-INTERNAL-BASELINE").json()[
            "data"
        ]
    )
    before_ev = len(
        engine_client.get("/api/v1/evidence?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
    )
    before_rels = len(
        engine_client.get("/api/v1/attack-surface?assessmentId=ASM-INTERNAL-BASELINE").json()[
            "data"
        ]["relationships"]
    )

    rep = engine_client.post(f"/api/v1/ingestion/submissions/{r2['submission_id']}/reprocess")
    assert rep.status_code == 200, rep.text
    assert rep.json()["data"]["analysisStatus"] == "PARTIALLY_COMPLETED"
    assert rep.json()["data"]["analysisPolicyVersion"] == "rtr.intelligence.v2.0"

    after_vulns = len(
        engine_client.get("/api/v1/vulnerabilities?assessmentId=ASM-INTERNAL-BASELINE").json()[
            "data"
        ]
    )
    after_ev = len(
        engine_client.get("/api/v1/evidence?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
    )
    after_rels = len(
        engine_client.get("/api/v1/attack-surface?assessmentId=ASM-INTERNAL-BASELINE").json()[
            "data"
        ]["relationships"]
    )
    assert after_vulns == before_vulns
    assert after_ev == before_ev
    assert after_rels == before_rels
    assert sub1 != r2["submission_id"]


def test_phase_a_historical_evidence_ordering_future_rejection_and_risk_unknowns(engine_client: TestClient):
    # 1. Unrecognized severity/criticality & out-of-range factor scores must NOT guess 50
    s_none, cov_none, _, eff_none, insuf_none, _ = compute_weighted_score(
        severity="BOGUS", criticality="UnknownCrit", exposure_score=150, threat_score=-10
    )
    assert s_none is None
    assert cov_none == 0
    assert insuf_none is True
    assert all(w == 0.0 for w in eff_none.values())

    # 2. Far-future timestamp (>15m ahead) rejected cleanly with 422
    p_fut = _make_payload(seq=1)
    p_fut["collected_at"] = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    res_fut = engine_client.post("/api/v1/ingest", json=p_fut, headers=HEADERS)
    assert res_fut.status_code == 422

    # 3. Git 2.44.1 (maintenance fix for CVE-2024-32002) should not falsely flag CVE-2024-32002
    p1 = _make_payload(seq=1)
    p1["collected_at"] = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
    for sw in p1["installed_software"]:
        if sw["name"] == "Git":
            sw["version"] = "2.44.1"
    r1 = _ingest(engine_client, p1)
    asset_id = r1["asset_id"]
    vulns_1 = engine_client.get("/api/v1/vulnerabilities?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
    assert not any(v["referenceId"] == "CVE-2024-32002" for v in vulns_1)

    # 4. Newer observation updates current state while preserving historical evidence!
    p2 = deepcopy(p1)
    p2["submission_id"] = "SUB-PHASEA-NEW-002"
    p2["collected_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    p2["operating_system"]["build"] = "22631.9999"
    for sw in p2["installed_software"]:
        if sw["name"] == "Git":
            sw["version"] = "2.44.0"  # introduces CVE-2024-32002
    _ingest(engine_client, p2)

    cur_ev = engine_client.get(
        f"/api/v1/evidence?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}"
    ).json()["data"]
    all_ev = engine_client.get(
        f"/api/v1/evidence?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}&includeHistorical=true"
    ).json()["data"]
    assert len(all_ev) > len(cur_ev)
    assert any(not ev["isCurrent"] for ev in all_ev)

    # 5. Late-arriving older observation must NOT overwrite newer inventory
    p_old = deepcopy(p1)
    p_old["submission_id"] = "SUB-PHASEA-LATE-OLD-003"
    p_old["collected_at"] = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
    p_old["operating_system"]["build"] = "22631.0001"
    r_old = _ingest(engine_client, p_old)
    assert r_old["observation_order_status"] == "HISTORICAL_OUT_OF_ORDER"

    asset_now = engine_client.get(
        f"/api/v1/assets/{asset_id}?assessmentId=ASM-INTERNAL-BASELINE"
    ).json()["data"]["asset"]
    assert asset_now["operatingSystem"]["build"] == "22631.9999"

    # 6. Reprocessing older historical submission preserves current live build 22631.9999
    rep_old = engine_client.post(f"/api/v1/ingestion/submissions/{p1['submission_id']}/reprocess")
    assert rep_old.status_code == 200
    assert rep_old.json()["data"]["engineSummary"].get("historicalOnly") is True
    asset_after_rep = engine_client.get(
        f"/api/v1/assets/{asset_id}?assessmentId=ASM-INTERNAL-BASELINE"
    ).json()["data"]["asset"]
    assert asset_after_rep["operatingSystem"]["build"] == "22631.9999"
