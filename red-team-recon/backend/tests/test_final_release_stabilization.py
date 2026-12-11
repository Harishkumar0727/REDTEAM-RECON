from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from app.ai.context_builder import build_compact_ai_context
from app.ai.intent_router import classify_question_intent
from app.ai.providers.deterministic_fallback import FALLBACK_SOURCE_LABEL
from app.core.config import settings
from app.database.migrations import ensure_schema_migrations
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.intelligence.risk_engine import compute_weighted_score
from app.main import app
from app.models.db_models import RiskAssessment
from app.services.report_service import sanitize_csv_cell
from simulator.generator import generate_synthetic_endpoint
from simulator.payload_builder import build_ingestion_payload

HEADERS = {"X-Ingestion-Token": settings.rtr_ingestion_token}


@pytest.fixture
def final_client(tmp_path):
    db_file = tmp_path / "test_final_release.db"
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

    prev_ai = (settings.ai_enabled, settings.ai_base_url, settings.ai_api_key, settings.ai_model)
    settings.ai_enabled = False
    settings.ai_base_url = ""
    settings.ai_api_key = ""
    settings.ai_model = ""
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client, TestingSession
    app.dependency_overrides.clear()
    settings.ai_enabled, settings.ai_base_url, settings.ai_api_key, settings.ai_model = prev_ai
    eng.dispose()


def _ingest_allocated(client: TestClient, *, firewall_status: str = "enabled", minutes_ago: int = 10) -> tuple[str, str]:
    alloc = client.post("/api/v1/simulator/allocate", headers=HEADERS).json()["data"]
    ep = generate_synthetic_endpoint(alloc["sequenceNumber"], allocated=alloc)
    p = build_ingestion_payload(ep, alloc["assessmentId"])
    p["collected_at"] = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat()
    for cfg in p["security_configuration"]:
        if cfg["setting_key"] == "firewall_status":
            cfg["observed_value"] = firewall_status
    res = client.post("/api/v1/ingest", json=p, headers=HEADERS)
    assert res.status_code == 201, res.text
    return res.json()["data"]["asset_id"], p["submission_id"]


def test_historical_ai_context_snapshots_reprocessing_and_rejection(final_client):
    client, _ = final_client
    # 1. Register 2 endpoints (both firewalls enabled), capture Snapshot A
    a1, sub1 = _ingest_allocated(client, firewall_status="enabled", minutes_ago=30)
    a2, _ = _ingest_allocated(client, firewall_status="enabled", minutes_ago=25)
    snap_a = client.post("/api/v1/snapshots", json={"assessmentId": "ASM-INTERNAL-BASELINE", "label": "Snap A"}).json()["data"]["id"]

    # 2. Register 3 more endpoints (#3 disabled firewall), capture Snapshot B
    a3, _ = _ingest_allocated(client, firewall_status="disabled", minutes_ago=20)
    _ingest_allocated(client, firewall_status="enabled", minutes_ago=15)
    _ingest_allocated(client, firewall_status="unknown", minutes_ago=10)
    snap_b = client.post("/api/v1/snapshots", json={"assessmentId": "ASM-INTERNAL-BASELINE", "label": "Snap B"}).json()["data"]["id"]

    # 3. Identical AI questions against Snapshot A vs Snapshot B must match exact snapshot data
    fw_a = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_a, "question": "Which endpoints have disabled firewalls?"}).json()["data"]
    fw_b = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_b, "question": "Which endpoints have disabled firewalls?"}).json()["data"]
    assert fw_a["affected_asset_ids"] == []
    assert "0 endpoints" in fw_a["answer"]
    assert fw_b["affected_asset_ids"] == [a3]

    fw_on_a = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_a, "question": "Which endpoints have enabled firewalls?"}).json()["data"]
    assert set(fw_on_a["affected_asset_ids"]) == {a1, a2}

    rem_a = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_a, "question": "What remediation actions should be prioritized?"}).json()["data"]
    assert all(aid in {a1, a2} for aid in rem_a["affected_asset_ids"])

    # Invalid snapshot identifier rejected cleanly (404)
    bad_snap = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": "snap-nonexistent", "question": "Summarize"}).status_code
    assert bad_snap == 404

    # Snap B finding & risk explanation rejected on Snap A, succeeds on Snap B; historical Snap A survives reprocessing
    vulns_a = client.get(f"/api/v1/vulnerabilities?assessmentId=ASM-INTERNAL-BASELINE&snapshotId={snap_a}").json()["data"]
    cfgs_b = client.get(f"/api/v1/configurations?assessmentId=ASM-INTERNAL-BASELINE&snapshotId={snap_b}").json()["data"]
    risks_b = client.get(f"/api/v1/risks?assessmentId=ASM-INTERNAL-BASELINE&snapshotId={snap_b}").json()["data"]
    b_only_cfg = next(c for c in cfgs_b if c["assetId"] == a3 and c["ruleId"] == "RTR-CFG-001")
    b_only_risk = next(r for r in risks_b if r["assetId"] == a3)
    assert client.post("/api/v1/ai/explain-finding", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_a, "findingId": b_only_cfg["id"]}).status_code == 404
    assert client.post("/api/v1/ai/explain-finding", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_b, "findingId": b_only_cfg["id"]}).status_code == 200
    assert client.post("/api/v1/ai/explain-risk", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_a, "riskId": b_only_risk["id"]}).status_code == 404
    assert client.post("/api/v1/ai/explain-risk", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_b, "riskId": b_only_risk["id"]}).status_code == 200

    assert client.post(f"/api/v1/ingestion/submissions/{sub1}/reprocess").status_code == 200
    assert client.post("/api/v1/ai/explain-finding", json={"assessmentId": "ASM-INTERNAL-BASELINE", "snapshotId": snap_a, "findingId": vulns_a[0]["id"]}).status_code == 200


def test_ai_intents_budgeted_context_and_strict_provider_validation(final_client, monkeypatch):
    client, _ = final_client
    a1, _ = _ingest_allocated(client, firewall_status="disabled", minutes_ago=10)
    a2, _ = _ingest_allocated(client, firewall_status="enabled", minutes_ago=5)

    # Granular intent routing check
    assert classify_question_intent("Which endpoints have enabled firewalls?").intent == "firewall_enabled"
    assert classify_question_intent("Which endpoints have unknown firewall status?").intent == "firewall_unknown"
    assert classify_question_intent("What is the firewall coverage?").intent == "firewall_coverage"
    assert classify_question_intent("Did firewall settings change?").intent == "firewall_changes"
    assert classify_question_intent("Does CVE-2024-32002 affect Git?").intent == "software_cve_query"
    assert classify_question_intent("What is the weather in Tokyo?").intent == "unsupported_question"

    # Unsupported question discloses limitation explicitly
    unsup = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "question": "What is the CEO email address?"}).json()["data"]
    assert "unsupported request" in unsup["answer"].lower()

    # Budgeted JSON context truncation never breaks JSON validity
    huge_payload = {"assets": [{"id": f"AST-{i}", "desc": "A" * 600} for i in range(40)]}
    block, env = build_compact_ai_context(
        assessment_id="ASM-INTERNAL-BASELINE",
        snapshot_id="current",
        intent="test",
        payload=huge_payload,
        max_chars=3000,
    )
    inner = block.split("<OBSERVATION_EVIDENCE_DATA_UNTRUSTED>\n")[1].split("\n</OBSERVATION_EVIDENCE_DATA_UNTRUSTED>")[0]
    parsed = json.loads(inner)
    assert parsed["contextMetadata"]["contextTruncated"] is True
    assert parsed["contextMetadata"]["omittedRecordCount"] > 0
    assert env["contextMetadata"]["includedRecordCount"] < 40

    # Mock provider that rejects response_format -> retry succeeds, PLUS hallucinated claim rejection -> deterministic fallback
    settings.ai_enabled = True
    settings.ai_provider = "openai_compatible"
    settings.ai_base_url = "https://mock-openai.invalid/v1"
    settings.ai_api_key = "sk-secret-key-123456"
    settings.ai_model = "mock-model"
    orig_post = httpx.Client.post
    calls = {"count": 0}

    def mock_retry_and_bad_claim(self, url, *args, **kwargs):
        if "mock-openai.invalid" not in str(url):
            return orig_post(self, url, *args, **kwargs)
        calls["count"] += 1
        body = kwargs.get("json", {})
        if "response_format" in body:
            class ErrResp:
                status_code = 400
                text = "response_format json_object is not supported by this model"
            return ErrResp()
        class OkBadClaim:
            status_code = 200
            def json(self_inner):
                return {
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    f'{{"answer": "Found 99 endpoints with CVSS 9.9 risk.", '
                                    f'"key_findings": ["Unverified CVE-2099-9999"], '
                                    f'"affected_asset_ids": ["{a1}"], "evidence_references": [], "recommendations": []}}'
                                )
                            }
                        }
                    ]
                }
        return OkBadClaim()

    monkeypatch.setattr(httpx.Client, "post", mock_retry_and_bad_claim)
    res_q = client.post("/api/v1/ai/ask", json={"assessmentId": "ASM-INTERNAL-BASELINE", "question": "Summarize this assessment"}).json()["data"]
    assert calls["count"] == 2  # proved retry without response_format
    assert res_q["response_source"] == FALLBACK_SOURCE_LABEL
    assert any("grounding validation" in lim.lower() for lim in res_q["limitations"])
    assert a2 in res_q["affected_asset_ids"] or a1 in res_q["affected_asset_ids"]


def test_risk_no_hardcoded_62_nullable_factors_coverage_and_catalog(final_client):
    client, SessionCls = final_client
    ep = generate_synthetic_endpoint(1)
    p = build_ingestion_payload(ep, "ASM-INTERNAL-BASELINE")
    # Inject: 10 software packages (only 2 match catalog -> 20% catalog coverage, 100% version parseability),
    # disabled firewall (triggers failed config risk WITHOUT hardcoded 62), and patched OpenSSL 3.0.15 + Git 2.44.1
    p["installed_software"] = [
        {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "OS Package", "install_path": "/usr/bin/openssl"},
        {"name": "Git", "vendor": "Git Project", "version": "2.44.1", "ecosystem": "Application", "install_path": "C:/Program Files/Git/cmd/git.exe"},
        *[
            {"name": f"Tool{i}", "vendor": "Internal", "version": f"1.{i}.0", "ecosystem": "Application", "install_path": f"/opt/tool{i}"}
            for i in range(8)
        ],
    ]
    for cfg in p["security_configuration"]:
        if cfg["setting_key"] == "firewall_status":
            cfg["observed_value"] = "disabled"
    res = client.post("/api/v1/ingest", json=p, headers=HEADERS)
    assert res.status_code == 201, res.text
    asset_id = res.json()["data"]["asset_id"]

    # Patched versions produced 0 vuln findings; failed firewall produced 1 config risk with NULL threatContextScore (NOT 62)
    risks = client.get(f"/api/v1/risks?assessmentId=ASM-INTERNAL-BASELINE").json()["data"]
    assert len(risks) >= 1
    cfg_risk = next(r for r in risks if r["findingType"] == "Configuration")
    assert cfg_risk["threatContextScore"] is None
    assert cfg_risk["scoreCoveragePercent"] == 85
    assert "Baseline threat applicability context" in cfg_risk["missingFactors"]

    # Check documented formula directly (40/25/20 over 85% coverage)
    calc_score, cov_pct, _, eff_w, _, _ = compute_weighted_score("HIGH", "High", cfg_risk["observedExposureScore"], None)
    assert cfg_risk["compositeScore"] == calc_score
    assert cov_pct == 85
    assert round(eff_w["severity"], 4) == round(0.40 / 0.85, 4)

    # Check Asset priority has 0 artificial +4 uplift (equals exact max finding compositeScore)
    asset_detail = client.get(f"/api/v1/assets/{asset_id}").json()["data"]["asset"]
    assert asset_detail["riskScore"] == max(r["compositeScore"] for r in risks)

    # Check catalog coverage (20%) vs version parseability (100%)
    cov = client.get(f"/api/v1/coverage?assessmentId=ASM-INTERNAL-BASELINE&assetId={asset_id}").json()["data"]
    assert cov["asset"]["vulnerabilityCoveragePercent"] == 100
    assert cov["asset"]["catalogProductCoveragePercent"] == 20
    assert cov["assessment"]["catalogProductCoveragePercent"] == 20

    # Empty collected lists (Complete metadata) count as collected, and 0-finding host has NULL riskFactorCoveragePercent
    alloc2 = client.post("/api/v1/simulator/allocate", headers=HEADERS).json()["data"]
    ep2 = generate_synthetic_endpoint(alloc2["sequenceNumber"], allocated=alloc2)
    p2 = build_ingestion_payload(ep2, alloc2["assessmentId"])
    p2["installed_software"] = []
    p2["running_processes"] = []
    p2["system_services"] = []
    p2["local_network_observations"] = []
    for cfg in p2["security_configuration"]:
        cfg["observed_value"] = "enabled" if any(k in cfg["setting_key"] for k in ("firewall", "update", "encryption", "defender", "bitlocker", "audit", "uac", "ssh", "password", "sudo", "screen")) else "disabled"
        if cfg["setting_key"] in ("ssh_root_login", "guest_account_status"):
            cfg["observed_value"] = "disabled"
    res2 = client.post("/api/v1/ingest", json=p2, headers=HEADERS)
    assert res2.status_code == 201, res2.text
    a2 = res2.json()["data"]["asset_id"]
    cov2 = client.get(f"/api/v1/coverage?assessmentId=ASM-INTERNAL-BASELINE&assetId={a2}").json()["data"]
    assert cov2["asset"]["collectionCoveragePercent"] == 100
    assert cov2["asset"]["details"]["collection"]["emptyCollectedCategories"] == [
        "installed_software",
        "running_processes",
        "system_services",
    ]
    a2_risks = [r for r in client.get("/api/v1/risks?assessmentId=ASM-INTERNAL-BASELINE").json()["data"] if r["assetId"] == a2]
    if not a2_risks:
        assert cov2["asset"]["riskFactorCoveragePercent"] is None


def test_report_snapshot_filtering_scoped_ai_and_csv_ws_escaping(final_client, tmp_path):
    client, _ = final_client
    a1, _ = _ingest_allocated(client, firewall_status="disabled", minutes_ago=25)
    a2, _ = _ingest_allocated(client, firewall_status="enabled", minutes_ago=20)
    snap_a = client.post("/api/v1/snapshots", json={"assessmentId": "ASM-INTERNAL-BASELINE", "label": "Snap A"}).json()["data"]["id"]
    # Add 3rd endpoint AFTER Snap A
    a3, _ = _ingest_allocated(client, firewall_status="disabled", minutes_ago=5)

    # Filtered historical report on Snap A scoped strictly to a1 and configuration findings + AI narrative
    rep = client.post(
        "/api/v1/reports",
        json={
            "title": "Filtered Snap A Config Report",
            "reportType": "Asset-Specific Assessment",
            "assessmentId": "ASM-INTERNAL-BASELINE",
            "snapshotId": snap_a,
            "assetIds": [a1],
            "findingCategories": ["configuration"],
            "includeAiNarrative": True,
        },
    )
    assert rep.status_code == 201, rep.text
    rid = rep.json()["data"]["id"]
    detail = client.get(f"/api/v1/reports/{rid}").json()["data"]
    sr = detail["structuredReport"]
    assert [a["id"] for a in sr["assets"]] == [a1]
    assert sr["vulnerabilities"] == []
    assert all(r["findingType"] == "Configuration" for r in sr["risks"])
    assert all(a == a1 for g in sr["remediation"]["groupedActions"] for a in g["affectedAssetIds"])
    assert a3 not in json.dumps(sr) and "LAPTOP-003" not in json.dumps(sr)
    assert a2 not in json.dumps(sr) and "LAPTOP-002" not in json.dumps(sr)
    assert "1 synthetic endpoint(s)" in detail["aiNarrative"]["answer"]
    assert "0 potential CVE match(es)" in detail["aiNarrative"]["answer"]

    # PDF generation for filtered single-asset historical report succeeds
    pdf = client.get(f"/api/v1/reports/{rid}/download?format=pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-")

    # CSV formula injection including leading whitespace & control chars
    assert sanitize_csv_cell(" =CMD|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("  +SUM(1,2)").startswith("'")
    assert sanitize_csv_cell("\x01=1+1").startswith("'")

    # Legacy SQLite NOT NULL migration upgrade test
    legacy_db = tmp_path / "legacy_upgrade.db"
    eng = create_engine(f"sqlite:///{legacy_db.as_posix()}", future=True)
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE assessments (id VARCHAR(64) PRIMARY KEY)"))
        conn.execute(text("CREATE TABLE assets (id VARCHAR(64) PRIMARY KEY)"))
        conn.execute(text(
            "CREATE TABLE risk_assessments (id VARCHAR(64) PRIMARY KEY, assessment_id VARCHAR(64) NOT NULL, "
            "asset_id VARCHAR(64) NOT NULL, finding_id VARCHAR(64) NOT NULL, evidence_id VARCHAR(64) NOT NULL, "
            "finding_title VARCHAR(240) NOT NULL, finding_type VARCHAR(32) NOT NULL, severity VARCHAR(32) NOT NULL, "
            "business_criticality VARCHAR(32) NOT NULL, severity_score INTEGER NOT NULL, business_criticality_score INTEGER NOT NULL, "
            "observed_exposure_score INTEGER, threat_context_score INTEGER, original_weights_json JSON NOT NULL, "
            "effective_weights_json JSON NOT NULL, composite_score INTEGER, priority_band VARCHAR(32) NOT NULL, "
            "score_coverage_percent INTEGER NOT NULL, insufficient_evidence BOOLEAN NOT NULL, policy_version VARCHAR(64) NOT NULL, "
            "missing_factors_json JSON NOT NULL, evidence_confidence VARCHAR(32) NOT NULL, observation_id VARCHAR(64) NOT NULL, "
            "is_current BOOLEAN NOT NULL, explanation TEXT NOT NULL)"
        ))
    ensure_schema_migrations(eng)
    with eng.begin() as conn:
        info = {r[1]: r[3] for r in conn.execute(text("PRAGMA table_info('risk_assessments')")).fetchall()}
        assert info["severity_score"] == 0  # now NULLable
        assert info["business_criticality_score"] == 0  # now NULLable
        assert conn.execute(text("PRAGMA integrity_check")).fetchone()[0] == "ok"
    eng.dispose()
