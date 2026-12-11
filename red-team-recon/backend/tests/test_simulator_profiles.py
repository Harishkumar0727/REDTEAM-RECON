from io import StringIO
import ipaddress
import json
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.database.seed import DEFAULT_ASSESSMENT_ID, initialize_database
from app.database.session import Base, get_db
from app.main import app
from simulate_agent import run_simulator
from simulator import api_client
from simulator.generator import generate_synthetic_endpoint
from simulator.payload_builder import build_ingestion_payload
from simulator.profile_validation import normalize_profile_selection, parse_risk_flag

HEADERS = {"X-Ingestion-Token": settings.rtr_ingestion_token}


@pytest.fixture()
def sim_test_client(tmp_path, monkeypatch):
    db_file = tmp_path / "sim_profiles_test.db"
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
        def _client_request(
            url: str,
            method: str = "GET",
            payload: dict | None = None,
            headers: dict[str, str] | None = None,
            timeout: float = 10.0,
        ):
            del timeout
            path = url.split("8000", 1)[-1]
            if not path.startswith("/"):
                path = "/" + path.split("/", 3)[-1]
            resp = client.request(method, path, json=payload, headers=headers)
            if resp.status_code >= 400:
                detail = resp.json().get("detail", resp.text)
                raise api_client.SimulatorApiError(str(detail), status_code=resp.status_code, kind="ERROR")
            return resp.status_code, resp.json()

        monkeypatch.setattr(api_client, "_request_json", _client_request)
        yield client, TestingSession, db_file

    app.dependency_overrides.clear()
    engine.dispose()


def _create_custom_assessment(client: TestClient, name: str) -> dict:
    resp = client.post(
        "/api/v1/assessments",
        json={
            "name": name,
            "objective": "Isolated profile calibration test target.",
            "status": "Active",
            "startDate": "2026-12-07",
            "endDate": "2026-12-31",
            "responsibleAnalyst": "QA Engineer",
            "scope": {
                "departments": [
                    "Software Development",
                    "IT Infrastructure",
                    "Security Operations",
                    "Human Resources",
                    "Finance",
                    "Administration",
                ],
                "segmentIds": [
                    "SEG-CORP-WS",
                    "SEG-ENG-DEV",
                    "SEG-INFRA-CORE",
                    "SEG-SEC-OPS",
                    "SEG-FIN-HR",
                ],
                "includedAssetIds": [],
                "excludedNotes": "Test scope",
                "authorizedBoundary": "192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24",
            },
        },
    )
    assert resp.status_code in (200, 201), resp.text
    return resp.json()["data"]


def _assert_rfc5737(ip_str: str) -> None:
    addr = ipaddress.ip_address(ip_str)
    doc_nets = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )
    assert any(addr in net for net in doc_nets), f"IP {ip_str} outside RFC 5737 ranges"


def test_profile_validation_and_interactive_menu_controls(sim_test_client):
    client, _, _ = sim_test_client

    # Parsing rules
    assert parse_risk_flag("low") == "LOW"
    assert parse_risk_flag("MEDIUM") == "MEDIUM"
    assert normalize_profile_selection("1") == "LOW"
    assert normalize_profile_selection("2") == "MEDIUM"
    assert normalize_profile_selection("3") == "HIGH"
    assert normalize_profile_selection("4") == "CRITICAL"
    assert normalize_profile_selection("0") == "EXIT"
    assert normalize_profile_selection("HiGh") == "HIGH"
    with pytest.raises(ValueError):
        parse_risk_flag("extreme")
    with pytest.raises(ValueError):
        normalize_profile_selection("99")

    # 1. Selecting 0 exits cleanly without registering any asset
    out_exit = StringIO()
    code_exit = run_simulator([], input_fn=lambda _p: "0", stdout=out_exit)
    assert code_exit == 0
    assert client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"] == []

    # 2. Ctrl+C exits cleanly without registering any asset
    out_ctrlc = StringIO()

    def _raise_ctrlc(_prompt: str) -> str:
        raise KeyboardInterrupt

    code_ctrlc = run_simulator([], input_fn=_raise_ctrlc, stdout=out_ctrlc)
    assert code_ctrlc == 0
    assert "cancelled by user" in out_ctrlc.getvalue().lower()
    assert client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"] == []

    # 3. Non-interactive stream with empty EOF and no --risk returns clear error (does not hang)
    out_eof = StringIO()
    code_eof = run_simulator([], stdin=StringIO(""), stdout=out_eof)
    assert code_eof == 2
    assert "pass --risk" in out_eof.getvalue().lower()

    # 4. Invalid interactive attempts followed by valid selection ("2" -> MEDIUM)
    inputs = iter(["invalid", "9", "2"])
    out_retry = StringIO()
    code_retry = run_simulator([], input_fn=lambda _p: next(inputs), stdout=out_retry)
    assert code_retry == 0
    text_out = out_retry.getvalue()
    assert "SELECT ENDPOINT RISK PROFILE" in text_out
    assert "Invalid selection" in text_out
    assert "Calculated Risk   : MEDIUM" in text_out
    assert "Profile Match     : YES" in text_out
    assert len(client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]) == 1


@pytest.mark.parametrize(
    ("flag", "expected_band", "low_bound", "high_bound"),
    [
        ("low", "Low", 0, 39),
        ("medium", "Medium", 40, 69),
        ("high", "High", 70, 84),
        ("critical", "Critical", 85, 100),
    ],
)
def test_non_interactive_profiles_and_assessment_override(
    sim_test_client, flag: str, expected_band: str, low_bound: int, high_bound: int
):
    client, _, _ = sim_test_client
    custom = _create_custom_assessment(client, f"Override Scope {expected_band}")

    out = StringIO()
    code = run_simulator(["--risk", flag, "--assessment", custom["id"]], stdout=out)
    assert code == 0, out.getvalue()
    output_text = out.getvalue()
    assert f"Assessment        : {custom['id']}" in output_text
    assert f"Requested Profile : {flag.upper()}" in output_text
    assert f"Calculated Risk   : {expected_band.upper()}" in output_text
    assert "Profile Match     : YES" in output_text

    # Isolated to custom assessment; default remains 0 assets
    assert client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"] == []
    assets = client.get(f"/api/v1/assets?assessmentId={custom['id']}").json()["data"]
    assert len(assets) == 1
    a = assets[0]
    assert a["investigationPriority"] == expected_band
    assert low_bound <= a["riskScore"] <= high_bound
    _assert_rfc5737(a["primaryIp"])
    assert a["coverage"]["collectionCoveragePercent"] == 100
    assert a["syntheticProfileProvenance"]["requestedProfile"] == flag.upper()
    assert a["syntheticProfileProvenance"]["profileMismatch"] is False

    # Detail & individual report verification
    detail = client.get(f"/api/v1/assets/{a['id']}?assessmentId={custom['id']}").json()["data"]
    assert len(detail["evidence"]) >= 10
    rpt = client.post(
        "/api/v1/reports",
        json={
            "title": f"Detailed Asset Report {a['hostname']}",
            "reportType": "Asset-Specific Assessment",
            "assessmentId": custom["id"],
            "snapshotId": "current",
            "assetIds": [a["id"]],
        },
    )
    assert rpt.status_code == 201
    pdf_resp = client.get(f"/api/v1/reports/{rpt.json()['data']['id']}/download?format=pdf&assessmentId={custom['id']}")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")


def test_repeated_twenty_endpoint_mixed_profile_validation_reports_and_ai(sim_test_client):
    client, _, _ = sim_test_client
    ranges = {
        "Low": (0, 39),
        "Medium": (40, 69),
        "High": (70, 84),
        "Critical": (85, 100),
    }

    # Generate 5 endpoints for each of the 4 profiles (20 total) cleanly via CLI args + interactive
    for idx in range(5):
        for profile_arg, expected_band in (
            ("low", "Low"),
            ("medium", "Medium"),
            ("high", "High"),
            ("critical", "Critical"),
        ):
            out = StringIO()
            if idx == 0:
                # Mix case-insensitive interactive name on first round
                code = run_simulator([], input_fn=lambda _p, nm=expected_band: nm, stdout=out)
            else:
                code = run_simulator(["--risk", profile_arg], stdout=out)
            assert code == 0, out.getvalue()
            assert f"Calculated Risk   : {expected_band.upper()}" in out.getvalue()
            assert "Profile Match     : YES" in out.getvalue()

    assets = client.get(f"/api/v1/assets?assessmentId={DEFAULT_ASSESSMENT_ID}").json()["data"]
    assert len(assets) == 20

    # Unique asset IDs, hostnames, and RFC 5737 synthetic IPs
    assert len({a["id"] for a in assets}) == 20
    assert len({a["hostname"] for a in assets}) == 20
    assert len({a["primaryIp"] for a in assets}) == 20
    for a in assets:
        _assert_rfc5737(a["primaryIp"])

    # Verify exact 5/5/5/5 distribution and score bounds
    band_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    recorded_scores: list[tuple[str, str, int | None]] = []
    for a in assets:
        prio = a["investigationPriority"]
        assert prio in band_counts, f"Unexpected priority {prio} on {a['hostname']}"
        lo, hi = ranges[prio]
        assert a["riskScore"] is not None and lo <= a["riskScore"] <= hi
        assert a["syntheticProfileProvenance"]["requestedProfile"] == prio.upper()
        assert a["syntheticProfileProvenance"]["profileMismatch"] is False
        band_counts[prio] += 1
        recorded_scores.append((a["hostname"], prio, a["riskScore"]))

    assert band_counts == {"Low": 5, "Medium": 5, "High": 5, "Critical": 5}

    # Mixed device types & OS consistency across 20 hosts
    assert any(a["deviceType"] == "Server" for a in assets)
    assert any(a["deviceType"] == "Workstation" for a in assets)
    assert len({a["operatingSystem"]["family"] for a in assets}) >= 2

    # Generate mixed-priority comprehensive assessment report & inspect reconciled metrics
    comp_rpt = client.post(
        "/api/v1/reports",
        json={
            "title": "Mixed-Priority 20-Endpoint Comprehensive Assessment",
            "reportType": "Comprehensive Internal Attack Surface Assessment",
            "assessmentId": DEFAULT_ASSESSMENT_ID,
            "snapshotId": "current",
            "includeAiNarrative": True,
        },
    )
    assert comp_rpt.status_code == 201, comp_rpt.text
    rpt_data = comp_rpt.json()["data"]
    assert rpt_data["summaryMetrics"]["assets"] == 20
    assert rpt_data["summaryMetrics"]["assetRiskDistribution"] == {
        "low": 5,
        "medium": 5,
        "high": 5,
        "critical": 5,
        "insufficientEvidence": 0,
    }
    pdf_resp = client.get(
        f"/api/v1/reports/{rpt_data['id']}/download?format=pdf&assessmentId={DEFAULT_ASSESSMENT_ID}"
    )
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-")

    # Verify evidence-grounded AI Assistant across all 4 profiles
    q_low = client.post(
        "/api/v1/ai/ask",
        json={"assessmentId": DEFAULT_ASSESSMENT_ID, "question": "How many assets are Low priority?"},
    ).json()["data"]
    assert "Low=5" in q_low["answer"]
    assert "5 asset(s) match" in q_low["answer"]

    q_cmp = client.post(
        "/api/v1/ai/ask",
        json={"assessmentId": DEFAULT_ASSESSMENT_ID, "question": "Compare the Low and Critical assets."},
    ).json()["data"]
    assert "10 asset(s) match" in q_cmp["answer"]

    q_cfg = client.post(
        "/api/v1/ai/ask",
        json={
            "assessmentId": DEFAULT_ASSESSMENT_ID,
            "question": "Which configuration weaknesses affect High-priority assets?",
        },
    ).json()["data"]
    assert len(q_cfg["evidence_references"]) >= 1

    low_asset = next(a for a in assets if a["investigationPriority"] == "Low")
    q_lim = client.post(
        "/api/v1/ai/ask",
        json={
            "assessmentId": DEFAULT_ASSESSMENT_ID,
            "assetId": low_asset["id"],
            "question": "What are the assessment limitations for this Low-priority asset?",
        },
    ).json()["data"]
    assert low_asset["hostname"] in q_lim["answer"]
    assert "Low" in q_lim["answer"]


def test_profile_mismatch_is_reported_honestly_without_score_manipulation(sim_test_client):
    client, _, _ = sim_test_client
    alloc = client.post("/api/v1/simulator/allocate", headers=HEADERS).json()["data"]
    # Build a Critical observation payload while tagging synthetic provenance as requested MEDIUM
    ep = generate_synthetic_endpoint(alloc["sequenceNumber"], allocated=alloc, risk_profile="critical")
    payload = build_ingestion_payload(ep, alloc["assessmentId"])
    payload["collection_metadata"]["requested_profile"] = "MEDIUM"

    res = client.post("/api/v1/ingest", json=payload, headers=HEADERS)
    assert res.status_code == 201
    body = res.json()["data"]
    assert body["calculated_priority"] == "Critical"
    assert body["calculated_score"] >= 85
    assert body["requested_profile"] == "MEDIUM"
    assert body["profile_match"] is False

    # Audit log captures mismatch honestly
    audits = client.get(f"/api/v1/audit-logs?assessmentId={alloc['assessmentId']}").json()["data"]
    assert any(ev["eventType"] == "SIMULATOR_PROFILE_MISMATCH" for ev in audits)

    # Asset detail preserves calculated Critical priority AND requested provenance flag
    asset = client.get(f"/api/v1/assets/{body['asset_id']}?assessmentId={alloc['assessmentId']}").json()["data"]["asset"]
    assert asset["investigationPriority"] == "Critical"
    assert asset["syntheticProfileProvenance"]["requestedProfile"] == "MEDIUM"
    assert asset["syntheticProfileProvenance"]["profileMismatch"] is True
