from copy import deepcopy
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app
from app.services.report_service import sanitize_csv_cell
from simulator.generator import generate_synthetic_endpoint
from simulator.payload_builder import build_ingestion_payload

HEADERS = {"X-Ingestion-Token": settings.rtr_ingestion_token}


@pytest.fixture
def report_client(tmp_path):
    db_file = tmp_path / "test_phase_d_reports.db"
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


def test_csv_formula_injection_neutralization():
    assert sanitize_csv_cell("=CMD|' /C calc'!A0") == "'=CMD|' /C calc'!A0"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert sanitize_csv_cell("normal-host") == "normal-host"


def _alloc_payload(client: TestClient) -> dict:
    alloc = client.post("/api/v1/simulator/allocate", headers=HEADERS)
    assert alloc.status_code == 200, alloc.text
    meta = alloc.json()["data"]
    ep = generate_synthetic_endpoint(meta["sequenceNumber"], allocated=meta)
    return build_ingestion_payload(ep, meta["assessmentId"])


def test_reports_zero_asset_multi_asset_pdf_exports_and_immutability(report_client: TestClient):
    # 1. Generate report with 0 assets -> valid PDF
    r_empty = report_client.post(
        "/api/v1/reports",
        json={
            "title": "Zero Asset Baseline Check",
            "reportType": "Executive Security Summary",
            "assessmentId": "ASM-INTERNAL-BASELINE",
            "snapshotId": "current",
        },
    )
    assert r_empty.status_code == 201, r_empty.text
    rep0_id = r_empty.json()["data"]["id"]
    pdf0 = report_client.get(f"/api/v1/reports/{rep0_id}/download?format=pdf")
    assert pdf0.status_code == 200
    assert pdf0.headers["content-type"].startswith("application/pdf")
    assert pdf0.content.startswith(b"%PDF-")

    # 2. Ingest 2 assets via backend allocator & capture Snapshot A, generate filtered + AI-fallback report
    p1 = _alloc_payload(report_client)
    p2 = _alloc_payload(report_client)
    assert report_client.post("/api/v1/ingest", json=p1, headers=HEADERS).status_code == 201
    assert report_client.post("/api/v1/ingest", json=p2, headers=HEADERS).status_code == 201
    snap_a = report_client.post(
        "/api/v1/snapshots", json={"assessmentId": "ASM-INTERNAL-BASELINE", "label": "Snap A"}
    ).json()["data"]["id"]

    # Inject formula-like package name on asset 3 later to test CSV guard cleanly too
    rep2 = report_client.post(
        "/api/v1/reports",
        json={
            "title": "Comprehensive Internal Assessment",
            "reportType": "Comprehensive Internal Attack Surface Assessment",
            "assessmentId": "ASM-INTERNAL-BASELINE",
            "snapshotId": snap_a,
            "includeAiNarrative": True,
        },
    )
    assert rep2.status_code == 201, rep2.text
    rep2_data = rep2.json()["data"]
    rep2_id = rep2_data["id"]
    assert rep2_data["summaryMetrics"]["assets"] == 2
    assert "Rule-based analysis" in rep2_data["aiNarrative"]["response_source"]

    # Check full detail & PDF download & CSV/JSON export
    det = report_client.get(f"/api/v1/reports/{rep2_id}").json()["data"]
    assert len(det["structuredReport"]["assets"]) == 2
    assert len(det["structuredReport"]["vulnerabilities"]) >= 1
    assert "OpenSSH" in str(det["structuredReport"]["vulnerabilities"]) or "Git" in str(det["structuredReport"]["vulnerabilities"])
    assert "Jenkins LTS 2.440.1" not in str(det["structuredReport"])

    pdf2 = report_client.get(f"/api/v1/reports/{rep2_id}/download?format=pdf")
    assert pdf2.status_code == 200
    assert pdf2.content.startswith(b"%PDF-")
    assert len(pdf2.content) > 2500

    json_dl = report_client.get(f"/api/v1/reports/{rep2_id}/download?format=json")
    assert json_dl.status_code == 200
    assert json_dl.json()["metadata"]["id"] == rep2_id

    for ds in ("assets", "software", "vulnerabilities", "configurations", "risks", "history", "correlations"):
        csv_res = report_client.get(f"/api/v1/reports/{rep2_id}/export?dataset={ds}&format=csv")
        assert csv_res.status_code == 200
        assert "text/csv" in csv_res.headers["content-type"]

    # 3. Ingest 3 MORE assets -> rep2 MUST remain frozen at 2 assets!
    for seq in (3, 4, 5):
        p = _alloc_payload(report_client)
        if seq == 3:
            p = deepcopy(p)
            p["installed_software"].append(
                {"name": "=EVIL()", "vendor": "Test", "version": "1.0.0", "ecosystem": "Application", "install_path": "/tmp/x"}
            )
        assert report_client.post("/api/v1/ingest", json=p, headers=HEADERS).status_code == 201

    det_after = report_client.get(f"/api/v1/reports/{rep2_id}").json()["data"]
    assert det_after["summaryMetrics"]["assets"] == 2
    assert len(det_after["structuredReport"]["assets"]) == 2

    # Generate 5-asset report & check CSV formula escaping
    rep5 = report_client.post(
        "/api/v1/reports",
        json={
            "title": "Five Endpoint Release Report",
            "reportType": "Vulnerability and Configuration Findings Report",
            "assessmentId": "ASM-INTERNAL-BASELINE",
            "snapshotId": "current",
        },
    ).json()["data"]
    assert rep5["summaryMetrics"]["assets"] == 5
    sw_csv = report_client.get(f"/api/v1/reports/{rep5['id']}/export?dataset=software&format=csv").text
    assert "'=EVIL()" in sw_csv
