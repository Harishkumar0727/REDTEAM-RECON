"""Phase 13 tests: readiness probe, X-Request-ID logging, production config guardrails, backup/restore drill, and burst throughput."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import time
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import DEV_DEFAULT_SESSION_SECRET, DEV_DEFAULT_TOKEN, Settings
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app
from deploy.scripts.backup_restore import create_verified_backup, verify_and_restore_backup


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
    return TestClient(app)


def test_readiness_request_id_and_production_config_guardrails():
    client = _make_client()
    try:
        r = client.get("/api/v1/ready", headers={"X-Request-ID": "trace-prod-001"})
        assert r.status_code == 200
        assert r.headers.get("x-request-id") == "trace-prod-001"
        assert r.json()["data"]["status"] == "ready"
        assert r.json()["data"]["database"] == "connected"

        # Production profile validation flags unsafe defaults cleanly
        unsafe_cfg = Settings(
            rtr_env="production",
            rtr_ingestion_token="prod-valid-ingest-token-123456",
            rtr_session_secret=DEV_DEFAULT_SESSION_SECRET,
            rtr_require_auth=False,
            rtr_cors_origins="*",
        )
        violations = unsafe_cfg.validate_production_profile()
        assert len(violations) == 3

        safe_cfg = Settings(
            rtr_env="production",
            rtr_ingestion_token="prod-valid-ingest-token-123456",
            rtr_session_secret="prod-valid-session-secret-654321",
            rtr_require_auth=True,
            rtr_cors_origins="https://recon.corp.example",
        )
        assert safe_cfg.validate_production_profile() == []
    finally:
        app.dependency_overrides.clear()


def test_backup_restore_drill_and_burst_load_smoke(tmp_path):
    # 1. Backup & SHA-256 verified restore drill
    db_file = tmp_path / "prod_sim.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}")
    Base.metadata.create_all(bind=eng)
    db = sessionmaker(bind=eng)()
    initialize_database(db, target_engine=eng)
    db.close()
    eng.dispose()

    bak = create_verified_backup(db_file, tmp_path / "backups")
    restored = tmp_path / "restored" / "prod_restored.db"
    assert verify_and_restore_backup(bak, restored) is True
    assert restored.read_bytes() == db_file.read_bytes()

    # 2. Burst load smoke test against file-backed WAL DB (25 concurrent ready calls)
    burst_eng = create_engine(
        f"sqlite:///{(tmp_path / 'burst.db').as_posix()}",
        connect_args={"check_same_thread": False, "timeout": 15.0},
    )
    Base.metadata.create_all(bind=burst_eng)
    BurstSession = sessionmaker(autocommit=False, autoflush=False, bind=burst_eng)
    db_b = BurstSession()
    initialize_database(db_b, target_engine=burst_eng)
    db_b.close()

    def override_burst_db():
        s = BurstSession()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_burst_db
    client = TestClient(app)
    try:
        t_start = time.perf_counter()
        def _hit(_i: int) -> int:
            return client.get("/api/v1/ready").status_code

        with ThreadPoolExecutor(max_workers=5) as ex:
            codes = list(ex.map(_hit, range(25)))
        elapsed = time.perf_counter() - t_start
        assert all(c == 200 for c in codes)
        assert elapsed < 15.0
    finally:
        app.dependency_overrides.clear()
        burst_eng.dispose()
