"""Phase 11 tests: OIDC/MFA login, negative RBAC role matrix, cross-tenant isolation, background jobs, and migration upgrade/downgrade on SQLite copy."""

import shutil
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.schema_migrations import downgrade_schema, list_applied_migrations, upgrade_schema
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app
from migrate_db import main as migrate_cli_main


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


def test_rbac_negative_matrix_and_cross_tenant_isolation():
    client = _make_client()
    try:
        # 1. Login as PlatformAdmin, Auditor, and AssetOwner in Tenant A (ORG-NEXORA)
        admin_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@nexora.local", "password": "nexora-dev-2026", "mfaCode": "123456"},
        ).json()["data"]["accessToken"]
        auditor_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "auditor@nexora.local", "password": "nexora-dev-2026", "mfaCode": "123456"},
        ).json()["data"]["accessToken"]
        owner_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "owner@nexora.local", "password": "nexora-dev-2026", "mfaCode": "123456"},
        ).json()["data"]["accessToken"]

        # Auditor CAN read assessments & audit logs, MUST be blocked (403) on write/mutations!
        assert client.get(
            "/api/v1/assessments", headers={"Authorization": f"Bearer {auditor_tok}"}
        ).status_code == 200
        assert client.post(
            "/api/v1/reports",
            json={
                "title": "Blocked Report",
                "reportType": "Executive Summary",
                "assessmentId": "ASM-INTERNAL-BASELINE",
            },
            headers={"Authorization": f"Bearer {auditor_tok}"},
        ).status_code == 403
        assert client.post(
            "/api/v1/integrity/keys/rotate",
            json={},
            headers={"Authorization": f"Bearer {auditor_tok}"},
        ).status_code == 403

        # AssetOwner CANNOT rotate global keys or create organizations (403)
        assert client.post(
            "/api/v1/integrity/keys/rotate",
            json={},
            headers={"Authorization": f"Bearer {owner_tok}"},
        ).status_code == 403
        assert client.post(
            "/api/v1/orgs",
            json={"id": "ORG-ROGUE", "name": "Rogue", "domain": "rogue.local"},
            headers={"Authorization": f"Bearer {owner_tok}"},
        ).status_code == 403

        # 2. Create Tenant B (ORG-BETA) via PlatformAdmin + OIDC user in ORG-BETA
        org_b = client.post(
            "/api/v1/orgs",
            json={"id": "ORG-BETA", "name": "Beta Healthcare", "industry": "Healthcare", "domain": "beta.local"},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert org_b.status_code == 201
        oidc_b = client.post(
            "/api/v1/auth/oidc/callback",
            json={
                "subject": "oidc-sub-beta-1",
                "email": "analyst@beta.local",
                "displayName": "Beta Analyst",
                "organizationId": "ORG-BETA",
                "roleId": "SecurityAnalyst",
                "mfaVerified": True,
            },
        )
        assert oidc_b.status_code == 200
        beta_tok = oidc_b.json()["data"]["accessToken"]

        # Cross-tenant negative check: Tenant B Analyst sees 0 Tenant A assessments & gets 403 targeting Tenant A assessment
        beta_asms = client.get(
            "/api/v1/assessments", headers={"Authorization": f"Bearer {beta_tok}"}
        ).json()["data"]
        assert all(a["organizationId"] == "ORG-BETA" for a in beta_asms)
        cross_resp = client.get(
            "/api/v1/assets?assessmentId=ASM-INTERNAL-BASELINE",
            headers={"Authorization": f"Bearer {beta_tok}"},
        )
        assert cross_resp.status_code == 403

        # Background jobs & pagination check
        job = client.post(
            "/api/v1/jobs",
            json={"organizationId": "ORG-NEXORA", "jobType": "FLEET_REINDEX", "payload": {}},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert job.status_code == 201
        jobs_list = client.get(
            "/api/v1/jobs?page=1&pageSize=10", headers={"Authorization": f"Bearer {admin_tok}"}
        )
        assert jobs_list.status_code == 200
        assert jobs_list.json()["meta"]["pagination"]["totalItems"] >= 1
    finally:
        app.dependency_overrides.clear()


def test_schema_migration_upgrade_downgrade_and_backup_rehearsal(tmp_path):
    orig_db = tmp_path / "source_recon.db"
    eng_orig = create_engine(f"sqlite:///{orig_db.as_posix()}")
    upgrade_schema(eng_orig)
    eng_orig.dispose()

    # Run rehearsal exclusively on a backup copy
    copy_db = tmp_path / "copy_recon.db"
    shutil.copy2(orig_db, copy_db)
    copy_url = f"sqlite:///{copy_db.as_posix()}"
    assert migrate_cli_main(["status", "--database-url", copy_url]) == 0
    assert migrate_cli_main(["downgrade", "--database-url", copy_url]) == 0
    assert len(list(tmp_path.glob("copy_recon.*.bak"))) == 1

    eng_copy = create_engine(copy_url)
    assert "roles" not in inspect(eng_copy).get_table_names()
    applied_after_down = list_applied_migrations(eng_copy)
    assert "0002_phase11_rbac_tenancy_jobs" not in applied_after_down
    eng_copy.dispose()

    # Re-upgrade cleanly
    assert migrate_cli_main(["upgrade", "--database-url", copy_url, "--no-backup"]) == 0
    eng_reup = create_engine(copy_url)
    assert "roles" in inspect(eng_reup).get_table_names()
    assert "0002_phase11_rbac_tenancy_jobs" in list_applied_migrations(eng_reup)
    eng_reup.dispose()
