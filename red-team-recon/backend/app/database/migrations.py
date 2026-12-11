"""Lightweight, idempotent SQLite schema migrations for RED TEAM RECON.

Ensures existing persistent databases upgrade seamlessly when columns transition
to nullable or when new coverage metrics columns are introduced, without dropping
existing assessment or snapshot data.
"""
from sqlalchemy import text
from sqlalchemy.engine import Engine


def _column_info(conn, table_name: str) -> dict[str, dict]:
    rows = conn.execute(text(f"PRAGMA table_info('{table_name}')")).mappings().all()
    return {row["name"]: dict(row) for row in rows}


def _recreate_sqlite_table(conn, table_name: str, create_sql: str, cols: list[str]) -> None:
    tmp_table = f"{table_name}__migrating"
    col_list = ", ".join(cols)
    conn.execute(text("PRAGMA foreign_keys=OFF"))
    conn.execute(text(f"DROP TABLE IF EXISTS {tmp_table}"))
    conn.execute(text(create_sql.replace(f"CREATE TABLE {table_name}", f"CREATE TABLE {tmp_table}", 1)))
    conn.execute(text(f"INSERT INTO {tmp_table} ({col_list}) SELECT {col_list} FROM {table_name}"))
    conn.execute(text(f"DROP TABLE {table_name}"))
    conn.execute(text(f"ALTER TABLE {tmp_table} RENAME TO {table_name}"))
    conn.execute(text("PRAGMA foreign_keys=ON"))


def ensure_schema_migrations(target_engine: Engine) -> None:
    """Apply backward-compatible SQLite column & nullability migrations."""
    if not str(target_engine.url).startswith("sqlite"):
        return

    with target_engine.begin() as conn:
        risk_cols = _column_info(conn, "risk_assessments")
        if risk_cols and (
            risk_cols.get("severity_score", {}).get("notnull") == 1
            or risk_cols.get("business_criticality_score", {}).get("notnull") == 1
        ):
            cols = [c for c in risk_cols.keys()]
            create_stmt = """
            CREATE TABLE risk_assessments (
                id VARCHAR(64) NOT NULL PRIMARY KEY,
                assessment_id VARCHAR(64) NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                asset_id VARCHAR(64) NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                finding_id VARCHAR(64) NOT NULL,
                evidence_id VARCHAR(64) NOT NULL,
                finding_title VARCHAR(240) NOT NULL,
                finding_type VARCHAR(32) NOT NULL,
                severity VARCHAR(32) NOT NULL,
                business_criticality VARCHAR(32) NOT NULL,
                severity_score INTEGER,
                business_criticality_score INTEGER,
                observed_exposure_score INTEGER,
                threat_context_score INTEGER,
                original_weights_json JSON NOT NULL,
                effective_weights_json JSON NOT NULL,
                composite_score INTEGER,
                priority_band VARCHAR(32) NOT NULL,
                score_coverage_percent INTEGER NOT NULL,
                insufficient_evidence BOOLEAN NOT NULL,
                policy_version VARCHAR(64) NOT NULL,
                missing_factors_json JSON NOT NULL,
                evidence_confidence VARCHAR(32) NOT NULL,
                observation_id VARCHAR(64) NOT NULL,
                is_current BOOLEAN NOT NULL,
                explanation TEXT NOT NULL
            )
            """
            _recreate_sqlite_table(conn, "risk_assessments", create_stmt, cols)
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_risk_assessments_assessment_id ON risk_assessments (assessment_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_risk_assessments_asset_id ON risk_assessments (asset_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_risk_assessments_observation_id ON risk_assessments (observation_id)"))
            conn.execute(text("CREATE INDEX IF NOT EXISTS ix_risk_assessments_is_current ON risk_assessments (is_current)"))

        cov_cols = _column_info(conn, "asset_coverage_records")
        if cov_cols:
            needs_cov_recreate = cov_cols.get("risk_factor_coverage_pct", {}).get("notnull") == 1
            if needs_cov_recreate:
                select_cols = [c for c in cov_cols.keys() if c != "catalog_coverage_pct"]
                create_stmt = """
                CREATE TABLE asset_coverage_records (
                    id VARCHAR(64) NOT NULL PRIMARY KEY,
                    assessment_id VARCHAR(64) NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
                    asset_id VARCHAR(64) NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
                    observation_id VARCHAR(64) NOT NULL,
                    is_current BOOLEAN NOT NULL,
                    collection_coverage_pct INTEGER NOT NULL,
                    config_coverage_pct INTEGER NOT NULL,
                    vulnerability_coverage_pct INTEGER NOT NULL,
                    catalog_coverage_pct INTEGER NOT NULL DEFAULT 0,
                    risk_factor_coverage_pct INTEGER,
                    details_json JSON NOT NULL,
                    evaluated_at DATETIME NOT NULL
                )
                """
                _recreate_sqlite_table(conn, "asset_coverage_records", create_stmt, select_cols)
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_asset_coverage_records_assessment_id ON asset_coverage_records (assessment_id)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_asset_coverage_records_asset_id ON asset_coverage_records (asset_id)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_asset_coverage_records_observation_id ON asset_coverage_records (observation_id)"))
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_asset_coverage_records_is_current ON asset_coverage_records (is_current)"))
            elif "catalog_coverage_pct" not in cov_cols:
                conn.execute(
                    text("ALTER TABLE asset_coverage_records ADD COLUMN catalog_coverage_pct INTEGER NOT NULL DEFAULT 0")
                )

        vf_cols = _column_info(conn, "vulnerability_findings")
        if vf_cols:
            for col_name, ddl in (
                ("advisory_id", "ALTER TABLE vulnerability_findings ADD COLUMN advisory_id VARCHAR(64)"),
                ("epss_score", "ALTER TABLE vulnerability_findings ADD COLUMN epss_score FLOAT"),
                ("is_kev", "ALTER TABLE vulnerability_findings ADD COLUMN is_kev BOOLEAN NOT NULL DEFAULT 0"),
                ("vendor_patch_status", "ALTER TABLE vulnerability_findings ADD COLUMN vendor_patch_status VARCHAR(32)"),
                ("fixed_version_hint", "ALTER TABLE vulnerability_findings ADD COLUMN fixed_version_hint VARCHAR(64)"),
            ):
                if col_name not in vf_cols:
                    conn.execute(text(ddl))

        asm_cols = _column_info(conn, "assessments")
        if asm_cols:
            for col_name, ddl in (
                ("policy_profile", "ALTER TABLE assessments ADD COLUMN policy_profile VARCHAR(32) NOT NULL DEFAULT 'baseline'"),
                ("policy_version", "ALTER TABLE assessments ADD COLUMN policy_version VARCHAR(32) NOT NULL DEFAULT '2.1.0'"),
            ):
                if col_name not in asm_cols:
                    conn.execute(text(ddl))

        cfg_cols = _column_info(conn, "configuration_findings")
        if cfg_cols:
            for col_name, ddl in (
                ("policy_pack_id", "ALTER TABLE configuration_findings ADD COLUMN policy_pack_id VARCHAR(64) NOT NULL DEFAULT 'baseline'"),
                ("policy_version", "ALTER TABLE configuration_findings ADD COLUMN policy_version VARCHAR(32) NOT NULL DEFAULT '2.1.0'"),
                ("rule_family", "ALTER TABLE configuration_findings ADD COLUMN rule_family VARCHAR(64) NOT NULL DEFAULT 'General'"),
                ("unknown_reason", "ALTER TABLE configuration_findings ADD COLUMN unknown_reason VARCHAR(64)"),
                ("exception_id", "ALTER TABLE configuration_findings ADD COLUMN exception_id VARCHAR(64)"),
                ("exception_status", "ALTER TABLE configuration_findings ADD COLUMN exception_status VARCHAR(32)"),
                ("benchmark_ref", "ALTER TABLE configuration_findings ADD COLUMN benchmark_ref VARCHAR(240)"),
            ):
                if col_name not in cfg_cols:
                    conn.execute(text(ddl))

        ra_cols = _column_info(conn, "risk_assessments")
        if ra_cols:
            for col_name, ddl in (
                ("factor_breakdown_json", "ALTER TABLE risk_assessments ADD COLUMN factor_breakdown_json JSON NOT NULL DEFAULT '[]'"),
                ("kev_applied", "ALTER TABLE risk_assessments ADD COLUMN kev_applied BOOLEAN NOT NULL DEFAULT 0"),
                ("epss_signal", "ALTER TABLE risk_assessments ADD COLUMN epss_signal FLOAT"),
                ("appetite_status", "ALTER TABLE risk_assessments ADD COLUMN appetite_status VARCHAR(32) NOT NULL DEFAULT 'Within Tolerance'"),
            ):
                if col_name not in ra_cols:
                    conn.execute(text(ddl))

        asset_cols = _column_info(conn, "assets")
        if asset_cols and "is_crown_jewel" not in asset_cols:
            conn.execute(text("ALTER TABLE assets ADD COLUMN is_crown_jewel BOOLEAN NOT NULL DEFAULT 0"))

        ev_cols = _column_info(conn, "evidence_records")
        if ev_cols and "content_hash" not in ev_cols:
            conn.execute(text("ALTER TABLE evidence_records ADD COLUMN content_hash VARCHAR(64) NOT NULL DEFAULT ''"))

        aud_cols = _column_info(conn, "audit_events")
        if aud_cols:
            for col_name, ddl in (
                ("previous_hash", "ALTER TABLE audit_events ADD COLUMN previous_hash VARCHAR(64) NOT NULL DEFAULT ''"),
                ("event_hash", "ALTER TABLE audit_events ADD COLUMN event_hash VARCHAR(64) NOT NULL DEFAULT ''"),
                ("key_id", "ALTER TABLE audit_events ADD COLUMN key_id VARCHAR(64)"),
            ):
                if col_name not in aud_cols:
                    conn.execute(text(ddl))
