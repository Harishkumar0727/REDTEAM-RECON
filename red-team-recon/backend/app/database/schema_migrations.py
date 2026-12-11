"""Versioned cross-dialect (SQLite / PostgreSQL) Schema Migration Registry with Upgrade & Downgrade."""

from datetime import datetime, timezone
from sqlalchemy import Engine, inspect, text


MIGRATIONS: list[tuple[str, str]] = [
    ("0001_baseline_core", "Baseline asset, observation, vulnerability, config, risk, and report schema"),
    ("0002_phase11_rbac_tenancy_jobs", "Enterprise RBAC roles, users, org memberships, teams, and background jobs"),
]


def _ensure_migrations_table(engine: Engine) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version VARCHAR(64) PRIMARY KEY, "
                "description VARCHAR(240) NOT NULL, "
                "applied_at DATETIME NOT NULL)"
            )
        )


def list_applied_migrations(engine: Engine) -> list[str]:
    _ensure_migrations_table(engine)
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT version FROM schema_migrations ORDER BY version ASC")).fetchall()
        return [r[0] for r in rows]


def upgrade_schema(engine: Engine) -> list[str]:
    from app.database.session import Base
    import app.models.db_models  # noqa: F401
    from app.database.migrations import ensure_schema_migrations

    Base.metadata.create_all(bind=engine)
    ensure_schema_migrations(engine)
    _ensure_migrations_table(engine)
    applied = set(list_applied_migrations(engine))
    newly_applied: list[str] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
    with engine.begin() as conn:
        for ver, desc in MIGRATIONS:
            if ver not in applied:
                conn.execute(
                    text("INSERT INTO schema_migrations (version, description, applied_at) VALUES (:v, :d, :t)"),
                    {"v": ver, "d": desc, "t": now_str},
                )
                newly_applied.append(ver)
    return newly_applied


def downgrade_schema(engine: Engine, target_version: str = "0001_baseline_core") -> list[str]:
    _ensure_migrations_table(engine)
    applied = list_applied_migrations(engine)
    rolled_back: list[str] = []
    insp = inspect(engine)
    if target_version == "0001_baseline_core" and "0002_phase11_rbac_jobs" or "0002_phase11_rbac_tenancy_jobs" in applied:
        with engine.begin() as conn:
            for tbl in ("background_jobs", "organization_memberships", "users", "teams", "roles"):
                if insp.has_table(tbl):
                    conn.execute(text(f"DROP TABLE IF EXISTS {tbl}"))
            conn.execute(text("DELETE FROM schema_migrations WHERE version = '0002_phase11_rbac_tenancy_jobs'"))
        rolled_back.append("0002_phase11_rbac_tenancy_jobs")
    return rolled_back
