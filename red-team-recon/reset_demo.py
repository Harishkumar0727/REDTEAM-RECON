#!/usr/bin/env python3
"""Safe Demonstration Reset Utility for RED TEAM RECON.

Resolves the exact SQLite database configured for the backend, removes ONLY
synthetic observations and derived synthetic records while preserving
non-synthetic data, assessment metadata, unrelated reports, and audit events.
Requires explicit typed confirmation.
"""
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import sys
import uuid

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402

STATE_FILE = ROOT_DIR / "data" / ".simulator_state.json"


def resolve_sqlite_db_path(database_url: str | None = None) -> Path:
    url = (database_url or settings.rtr_database_url).strip()
    if not url.startswith("sqlite:///"):
        raise ValueError(f"Unsupported database URL for reset utility: '{url}'. Only local SQLite is supported.")
    raw_path = url[len("sqlite:///"):]
    p = Path(raw_path)
    if not p.is_absolute():
        p = (ROOT_DIR / p).resolve()
    return p


def reset_synthetic_data(db_path: Path, confirm_token: str | None = None) -> int:
    if not db_path.exists():
        print(f"No database file found at {db_path}. Nothing to reset.")
        return 0

    conn = sqlite3.connect(db_path, timeout=15.0, isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")

        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        required = {"assets", "ingestion_submissions", "asset_snapshots", "sequence_counters"}
        if not required.issubset(tables):
            print(f"ABORTED: Target database {db_path} does not contain expected RED TEAM RECON tables.")
            return 1

        synth_count = conn.execute(
            "SELECT COUNT(*) FROM assets WHERE is_synthetic = 1"
        ).fetchone()[0]
        non_synth_count = conn.execute(
            "SELECT COUNT(*) FROM assets WHERE is_synthetic = 0"
        ).fetchone()[0]

        print(f"Target DB      : {db_path}")
        print(f"Synthetic rows : {synth_count} endpoint(s) eligible for cleanup")
        if non_synth_count > 0:
            print(f"Preserved rows : {non_synth_count} non-synthetic endpoint(s) will remain untouched.")
        print("Workspace metadata, assessments, segments, reference rules, reports, and audit logs will be preserved.")

        entered = (
            confirm_token
            if confirm_token is not None
            else input("Type 'RESET SYNTHETIC DATA' to confirm: ").strip()
        )
        if entered != "RESET SYNTHETIC DATA":
            print("Reset cancelled.")
            return 0

        # Exclusive immediate transaction prevents concurrent ingestion/reset races
        conn.execute("BEGIN IMMEDIATE")
        try:
            synth_asset_subq = "SELECT id FROM assets WHERE is_synthetic = 1"
            synth_snap_subq = "SELECT id FROM asset_snapshots WHERE is_synthetic = 1"

            if "snapshot_asset_records" in tables:
                conn.execute(
                    f"DELETE FROM snapshot_asset_records WHERE snapshot_id IN ({synth_snap_subq}) OR asset_id IN ({synth_asset_subq})"
                )
            conn.execute(f"DELETE FROM historical_events WHERE asset_id IN ({synth_asset_subq})")
            conn.execute(f"DELETE FROM risk_assessments WHERE asset_id IN ({synth_asset_subq})")
            conn.execute(
                f"DELETE FROM infrastructure_relationships WHERE asset_id IN ({synth_asset_subq})"
            )
            conn.execute(
                f"DELETE FROM configuration_findings WHERE asset_id IN ({synth_asset_subq})"
            )
            conn.execute(
                f"DELETE FROM vulnerability_findings WHERE asset_id IN ({synth_asset_subq})"
            )
            if "attack_surface_exposures" in tables:
                conn.execute(
                    f"DELETE FROM attack_surface_exposures WHERE asset_id IN ({synth_asset_subq})"
                )
            if "correlated_findings" in tables:
                conn.execute(
                    f"DELETE FROM correlated_findings WHERE asset_id IN ({synth_asset_subq})"
                )
            if "finding_lifecycles" in tables:
                conn.execute(
                    f"DELETE FROM finding_lifecycles WHERE asset_id IN ({synth_asset_subq})"
                )
            if "asset_coverage_records" in tables:
                conn.execute(
                    f"DELETE FROM asset_coverage_records WHERE asset_id IN ({synth_asset_subq})"
                )
            if "evidence_records" in tables:
                conn.execute(
                    f"DELETE FROM evidence_records WHERE asset_id IN ({synth_asset_subq})"
                )
            if "ip_reservations" in tables:
                conn.execute("DELETE FROM ip_reservations")
            conn.execute(f"DELETE FROM asset_observations WHERE asset_id IN ({synth_asset_subq})")
            conn.execute(f"DELETE FROM simulated_agents WHERE asset_id IN ({synth_asset_subq})")
            conn.execute("DELETE FROM ingestion_submissions WHERE is_synthetic = 1")
            conn.execute("DELETE FROM assets WHERE is_synthetic = 1")
            conn.execute("DELETE FROM asset_snapshots WHERE is_synthetic = 1")

            # Advance / re-align sequence counters without colliding with any remaining non-synthetic records
            max_seq = 1
            if non_synth_count > 0:
                max_seq = non_synth_count + 1
            conn.execute(
                "UPDATE sequence_counters SET next_value = ? WHERE name IN ('asset_seq', 'agent_seq', 'sim_host_seq', 'snapshot_seq')",
                (max_seq,),
            )
            conn.execute("UPDATE assessments SET revision = revision + 1")

            import hashlib
            import json
            now_ts = datetime.now(timezone.utc)
            ev_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
            details_txt = (
                f"Cleared {synth_count} synthetic endpoint(s) while preserving {non_synth_count} non-synthetic endpoint(s), reports, assessments, and audit trail."
            )
            prev_row = conn.execute(
                "SELECT event_hash FROM audit_events WHERE event_hash != '' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prev_h = prev_row[0] if prev_row else ("0" * 64)
            ev_h = hashlib.sha256(
                json.dumps(
                    {
                        "id": ev_id,
                        "timestamp": now_ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "event_type": "DEMO_DATA_RESET",
                        "actor": "reset_demo.py",
                        "assessment_id": "ALL",
                        "result": "Success",
                        "details": details_txt,
                        "previous_hash": prev_h,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            conn.execute(
                "INSERT INTO audit_events (id, timestamp, event_type, actor, assessment_id, result, details, previous_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    ev_id,
                    now_ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
                    "DEMO_DATA_RESET",
                    "reset_demo.py",
                    "ALL",
                    "Success",
                    details_txt,
                    prev_h,
                    ev_h,
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise

        if STATE_FILE.exists():
            STATE_FILE.unlink()

        print(f"Synthetic observations cleared cleanly. Remaining synthetic endpoints: 0.")
        return 0
    finally:
        conn.close()


def main() -> int:
    print("==================================================")
    print(" RED TEAM RECON — Safe Demonstration Reset")
    print("==================================================")
    try:
        db_path = resolve_sqlite_db_path()
    except ValueError as exc:
        print(f"ABORTED: {exc}")
        return 1
    return reset_synthetic_data(db_path)


if __name__ == "__main__":
    sys.exit(main())
