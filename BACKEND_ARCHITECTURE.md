# RED TEAM RECON — Backend Architecture

> **Deployment Boundary**: Local academic prototype binding `127.0.0.1`. Outside `RTR_ENV=development`, `Settings` startup validation rejects empty or default development ingestion tokens.

## Core Modules
- **Configuration & Security (`backend/app/core/config.py`, `security.py`)**: Pydantic Settings loading `.env` from project and backend roots; enforces `hmac.compare_digest` verification on `X-Ingestion-Token` and disallows `DEV_DEFAULT_TOKEN` when `RTR_ENV != "development"`.
- **Database & Schema (`backend/app/database/session.py`, `backend/app/models/db_models.py`, `seed.py`)**:
  - SQLite with `PRAGMA foreign_keys=ON` and WAL mode.
  - 26 normalized/persistent tables including `SimulatorConfig`, `SequenceCounter`, `Assessment`, `AssessmentScope`, `Asset`, `SimulatedAgent`, `AssetSnapshot`, `SnapshotAssetRecord` (frozen immutable asset/observation/finding state per snapshot), `IngestionSubmission`, `AssetObservation`, normalized host telemetry tables, `VulnerabilityFinding`, `ConfigurationFinding`, `InfrastructureRelationship`, `RiskAssessment` (nullable `observed_exposure_score` / `threat_context_score`), `HistoricalEvent`, `ReportRecord`, and `AuditEventRecord`.
  - Starts with **0 assets** cleanly via `initialize_database`.
- **Ingestion & Simulator Allocator (`backend/app/services/ingestion_service.py`)**:
  - Thread-safe `_INGESTION_LOCK` + `_RESERVED_IPS` TTL tracking prevent concurrent allocation collisions and SQLite write races.
  - Validates payload schema, target assessment existence & non-archived status, scope boundaries, assessment isolation (`409` on cross-assessment asset/agent UID), and duplicate `submission_id` SHA-256 `payload_hash` integrity (`409` on tampered retry).
- **Deterministic Intelligence Engine (`backend/app/intelligence/engine.py`, `version_utils.py`)**:
  - Evaluates configuration rules (`PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`) with proper Server/Workstation/OS parsing.
  - Matches software against verified catalog advisories (`vulnerability_catalog.json`) using strict numeric version format validation and vendor checks; ignores unknown/non-numeric versions cleanly.
  - Computes 40/25/20/15 weighted investigation priority scores (explicitly labeled non-CVSS heuristics), preserving valid `0` exposure and normalizing weights proportionally when factors are `None`; assigns `risk_score = 0` to 0-finding assets cleanly with `insufficientCoverage` tracking.
  - Calls `db.flush()` prior to asset rollup aggregation so `asset.risk_score` and `asset.investigation_priority` match computed findings immediately.
- **Snapshot & Query Service (`backend/app/services/query_service.py`)**:
  - Freezes point-in-time checkpoints into `SnapshotAssetRecord` rows with collision-resistant IDs (`snap-{seq}-{ts}-{uuid6}`) and performs chronological observation-level snapshot comparison.
- **Test Configuration (`pytest.ini`)**: Configures `pythonpath = backend .` and `testpaths = backend/tests` so `pytest` executes directly from `red-team-recon/` against isolated temporary databases.
