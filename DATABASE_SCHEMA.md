# RED TEAM RECON — Database Schema

The persistence layer uses **SQLite** with `PRAGMA foreign_keys=ON` and **SQLAlchemy ORM** (`backend/app/models/db_models.py`), organized across **37 model classes** (`assets`, telemetry observations, intelligence findings, correlation/coverage/lifecycle tracking, snapshots, reports, and audit events).

## 1. Core Workspace & Simulator Tables

| Table | Model | Purpose |
| :--- | :--- | :--- |
| `organizations` | `Organization` | Local academic workspace identity |
| `network_segments` | `NetworkSegment` | Authorized RFC 5737 / internal segment boundaries (`SEG-ENG-DEV`, `SEG-CORP-WS`, `SEG-INFRA-CORE`, etc.) |
| `assessments` | `Assessment` | Independent assessment boundaries (`ASM-INTERNAL-BASELINE`, etc.) |
| `assessment_scopes` | `AssessmentScope` | Allowed departments, segments, and authorized boundaries |
| `data_sources` | `DataSource` | Registered telemetry collectors (`SRC-SIM-AGENT`) |
| `simulator_config` | `SimulatorConfig` | Backend-persisted target assessment (`ASM-*`) used by `simulate_agent.py` |
| `sequence_counters` | `SequenceCounter` | Monotonic counters for deterministic IDs (`AST-0001`, `SNAP-*`, `RPT-*`, `SUB-*`) |
| `ip_reservations` | `IpReservation` | DB-backed transactional IP reservations per segment (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) preventing collisions across restarts or concurrency |

## 2. Raw Observation & Lineage Tables

| Table | Model | Key Columns / Notes |
| :--- | :--- | :--- |
| `ingestion_submissions` | `IngestionSubmission` | Idempotency (`submission_id`), validation state, `analysis_status`, `observation_order_status` (`CHRONOLOGICAL` / `HISTORICAL_OUT_OF_ORDER`), `raw_payload_json` |
| `simulated_agents` | `SimulatedAgent` | Synthetic host registration record linked to `asset_id` |
| `assets` | `Asset` | Current state for each host: `primary_ip`, `business_criticality`, nullable `risk_score`, `investigation_priority`, `assessment_posture`, `aggregation_rationale`, `insufficient_coverage`, `unknown_config_count`, `latest_observation_id`, `is_synthetic` |
| `asset_observations` | `AssetObservation` | Immutable observation envelope per ingestion submission |
| `os_observations`, `hardware_observations`, `network_interface_observations`, `software_observations`, `process_observations`, `service_observations`, `security_config_observations`, `local_network_observations`, `access_policy_observations` | Observation models | Normalized endpoint telemetry linked to `observation_id` and `asset_id` |

## 3. Intelligence, Evidence & Phase B Tables

| Table | Model | Key Columns / Notes |
| :--- | :--- | :--- |
| `evidence_records` | `EvidenceRecord` | Cryptographic/deterministic `EVD-*` provenance rows with sanitized values (`observation_id`, `is_current`, `superseded_at`) |
| `vulnerability_references`, `configuration_rules` | Catalog models | Reference CVE/advisory rules (`fixed_versions_json`, `patched_version`, CVSS) and baseline hardening rules |
| `vulnerability_findings`, `configuration_findings`, `attack_surface_exposures`, `risk_assessments`, `infrastructure_relationships` | Derived finding models | Linked to `observation_id`, `evidence_id`, `is_current`, `superseded_at` so historical findings survive subsequent re-ingestions |
| `correlated_findings` | `CorrelatedFinding` | Cross-layer correlation records (`RTR-CORR-001`..`004`) linking `related_finding_ids_json` and `evidence_references_json` |
| `finding_lifecycles` | `FindingLifecycle` | Persistent finding tracking keyed by `stable_key` (`{asset_id}::{category}::{ref_id}`), separating `auto_status` from `analyst_status` + `analyst_locked` |
| `asset_coverage_records` | `AssetCoverageRecord` | Per-asset collection, config, vulnerability version, and risk factor coverage percentages + raw JSON breakdown |

## 4. Snapshots, Reports & Audit Tables

| Table | Model | Key Columns / Notes |
| :--- | :--- | :--- |
| `asset_snapshots` | `AssetSnapshot` | Named point-in-time checkpoints (`Checkpoint #1`, etc.) |
| `snapshot_asset_records` | `SnapshotAssetRecord` | Frozen JSON copies (`asset_json`, `vulns_json`, `configs_json`, `risks_json`, `rels_json`, `exposures_json`, `correlations_json`, `coverage_json`) ensuring strict snapshot immutability |
| `historical_events` | `HistoricalEvent` | Computed attribute deltas across observations |
| `reports` | `ReportRecord` | Frozen report metadata + `structured_report_json` + optional `ai_narrative_json` + `data_revision` |
| `audit_events` | `AuditEventRecord` | Immutable audit ledger of ingestions, snapshots, scope rejections, lifecycle changes, AI interactions, and report exports |
