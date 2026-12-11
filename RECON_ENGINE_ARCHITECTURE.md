# RED TEAM RECON — Reconnaissance Intelligence Engine Architecture

**Document Version:** 1.0  
**Policy Identifier:** `rtr.intelligence.v2.0`  
**Platform Identity:** RED TEAM RECON — *Internal Attack Surface Intelligence & Reconnaissance Platform*  
**Tagline:** *Discover. Map. Analyze. Prioritize.*

---

## 1. Purpose and Scope

The RED TEAM RECON Reconnaissance Intelligence Engine transforms validated raw endpoint observations (`rtr.observation.v2`) submitted over `POST /api/v1/ingest` into structured, deterministic, explainable, and evidence-backed internal security intelligence.

The engine guarantees:
- **Zero fabricated telemetry**: Every finding, exposure indicator, risk score, and relationship maps back to a persisted `EvidenceRecord` (`EVD-*`) linked to an immutable `AssetObservation` (`OBS-*`).
- **Strict assessment isolation**: Asset correlation verifies `assessment_id` membership on both `Asset` and `SimulatedAgent` before any update.
- **No false certainty**: Missing configuration settings become `UNKNOWN` (never `FAIL`); passive local socket bindings never fabricate remote firewall reachability or Internet exposure; invalid software versions generate coverage warnings without fabricated CVE matches.
- **Safe, idempotent reprocessing**: Derived intelligence (`VulnerabilityFinding`, `ConfigurationFinding`, `AttackSurfaceExposure`, `RiskAssessment`, `InfrastructureRelationship`, `EvidenceRecord`) is regenerated cleanly within nested SQLite savepoints without altering historical immutable snapshots (`SnapshotAssetRecord`) or duplicating entities.

---

## 2. Modular Pipeline Architecture

```
POST /api/v1/ingest
  │
  ├─► Ingestion Validation & Scope Check (ingestion_service.py)
  │     • Verifies X-Ingestion-Token, schema version (rtr.observation.v2), and authorized segment/department scope
  │     • Rejects duplicate submission_id with modified payload hash (HTTP 409)
  │
  ├─► 1. Observation Normalization (intelligence/normalizer.py)
  │     • Classifies observations: Observed | Unknown | Not collected | Not applicable | Invalid observation
  │     • Standardizes OS family, software names/vendors, service listen scopes, security config keys
  │     • Records normalization warnings for malformed versions or incomplete collections
  │
  ├─► 2. Asset & Agent Correlation (intelligence/asset_correlation.py)
  │     • Resolves persistent Asset and SimulatedAgent by UUID
  │     • Enforces cross-assessment isolation and duplicate IP/hostname conflict protection (HTTP 409)
  │
  ├─► 3. Intelligence Orchestrator (intelligence/engine.py)
  │     ├──► Configuration Baseline Engine (configuration_engine.py)  [12 OS-aware rules]
  │     ├──► Attack Surface Exposure Engine (attack_surface.py)      [Passive listener & socket derivation]
  │     ├──► Vulnerability Correlation Engine (vulnerability_engine.py) [Version range + vendor + config checks]
  │     ├──► Weighted Risk Scoring Engine (risk_engine.py)           [40/25/20/15 normalized weighting]
  │     └──► Relationship Graph Engine (relationship_engine.py)      [Evidence-backed structural edges]
  │
  ├─► 4. Observation-to-Observation Change Engine (change_engine.py)
  │     • Compares consecutive AssetObservation records on the same asset_uid
  │     • Records HistoricalEvent deltas across OS, NIC, software, service, configuration, and findings
  │
  └─► 5. Lifecycle Finalization & Evidence Persistence (evidence_service.py)
        • Marks submission COMPLETED, PARTIALLY_COMPLETED, or FAILED with policy version & timestamp
        • Strips credential/token patterns via sanitize_observed_value() before EvidenceRecord storage
```

---

## 3. Core Data Models & Traceability Chain

Every derived entity links to raw telemetry through foreign keys and immutable observation records:

| Layer | SQLite Table | Primary Prefix | Traceability Link |
| :--- | :--- | :--- | :--- |
| Raw Submission | `ingestion_submissions` | `SUB-` | `payload_hash`, `raw_payload_json`, `analysis_policy_version`, `analyzed_at` |
| Raw Snapshot Log | `asset_observations` | `OBS-` | Preserves raw JSON for consecutive observation diffing |
| Evidence Ledger | `evidence_records` | `EVD-` | Links `observation_id`, `asset_id`, `observed_value`, `reference_or_rule_id` |
| Surface Exposure | `attack_surface_exposures` | `EXP-` | Links `service_id`, `evidence_id`, `listen_scope`, `limitations` |
| Vulnerabilities | `vulnerability_findings` | `VLN-` | Links `software_evidence_id`, `evidence_id`, `reference_id`, `cvss_score`, `matching_rationale` |
| Configurations | `configuration_findings` | `CFGF-` | Links `rule_id`, `rule_version`, `evidence_id`, `result` |
| Risk Priority | `risk_assessments` | `RISK-` | Links `finding_id`, `evidence_id`, `original_weights_json`, `effective_weights_json` |
| Topology Edges | `infrastructure_relationships` | `REL-` | Links `source_id`, `target_id`, `evidence_id`, `confidence_status` |
| Snapshot Freeze | `snapshot_asset_records` | `SAR-` | Freezes `asset_json`, `vulnerabilities_json`, `configurations_json`, `risks_json`, `relationships_json`, `exposures_json`, `evidence_json` |

---

## 4. Processing Lifecycle & Reprocessing

1. **`RECEIVED`**: Request payload passes FastAPI Pydantic validation (`EndpointObservationIngestion`).
2. **`VALIDATED`**: Target assessment, scope authorization, and idempotency hash checks succeed.
3. **`PROCESSING`**: `IngestionSubmission.analysis_status` set to `PROCESSING` prior to savepoint execution.
4. **`COMPLETED`**: Full intelligence pipeline finishes with complete telemetry and valid package versions.
5. **`PARTIALLY_COMPLETED`**: Collection status is `Partial`, `Stale`, or `Unavailable`, OR software records contain invalid/unparseable versions (`Invalid observation`).
6. **`FAILED`**: Unhandled exception inside nested savepoint rolls back partial derived state, preserves raw `AssetObservation`, records `error_message`, and surfaces clear status.

Reprocessing via `POST /api/v1/ingestion/submissions/{submission_id}/reprocess` executes `_replace_normalized_observations` + `run_recon_intelligence_for_asset` inside `_INGESTION_LOCK` using the stored raw JSON payload without creating duplicate submissions, assets, findings, or edges.
