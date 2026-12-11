# RED TEAM RECON — Recon Intelligence Engine Audit

**Audit Date**: 2026-12-06  
**Scope**: Existing backend intelligence modules, database models, ingestion pipeline, query serialization, reference catalogs, simulator generator, frontend intelligence views, and automated test suite.

---

## 1. Component-by-Component Status Matrix

| Component | Current Location | Current Status | Key Gaps / Findings |
| :--- | :--- | :--- | :--- |
| Intelligence Pipeline Structure | `backend/app/intelligence/engine.py` | **Monolithic / Incomplete** | All intelligence stages live inside one ~340-line function (`run_recon_intelligence_for_asset`). Lacks dedicated modules for normalization, asset correlation, software/service classification, attack surface exposure analysis, evidence records, and live observation-to-observation change detection. |
| Observation Normalization | `backend/app/schemas/ingestion.py` + `engine.py` | **Partial** | Pydantic validates field bounds, but raw observations are written directly without an intermediate normalized model tracking `Observed` / `Unknown` / `Not collected` / `Not applicable` / `Invalid observation`, and non-standard/unparsed package versions are silently skipped without surfacing status. |
| Asset Correlation | `backend/app/services/ingestion_service.py` | **Implemented (Coupled)** | Correctly enforces `asset_uid` + `agent_uid` uniqueness and assessment isolation (`409` on cross-assessment reuse), but asset correlation sits inside `ingestion_service.py` rather than a dedicated testable module. |
| Attack Surface Analysis | `engine.py` (`_compute_exposure`) | **Minimal / Missing Persistence** | Inspects `listen_scope` ephemerally only for risk scoring; does **not** persist structured exposure indicators (`asset_id`, `service_id`, `protocol`, `local_port`, `bind_address`, `evidence_id`, `exposure_classification`, `limitations`) or classify administrative/remote-access services. |
| Vulnerability Intelligence | `engine.py` + `version_utils.py` + `vulnerability_catalog.json` | **Partial** | Catalog has 4 verified CVEs (`CVE-2024-6387`, `CVE-2024-5535`, `CVE-2023-38545`, `CVE-2024-32002`) but lacks published CVSS v3.1 score/vector metadata and patch context; unsupported version strings are silently skipped rather than recording `Insufficient version information` / explicit auditability, and `VulnerabilitiesPage.tsx` still displays a residual `"Phase 1 frontend review"` notice. |
| Configuration Assessment | `engine.py` + `configuration_rules.json` | **Partial** | Evaluates 6 rules (`RTR-CFG-001`–`006`) with `PASS`/`FAIL`/`UNKNOWN`/`NOT_APPLICABLE`, but rules lack `rule_version`, `rationale`, `reference`, and several OS baseline checks (automatic updates, endpoint/real-time protection, secure boot, guest/screen-lock/password/lockout policies). |
| Risk Intelligence | `engine.py` + `RiskAssessment` | **Partial** | Computes 40/25/20/15 scores cleanly with `0`/`None` preservation, but does not persist original vs effective redistributed weights (`original_weights`, `effective_weights`), `policy_version`, or unassessed/insufficient-evidence flags distinctly in `RiskAssessment`. |
| Relationship Mapping | `engine.py` | **Partial** | Emits `BELONGS_TO_SEGMENT`, `INSTALLED_ON_ASSET`, `RUNS_ON_ASSET`, and `ASSOCIATED_WITH_FINDING`; does **not** yet emit `INTERFACE_BELONGS_TO_ASSET`, `SERVICE_BOUND_TO_INTERFACE`, or `VULNERABILITY_AFFECTS_SOFTWARE` with confidence/evidence IDs. |
| Historical Change Detection | `ingestion_service.py` + `query_service.py` | **Split / Incomplete** | `compare_snapshots` diffs frozen snapshots accurately, while ingestion-time `HistoricalEvent` emits only coarse `"Asset Registration"` / `"Observation Refresh"` rows rather than rich before/after attribute, software, service, NIC, config, and finding deltas across consecutive observations of the same asset. |
| Evidence Management | `AssetObservation` + string `evidence` | **Missing Normalized Entity** | Derived findings store plain-text descriptions or `software_evidence_id` rather than unified `EvidenceRecord` entries linking `evidence_id -> asset_id -> observation_id -> observed_value -> rule/reference -> analysis_version`. |
| Processing Lifecycle & Reprocessing | `IngestionSubmission.analysis_status` | **Incomplete** | Supports `PROCESSING`, `COMPLETED`, `FAILED`, without `RECEIVED` / `VALIDATED` / `PARTIALLY_COMPLETED`, `analysis_policy_version`, `analyzed_at`, or an explicit safe reprocessing service/endpoint for failed or updated-catalog submissions. |

---

## 2. Outstanding Bugs Confirmed in Inspection
1. **Frontend residual Phase 1 text in Vulnerability Drawer**: `frontend/src/pages/VulnerabilitiesPage.tsx` lines 383–386 state *"Simulated Demonstration Finding: Generated from synthetic package observations for Phase 1 frontend review. Not an official CVE..."* even for verified CVE references correlated by the backend catalog.
2. **Silent Version Rejection**: `engine.py` skips any package failing `is_valid_version_format` without surfacing `"Insufficient version information"` or low-coverage visibility to analysts.
3. **Coarse Ingestion Re-Observation History**: Submitting a second observation for an existing asset writes only `"Observation Refresh"` to `historical_events` rather than diffing exact changed packages, services, interfaces, configurations, and resolved/newly identified findings.
4. **Missing Effective Weight Transparency**: `RiskAssessment` records explain redistribution in prose but do not expose structured `originalWeights`, `effectiveWeights`, `policyVersion`, or `evidenceId` fields for UI factor tables.

---

## 3. Target Completion Plan
1. Modularize `backend/app/intelligence/` into dedicated single-responsibility pipeline modules (`schemas.py`, `normalizer.py`, `asset_correlation.py`, `software_classifier.py`, `attack_surface.py`, `vulnerability_engine.py`, `configuration_engine.py`, `risk_engine.py`, `relationship_engine.py`, `change_engine.py`, `evidence_service.py`, `engine.py`).
2. Add normalized `EvidenceRecord` and `AttackSurfaceExposure` database tables plus enriched columns on `VulnerabilityReference`, `VulnerabilityFinding`, `ConfigurationRule`, `ConfigurationFinding`, `RiskAssessment`, `InfrastructureRelationship`, `HistoricalEvent`, and `IngestionSubmission` (lifecycle + policy version + reprocessing support).
3. Enrich reference catalogs (`vulnerability_catalog.json` with verified CVSS v3.1 scores/patch notes; `configuration_rules.json` with `rule_version`, `rationale`, `reference`, and OS security posture rules) and extend `simulator/generator.py` to emit richer security configuration telemetry without breaking existing flows.
4. Expose structured evidence, exposures, effective weights, version/applicability metadata, and reprocessing APIs cleanly to the React UI without altering the established workstation aesthetic.
