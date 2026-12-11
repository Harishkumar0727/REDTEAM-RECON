# RED TEAM RECON — Implementation Traceability Matrix

Maintained across all blueprint phases (Section 12).

| Requirement | Expected Code Area | Status | Verification Artifact |
| :--- | :--- | :--- | :--- |
| Baseline freeze & audit | `docs/baseline/`, git tag `baseline-before-real-agents` | **DONE (Phase 0)** | `docs/baseline/BASELINE_REPORT.md`, `BASELINE_TEST_OUTPUTS.txt` |
| Real endpoint collection | `agents/rtr-agent/` collectors & packaging | **DONE (Phase 1)** | `agents/rtr-agent/tests/` (7/7), `backend/tests/test_phase_1_real_agent.py`, live `WindowsCollector` `diagnose` |
| Device identity | Backend models/services/security; agent key store | **DONE (Phase 2)** | `backend/tests/test_phase_2_fleet_security.py` (enrollment, Ed25519 sig, replay, rotation, revocation) |
| Versioned observation | `schemas/ingestion.py` + API contract | **DONE (Phase 2)** | `docs/baseline/SCHEMA_RTR_OBSERVATION_V2.md`; `rtr.observation.v3` contract & tests |
| Threat feed sync | `backend/app/services/threat_intel_service.py` + `threat_intel_routes.py` | **DONE (Phase 3)** | `backend/tests/test_phase_3_threat_intel.py` (NVD/OSV/KEV/EPSS sync, quarantine, ETag, outage safety) |
| Distro patch context | `vulnerability_engine.py` + `version_utils.py` + `VendorPatchStatus` | **DONE (Phase 3)** | Epochs/prereleases/distro suffixes & Ubuntu backport re-evaluation tests |
| Policy packs | `configuration_engine.py` + `policy_schema.py` + `data/policies/` + `policy_routes.py` | **DONE (Phase 4)** | `backend/tests/test_phase_4_policies.py` (schema validation, OS/version applicability, unknown_reason preservation, snapshot policy immutability, rule exceptions) |
| Risk v2 | `risk_engine.py` + `risk_routes.py` + `RiskPolicy` + `RiskIntelligencePage.tsx` | **DONE (Phase 5)** | `backend/tests/test_phase_5_risk_v2.py` (reproducibility, KEV/EPSS gating, strict enum rejection, non-mutating what-if) |
| Attack paths | `attack_path_engine.py` + `graph_routes.py` + `AttackSurfaceMapPage.tsx` | **DONE (Phase 6)** | `backend/tests/test_phase_6_attack_paths.py` (typed graph elements, provenance separation, unknown ACL caveats, bounded paths, crown jewels) |
| Drift/anomaly | `drift_engine.py` + `drift_routes.py` + `change_engine.py` + `ReconHistoryPage.tsx` | **DONE (Phase 7)** | `backend/tests/test_phase_7_drift_predictive.py` (drift rules, suppression dedup, feedback preservation, history/coverage gated forecasts) |
| Remediation workflow | `remediation_ops_service.py` + `remediation_routes.py` + `RemediationQueuePage.tsx` | **DONE (Phase 8)** | `backend/tests/test_phase_8_remediation.py` (state machine, SLA, outbox, Partial block & Complete post-change verification) |
| Evidence integrity | `evidence_service.py` + `audit_service.py` + `integrity_service.py` + `verify_export.py` | **DONE (Phase 9)** | `backend/tests/test_phase_9_integrity.py` (evidence SHA-256, audit hash-chain tamper detection, key rotation, signed manifest + offline CLI) |
| Grounded AI | `backend/app/ai/` (`eval_harness.py`, `response_validator.py`, `context_builder.py`, `AiAssistantPage.tsx`) | **DONE (Phase 10)** | `backend/tests/test_phase_10_ai_v2.py` + `test_phase_c_ai.py` (transmission gate, hallucination rejection, prompt injection, eval corpus) |
| RBAC/tenancy | `auth_service.py` + `auth_routes.py` + `main.py` middleware + `AdminPage.tsx` | **DONE (Phase 11)** | `backend/tests/test_phase_11_rbac_tenancy.py` (negative RBAC role matrix + cross-tenant isolation tests) |
| PostgreSQL/migrations | `session.py` + `schema_migrations.py` + `migrate_db.py` | **DONE (Phase 11)** | `test_schema_migration_upgrade_downgrade_and_backup_rehearsal` (backup + downgrade + re-upgrade) |
| Integrations | `backend/app/integrations/connectors.py` + `integration_routes.py` + `IntegrationsPage.tsx` | **DONE (Phase 12)** | `backend/tests/test_phase_12_integrations.py` (SIEM/ITSM/Cloud read-only contract, secret masking, idempotency, 429 handling, dry-run ticket) |
| Operations | `deploy/` (`Dockerfile.*`, `docker-compose.yml`, `nginx/`, `backup_restore.py`), `/api/v1/ready`, `docs/DEPLOYMENT_RUNBOOK.md`, `THREAT_MODEL.md`, `SBOM.md` | **DONE (Phase 13)** | `backend/tests/test_phase_13_production.py` (readiness, X-Request-ID, prod guardrails, backup/restore SHA-256 drill, burst load) |
