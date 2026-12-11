# RED TEAM RECON — Phase 0 Baseline Verification Report

**Date:** 2026-12-11
**Branch / Tag:** `phase-0-baseline` branched from `main` @ tag `baseline-before-real-agents`
**Status:** PASS — All baseline checks reproduced cleanly from extracted repository

---

## 1. Repository Map & Architecture Baseline

Repository root: `RED-RECON-main/RED-RECON-main/`
- Root documentation & presentation artifacts (`*.md`, `RED_TEAM_RECON_Presentation.pptx`, `red-team-recon-dist.zip`)
- Application root: `red-team-recon/`
  - `backend/app/main.py` — FastAPI entrypoint (`0.2.0`), CORS middleware, lifespan DB initialization
  - `backend/app/api/routes.py` — 38 `/api/v1/*` REST routes (`972` lines)
  - `backend/app/core/config.py`, `security.py` — Pydantic Settings (`rtr_env`, `rtr_database_url`, `rtr_ingestion_token`, `ai_*`), `hmac.compare_digest` on `X-Ingestion-Token`
  - `backend/app/database/session.py`, `migrations.py`, `seed.py` — SQLite SQLAlchemy 2.0 session, idempotent SQLite migrations (`ensure_schema_migrations`), seed metadata (`ORG-NEXORA`, `6` RFC 5737 `NetworkSegment`s, `ASM-INTERNAL-BASELINE`, `12` `ConfigurationRule`s, `4` `VulnerabilityReference`s)
  - `backend/app/models/db_models.py` — `37` SQLAlchemy ORM model classes across workspace, observation, evidence, intelligence, snapshot, report, and audit domains
  - `backend/app/schemas/ingestion.py` — Strict `rtr.observation.v2` Pydantic schema (`extra="forbid"`)
  - `backend/app/services/ingestion_service.py`, `query_service.py`, `report_service.py`, `pdf_generator.py`, `audit_service.py` — Ingestion orchestration with thread lock & IP reservations, snapshot/live query serialization, immutable ReportLab A4 PDF & formula-safe CSV/JSON exports, and audit logging
  - `backend/app/intelligence/` — `17` deterministic intelligence modules (`normalizer.py`, `asset_correlation.py`, `software_classifier.py`, `version_utils.py`, `vulnerability_engine.py`, `configuration_engine.py`, `attack_surface.py`, `risk_engine.py`, `correlation_engine.py`, `relationship_engine.py`, `coverage_engine.py`, `finding_lifecycle.py`, `remediation_engine.py`, `asset_priority.py`, `change_engine.py`, `summary_engine.py`, `evidence_service.py`, `schemas.py`, `engine.py`)
  - `backend/app/ai/` — Snapshot-isolated grounded AI layer (`intent_router.py`, `evidence_retriever.py`, `context_builder.py`, `response_validator.py`, `service.py`, `schemas.py`, `prompts.py`, `providers/configured_provider.py`, `providers/deterministic_fallback.py`)
  - `backend/tests/` — `7` pytest suites (`33` tests)
  - `frontend/src/` — React 18 + TypeScript + Vite + Tailwind + Radix UI + TanStack Query/Table + ECharts + React Flow (`15` routes in `App.tsx`, `14` sidebar nav items + `/assets/:assetId`)
  - `simulator/` & `simulate_agent.py` & `reset_demo.py` — Interactive risk-profile synthetic endpoint simulator and safe synthetic-only DB reset utility
  - `data/reference/` — `configuration_rules.json` (`12` rules `RTR-CFG-001`..`012`), `vulnerability_catalog.json` (`4` CVEs: `CVE-2024-6387`, `CVE-2024-5535`, `CVE-2023-38545`, `CVE-2024-32002`)

```mermaid
flowchart LR
    SIM["simulate_agent.py (Synthetic RFC 5737)"] -->|"POST /api/v1/simulator/allocate + /ingest"| API["FastAPI /api/v1"]
    API --> ING["Ingestion Service (Lock, Scope, Chronology)"]
    ING --> RECON["Deterministic Intelligence Pipeline (rtr.intelligence.v2.0)"]
    RECON --> DB[("SQLite DB (37 ORM Models)")]
    API --> AI["Grounded AI Service (Fallback Default)"]
    API --> RPT["ReportLab PDF + CSV/JSON Exporter"]
    DB --> UI["React 18 Workstation (15 Routes)"]
```

---

## 2. Dependency Inventory

### Backend (`backend/requirements.txt`)
- `fastapi>=0.115.0,<1.0.0` (installed `0.167.0`)
- `uvicorn>=0.32.0,<1.0.0` (`0.56.0`)
- `sqlalchemy>=2.0.35,<2.1.0` (`2.0.59`)
- `pydantic>=2.9.0,<3.0.0` (`2.14.4`)
- `pydantic-settings>=2.5.0,<3.0.0` (`2.16.4`)
- `httpx>=0.27.0,<1.0.0` (`0.29.0`)
- `networkx>=3.3,<4.0` (`3.7`)
- `pytest>=8.3.0,<9.0.0` (`8.4.2`)
- `reportlab>=4.2.0,<5.0.0` (`4.5.1`)
- `python-pptx>=1.0.0,<2.0.0` (`1.0.2`)

### Frontend (`frontend/package.json`)
- React `^18.3.1`, TypeScript `~5.7.2`, Vite `^5.4.21` (via lockfile), Tailwind CSS `^3.4.17`
- `@tanstack/react-query ^5.62.11`, `@tanstack/react-table ^8.20.6`, `@xyflow/react ^12.3.6`, `echarts ^5.6.0`
- `react-router-dom ^7.1.1`, `react-hook-form ^7.54.2`, `zod ^3.24.1`, `lucide-react ^0.469.0`, Radix UI primitives, `vitest ^2.1.8`, `eslint ^9.17.0`

---

## 3. Frontend Route-to-API Mapping (15 Routes)

| Route | Page Component | Primary Backend API Endpoints |
| :--- | :--- | :--- |
| `/` | `OverviewPage` | `/overview`, `/coverage`, `/summary`, `/audit-logs`, `/snapshots` |
| `/assessments` | `AssessmentsPage` | `/assessments` (`GET`, `POST`, `PATCH`, `POST /archive`) |
| `/data-sources` | `DataSourcesPage` | `/simulator/config` (`GET`, `PUT`), `/ingestion/submissions`, `/ingestion/submissions/{id}/reprocess`, `/ingestion/status` |
| `/assets` | `AssetInventoryPage` | `/assets`, `/investigate/search` |
| `/assets/:assetId` | `AssetDetailPage` | `/assets/{asset_id}`, `/coverage`, `/evidence`, `/finding-lifecycles/{id}` (`PATCH`), `/remediation` |
| `/attack-surface` | `AttackSurfaceMapPage` | `/attack-surface`, `/exposures`, `/assets/{asset_id}` |
| `/vulnerabilities` | `VulnerabilitiesPage` | `/vulnerabilities`, `/finding-lifecycles`, `/finding-lifecycles/{id}` (`PATCH`), `/ai/explain-finding` |
| `/configurations` | `ConfigurationsPage` | `/configurations`, `/finding-lifecycles`, `/finding-lifecycles/{id}` (`PATCH`), `/ai/explain-finding` |
| `/risk` | `RiskIntelligencePage` | `/risks`, `/correlations`, `/assets`, `/ai/explain-risk` |
| `/ai-assistant` | `AiAssistantPage` | `/ai/status`, `/ai/ask`, `/ai/summarize-assessment`, `/ai/compare-snapshots`, `/evidence` |
| `/history` | `ReconHistoryPage` | `/snapshots` (`GET`, `POST`), `/history/compare`, `/ai/compare-snapshots` |
| `/reports` | `ReportsPage` | `/reports` (`GET`, `POST`), `/reports/{id}`, `/reports/{id}/download`, `/reports/{id}/export` |
| `/agents` | `AgentManagementPage` | `/agents`, `/ingestion/submissions`, `/ingestion/status` |
| `/audit-logs` | `AuditLogsPage` | `/audit-logs` |
| `/settings` | `SettingsPage` | `/organization`, `/segments`, `/ai/status`, `/health` |

---

## 4. Existing vs. Missing Capability Matrix (Blueprint Alignment)

| Capability | Status | Baseline Evidence / Notes |
| :--- | :--- | :--- |
| Local FastAPI + SQLite + 37 ORM models | **EXISTING** | Verified `PRAGMA integrity_check = ok`, `0` initial assets. |
| Synthetic RFC 5737 simulator & IP reservation | **EXISTING** | Verified `simulate_agent.py --risk critical` -> `SRV-001` (`93/100 CRITICAL`). |
| Deterministic intelligence pipeline (`rtr.intelligence.v2.0`) | **EXISTING** | Normalizer, vuln, config, exposure, correlation (`RTR-CORR-001..004`), coverage (5 dims), lifecycle, remediation, summary. |
| Immutable snapshots & ReportLab A4 PDF + CSV/JSON exports | **EXISTING** | `AssetSnapshot`, `SnapshotAssetRecord`, `ReportRecord`, formula-neutralized exports. |
| Grounded AI with deterministic fallback & validation | **EXISTING** | `RTR_AI_ENABLED=false` default; snapshot-isolated; strict ID/claim validation. |
| Synthetic vs real asset separation in API serialization | **PARTIAL** | `Asset.is_synthetic` column exists, but `query_service.envelope()` and `serialize_assessment()` hardcode `isSynthetic: True`, and `serialize_asset()` omits `isSynthetic`. |
| Real Windows/Linux read-only endpoint agent (`agents/rtr-agent/`) | **MISSING** | No `agents/` package exists yet (`collector_mode="ENDPOINT_AGENT"` exists in schema only). |
| `rtr.observation.v3` signed envelope, nonce/sequence replay defense | **MISSING** | Only `rtr.observation.v2` with shared `X-Ingestion-Token` exists. |
| Device enrollment, per-device public keys, rotation, revocation, heartbeat/policy | **MISSING** | Only `SimulatedAgent` table exists (`GET /api/v1/agents`). |
| Live NVD/OSV/KEV/EPSS feeds & distro backport resolution | **MISSING** | Only 4-entry static `vulnerability_catalog.json` exists. |
| Versioned declarative configuration policy packs & exceptions | **PARTIAL** | `12` flat JSON rules exist (`configuration_rules.json`); no policy profiles/packs or exception approval/expiry workflow. |
| Risk engine v2 (KEV/EPSS, what-if API, strict policy versioning) | **PARTIAL** | `rtr.risk.v2.0` handles nullable factors cleanly, lacks KEV/EPSS inputs, org risk appetite, and non-mutating what-if endpoint. |
| Multi-asset graph & bounded NetworkX attack paths | **PARTIAL** | Host-level relationships exist; `networkx` is installed; no multi-host path synthesis/scoring/break-point analysis. |
| Posture drift anomaly rules & gated predictive trends | **PARTIAL** | `change_engine.py` records deltas; no anomaly detection, suppression windows, or forecast gating. |
| Accountable remediation tasks, SLA, verification, ITSM outbox | **PARTIAL** | `FindingLifecycle` + advisory grouping exist; no `RemediationTask`, SLA, or verification workflow. |
| Cryptographic audit hash chaining, signed report manifests, offline verifier | **MISSING** | `AuditEventRecord` and `ReportRecord` lack hash chains/signatures/verifier CLI. |
| OIDC/SSO, RBAC, tenant isolation, PostgreSQL + Alembic | **MISSING** | SQLite-only `ensure_schema_migrations()`; no human user auth or row-level tenant enforcement. |
| SIEM / ITSM / Cloud / Notification connectors | **MISSING** | No `backend/integrations/` package exists. |
| Production Docker/compose, observability, backup/restore, SBOM | **MISSING** | No `deploy/` or production readiness checks beyond `/health`. |

---

## 5. Historical Documentation Conflicts Identified

The following root markdown documents reflect **earlier development checkpoints** and conflict with the current source tree (they are retained for historical audit context and superseded by the current codebase):
- `PROJECT_AUDIT.md` — Pre-Phase 2 audit stating backend and simulator were not yet implemented (both are now implemented).
- `RECON_ENGINE_AUDIT.md` — Early audit stating `engine.py` was monolithic and lacked `normalizer.py`, `evidence_service.py`, `attack_surface.py` (all now modularized).
- `FINAL_GAP_ANALYSIS.md` — Pre-Phase B/C/D report listing `correlation_engine.py`, `coverage_engine.py`, `finding_lifecycle.py`, `remediation_engine.py`, AI, and ReportLab PDF services as missing (all now implemented and tested).
- `IMPLEMENTATION_PLAN.md` / `TASKS.md` — Early Phase 1/2 planning docs (referring to 6 rules / 13 routes vs current 12 rules / 15 routes).

---

## 6. Baseline Verification Results (2026-12-11)

| Check | Command | Result |
| :--- | :--- | :--- |
| Backend Pytest | `.\backend\.venv\Scripts\python.exe -m pytest -v` | **33 / 33 PASSED** (`24.99s`) |
| Frontend Typecheck | `npm run typecheck` (`tsc -b --noEmit`) | **0 errors** |
| Frontend Lint | `npm run lint` (`eslint .`) | **0 errors, 0 warnings** |
| Frontend Unit Tests | `npm test` (`vitest run`) | **2 files, 11 / 11 PASSED** (`1.76s`) |
| Frontend Production Build | `npm run build` (`tsc -b && vite build`) | **PASSED** (`dist/` built in `11.82s`) |
| Clean DB Check | `sqlite3` `PRAGMA integrity_check` & `SELECT COUNT(*) FROM assets` | `ok`, **`0` assets** |
| Simulator Smoke Test | Live `uvicorn` (`127.0.0.1:8011`) + `simulate_agent.py --risk critical` (with `NO_PROXY=127.0.0.1,localhost`) | `assetCount: 0 -> 1`, `SRV-001` (`AST-0001`), `93/100 CRITICAL`, `3` CVEs, `5` config failures |

*(Sandbox environment note: `http_proxy`/`https_proxy` in the shell intercepts raw `127.0.0.1` calls in Python `urllib` unless `NO_PROXY=127.0.0.1,localhost` is set.)*

---

## 7. Regression Test List (Preserved Across All Phases)

1. Clean empty DB initialization (`0` assets, `0` findings, seeded metadata/rules/catalog).
2. Non-development `RTR_INGESTION_TOKEN` rejection & `X-Ingestion-Token` constant-time auth.
3. `rtr.observation.v2` strict Pydantic bounds, chronological out-of-order protection, future timestamp rejection, idempotent `submission_id` retry & payload-hash conflict (`409`).
4. Assessment scope boundary & cross-assessment asset/agent isolation (`409`/`422`).
5. Deterministic intelligence pipeline: secret redaction in `EvidenceRecord`, `40/25/20/15` nullable risk scoring without `+4` correlation uplift, train-aware CVE matching, 5-dimension coverage (`empty` vs `not collected`, `None` risk coverage), correlation rules `RTR-CORR-001..004`, analyst lifecycle locks.
6. Immutable `AssetSnapshot` and `ReportRecord` isolation + ReportLab `%PDF-` + formula-neutralized CSV/JSON exports.
7. Snapshot-isolated AI fallback, 12+ intent routing, JSON-safe context truncation, `response_format` retry, and request-scoped hallucination rejection.
8. Simulator interactive/non-interactive profiles and `reset_demo.py` synthetic-only cleanup.

---

## 8. Risks & Proposed Phase 1 File Plan

### Key Risks Entering Phase 1
- `query_service.py` hardcodes `"isSynthetic": True` in `envelope()` and `serialize_assessment()`, and omits `isSynthetic` on `serialize_asset()`. Must be updated carefully without breaking existing frontend/test expectations for synthetic datasets.
- `Asset` has `UniqueConstraint("assessment_id", "primary_ip")` — real dual-stack or NAT/VPN endpoints could collide if two endpoints report the same local/NAT IP unless handled cleanly or documented in enrollment/normalization.
- Real OS telemetry collectors must **never** interpolate untrusted strings into shell commands, must run read-only with least privilege, and must keep outbound-only HTTP(S) transport.

### Proposed Phase 1 File Plan (`agents/rtr-agent/` + Backend/UI Synthetic Labeling)
- `red-team-recon/agents/rtr-agent/pyproject.toml` & `README.md` — Installable Python package `rtr-agent`
- `red-team-recon/agents/rtr-agent/rtr_agent/models.py` — Typed collector interface & `CategoryStatus` (`Complete|Partial|Empty|Failed|Unsupported|NotApplicable`)
- `red-team-recon/agents/rtr-agent/rtr_agent/collectors/base.py` — Abstract `BaseCollector` (`collect_os`, `collect_hardware`, `collect_software`, `collect_services`, `collect_processes`, `collect_network`, `collect_security_config`)
- `red-team-recon/agents/rtr-agent/rtr_agent/collectors/windows.py` — Read-only fixed PowerShell/CIM/WMI/registry collector (no untrusted string interpolation)
- `red-team-recon/agents/rtr-agent/rtr_agent/collectors/linux.py` — Read-only `/etc/os-release`, `uname`, `dpkg-query`/`rpm`, `systemctl`, `ss`, `/proc`, `ufw`/`sshd_config` collector
- `red-team-recon/agents/rtr-agent/rtr_agent/collectors/osquery_adapter.py` — Optional read-only `osqueryi --json` adapter behind `BaseCollector`
- `red-team-recon/agents/rtr-agent/rtr_agent/normalizer.py` — Maps collected host telemetry to `rtr.observation.v2` (`collector_mode="ENDPOINT_AGENT"`, `is_synthetic=False`)
- `red-team-recon/agents/rtr-agent/rtr_agent/queue.py` — Encrypted durable local SQLite/JSON offline queue with size/retention caps
- `red-team-recon/agents/rtr-agent/rtr_agent/transport.py` — Outbound-only HTTPS transport with exponential backoff + jitter & idempotent `submission_id`
- `red-team-recon/agents/rtr-agent/rtr_agent/cli.py` & `scheduler.py` — `rtr-agent run-once`, `rtr-agent daemon`, `rtr-agent diagnose`, `rtr-agent install/uninstall`
- `red-team-recon/agents/rtr-agent/installers/` — Windows service / scheduled task & Linux `systemd` least-privilege unit/installer scripts
- `red-team-recon/agents/rtr-agent/tests/` — Fixture unit tests (Windows/Linux/osquery), empty-vs-failed package manager tests, shell-injection negative tests, offline queue/retry/clock-skew contract tests
- Backend/Frontend updates: `ingestion.py` (support real non-RFC5737 IPs for `ENDPOINT_AGENT` inside authorized scopes while keeping RFC 5737 check for synthetic simulator), `query_service.py` (`isSynthetic` per asset & `collectorMode`), and subtle `Synthetic` vs `Real Agent` badge in `AssetInventoryPage.tsx`, `AssetDetailPage.tsx`, and `AgentManagementPage.tsx`.
