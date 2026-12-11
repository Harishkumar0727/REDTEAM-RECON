# RED TEAM RECON — Final Repository Audit & Gap Analysis

**Audit Date:** 2026-12-06  
**Baseline State Audited:** Core Recon Intelligence Engine v2.0 (`rtr.intelligence.v2.0`)  
**Audited Baseline Verification:**
- Backend Pytest: `16 / 16 passed` (`test_backend.py` + `test_recon_engine.py`)
- Frontend checks (`typecheck`, `lint`, `vitest run`, `vite build`): Executing baseline verification sweep

---

## 1. Confirmed Defects (Reproduced / Observed in Source Code)

| ID | Severity | Affected Files | Confirmed Defect & Root Cause |
| :--- | :---: | :--- | :--- |
| **GAP-01** | **Critical** | `backend/app/intelligence/engine.py`, `models/db_models.py`, `ingestion_service.py` | **Historical Evidence Erasure**: `run_recon_intelligence_for_asset()` deletes all prior `RiskAssessment`, `InfrastructureRelationship`, `VulnerabilityFinding`, `ConfigurationFinding`, `AttackSurfaceExposure`, and `EvidenceRecord` rows (`filter(asset_id == asset.id).delete()`) on every new observation, destroying historical evidence lineage (`OBS-*` -> `EVD-*`) outside frozen snapshots. |
| **GAP-02** | **High** | `backend/app/intelligence/engine.py`, `risk_engine.py`, `models/db_models.py`, frontend pages | **Misleading Zero Risk Defaults & Fallback Coercion**: Unassessed or zero-finding assets default `asset.risk_score = 0` and `"Low"`, conflating `Insufficient Evidence` / `Not Assessed` with `Assessed - No Findings`. `compute_weighted_score()` uses silent fallbacks (`SEVERITY_SCORES.get(severity, 50)`, `CRITICALITY_SCORES.get(criticality, 50)`) rather than strict validation and unknown handling. |
| **GAP-03** | **High** | `backend/app/services/ingestion_service.py`, `schemas/ingestion.py` | **Unordered Observation Overwrites & Unsafe Historical Reprocessing**: An older `collected_at` submission arriving later overwrites `Asset.last_observed_at` and current observations; far-future timestamps are not validated/rejected; `reprocess_submission()` replaces current normalized asset state even when targeting a superseded older submission. |
| **GAP-04** | **High** | `frontend/src/pages/ReportsPage.tsx`, `backend/app/services/query_service.py` | **Hardcoded Report Text & Live-Metric Contamination**: `ReportsPage.tsx` prints static strings (`"OpenSSL 3.0.11, OpenSSH 8.9p1, and Jenkins LTS 2.440.1... Phase 2"`). Selecting historical reports displays live `overviewQuery` metrics instead of frozen report-specific data. Backend lacks ReportLab PDF generation and structured report snapshots. |
| **GAP-05** | **Medium** | `frontend/src/utils/export.ts`, `frontend/src/pages/AssetInventoryPage.tsx` | **CSV Formula Injection Risk & Residual File Prefix**: `escapeCsvCell` quotes commas/quotes/newlines but does not guard leading `=`, `+`, `-`, `@`, `\t`, `\r` formula characters. `AssetInventoryPage.tsx` still names CSV exports `nexora_assets_*.csv`. |
| **GAP-06** | **Medium** | `backend/app/intelligence/engine.py`, `frontend/src/pages/AgentManagementPage.tsx` | **Incomplete Processing vs. Coverage Separation**: Missing config rules (`UNKNOWN`) leave `analysis_status == "COMPLETED"` without surfacing separate assessment coverage indicators (`collection`, `config`, `vulnerability`, `risk`). `AgentManagementPage.tsx` highlights any status other than `accepted`/`completed` as error red (`PARTIALLY_COMPLETED` miscolored). |

---

## 2. Verified Catalog & Configuration Audit Findings

- **Catalog (`data/reference/vulnerability_catalog.json`)**:
  - `CVE-2024-6387` (`OpenSSH Server`, `8.5p1–9.7p1`, fixed `9.8p1`, CVSS `3.1` `8.1`) — Accurate against NVD & OpenSSH advisory; requires explicit distro backport uncertainty (`NEEDS_VERIFICATION` / unknown applicability when distro patch metadata is unavailable).
  - `CVE-2024-5535` (`OpenSSL`, `3.0.0–3.0.14`, fixed `3.0.15`, CVSS `3.1` `9.1` CISA-ADP) — Verified; runtime API invocation note retained.
  - `CVE-2023-38545` (`curl`, `7.69.0–8.3.0`, fixed `8.4.0`, CVSS `3.1` `9.8`) — Verified.
  - `CVE-2024-32002` (`Git`, `2.40.0–2.45.0`, fixed `2.45.1`, CVSS `3.1` `9.0`) — Verified; maintenance branch fixes (`2.44.1`, `2.43.4`, etc.) noted, meaning versions `2.44.1` or `2.43.4` inside `<= 2.45.0` require patch/backport verification rather than claiming confirmed vulnerability.
- **Version Comparison (`backend/app/intelligence/version_utils.py`)**:
  - Needs explicit allowance for maintenance train fixed versions (e.g., Git `2.44.1` is patched for `CVE-2024-32002` even though `2.44.1 <= 2.45.0`!). Let's explicitly encode `patched_versions_list` / maintenance fix exclusions cleanly or annotate as `NEEDS_VERIFICATION` / non-vulnerable when matching exact upstream fixed point releases!
- **Simulator Reservation (`backend/app/services/ingestion_service.py`)**:
  - `_RESERVED_IPS` currently uses in-memory dict with 30s TTL (single-worker uvicorn requirement). Database-backed `ip_reservations` table or explicit documented single-worker lease + atomic sequence check can make reservation durable across worker restarts without distributed complexity.

---

## 3. Missing Capabilities (Phases B, C, D, E Scope)

1. **Phase B — Advanced Intelligence (`backend/app/intelligence/`)**:
   - Missing `correlation_engine.py`, `coverage_engine.py`, `finding_lifecycle.py`, `remediation_engine.py`, `asset_priority.py`, `summary_engine.py`.
   - Missing parameterized backend multi-dimension infrastructure search endpoint and analyst finding workflow state transitions (`Open | Under review | Resolved based on evidence | Accepted risk | Not applicable | No longer assessed`).
2. **Phase C — Evidence-Grounded AI (`backend/app/ai/`)**:
   - Missing `AI_ENABLED` / OpenAI-compatible provider adapter, allowlisted read-only retrieval functions, prompt-injection-resistant context builder, evidence-ID validator, deterministic fallback engine labeled `"Rule-based analysis — AI provider unavailable."`, and `/api/v1/ai/*` endpoints.
   - Frontend `AiAssistPanel.tsx` lacks question input, suggested prompts, citations, provenance badge, and contextual launch actions across asset/finding/history/report views.
3. **Phase D — Professional Reporting (`backend/app/services/report_service.py` / `pdf_generator.py`)**:
   - Missing server-side ReportLab A4 PDF generation, 5 full report types, frozen structured report persistence (`ReportRecord` + structured sections), PDF download endpoint (`/download`), filtered report export endpoint (`/export`), and immutable historical report preview UI.
4. **Phase E — Final Polish, Benchmarks & Academic Presentation**:
   - Missing benchmark harness (0 / 1 / 5 / 20 endpoints), security review checklist, PowerPoint presentation (`PPTX` + speaker notes), faculty demo script, viva Q&A, clean packaging manifest, and updated architecture/user documentation suite.
