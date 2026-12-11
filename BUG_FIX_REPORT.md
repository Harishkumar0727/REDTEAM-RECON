# RED TEAM RECON — Final Bug Fix & Stabilization Report

This report documents defects resolved across **Phase A Stabilization**, **End-to-End Integration**, and the **Final Release Stabilization Audit**. Each entry records its reproduction scenario, root cause, implemented fix, changed files, and verified regression result.

---

## 1. Phase A & E2E Stabilization Fixes (`GAP-01` .. `POLISH-01`)

| ID | Defect Summary | Reproduction Scenario | Root Cause | Fix Implemented | Files Changed | Regression Test & Verified Result |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GAP-01** | Re-ingestion erased historical findings and evidence rows. | Re-ingesting updated telemetry for `LAPTOP-001` wiped prior findings. | `engine.py` executed broad `delete(model)` across all rows for `asset_id`. | Added `observation_id`, `is_current`, and `superseded_at` across evidence & finding tables; prior rows flip to `is_current=False` while `includeHistorical=true` preserves provenance. | `backend/app/intelligence/engine.py`, `models/db_models.py`, `services/query_service.py` | `test_recon_engine.py::test_observation_lineage_and_chronology_guards` (**PASSED**). |
| **GAP-02** | Silent `50` fallback score & zero-finding incomplete hosts defaulted to `0`. | Ingesting an asset with missing network/config signals showed score `50` or `0`. | `risk_engine.py` substituted numeric defaults; `Asset.risk_score` was treated as `0`. | Implemented `compute_weighted_score()` active-weight normalization (`0..100`) and nullable `Asset.risk_score = None` (`Insufficient Evidence`). | `backend/app/intelligence/risk_engine.py`, `asset_priority.py` | `test_backend.py::test_risk_zero_exposure_unknown_exposure_and_zero_findings` (**PASSED**). |
| **GAP-03** | Out-of-order ingestion timestamps & IP counter fragility. | Submitting older timestamps overwrote newer asset state; concurrent runs risked IP collisions. | No chronological check on `collected_at`; volatile counter for simulator IPs. | Rejected future (`>5m`) & pre-2020 dates, preserved newer state on `HISTORICAL_OUT_OF_ORDER`, and added transactional `IpReservation`. | `backend/app/api/routes.py`, `services/ingestion_service.py`, `models/db_models.py` | `test_backend.py::test_concurrent_simulator_registrations_unique_ips` (**PASSED**). |
| **GAP-04** | Git `2.44.1` false-positive vulnerability match & basic CSV escaping gap. | Host running patched `Git 2.44.1` flagged `CVE-2024-32002`. | `vulnerability_catalog.json` lacked `fixed_versions` list; CSV lacked leading operator escaping. | Added `fixed_versions` JSON + train logic in `vulnerability_engine.py` and formula escaping in `export.ts` & `report_service.py`. | `data/reference/vulnerability_catalog.json`, `intelligence/vulnerability_engine.py`, `frontend/src/utils/export.ts` | `test_backend.py::test_vulnerability_version_boundaries_and_config_applicability` (**PASSED**). |
| **GAP-05** | `ReportsPage.tsx` showed static `"Jenkins LTS 2.440.1"` preview copy. | Viewing `/reports` displayed unrelated template text instead of generated report JSON. | Legacy static preview markup remained in `ReportsPage.tsx`. | Replaced static markup completely with live `useReportDetailQuery()` frozen `structuredReport` + ReportLab PDF & exports. | `frontend/src/pages/ReportsPage.tsx` | Verified live on `/reports` with `RPT-0001` & `test_phase_d_reports.py` (**PASSED**). |
| **GAP-06** | `PARTIALLY_COMPLETED` badge styling & stale Coverage query polling. | Failed/partial ingestion skipped coverage invalidation in React Query (`0%` stale UI). | `useReconQueries.ts` omitted `'coverage'` / `'correlations'` from `currentSnapshotKeys`. | Added semantic amber badge styling and `'coverage'`, `'correlations'`, `'exposures'`, `'evidence'` to live revision keys. | `frontend/src/pages/AgentManagementPage.tsx`, `frontend/src/hooks/useReconQueries.ts` | Verified live in browser (`0%` stale bug eliminated -> `100%/95%/100%/100%`). |
| **POLISH-01** | `Report ID` column wrapped tightly at `125%` zoom (`1093x614`). | Narrow viewport wrapped `RPT-0001` mid-token. | Table cell lacked `whitespace-nowrap`. | Applied `whitespace-nowrap` on Report ID cell in `ReportsPage.tsx`. | `frontend/src/pages/ReportsPage.tsx` | Verified cleanly across 5 browser viewports (`1366x768`, `1093x614`, `911x512`). |

---

## 2. Final Release Stabilization Audit Fixes (`REL-01` .. `REL-13`)

1. **REL-01 — Historical AI Snapshot Context Bleed**
   - **Defect Summary:** Historical `snapshotId` AI requests read current live findings/risks or ignored invalid snapshots.
   - **Reproduction:** Capture Snapshot A (2 hosts, firewalls enabled), ingest Host 3 (`firewall_status="disabled"`), capture Snapshot B, then ask `/api/v1/ai/ask` with `snapshotId=snap_a`.
   - **Root Cause:** `service.py` queried live `ConfigurationFinding.is_current`; `evidence_retriever.py` hardcoded `"current"` snapshot loading.
   - **Fix Implemented:** Enforced upfront `resolve_snapshot(db, assessment_id, snapshot_id)` (`404` on invalid snapshot) and switched all retrievers (`get_firewall_evidence`, `get_asset_findings`, `get_risk_explanation`, `get_remediation_recommendations`, `get_os_and_count_evidence`, `get_software_cve_evidence`) to `_load_snapshot_bundle(...)`.
   - **Files Changed:** `backend/app/ai/service.py`, `backend/app/ai/evidence_retriever.py`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_historical_ai_context_snapshots_reprocessing_and_rejection` (**PASSED** — Snap A reports `0` disabled firewalls, Snap B reports `1`, Snap-B findings under Snap A return `404`).

2. **REL-02 — Assessment-Wide AI Validator Replaced by Request-Specific Grounding Gate**
   - **Defect Summary:** External LLM outputs citing cross-request assets or fabricated counts/scores (`99 endpoints`, `CVSS 9.9`, fake CVEs) could pass narrative checks.
   - **Reproduction:** Inject an external LLM mock response containing fabricated `CVSS 9.9` and `99 endpoints` into `POST /api/v1/ai/ask`.
   - **Root Cause:** Validator queried whole-assessment IDs and stripped IDs silently without validating narrative scores/counts strictly against `raw_context`.
   - **Fix Implemented:** Added `extract_context_allowed_grounding(raw_context)` and `_find_unsupported_narrative_claims(...)`; external responses violating request grounding are rejected cleanly and replaced with `DeterministicFallbackProvider` + explicit `limitations` disclosure.
   - **Files Changed:** `backend/app/ai/response_validator.py`, `backend/app/ai/evidence_retriever.py`, `backend/app/ai/service.py`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_ai_intents_budgeted_context_and_strict_provider_validation` (**PASSED** — fabricated external response rejected to deterministic fallback).

3. **REL-03 — Removed Hardcoded `threat_score_cfg = 62` & Non-Nullable `0` Risk Factors + SQLite Migration**
   - **Defect Summary:** Failed configuration rules silently inserted `threatContextScore = 62`; unrecognized severity/criticality persisted `0` in `NOT NULL` columns.
   - **Reproduction:** Ingest an endpoint with disabled firewall (`RTR-CFG-001` FAIL) and inspect `GET /api/v1/risks`.
   - **Root Cause:** `risk_engine.py` hardcoded `threat_score_cfg: int = 62` and used `.get(..., 0)` against `nullable=False` columns in `db_models.py`.
   - **Fix Implemented:** Set `threat_score_cfg = None` (logging `"Baseline threat applicability context"` -> `85%` score coverage via dynamic weight normalization), preserved `None` on unrecognized severity/criticality, updated `db_models.py`, and implemented `ensure_schema_migrations()` to rebuild legacy SQLite `NOT NULL` tables non-destructively.
   - **Files Changed:** `backend/app/intelligence/risk_engine.py`, `backend/app/models/db_models.py`, `backend/app/database/migrations.py`, `backend/app/database/seed.py`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_risk_no_hardcoded_62_nullable_factors_coverage_and_catalog` (**PASSED** — verifies `threatContextScore is None`, `85%` coverage, exact formula math, and legacy SQLite upgrade `PRAGMA integrity_check = ok`).

4. **REL-04 — Report Snapshot Consistency, Mutual Filters & Scoped AI Narrative**
   - **Defect Summary:** Filtered or historical reports pulled current DB remediation items, leaked excluded `assetIds`, ignored `priorityLevels` on configs & `findingCategories` on risks, and embedded unfiltered assessment-wide AI summaries.
   - **Reproduction:** Create an `"Asset-Specific Assessment"` for Snap A filtering `assetIds=[a1]` and `findingCategories=["configuration"]` after ingesting `a3`.
   - **Root Cause:** `report_service.py` invoked live-DB `build_remediation_recommendations` and unfiltered `ai_summarize_assessment`.
   - **Fix Implemented:** Validated `findingCategories`/`priorityLevels` inputs (`422` on invalid values), filtered all sections uniformly, recalculated scoped remediation (`build_remediation_from_records`) & `_compute_filtered_coverage`, and passed scoped `precomputed_summary` into `ai_summarize_assessment()`.
   - **Files Changed:** `backend/app/services/report_service.py`, `backend/app/intelligence/remediation_engine.py`, `backend/app/intelligence/summary_engine.py`, `backend/app/ai/service.py`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_report_snapshot_filtering_scoped_ai_and_csv_ws_escaping` (**PASSED** — `a2`/`a3` absent from JSON/remediation/AI narrative; generated valid `%PDF-`).

5. **REL-05 — JSON-Safe Budgeted AI Context Truncation**
   - **Defect Summary:** `json.dumps(...)[:14000]` broke JSON syntax on large inputs without recording omission metadata.
   - **Reproduction:** Call `build_compact_ai_context` on 40 oversized records with `max_chars=3000`.
   - **Root Cause:** Raw string slicing instead of structured list shrinking.
   - **Fix Implemented:** Implemented `_shrink_largest_lists()` loop emitting guaranteed-valid JSON plus `totalMatchingRecords`, `includedRecordCount`, `omittedRecordCount`, `contextTruncated`, and `coverageLimitation`.
   - **Files Changed:** `backend/app/ai/context_builder.py`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_ai_intents_budgeted_context_and_strict_provider_validation` (**PASSED**).

6. **REL-06 — 5-Dimension Coverage, Empty vs. Missing Distinction & Train-Aware CVE Matching**
   - **Defect Summary:** Empty collected lists scored as uncollected; version parseability masqueraded as general vulnerability coverage; `0`-finding assets reported `100%` risk coverage inflating assessment means; OpenSSL `3.0.15` vs `3.1.x` required multi-train validation.
   - **Reproduction:** Ingest an endpoint with `10` packages (`2` catalog-tracked) or empty `installed_software=[]` under `"Complete"` collection.
   - **Root Cause:** `coverage_engine.py` checked `len(list) > 0` and returned `100` for empty risks; `vulnerability_engine.py` needed explicit train-aware `_is_version_affected()`.
   - **Fix Implemented:** Added `category_statuses` (`Collected`/`Empty`/`NotCollected`/`Failed`/`Unsupported`/`NotApplicable`), split 5 explicit vulnerability coverage sub-metrics (including `catalogProductCoveragePercent`), set `risk_factor_coverage_pct = None` at 0 findings (excluded from averages), and added `_is_version_affected()` train checks.
   - **Files Changed:** `backend/app/intelligence/coverage_engine.py`, `backend/app/intelligence/vulnerability_engine.py`, `backend/app/intelligence/normalizer.py`, `backend/app/schemas/ingestion.py`, `backend/app/services/query_service.py`, `frontend/src/pages/OverviewPage.tsx`, `frontend/src/pages/ReportsPage.tsx`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_risk_no_hardcoded_62_nullable_factors_coverage_and_catalog` (**PASSED** — `100%` collection on `emptyCollectedCategories`, `20%` catalog coverage vs `100%` parseability, `None` risk coverage).

7. **REL-07 — Removed Arbitrary `+4` Correlation Priority Uplift**
   - **Defect Summary:** `asset_priority.py` added `corr_uplift = 4` onto `max(valid_scores)`, inflating asset numeric priority scores.
   - **Reproduction:** Trigger `RTR-CORR-002` on a host and compare `asset.riskScore` vs highest finding `compositeScore`.
   - **Root Cause:** Artificial numeric uplift double-counted exposure/severity already baked into finding scores.
   - **Fix Implemented:** Computed `final_score = max(valid_scores)`, logged correlation rules in ordering rationale (`0 artificial numeric uplift applied`), and differentiated all 5 posture labels.
   - **Files Changed:** `backend/app/intelligence/asset_priority.py`.
   - **Regression Test & Result:** `test_final_release_stabilization.py::test_risk_no_hardcoded_62_nullable_factors_coverage_and_catalog` (**PASSED**).

8. **REL-08 — CSV Whitespace & Control-Character Injection Defense**
   - **Defect Summary:** `" =CMD(...)"` or `"\x01=1+1"` bypassed leading operator regex.
   - **Reproduction:** Pass `" =CMD|' /C calc'!A0"` or `"\x01=1+1"` to `sanitize_csv_cell` / `escapeCsv`.
   - **Root Cause:** Regex matched only index `0`.
   - **Fix Implemented:** Stripped leading whitespace & ASCII `< 32` control chars before checking `=`, `+`, `-`, `@`.
   - **Files Changed:** `backend/app/services/report_service.py`, `frontend/src/utils/export.ts`.
   - **Regression Test & Result:** `test_report_snapshot_filtering_scoped_ai_and_csv_ws_escaping` (**PASSED**) + `componentsAndStates.test.ts` (**PASSED**).

9. **REL-09 — Frontend AI Request Cancellation, Context Reset & Interactive Evidence Drawer**
   - **Defect Summary:** Switching assets or snapshots kept stale AI replies or unresolved slow requests; `EVD-*` tags were unclickable spans.
   - **Reproduction:** Query AI in Snapshot A, switch to Snapshot B mid-flight or inspect `EVD-*` chips.
   - **Root Cause:** Missing `AbortController`/sequence checks and missing evidence drawer modal handler.
   - **Fix Implemented:** Added `AbortController`, `requestSeqRef`, `useEffect` reset across scope & `revisionKey` props, retry button, interactive `EVD-*` `DetailDrawer`, and crisp 13–15px typography.
   - **Files Changed:** `frontend/src/components/security/AiAssistPanel.tsx`, `frontend/src/services/reconService.ts`.
   - **Regression Test & Result:** Verified via `componentsAndStates.test.ts` and live browser Snapshot A vs Snapshot B walkthrough.

10. **REL-10 — Asset Detail Consolidated from 14 Tabs to 7 Progressive Tabs**
    - **Defect Summary:** 14 horizontal tabs overflowed `1366x768` layouts.
    - **Reproduction:** Open `/assets/{id}` at `1366x768`.
    - **Root Cause:** Unwrapped 14-item flat `TabsList`.
    - **Fix Implemented:** Consolidated into 7 cohesive tabs (`Overview`, `System`, `Software`, `Network & Config`, `Findings & Risk`, `Correlations`, `Map & Evidence`) with `flex-wrap`.
    - **Files Changed:** `frontend/src/pages/AssetDetailPage.tsx`, `frontend/src/components/ui/tabs.tsx`.
    - **Regression Test & Result:** Verified in browser at `1366x768` (`maxTabRight = 1227.7`, `0` horizontal overflow) & `componentsAndStates.test.ts`.

11. **REL-11 — Rendered Visual PDF Quality Fixes**
    - **Defect Summary:** Long ISO timestamps squeezed narrow table cells, `"Software & Ver"` escaped twice (`&amp;`), `"Risk N/A"` & CJK text needed clean wrapping, and Evidence Appendix columns were cramped.
    - **Reproduction:** Render actual PNG pages from generated PDF bytes across 0/1/5-asset and filtered datasets.
    - **Root Cause:** Plain string formatting and narrow column widths in `pdf_generator.py`.
    - **Fix Implemented:** Added `_fmt_utc_short`, removed manual `&amp;` escape (handled by `saxutils.escape`), adjusted `Table` widths, and visually verified 7 rendered PDFs (`01_zero_assets.pdf`..`07_filtered_config.pdf`).
    - **Files Changed:** `backend/app/services/pdf_generator.py`.
    - **Regression Test & Result:** Rendered PDF visual inspection verified clean tables, bars, headers/footers, and `test_phase_d_reports.py` + `test_final_release_stabilization.py` (**PASSED**).

12. **REL-12 — Granular AI Intent Router & Explicit Unsupported Disclosure**
    - **Defect Summary:** Firewall queries collapsed to `disabled_firewalls`; unsupported out-of-scope questions silently returned assessment summaries.
    - **Reproduction:** Ask `"Which endpoints have enabled firewalls?"` or `"What is the CEO email address?"`.
    - **Root Cause:** Coarse keyword checks and permissive catch-all fallback in `intent_router.py`.
    - **Fix Implemented:** Separated `firewall_enabled`, `disabled_firewalls`, `firewall_unknown`, `firewall_coverage`, `firewall_changes`, `firewall_overview`, `software_cve_query`, `os_inventory`, `asset_counts`, `finding_lifecycle`, `asset_lookup`, `unsupported_question`, and `out_of_scope_safety`.
    - **Files Changed:** `backend/app/ai/intent_router.py`, `backend/app/ai/evidence_retriever.py`, `backend/app/ai/providers/deterministic_fallback.py`, `backend/app/ai/service.py`.
    - **Regression Test & Result:** `test_final_release_stabilization.py::test_ai_intents_budgeted_context_and_strict_provider_validation` (**PASSED**).

13. **REL-13 — OpenAI Adapter `response_format` Fallback, Secret Redaction & Provider Transparency**
    - **Defect Summary:** Local/compatible APIs rejecting `"response_format": {"type": "json_object"}` failed immediately; UI could not distinguish disabled AI from missing config.
    - **Reproduction:** Simulate HTTP 400 on `response_format` via `httpx.Client.post` mock; inspect `GET /api/v1/ai/status`.
    - **Root Cause:** Single-shot payload structure and boolean-only status flag.
    - **Fix Implemented:** Added `response_format` omission retry on `400`/`422`, `_redact_secrets` scrubbing bearer/API keys in error handling, server-side `assessmentId`/`snapshotId` enforcement, `aiState` (`AI_DISABLED`, `PROVIDER_NOT_CONFIGURED`, `PROVIDER_CONFIGURED`), `connectionVerified: false`, and hardened `.gitignore`.
    - **Files Changed:** `backend/app/ai/providers/configured_provider.py`, `backend/app/ai/service.py`, `red-team-recon/.gitignore`.
    - **Regression Test & Result:** `test_final_release_stabilization.py::test_ai_intents_budgeted_context_and_strict_provider_validation` (**PASSED**).

---

## 3. Black & Red Enterprise UI Transformation Fixes (`THEME-01` .. `THEME-06`)

1. **THEME-01 — Legacy Navy-Blue & Purple/Cyan Token Removal Across Workstation**
   - **Defect Summary:** Base canvas (`#0C1119`), sidebar (`#101722`), panels (`#151E2B`), elevated cards (`#1B2635`), borders (`#2C394A`), and accents (`#60A5FA`, `#38BDF8`, `#A78BFA`) clashed with RED TEAM RECON's obsidian black-and-red identity.
   - **Fix Implemented:** Unified `:root` CSS variables (`styles/globals.css`), `tailwind.config.ts`, `config/constants.ts`, `config/chartTheme.ts`, and `utils/formatters.ts` to `--background: #090909`, `--sidebar: #111111`, `--surface: #151515`, `--surface-elevated: #1C1C1C`, `--surface-selected: #361010`, `--border: #303030`, and `--primary: #DC2626`, removing every legacy navy/blue/purple/cyan hex across all UI components and 14 pages.
   - **Verification:** `Select-String` scan across `frontend/src/**/*.{ts,tsx,css}` confirmed zero remaining legacy navy/blue/purple/cyan hexes; verified visually at `1366x768` (`final_step_58.png`, `final_step_38.png`).

2. **THEME-02 — Accessible Red Branding & Active Sidebar Hierarchy (`Sidebar.tsx`, `Breadcrumbs.tsx`)**
   - **Fix Implemented:** Replaced generic slider icon with crimson `Shield` emblem, formatted wordmark (`RED TEAM` in `#EF4444` + `RECON` in `#F5F5F5`), styled active navigation with `#361010` background + `#DC2626` left bar + `#FF6666` icon, and preserved green (`#22C55E`) backend connectivity status pills in `TopNavigation.tsx`.
   - **Verification:** Visually verified across 15 views at `1366x768` with `0` console errors.

3. **THEME-03 — ECharts & React Flow Monochrome-Red Data Visualization (`chartTheme.ts`, `AttackSurfaceCanvas.tsx`)**
   - **Fix Implemented:** Replaced blue chart series with distinct silver (`#D4D4D4`), crimson (`#DC2626`), charcoal (`#737373`), amber (`#F59E0B`), and green (`#22C55E`) semantic colors; updated React Flow canvas to `#090909` with `#242424` neutral dots, `#151515` charcoal nodes, and `#DC2626`/`#361010` selected states.
   - **Verification:** Verified `OverviewPage` ECharts and `/attack-surface` node selection & `DetailDrawer` live in browser (`ff6e88ce`) plus `componentsAndStates.test.ts` (`7/7 PASSED`).

4. **THEME-04 — Interactive Controls, DataTable Selection & Risk Factor Bars (`ui/*`, `DataTable.tsx`, `RiskIntelligencePage.tsx`)**
   - **Fix Implemented:** Aligned focus rings (`#DC2626`), checkbox row selection (`#361010` dark crimson), crimson sort arrows, Criticality vs. Severity matrix (`rgba(220, 38, 38, 0.25)` hotspots vs. `#1C1C1C` / `#090909`), and red factor progress bars (`bg-[#DC2626]`).
   - **Verification:** Verified checkbox row selection (`/assets`), `Create Assessment` modal (`/assessments`), and `Weighted Factor Breakdown` drawer (`/risk`) live in browser.

5. **THEME-05 — AI Assist Panel Obsidian & Crimson Hierarchy (`AiAssistPanel.tsx`)**
   - **Fix Implemented:** Applied crimson `Cpu` badge, red `Ask` submit CTA, `#111111` suggestion pills with red hover border, `#361010` asset citation chips, interactive clickable `EVD-*` drawers, and `#22C55E` defensive recommendations block.
   - **Verification:** Verified live `Analyze Assessment` (`/`) and `Explain Finding` (`/vulnerabilities`).

6. **THEME-06 — White-Paper Black & Red PDF Print Branding + Table Micro-Widths (`pdf_generator.py`)**
   - **Fix Implemented:** Replaced `#0F172A` navy & `#2563EB` blue chart bars with `#111111` headers, `#DC2626` top rule & crimson `RED TEAM` branding, `_fmt_utc_short` cover timestamp, `33mm` `Applicability` column (`NEEDS_VERIFICATION` fits single-line), and `31mm` `Category` column (`SecurityConfiguration` fits single-line).
   - **Verification:** Rendered and visually inspected `after_pdf_sample.pdf` (`26,610` B) plus `test_phase_d_reports.py` & `test_final_release_stabilization.py` (**PASSED**).

---

## 4. Enterprise UX Decluttering & Information Architecture Fixes (`UX-01` .. `UX-06`)

1. **UX-01 — Incorrect Overview KPI Mapping (`OverviewPage.tsx`)**
   - **Defect Summary:** Overview's configuration failure card rendered `data.metrics.configurationFindings` (total evaluated checks) instead of `data.metrics.failedConfigurationChecks`.
   - **Fix Implemented:** Updated `Configuration Failures` card to render `data.metrics.failedConfigurationChecks` and stripped redundant `(Sim)` qualifiers and sublabels.
   - **Verification:** Live populated browser QA (`5` endpoints) verified KPI counts match backend metrics (`Assets = 5`, `Potential CVE Matches = 9`, `Configuration Failures = 7`, `High-Priority Findings = 12`).

2. **UX-02 — CLI Simulator Commands & Demo Disclaimers Leaking onto Operational Views (`SharedPrimitives.tsx`, `AttackSurfaceCanvas.tsx`, `AssessmentsPage.tsx`)**
   - **Defect Summary:** Empty states (`AwaitingIngestionPanel`, `AttackSurfaceCanvas`) displayed `python simulate_agent.py` tutorials on every operational screen; `AssessmentsPage.tsx` claimed `"No database persistence in Phase 1"` and `"local demonstration state only"` despite SQLite persistence.
   - **Fix Implemented:** Streamlined `AwaitingIngestionPanel` to a minimal empty prompt with a `View Data Sources` CTA, moved simulator CLI setup exclusively into `DataSourcesPage` (`Simulator Setup` accordion) and `SettingsPage` (`Methodology, Risk Policy & Database Maintenance`), and updated `AssessmentsPage` copy to reflect SQLite persistence.
   - **Verification:** `componentsAndStates.test.ts` (**PASSED**) + live 0-asset and 5-asset browser QA (`0` console errors).

3. **UX-03 — Dashboard Congestion & Missing Dedicated AI Assistant Route (`OverviewPage.tsx`, `AiAssistantPage.tsx`, `Sidebar.tsx`, `TopNavigation.tsx`)**
   - **Defect Summary:** Overview crowded 6 KPIs, 4 telemetry counters, 5 charts, an empty Recent Activity table, and the full AI chat panel onto one page while lacking a top-level AI Assistant navigation destination.
   - **Fix Implemented:** Added `/ai-assistant` (`AiAssistantPage.tsx`), added `AI Assistant` to `Sidebar` (`INTELLIGENCE`) and `TopNavigation`, relocated Asset Classification and Department charts to `AssetInventoryPage`, kept detailed trends on `ReconHistoryPage`, hid empty `Recent Activity`, and removed `AiAssistPanel` from default Overview.
   - **Verification:** Live browser QA verified Overview + `/ai-assistant` grounded query & evidence drawer (`0` console errors).

4. **UX-04 — Asset Detail Tab Fragmentation (`AssetDetailPage.tsx`)**
   - **Defect Summary:** Asset details split telemetry across 7 tabs with configurations placed inside the Network tab.
   - **Fix Implemented:** Reorganized into **6 cohesive tabs**: `Overview`, `System & Network`, `Software & Services`, `Security Findings` (vulnerabilities + baseline configuration/access policy), `Risk & Coverage`, and `Evidence & History`.
   - **Verification:** Live browser click-through across all 6 tabs on `LAPTOP-001` (`0` layout or runtime errors).

5. **UX-05 — Native `<select>` Multi-Line Wrapping / Clipping (`input.tsx`, `Selectors.tsx`, `DataSourcesPage.tsx`)**
   - **Defect Summary:** Initial empty-state browser inspection flagged 2-line wrapping inside top-bar `SnapshotSelector` (`Current Inventory (Live DB) (0)`) and slight bottom clipping on `DataSourcesPage` (`Simulator Target Assessment`).
   - **Fix Implemented:** Added `truncate whitespace-nowrap` to `NativeSelect` (`components/ui/input.tsx`), widened `SnapshotSelector` (`w-[225px] 2xl:w-[245px]`), and widened `Simulator Target Assessment` (`w-full sm:w-[320px]`).
   - **Verification:** Re-verified live in Part 2 browser QA at `1366x768`: both `<select>` controls render cleanly on a single line without wrapping or vertical clipping.

6. **UX-06 — ESLint Hook Dependency Warning (`ReconHistoryPage.tsx`)**
   - **Defect Summary:** Unmemoized `trend` array triggered a `react-hooks/exhaustive-deps` ESLint warning.
   - **Fix Implemented:** Wrapped `trend` initialization in `useMemo(() => overviewQuery.data?.data?.historicalTrend ?? [], [overviewQuery.data])`.
   - **Verification:** `npm run lint` passed with **0 errors and 0 warnings**.

---

## 5. Interactive Profile Simulator & Reporting Stabilization Fixes (`SIM-01` .. `SIM-05`)

1. **SIM-01 — Zero-Risk Low Asset Hidden Behind Empty Findings Guard (`RiskIntelligencePage.tsx`)**
   - **Defect Summary:** Generating a Low (`0/100`) asset with zero CVE/configuration findings rendered the `AwaitingIngestionPanel` empty state on `/risk` instead of showing the assessed Low asset.
   - **Root Cause:** `RiskIntelligencePage.tsx` gated empty-state rendering on `risks.length === 0` rather than `assets.length === 0`.
   - **Fix Implemented:** Changed empty-state gating to `assets.length === 0`, added an `Asset Priority Distribution` summary strip (`Critical`, `High`, `Medium`, `Low`, `Insufficient Evidence`) plus `Insufficient Evidence` filter support, and added clear empty-finding table messaging when `Low (0)` assets exist without scored findings.
   - **Verification:** Verified live in browser (`0 -> 1` Low `LAPTOP-001` renders `Low: 1` cleanly on `/risk`).

2. **SIM-02 — Incorrect SQLAlchemy Timestamp Column in Asset Provenance Lookup (`query_service.py`)**
   - **Defect Summary:** `serialize_asset()` referenced `AssetObservation.collected_at.desc()`, raising `AttributeError` when hydrating asset provenance.
   - **Root Cause:** `AssetObservation` stores observation timestamps in `observed_at` rather than `collected_at`.
   - **Fix Implemented:** Updated `serialize_asset()` to order by `AssetObservation.observed_at.desc()` when extracting `syntheticProfileProvenance`.
   - **Verification:** Verified across `test_simulator_profiles.py` (`7/7 PASSED`) and live `Asset Details -> Evidence & History`.

3. **SIM-03 — Budgeted AI Context List Truncation Causing Under-Reported Priority Comparison Counts (`evidence_retriever.py`, `deterministic_fallback.py`)**
   - **Defect Summary:** On 20-endpoint inventories (`5 Low / 5 Medium / 5 High / 5 Critical`), asking `"Compare the Low and Critical assets."` returned `"8 asset(s) match"` instead of `"10 asset(s) match"`.
   - **Root Cause:** `build_compact_ai_context()` shrunk `matchedAssets` from 10 items to 8 items under the character budget, and `deterministic_fallback.py` read `len(matched)` instead of a scalar pre-truncation count.
   - **Fix Implemented:** Emitted scalar `matchedAssetCount` inside `get_priority_intelligence_evidence()` and read `data.get("matchedAssetCount", len(matched))` in `deterministic_fallback.py` (also fixing `list(dict.fromkeys(...))[:12]` parentheses in `priority_configurations`).
   - **Verification:** `test_simulator_profiles.py::test_repeated_twenty_endpoint_mixed_profile_validation_reports_and_ai` (**PASSED**, reports exact `10 asset(s) match`).

4. **SIM-04 — Flaky Two-Character Hex Substring Assertion (`test_final_release_stabilization.py`)**
   - **Defect Summary:** `assert "a3" not in json.dumps(sr)` intermittently failed (`1`-in-`8` runs) whenever random `uuid4()` asset/evidence IDs happened to contain hex characters `"a3"` (e.g., `502e4536-...-9a3b-...`).
   - **Fix Implemented:** Replaced `"a3"` check with explicit excluded asset ID and hostname assertions (`assert a3 not in json.dumps(sr) and "LAPTOP-003" not in json.dumps(sr)`).
   - **Verification:** Full backend suite `pytest -v` (**33 / 33 PASSED**).
