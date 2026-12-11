# RED TEAM RECON — Phase 2 Existing Project Audit (`PROJECT_AUDIT.md`)

**Audit Date:** December 6, 2026  
**Scope:** Full inspection of `red-team-recon/frontend/` and root documentation prior to Phase 2 Backend & Single-Command Simulator Integration.

---

## 1. Current Implementation Status
- **Frontend**: Complete React 18 + TypeScript + Vite + Tailwind + Radix UI + ECharts + React Flow + TanStack Query/Table application across 14 routes.
- **UI/UX**: Dark enterprise theme (`#0C1119` canvas, `16px` root, `276px`/`68px` sticky sidebar, `60.8px` TopNavigation, `48px` standard table rows) verified at `1366×768`, `1440×900`, and `1920×1080`.
- **Backend / Simulator**: Not yet implemented. All data originates from an in-browser deterministic fixture generator (`nexoraDataset.ts` + `reconMockService.ts`).

---

## 2. Confirmed Bugs & Architectural Issues

| ID | Category | File(s) & Line(s) | Confirmed Finding | Proposed Correction |
| :--- | :--- | :--- | :--- | :--- |
| **A** | Config / Architecture | `src/config/constants.ts:10`, `src/services/reconService.ts:22` | `VITE_DATA_MODE` defaults to `'mock'`; `reconService` routes to `reconMockService` whenever `dataMode !== 'api'`. | Remove mock runtime routing; default to live backend API (`http://127.0.0.1:8000/api/v1`) and surface explicit backend connection/error states. |
| **B** | Runtime Mock Dependency | `src/data/fixtures/nexoraDataset.ts`, `src/services/mock/reconMockService.ts` | Production code bundles 92/96/100-asset synthetic fixture generator and in-memory mock service into the runtime app. | Remove all runtime imports of `nexoraDataset.ts` and `reconMockService.ts`; relocate test-only fixtures to isolated test files (`tests/fixtures/`). |
| **C** | Coupled Types | `src/services/reconService.ts:3` | Production service imports `OverviewSummaryData` directly from `reconMockService.ts`. | Move `OverviewSummaryData` and API response interfaces into `src/types/domain.ts`. |
| **D** | Hardcoded IDs | `src/app/WorkspaceContext.tsx:23-24` | Hardcodes `defaultAssessmentId: 'ASM-2026-Q4-INT'` and `defaultSnapshotId: 'snap-2026-12-06'` in defaults and `localStorage`. | Resolve active assessment and `current` inventory context dynamically from backend `/assessments` and `/snapshots` responses; handle empty snapshot/asset states cleanly. |
| **E** | Stale/Invalid Context Fallback | `src/app/WorkspaceContext.tsx:71-75, 116-117`, `reconMockService.ts:127-130` | If an assessment has no snapshots, mock service falls back to unrelated snapshots; `WorkspaceContext` can hold a stale `assessmentId` / `snapshotId` while rendering `assessments[0]` / `snapshots[0]`. | Synchronize `assessmentId` & `snapshotId` explicitly when backend data arrives, clear invalid `localStorage` IDs, and keep snapshots strictly scoped to the selected assessment. |
| **F** | Query Gating on Snapshot ID | `src/hooks/useReconQueries.ts:57, 65, 81, 89, 97, 105` | `useOverviewQuery`, `useAssetsQuery`, `useAttackSurfaceQuery`, `useVulnerabilitiesQuery`, `useConfigurationsQuery`, and `useRisksQuery` disable fetching unless `snapshotId` is truthy (`enabled: Boolean(snapshotId)`). | Introduce a persistent `'current'` inventory context returned per assessment even when zero observations exist (`assetCount: 0`), so queries load zero-asset states immediately. |
| **G** | No Auto Refresh | `src/hooks/useReconQueries.ts` | No polling or revision-driven cache invalidation exists; simulator submissions require manual browser refresh. | Add ~3s polling on lightweight `GET /api/v1/ingestion/status` and invalidate current-inventory queries whenever `revision` increments (without resetting user filters/graph zoom). |
| **H** | Client-Only Audit Events | `src/services/reconService.ts:175-184` | `recordAuditEvent` is a no-op in API mode; audit logs only reflected browser session actions. | Persist authoritative audit events in backend SQLite for ingestion, analysis, assessments, and reports; read them from `GET /api/v1/audit-logs`. |
| **I** | Demo-Only Ingestion/Report Actions | `DataSourcesPage.tsx`, `ReportsPage.tsx`, `reconService.ts:89, 152, 162` | `registerDemoAsset`, `recordDemoImportBatch`, and `generateDemoReport` mutated client-only arrays; Data Sources allowed manual frontend-only asset creation. | Remove misleading local-only demo asset registration; connect Data Sources to real backend `GET /api/v1/ingestion/submissions` + `python simulate_agent.py` instructions, and connect Reports to `POST /api/v1/reports`. |
| **J** | Silent Empty Typecheck | `package.json:10`, `tsconfig.json:2` | `tsc --noEmit` with `"files": []` outputs **0 files checked** (confirmed via `npx tsc --noEmit --listFiles`). | Change `"typecheck"` script to `tsc -b --noEmit` (or `tsc -p tsconfig.app.json --noEmit && tsc -p tsconfig.node.json --noEmit`) so all app & Vite config files are checked. |
| **K** | ESLint Warning | `src/app/WorkspaceContext.tsx:143` | `react-refresh/only-export-components` warning due to exporting both `WorkspaceProvider` and `useWorkspace` / `TableDensity` from one file. | Separate `WorkspaceContext` / `useWorkspace` hook (`src/app/useWorkspace.ts`) and types (`src/app/workspaceTypes.ts`) from `WorkspaceProvider` component. |
| **L** | Large Single JS Bundle | `vite.config.ts`, `App.tsx` | Production bundle is ~`1,964 kB` in one chunk because all 14 pages, ECharts, and React Flow load eagerly. | Use `React.lazy` + `Suspense` route splitting in `App.tsx` and `manualChunks` (`echarts`, `xyflow`, `tanstack`, `radix`) in `vite.config.ts`. |
| **M** | Graph TDZ Regression Risk & Empty State | `src/components/graph/AttackSurfaceCanvas.tsx` | Previously hit `shownAssetIds` TDZ error; needs verification across 0, 1, 2, 5, 20 assets and missing observation fields. | Add explicit 0-asset empty guard, test edge cases (`0..20` assets, missing fields), and preserve graph viewport on polling updates. |
| **N** | Minor UI Polishing | `Selectors.tsx`, `AttackSurfaceCanvas.tsx`, `OverviewPage.tsx` | Long segment CIDRs truncate inside `188px` nodes; Priority table scrolls internally at 125% zoom (`1093px`). | Allow comfortable 2-line wrapping for segment CIDR subtitles inside graph nodes, keep controlled table scroll at 125% zoom, and revalidate selectors in browser. |

---

## 3. Phase 2 Integration Requirements
1. **Backend (`red-team-recon/backend/`)**: FastAPI + SQLAlchemy 2.x + SQLite + Pydantic + HTTPX + Pytest, bound to `127.0.0.1:8000`.
2. **Database**: Clean empty initial DB (`0` assets, `0` observations) with seeded workspace metadata (Organization, Default Assessment, 6 Segments, 6 Configuration Rules, Verified Vulnerability Reference Catalog).
3. **Ingestion Pipeline (`POST /api/v1/ingest`)**: Header credential auth (`X-Ingestion-Token`), schema version validation, scope check, idempotent `submission_id` deduplication, persistent sequential display IDs (`LAPTOP-001`, `AST-0001`), transactional persistence, deterministic Recon Intelligence Engine, and audit logging.
4. **Single-Command Simulator (`red-team-recon/simulate_agent.py`)**: `python simulate_agent.py` generates exactly one synthetic endpoint per execution (cycling across Windows 11 Dev, Ubuntu Engineering, Windows Admin, Linux IT Infra profiles), submits via HTTP to `/api/v1/ingest`, retries safely on timeout with the same `submission_id`, and prints clean structured terminal output.
5. **Safe Reset Utility (`red-team-recon/reset_demo.py`)**: Explicit confirmation required; deletes only synthetic observations & derived records while preserving workspace metadata and reference rules.
