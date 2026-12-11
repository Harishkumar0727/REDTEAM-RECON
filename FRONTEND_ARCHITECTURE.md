# RED TEAM RECON — Frontend Architecture

## Layer Responsibilities

1. **`src/types/domain.ts`**: Strict TypeScript domain models shared across fixtures, mock services, API client responses, and UI components.
2. **`src/data/fixtures/nexoraDataset.ts`**: Deterministic synthetic dataset generator for **NEXORA TECHNOLOGIES** producing internally consistent snapshots (`snap-2026-12-01`: 92 assets, `snap-2026-12-03`: 96 assets, `snap-2026-12-06`: 100 assets).
3. **`src/services/api/client.ts`**: Typed HTTP client wrapper (`HttpApiClient`) honoring `VITE_API_BASE_URL` for Phase 2 FastAPI integration.
4. **`src/services/mock/reconMockService.ts`**: In-memory demonstration service returning API-shaped `ApiResponse<T>` envelopes and supporting local demo mutations (assessments, manual demo assets, import previews, report previews, audit events).
5. **`src/services/reconService.ts`**: Environment-switched facade (`VITE_DATA_MODE=mock | api`). UI pages and hooks interact exclusively through `reconService` / `useReconQueries.ts` and never import raw fixture arrays directly.
6. **`src/hooks/useReconQueries.ts`**: TanStack Query hooks with structured query keys and automatic cache invalidation after local demo mutations.
7. **`src/app/WorkspaceContext.tsx`**: Global organization/assessment/snapshot selection, global search state, and `localStorage`-backed display preferences.
8. **`src/components/`**:
   - `layout/`: `ApplicationShell`, collapsible `Sidebar`, `TopNavigation`, `Breadcrumbs`, `AssessmentSelector`, `SnapshotSelector`.
   - `charts/`: `ChartPanel` and `ResizeObserver`-aware `EChartBox`.
   - `tables/`: Generic TanStack `DataTable` with sorting, pagination, column visibility, row selection, and density support.
   - `graph/`: React Flow `AttackSurfaceCanvas` and `GraphLegend` supporting progressive segment/asset expansion and edge evidence inspection.
   - `security/`: `SeverityIndicator`, `PriorityIndicator`, `VerificationIndicator`, `ConfigResultIndicator`, `DataSourceIndicator`, `EvidencePanel`, `AiAssistPanel`, and shared primitives (`MetricPanel`, `DetailDrawer`, `FilterToolbar`, `ExportMenu`, `ConfirmationDialog`).
