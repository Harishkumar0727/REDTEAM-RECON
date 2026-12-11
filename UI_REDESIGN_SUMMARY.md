# RED TEAM RECON — Black & Red UI Redesign Summary

This document summarizes the visual and architectural transformation converting the legacy navy-blue (`#0C1119` / `#151E2B` / `#60A5FA`) workspace into an obsidian black-and-red enterprise cybersecurity platform without modifying backend intelligence logic or API contracts.

---

## 1. Centralized Design System & Core Components Updated

- **CSS & Tailwind Tokens:** Updated `frontend/src/styles/globals.css`, `frontend/tailwind.config.ts`, `frontend/src/config/constants.ts`, `frontend/src/utils/formatters.ts`, and `frontend/src/config/chartTheme.ts` to unified `--background: #090909`, `--sidebar: #111111`, `--surface: #151515`, `--surface-elevated: #1C1C1C`, `--surface-hover: #242424`, `--surface-selected: #361010`, `--border: #303030`, and `--primary: #DC2626` tokens.
- **UI Primitives (`frontend/src/components/ui/*`):** Migrated `button.tsx`, `input.tsx`, `dialog.tsx`, `tabs.tsx`, and `primitives.tsx` (`Switch`, `TooltipContent`) to `#DC2626` primary CTAs, `#DC2626` focus rings, neutral charcoal secondary/outline buttons, and crimson active tab indicators (`border-[#DC2626] bg-[#361010]/40`).
- **Navigation Shell (`Sidebar.tsx`, `TopNavigation.tsx`, `Breadcrumbs.tsx`, `Selectors.tsx`, `ApplicationShell.tsx`):** Added minimal crimson `Shield` logo badge + **`RED TEAM`** (`#EF4444`) **`RECON`** (`#F5F5F5`) wordmark; dark-red (`#361010`) active navigation with red left accent bar; preserved green `Live` backend connectivity pills.
- **Shared Modules:** Updated `SharedPrimitives.tsx` (`PageHeader`, `MetricPanel`, `FilterToolbar`, `DetailDrawer`, `EmptyState`, `AwaitingIngestionPanel`, `ErrorState`, `LoadingSkeleton`, `ConfirmationDialog`, `ExportMenu`), `SecurityIndicators.tsx` (`SeverityIndicator`, `PriorityIndicator`, `VerificationIndicator`, `ConfigResultIndicator`, `CollectionStatusIndicator`, `DataSourceIndicator`, `AssetLink`, `EvidencePanel`), `DataTable.tsx` (charcoal rows `#151515`, elevated `#1C1C1C` sticky headers, `#361010` selected row, crimson sort icons), `ChartPanel.tsx`, and `AiAssistPanel.tsx`.
- **Attack Surface Graph (`AttackSurfaceCanvas.tsx`, `GraphLegend.tsx`):** Converted React Flow canvas to `#090909` with `#242424` neutral dots, `#151515` charcoal infrastructure nodes, `#DC2626` / `#361010` selected-node border/fill, neutral `#737373` default edges, `#DC2626` vulnerability edges, `#F59E0B` config failure edges, and dark monochrome `Controls`/`MiniMap`.
- **Print-Ready PDF Branding (`backend/app/services/pdf_generator.py`):** Replaced legacy `#0F172A` navy & `#2563EB` blue bars with `#111111` charcoal headers, `#DC2626` red header divider + crimson `RED TEAM` branding, and crimson vs. charcoal `VerticalBarChart` bars on crisp white print paper.

---

## 2. Application Views Covered (16 Routes Including Dedicated AI Assistant)

1. Overview (`OverviewPage.tsx`): Compact header + `InfoHint`, 4 primary KPIs (`failedConfigurationChecks` bug fixed), `Attack Surface` preview, `Priority Assets` (Top 5), `Finding Severity` + conditional `Historical Trend`, `Assessment Coverage` summary, `Priority Findings` (Top 5), and conditional `Recent Activity`.
2. Assessments (`AssessmentsPage.tsx`): SQLite-persisted engagement management with corrected copy.
3. Data Sources (`DataSourcesPage.tsx`): Ingestion pipeline summary & history first + collapsible `Simulator Setup` accordion (`python simulate_agent.py` kept strictly here and in Settings maintenance).
4. Assets (`AssetInventoryPage.tsx`): Filterable directory + relocated `Asset Classification & Department Breakdown` charts inside collapsible section.
5. Asset Details — streamlined **6 cohesive workspace tabs** (`AssetDetailPage.tsx`: `Overview`, `System & Network`, `Software & Services`, `Security Findings`, `Risk & Coverage`, `Evidence & History`).
6. Attack Surface (`AttackSurfaceMapPage.tsx`): Interactive React Flow map without repeated `(Sim)` noise.
7. Vulnerabilities (`VulnerabilitiesPage.tsx`): Concise header + `InfoHint` disclaimer, clean table & drawer.
8. Configuration (`ConfigurationsPage.tsx`): Concise header + `InfoHint` Unknown-vs-Failed distinction, department posture & rule table.
9. Risk Intelligence (`RiskIntelligencePage.tsx`): Weighted risk matrix, top assets & breakdown drawer.
10. **AI Assistant (`AiAssistantPage.tsx`, `/ai-assistant`)**: Dedicated analyst workspace accessible from Sidebar (`INTELLIGENCE`) and Top Navigation bar, with collapsible `Evidence Scope & Grounding Policy`.
11. History (`ReconHistoryPage.tsx`): Includes `Historical Snapshot Trend` chart alongside snapshot comparison window & deltas table.
12. Reports (`ReportsPage.tsx`): Clean immutable preview, ReportLab PDF export, CSV/JSON export.
13. Agent Management (`AgentManagementPage.tsx`): Compact metrics + collapsible `Ingestion Communication Pipeline` + agent registry.
14. Audit Logs (`AuditLogsPage.tsx`): Concise audit event ledger & drawer.
15. Settings (`SettingsPage.tsx`): Workspace preferences, backend connectivity, live AI provider status, and collapsible `Methodology, Risk Policy & Database Maintenance`.

---

## 3. Before-and-After Visual Verification References

- **Before Decluttering Screenshots (Black & Red Multi-Widget Baseline):**
  - Pre-declutter Overview (`1366x768`, 3 assets): [final_step_58.png](file:///C:/Users/vishv/.gemini/antigravity/brain/30c55245-a91d-42fe-a6af-9b1a432b1ff2/browser_evidence/ff6e88ce-6690-4888-b0c0-bd15102e0c9a/final_step_58.png)
  - Pre-declutter Asset Detail 7-Tab Workspace (`1366x768`): [final_step_38.png](file:///C:/Users/vishv/.gemini/antigravity/brain/30c55245-a91d-42fe-a6af-9b1a432b1ff2/browser_evidence/ff6e88ce-6690-4888-b0c0-bd15102e0c9a/final_step_38.png)
- **After Decluttering Verification (Host-Observed Browser Session):**
  - End-of-QA Decluttered View (`1366x768`): [final_step_52.png](file:///C:/Users/vishv/.gemini/antigravity/brain/30c55245-a91d-42fe-a6af-9b1a432b1ff2/browser_evidence/a0cd6e96-9099-4b6b-9194-51841ee60145/final_step_52.png)
- **Audit Reference:** See [UI_DECLUTTER_AUDIT.md](file:///c:/Users/vishv/Downloads/RED%20TEAM%20RECON/UI_DECLUTTER_AUDIT.md).
