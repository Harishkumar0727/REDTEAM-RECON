# UI Decluttering & Information Architecture Audit

## Executive Summary

Following the Black-and-Red enterprise visual transformation, a full UX and copy audit of `red-team-recon/frontend/src` identified substantial visual clutter, redundant text, repeated `(Sim)`/`(Simulated)` qualifiers, academic/tutorial copy on operational screens, misplaced setup blocks, and overcrowded multi-panel dashboards.

This audit maps each defect to its corrective action while strictly preserving the 80% black/charcoal (`#090909`–`#1C1C1C`), 15% white/neutral gray (`#F5F5F5`–`#858585`), and 5% red (`#DC2626`/`#EF4444`/`#361010`) theme, backend APIs, and evidence provenance.

---

## Audit Findings by Component & Page

### 1. Shared Primitives & Navigation (`SharedPrimitives.tsx`, `SecurityIndicators.tsx`, `Sidebar.tsx`, `TopNavigation.tsx`, `Breadcrumbs.tsx`)
- **Clutter Found:**
  - `AwaitingIngestionPanel` displayed `python simulate_agent.py`, environment explanations, and CLI tutorial boxes directly inside empty operational pages (`Overview`, `Asset Inventory`, `Attack Surface`, `Vulnerabilities`, `Configurations`, `Risk`, `History`, `Reports`).
  - `TopNavigation` and page banners repeated verbose context chips and `Synthetic` suffixes across KPIs, section titles, and table headers.
  - `Sidebar` grouped items under verbose headers (`SECURITY INTELLIGENCE`, `ASSESSMENT ANALYTICS`) and lacked direct dedicated navigation for **AI Assistant**.
- **Action:**
  - Simplify `AwaitingIngestionPanel` to a minimal centered state (`No assets discovered.`, `Waiting for infrastructure observations.`, `View Data Sources` button) — keep CLI instructions strictly in `DataSourcesPage` (`Simulator Setup` accordion).
  - Add a reusable `InfoHint` tooltip/popover primitive for secondary definitions instead of persistent paragraphs.
  - Reorganize `Sidebar` into clean product sections: `WORKSPACE` (`Overview`, `Assessments`, `Data Sources`), `RECONNAISSANCE` (`Assets`, `Attack Surface`), `INTELLIGENCE` (`Vulnerabilities`, `Configuration`, `Risk Intelligence`, `AI Assistant`), `ANALYSIS` (`History`, `Reports`), `ADMINISTRATION` (`Agent Management`, `Audit Logs`, `Settings`).
  - Add dedicated `/ai-assistant` route (`AiAssistantPage.tsx`) and header shortcut button.

### 2. Overview Dashboard (`OverviewPage.tsx`)
- **Clutter & Defects Found:**
  - **KPI Mapping Bug:** `OverviewPage.tsx:308` rendered `data.metrics.configurationFindings` (total evaluated checks) instead of `data.metrics.failedConfigurationChecks` under `Config Failures`.
  - Redundant `(Sim)` suffixes on 3 KPI labels (`Assets (Sim)`, `Config Failures (Sim)`, `High Priority (Sim)`) and verbose sublabels (`Endpoints in active slice`, `Potential CVE matches`, `Baseline policy checks`, `Requiring triage`) despite a global synthetic provenance indicator.
  - Verbose intro paragraph (`Summary of the active internal assessment...`), duplicated context strip (Assessment/Organization/Boundary/Lead/Snapshot/Submissions/Latest Ingestion), and oversized `Refresh Intelligence` CTA.
  - Secondary telemetry strips (Installed Software / Observed Services / Config Checks / Submissions) plus an inline `python simulate_agent.py` command banner stacked above charts.
  - Five separate analytics charts competing on Overview (`Asset Classification`, `Finding Severity`, `Department Overview`, `Historical Trends`, and `Assessment Coverage` grid), plus full embedded `AiAssistPanel` at the bottom.
- **Action:**
  - Compact Overview header: title `Overview`, compact active assessment context + `Info` popover (boundary, org, lead, submissions, last ingestion), snapshot indicator, single `Synthetic Data` pill, compact `Refresh` button.
  - Clean 4 KPI cards (`Assets`, `Potential CVE Matches`, `Configuration Failures` -> fixed to `failedConfigurationChecks`, `High-Priority Findings`).
  - Core layout focused on analyst decision flow:
    1. **Attack Surface** preview (`View Map`) + **Priority Assets** (Top 5, `View All`).
    2. **Finding Severity** primary chart + compact **Historical Trend** card (only rendered when multi-snapshot trend exists; empty/single-snapshot states avoid fake/empty trend clutter).
    3. Compact **Assessment Coverage** summary (`View Details`) + **Priority Findings** (Top 5: `Finding`, `Asset`, `Severity`, `Priority`, `View All`).
    4. Compact **Recent Activity** list (auto-hidden when empty).
  - Relocate **Asset Classification** and **Department Overview** charts to `AssetInventoryPage`; keep detailed multi-metric trend charts on `ReconHistoryPage`.
  - Remove `AiAssistPanel` and inline simulator terminal boxes from Overview (access via dedicated `/ai-assistant` route and contextual pages).

### 3. Asset Inventory (`AssetInventoryPage.tsx`) & Asset Details (`AssetDetailPage.tsx`)
- **Clutter Found:**
  - `AssetInventoryPage`: Repeated explanatory paragraphs and inline filter bars competing with the primary asset directory; missing overview classification charts relocated from Overview.
  - `AssetDetailPage`: Fragmented into **7 tabs** (`Overview`, `System`, `Network`, `Software & Services`, `Findings`, `Risk & Intelligence`, `Evidence & History`) with repeated evidence/methodology prose blocks and dense banners.
- **Action:**
  - `AssetInventoryPage`: Clean title + compact metrics (`Workstations`, `Servers`, `Network Devices`, `High-Risk Assets`), collapsible/expandable filter bar, optional/compact analytics row for **Asset Classification** and **Department Breakdown** charts, clean sortable inventory table.
  - `AssetDetailPage`: Streamline into **6 cohesive tabs** (`Overview`, `System & Network`, `Software & Services`, `Security Findings`, `Risk & Coverage`, `Evidence & History`) preserving 100% of telemetry (`OS`, `Hardware`, `Interfaces`, `Exposed Services`, `Local Sockets`, `Access Policy`, `Software`, `Processes`, `Services`, `Vulnerabilities`, `Config Checks`, `Risk Breakdown`, `Coverage`, `Correlations`, `Remediation`, `Lifecycles`, `AttackSurfaceCanvas`, `Historical Changes`, `Evidence Ledger`, and contextual `AiAssistPanel`).

### 4. Intelligence Views (`AttackSurfaceMapPage.tsx`, `VulnerabilitiesPage.tsx`, `ConfigurationsPage.tsx`, `RiskIntelligencePage.tsx`)
- **Clutter Found:**
  - Long narrative methodology banners explaining CVSS limitations, synthetic boundaries, firewall semantics, and weighted risk scoring formulas above tables.
  - `(Sim)`/`(Simulated)` suffixes repeated across headings and KPIs.
- **Action:**
  - Lead with KPI strip, filter toolbar, and clean investigation table/graph; place concise applicability disclaimers (`Potential Match — Verification Recommended`) cleanly in a subtle `InfoHint` popover or compact collapsible methodology note; strip `(Sim)` noise.

### 5. Analysis & Operations (`ReconHistoryPage.tsx`, `ReportsPage.tsx`, `DataSourcesPage.tsx`, `AssessmentsPage.tsx`, `AgentManagementPage.tsx`, `AuditLogsPage.tsx`, `SettingsPage.tsx`)
- **Clutter Found:**
  - `ReconHistoryPage`: Explanatory paragraphs explaining immutable snapshots. Keep snapshot creation, comparison selector, historical trends chart, and diff table clean.
  - `ReportsPage`: Repeated synthetic warning banners and long methodology captions on preview cards. Keep concise report generator controls + clean preview + PDF download + clean compliance-safe Synthetic Data footer/badge inside generated reports.
  - `DataSourcesPage`: Dense diagnostic cards mixed with always-expanded simulator tutorial text. Restructure so live ingestion telemetry & recent submissions appear first, with a clean collapsible **Simulator Setup** accordion containing `python simulate_agent.py` + copy action.
  - `AssessmentsPage`: Contained outdated Phase 1 demo text (`"Edits update local demonstration state only"`, `"No database persistence in Phase 1"`), despite full SQLite persistence. Replace with accurate persistent assessment management + clean scope drawer/modal.
  - `AgentManagementPage`, `AuditLogsPage`, `SettingsPage`: Remove long architecture pipeline diagrams/essays from operational defaults; consolidate system architecture & risk scoring reference formulas, AI provider status/setup instructions, backend config, and safe DB reset instructions cleanly inside `SettingsPage`.
