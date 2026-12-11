# RED TEAM RECON — Phase 1 & Phase 2 Implementation Plan

## Objective
Deliver the persistent full-stack **RED TEAM RECON** (*Internal Attack Surface Intelligence & Reconnaissance Platform* — *Discover. Map. Analyze. Prioritize.*) workbench combining:
1. The redesigned enterprise dark workstation React 18 + TypeScript + Vite frontend (`red-team-recon/frontend/`).
2. A persistent Python + FastAPI + SQLAlchemy 2.0 + SQLite backend (`red-team-recon/backend/`) implementing deterministic reconnaissance intelligence processing.
3. A single-command synthetic endpoint simulator (`red-team-recon/simulate_agent.py`) that registers one synthetic endpoint (`LAPTOP-001`, `LAPTOP-002`, ...) per execution via authenticated `POST /api/v1/ingest`.

## Core Architectural Principles
- **Zero Inbuilt Runtime Demo Dataset**: All legacy frontend mock fixtures (`nexoraDataset.ts`, `reconMockService.ts`) have been deleted. The initial database starts at **0 assets** and displays explicit awaiting-ingestion guidance until `python simulate_agent.py` is run.
- **Strict Synthetic Boundary**: Uses RFC 5737 non-routable documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), zero host scanning, zero real OS telemetry collection, and zero external LLM API calls (`Provider Not Configured` + deterministic rule-based summaries).
- **Automatic Live Refresh**: `ApplicationShell` polls `GET /api/v1/ingestion/status` every `3000ms` and automatically invalidates TanStack Query caches whenever `revision`, `assetCount`, or `submissionCount` changes.
- **Deterministic Intelligence Pipeline**:
  1. Configuration baseline evaluation (`RTR-CFG-001`..`RTR-CFG-006`) preserving `UNKNOWN` when telemetry is absent.
  2. Verified CVE/version matching (`vulnerability_catalog.json`: `CVE-2024-6387`, `CVE-2024-5535`, `CVE-2023-38545`, `CVE-2024-32002`).
  3. Evidence-backed topology relationship mapping (`BELONGS_TO_SEGMENT`, `INSTALLED_ON_ASSET`, `RUNS_ON_ASSET`, `ASSOCIATED_WITH_FINDING`).
  4. Weighted 40 / 25 / 20 / 15 Risk Intelligence prioritization with graceful weight redistribution for missing factors.
- **Enterprise Workstation UI**: Preserves `#0C1119` canvas, `16px` root / `28px` `h1` / `14-15px` body, `276px`/`68px` sidebar, `60.8px` header, ECharts visualizations, and `@xyflow/react` attack surface canvas.
