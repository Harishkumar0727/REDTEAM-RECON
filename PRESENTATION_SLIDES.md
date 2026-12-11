# RED TEAM RECON — Presentation Slide Deck Outline (17 Slides)

1. **Title Slide:** RED TEAM RECON — Internal Attack Surface Intelligence & Reconnaissance Platform (*Discover. Map. Analyze. Prioritize.*)
2. **Problem Statement & Motivation:** Fragmented endpoint telemetry, noisy CVEs without context, opaque risk scores, and non-reproducible reports.
3. **Project Scope & Ethical Guardrails:** Strictly passive synthetic internal modeling over RFC 5737 IPs; zero unauthorized scanning or exploitation.
4. **System Architecture:** React 18 + FastAPI + SQLAlchemy (37 models) + SQLite + Deterministic Recon Engine + Grounded AI + ReportLab PDF.
5. **Single-Command Synthetic Ingestion:** `simulate_agent.py` + `POST /api/v1/simulator/allocate` + `IpReservation` atomic test-IP allocation.
6. **Clean 0-Asset Baseline & Live Polling:** Zero preloaded demo fixtures; React Query revision-based automatic UI refresh.
7. **Recon Intelligence Engine Core:** Normalization, secret sanitization, `EVD-*` evidence ledger, version boundary matching (`fixed_versions_json`), and baseline rules.
8. **Historical Lineage & Snapshot Immutability:** `observation_id`, `is_current`/`superseded_at`, frozen `SnapshotAssetRecord` checkpoints, and chronological validation.
9. **Cross-Layer Correlations (`RTR-CORR-001`..`004`):** Compounding vulnerable packages + non-local socket exposures + disabled firewall/auth rules without inventing reachability.
10. **Coverage Separation & Honest Risk Scoring:** 4 unweighted coverage metrics + `40/25/20/15` heuristic priority with nullable `Insufficient Evidence` protection.
11. **Dual-Track Finding Lifecycles:** Separating automated evidence observations (`auto_status`) from locked analyst triage (`analyst_status`).
12. **Evidence-Grounded AI Layer:** 5-stage pipeline (Intent Router -> SQLite Retriever -> Context Builder -> Optional LLM / Deterministic Fallback -> Hallucination Validator).
13. **Interactive Analyst Workstation:** 14-tab Asset Detail, React Flow Attack Surface Map, ECharts dashboards, and contextual Explain drawers.
14. **Immutable Reporting & ReportLab PDF:** Frozen `structured_report_json`, 5 report types, A4 multi-section PDFs, and CSV formula injection protection.
15. **Verification & Automated Testing:** Backend `22/22 passed` (`pytest`), Frontend `11/11 passed` (`vitest` + `tsc` + `eslint` + `vite build`).
16. **Measured Performance & Live E2E Multi-Viewport Results:** Sub-250ms ingestion, overview, AI fallback, and PDF generation up to 20 endpoints; verified at `1366x768`, `1440x900`, `1920x1080`, `1093x614`.
17. **Known Limitations, Future Scope & Demo Conclusion:** Honest academic boundaries, osquery/NVD/PostgreSQL roadmap, and Q&A.
