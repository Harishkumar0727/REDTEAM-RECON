# RED TEAM RECON — Academic Viva & Examiner Q&A

**1. What problem does RED TEAM RECON solve compared to traditional scanners?**  
Traditional scanners (`nmap`, Nessus) focus on noisy active probing across live sockets and dump long flat CVE lists without telemetry completeness context. RED TEAM RECON models *internal* host-side attack surface intelligence deterministically: normalizing software, processes, services, bind scopes, and security baseline settings into evidence-linked (`EVD-*`) findings, cross-layer correlations (`RTR-CORR-001`..`004`), coverage gap metrics, and human-locked finding lifecycles.

**2. How do you ensure no data or vulnerability findings are fabricated?**  
A freshly initialized database starts with **0 assets** and **0 findings**. Synthetic observations only enter through `POST /api/v1/ingest` (via `python simulate_agent.py`) over RFC 5737 test IP spaces (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Version matches (`POTENTIAL_MATCH`) cite explicit software evidence IDs (`EVD-*`) and disclose distro backport limitations; missing telemetry triggers `UNKNOWN` config outcomes and nullable `risk_score = null` (`Insufficient Evidence`) instead of fake default `0` or `50` scores.

**3. How does your risk scoring work, and is it an official CVSS score?**  
No — it is explicitly labeled as an internal heuristic priority score (`40%` Finding Severity, `25%` Business Criticality, `20%` Observed Exposure, `15%` Threat Context). Missing factors reduce `scoreCoveragePercent` and proportionally re-normalize active weights so unknown exposure never artificially deflates or inflates risk (`risk_engine.py`). Official CVSS scores from reference metadata are displayed separately when available.

**4. How does your AI assistant avoid hallucinations and data leakage?**  
Implemented in `backend/app/ai/`, it uses a **5-stage pipeline**: Intent Router -> Assessment-Scoped SQLite Retriever -> Context Builder -> Configured OpenAI-Compatible Provider or Automatic Deterministic Fallback -> Response Validator. By default (`RTR_AI_ENABLED=false`), zero external API calls occur. Even when enabled, `validate_and_ground_response()` strips any returned `asset_id` or `evidence_reference` absent from `collect_valid_reference_ids()`.

**5. Why are historical snapshots and reports guaranteed immutable?**  
`AssetSnapshot` persists frozen JSON copies in `SnapshotAssetRecord` (`asset_json`, `vulns_json`, `configs_json`, `risks_json`, `exposures_json`, `correlations_json`, `coverage_json`), while `EvidenceRecord` and finding tables use `is_current` and `superseded_at` keyed per `observation_id`. Similarly, `ReportRecord` freezes `structured_report_json` at creation time so subsequent simulator runs never alter older checkpoints or reports.

**6. What happens if an analyst marks a finding `Accepted risk` and the endpoint checks in again?**  
`finding_lifecycles.py` separates `auto_status` (automated evidence observation) from `analyst_status` (`analyst_locked = True`). Re-ingesting the host updates `auto_status` (`Re-observed` / `Resolved based on evidence`) and appends to `status_history_json` without overwriting the analyst's decision.

**7. How do you protect exported CSV datasets and PDF reports?**  
Both `sanitize_csv_cell()` (`report_service.py`) and `escapeCsv()` (`frontend/src/utils/export.ts`) neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`). PDFs are rendered server-side using ReportLab A4 `SimpleDocTemplate` with wrapped table cells, repeating headers, page footers, and explicit synthetic scope disclaimers.
