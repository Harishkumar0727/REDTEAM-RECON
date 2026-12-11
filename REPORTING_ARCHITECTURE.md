# RED TEAM RECON — Professional Reporting Architecture (Phase D)

Implemented in `backend/app/services/report_service.py` and `backend/app/services/pdf_generator.py`, and exposed under `/api/v1/reports*`.

## 1. Five Supported Report Types

1. `Comprehensive Internal Attack Surface Assessment`
2. `Executive Security Summary`
3. `Asset-Specific Assessment`
4. `Vulnerability and Configuration Findings Report`
5. `Historical Change Assessment`

*(Legacy aliases `Executive Assessment`, `Technical Findings`, `Configuration Baseline`, and `Snapshot Diff` remain supported.)*

## 2. Snapshot Consistency, Filter Validation & Frozen Evidence Integrity

- When `POST /api/v1/reports` runs, `create_structured_report()` validates `assessmentId`, `snapshotId` (`404` on invalid snapshot), `findingCategories` (`vulnerability`, `configuration`, `correlation`), and `priorityLevels` (`critical`, `high`, `medium`, `low`, `insufficient evidence` -> `422` on unrecognized inputs).
- Filters apply uniformly across assets, vulnerabilities, configurations, correlations, and risk assessments (`assetIds` filter, `findingCategories`, and `priorityLevels` enforced consistently on both risks and config checks).
- Remediation groups (`build_remediation_from_records`) and filtered coverage (`_compute_filtered_coverage`, supporting `catalogProductCoveragePercent` and nullable `riskFactorCoveragePercent`) are recomputed strictly over the frozen scoped subset, preventing cross-asset or live-DB leakage into historical/filtered reports.
- When `includeAiNarrative=true`, `precomputed_summary` is generated from the exact scoped snapshot/filter bundle (`build_deterministic_assessment_summary`) and passed into `ai_summarize_assessment()` so narrative counts and citations match the PDF tables identically.
- The entire payload is frozen inside `ReportRecord.structured_report_json`; subsequent ingestions never mutate existing historical reports.

## 3. ReportLab A4 PDF Generator (`pdf_generator.py`)

Generates multi-section, print-ready A4 PDFs using **ReportLab** (`SimpleDocTemplate`):
- Cover summary block displaying Assessment metadata, Snapshot ID, DB Revision, compact UTC timestamp (`_fmt_utc_short`), and mandatory **Synthetic & Passive Scope Disclaimer**.
- Filtered metrics & coverage block + `assetRiskDistribution` counts (`Low`, `Medium`, `High`, `Critical`, `Insufficient Evidence`), single-asset posture narrative, and ReportLab `VerticalBarChart` comparing finding severities (`CRITICAL`..`LOW`) across vulnerabilities and failed configurations.
- Per-asset technical profile & software inventory tables (displaying OS build, hardware model, segment/VLAN interface metadata, `Requested Profile` provenance, and catalog match status), plus `Applicability & Rationale` & advisory URLs on vulnerability matches and full `PASS`/`FAIL`/`UNKNOWN`/`NOT_APPLICABLE` configuration tables for compact scopes (`<= 5` assets / `<= 75` rows).
- Detailed risk table rendering normalized `S/C/E/T` factor scores alongside coverage confidence, plus explicit Low-risk baseline maintenance guidance when zero active findings exist in scope.
- Wrapped `Paragraph` table cells (`repeatRows=1`) for Scoped Asset Posture, Correlated Indicators, Vulnerability Matches, Configuration Checks, Remediation Actions, and widened Evidence Appendix (`EVD-*`) tables.
- Verified visually via rendered page inspection across 7 earlier report scenarios and 3 interactive risk-profile scenarios (`RPT-0001.pdf` `43,269` B 12-page 5-endpoint mixed assessment, `RPT-0002.pdf` `22,316` B 6-page `DESKTOP-004` Critical report, and `RPT-0003.pdf` `16,628` B 5-page `LAPTOP-001` Low report).

## 4. Dataset Exports & CSV Formula Neutralization

- `GET /api/v1/reports/{id}/export?dataset=<assets|software|vulnerabilities|configurations|risks|history|correlations>&format=csv|json`
- Both backend (`sanitize_csv_cell` in `report_service.py`) and frontend (`escapeCsv` in `frontend/src/utils/export.ts`) strip leading whitespace/control characters (`ord < 32`) before neutralizing `=`, `+`, `-`, `@` with a leading `'` to prevent spreadsheet formula injection (e.g., `" =CMD(...)"` or `"\x01=1+1"`).
