# RED TEAM RECON — Assessment Coverage Policy

Implemented in `backend/app/intelligence/coverage_engine.py`, RED TEAM RECON separates **Risk Severity** from **Telemetry Completeness** so missing collection never masquerades as low security risk.

## 1. Independent Coverage Dimensions

| Dimension | Storage / API Field | Computation & Honest Semantics |
| :--- | :--- | :--- |
| **Collection Coverage** | `collectionCoveragePercent` (`collection_coverage_pct`) | Percentage of applicable telemetry categories (`operating_system`, `hardware`, `network_interfaces`, `installed_software`, `running_processes`, `system_services`, `security_configuration`, `access_policy`) collected. Explicitly distinguishes **`Empty`** (legitimately empty under `Complete` collection) from **`NotCollected`**, **`Failed`**, **`Unsupported`**, and **`NotApplicable`**. |
| **Configuration Coverage** | `configurationCoveragePercent` (`config_coverage_pct`) | `(PASS + FAIL) / applicable_rules * 100`. Rules returning `UNKNOWN` reduce configuration coverage instead of passing silently. |
| **Version Availability & Parseability** | `vulnerabilityCoveragePercent` (`versionParseabilityPercent`) & `versionAvailabilityPercent` | Percentage of installed packages reporting valid semantic/numeric versions (`version_valid`) for boundary matching, alongside non-Unknown version availability. Empty software lists (`status="Empty"`) yield `100%` parseability (`N/A` availability). |
| **Catalog Product Coverage & Advisory Eval** | `catalogProductCoveragePercent` (`catalog_coverage_pct`), `advisoryEvaluationCoveragePercent`, `patchContextAvailabilityPercent` | Share of installed packages whose normalized product/aliases exist inside the curated advisory reference catalog (`data/reference/vulnerability_catalog.json`), plus parseable evaluation share among tracked products and patch context availability on matched findings. Explicitly kept **separate** from parseability so uncatalogued packages are never disguised as clean. |
| **Risk Factor Coverage** | `riskFactorCoveragePercent` (`risk_factor_coverage_pct`) | Average `score_coverage_percent` across finding-level `40% / 25% / 20% / 15%` risk assessments. Stored as **`null` (`Not Applicable / N/A`)** when an asset has zero risk items — excluded cleanly from assessment averages rather than inflating means to `100%`. |

## 2. Coverage Gaps & Nullable Risk Score Rule

- An asset is counted in `assetsWithCoverageGaps` whenever `collection < 100%`, `config < 100%`, `version_parseability < 100%`, or (`risk_factor is not null` and `risk_factor < 80%`).
- When an asset produces zero active findings **and** exhibits missing configuration/collection/version signals, `Asset.risk_score` is stored as `null` (`Insufficient Evidence`) rather than `0` or `50`.
- Assessment-level coverage (`GET /api/v1/coverage?assessmentId=...&snapshotId=...`) reports unweighted arithmetic means over applicable current/snapshot asset coverage records (excluding `null` risk factor rows from risk averages).
