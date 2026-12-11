# RED TEAM RECON — Advanced Intelligence Architecture (Phase B)

The Phase B intelligence layer extends raw normalization, rule matching, and 40/25/20/15 risk scoring (`backend/app/intelligence/engine.py`) with five specialized modules under `backend/app/intelligence/`:

## 1. Module Pipeline

1. **Cross-Layer Correlation Engine (`correlation_engine.py`)**  
   Evaluates deterministic multi-factor rules (`RTR-CORR-001` through `RTR-CORR-004`) across software advisories, non-local socket bindings (`AttackSurfaceExposure`), and baseline hardening checks (`ConfigurationFinding`) without inventing network reachability or exploitability.
2. **Assessment Coverage Engine (`coverage_engine.py`)**  
   Computes four distinct, unweighted percentage dimensions per asset and across the assessment (`collectionCoveragePercent`, `configurationCoveragePercent`, `vulnerabilityVersionCoveragePercent`, `riskFactorCoveragePercent`) plus `assetsWithCoverageGaps`.
3. **Finding Lifecycle Tracker (`finding_lifecycle.py`)**  
   Maintains stable finding identities (`{asset_id}::{category}::{ref_id}`) across consecutive observations, strictly preserving `analyst_locked` triage decisions (`Open`, `Under review`, `Resolved based on evidence`, `Accepted risk`, `Not applicable`, `No longer assessed`) separately from automated evidence observations (`auto_status`).
4. **Asset Priority Aggregation (`asset_priority.py`)**  
   Replaces simplistic max/sum aggregation with a bounded priority score (`highest_finding_score + bounded_correlation_bonus` + coverage awareness) and writes human-readable `aggregation_rationale` + `assessment_posture` strings onto `Asset` (`risk_score` remains `None` / `Insufficient Evidence` when a zero-finding asset lacks complete coverage).
5. **Defensive Remediation Engine (`remediation_engine.py`) & Deterministic Executive Summary (`summary_engine.py`)**  
   Groups actionable defensive patching/hardening steps across shared affected assets with verification instructions and scope limitations, and powers `GET /api/v1/summary`.
