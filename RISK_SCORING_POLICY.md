# RED TEAM RECON — Custom Investigation Priority & Risk Scoring Policy

**Risk Policy Version:** `rtr.risk.v2.0`  
**Distinction Notice:** The composite priority score (`0–100`) is an **internal RED TEAM RECON triage and investigation heuristic**. It is **not** an official CVSS base, temporal, or environmental score. Official CVSS v3.1 scores from NVD/vendor advisories are stored and displayed separately (`cvssVersion`, `cvssScore`).

---

## 1. Base Scoring Dimensions & Weights

Every `RiskAssessment` (`RISK-*`) evaluates up to four deterministic input factors:

| Factor Key | Base Weight | Scale | Value Mapping |
| :--- | :---: | :---: | :--- |
| `severity` | **40%** (`0.40`) | `0–100` or `null` | `CRITICAL: 95`, `HIGH: 78`, `MEDIUM: 52`, `LOW: 25`, `INFO: 10` (`null` if unrecognized/missing) |
| `businessCriticality` | **25%** (`0.25`) | `0–100` or `null` | `Critical: 95`, `High: 75`, `Medium: 50`, `Low: 25` (`null` if unrecognized/missing) |
| `observedExposure` | **20%** (`0.20`) | `0–100` or `null` | Derived strictly from local listener scopes & segment isolation (never defaulted when unknown) |
| `threatContext` | **15%** (`0.15`) | `0–100` or `null` | Derived from vulnerability applicability status (`null` when baseline threat context is absent, such as isolated configuration findings — triggers dynamic normalization to `85%` coverage rather than hardcoded defaults) |

---

## 2. Missing Data Preservation & Dynamic Weight Normalization

Missing telemetry is preserved explicitly as `null` in `observedExposureScore` or `threatContextScore` and **never replaced with `0`, `50`, or guessed defaults**. Valid observed scores of `0` (for example, localhost-only services inside an isolated segment) are preserved as `0` and included with full weight.

For available factors $A$:

$$\text{Score} = \text{round}\left(\frac{\sum_{i \in A} v_i \cdot w_i}{\sum_{i \in A} w_i}\right)$$

$$\text{Effective Weight}_i = \begin{cases} \dfrac{w_i}{\sum_{j \in A} w_j} & i \in A \\ 0.0 & i \notin A \end{cases}$$

$$\text{Score Coverage (\%)} = \text{round}\left(100 \times \sum_{i \in A} w_i\right)$$

- Both `originalWeights` and `effectiveWeights` are persisted in `RiskAssessment` and returned via `GET /api/v1/risks`.
- Any assessment with `scoreCoveragePercent < 70` is automatically flagged with `insufficientEvidence: true`.

---

## 3. Investigation Priority Bands

| Composite Score Range | Priority Band |
| :---: | :--- |
| `85 – 100` | `Critical` |
| `70 – 84` | `High` |
| `40 – 69` | `Medium` |
| `0 – 39` | `Low` |

---

## 4. Asset-Level Rollup & Triage Posture

For each asset (`Asset`):
- `risk_score` equals the maximum valid `composite_score` across active `RiskAssessment` records for that asset (`null` when the asset has zero findings or insufficient evidence — never defaulted to `0`, and never inflated with arbitrary correlation uplifts).
- Cross-layer correlation rules (`RTR-CORR-*`) record supporting triage ordering signals in assessment metadata (`correlationTriageOrdering` / `reason`) without double-counting into `risk_score`.
- Asset posture states distinguish `Assessed - Findings Identified`, `Assessed - No Identified Findings`, `Partially Assessed`, `Insufficient Evidence`, and `Not Assessed`.
- `investigation_priority` maps valid `risk_score` values using the Priority Bands table above (`Insufficient Evidence` when `risk_score` is `null`, and `Low` with `0` baseline score when complete passive assessment identifies zero findings).

---

## 5. Requested Synthetic Profile vs. Independent Scoring

- When `simulate_agent.py` submits an endpoint under a chosen risk profile (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), the selection is recorded purely as observational provenance (`requested_profile` in `collection_metadata`).
- The Recon Intelligence Engine never reads `requested_profile` to influence CVEs, config results, weights, or priority scores.
- If calculated `investigation_priority` diverges from `requested_profile`, `ingestion_service.py` records a `SIMULATOR_PROFILE_MISMATCH` audit entry and exposes the discrepancy transparently without modifying any score.
