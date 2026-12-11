# RED TEAM RECON — Synthetic Simulator Risk-Profile Policy

**Module Paths:** `simulator/profile_validation.py`, `simulator/profiles.py`, `simulator/generator.py`, `simulate_agent.py`

## 1. Interactive & CLI Profile Selection

Before generating telemetry or requesting an endpoint identity (`POST /api/v1/simulator/allocate`), `simulate_agent.py` requires selecting one of four risk profiles:

| Option | Profile Key | Non-Interactive Flag | Expected Backend Priority Band (`rtr.risk.v2.0`) |
| :---: | :--- | :--- | :--- |
| `[1]` | `LOW` | `--risk low` | `Low` (`0 – 39`) |
| `[2]` | `MEDIUM` | `--risk medium` | `Medium` (`40 – 69`) |
| `[3]` | `HIGH` | `--risk high` | `High` (`70 – 84`) |
| `[4]` | `CRITICAL` | `--risk critical` | `Critical` (`85 – 100`) |
| `[0]` | Exit cleanly | — | Terminates before allocation/ingestion |

- Invalid menu entries re-prompt clearly without generating telemetry.
- Pressing `0` or `Ctrl+C` (`KeyboardInterrupt`) exits cleanly with zero DB mutations.
- Non-interactive EOF stdin without `--risk` exits non-zero cleanly (code `2`) with usage guidance.

## 2. Telemetry-Only Generation & Independent Backend Scoring

Selected profiles configure **only synthetic endpoint observations** (OS platform, listener bind scopes, installed software package versions, baseline security configuration settings, and segment business criticality):

- Each profile (`LOW_VARIANTS`, `MEDIUM_VARIANTS`, `HIGH_VARIANTS`, `CRITICAL_VARIANTS`) provides 5 realistic Windows 11, Windows Server 2022, Ubuntu LTS, and Debian endpoints so repeated runs produce diverse asset inventories (`LAPTOP-*`, `DESKTOP-*`, `SRV-*`).
- Neither `simulate_agent.py` nor `simulator/generator.py` supplies any `risk_score`, `investigation_priority`, CVE verdict, or pass/fail finding list.
- All findings, CVE advisories, configuration evaluations, cross-layer correlations, and composite `40/25/20/15` priority scores are computed exclusively by `backend/app/intelligence/*`.

## 3. Provenance & Honest Mismatch Handling

- Every ingested synthetic observation records `requested_profile`, `profile_template_id`, `profile_template_version`, and `simulator_execution_timestamp` inside `collection_metadata`.
- After recon processing completes, `ingestion_service.py` compares the requested profile (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) against the independently computed `Asset.investigation_priority`.
- If a divergence occurs (`requested_profile != calculated_priority`), **scores and priority bands are never altered or overridden** to match the request:
  - A `SIMULATOR_PROFILE_MISMATCH` event is written to the immutable `AuditLog`.
  - Both CLI output (`Profile Match: MISMATCH`) and Asset Detail `Evidence & History` provenance badge surface the requested profile alongside the true backend-calculated priority.
