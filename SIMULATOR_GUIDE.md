# RED TEAM RECON — Synthetic Endpoint Simulator Guide

## Overview
`simulate_agent.py` is a standard-library Python CLI (`red-team-recon/simulate_agent.py`) that submits **one** internally consistent synthetic `rtr.observation.v2` endpoint payload per execution. It performs zero real host inspection and uses only RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Primary Usage
From `red-team-recon/`:
```powershell
python simulate_agent.py
```
The simulator displays an interactive risk-profile selection menu (`[1] LOW`, `[2] MEDIUM`, `[3] HIGH`, `[4] CRITICAL`, `[0] EXIT`). Non-interactive flags are also supported for automated workflows or targeted assessment overrides:
```powershell
python simulate_agent.py --risk <low|medium|high|critical>
python simulate_agent.py --risk high --assessment <ASSESSMENT_ID>
```

## Identity Allocation & Target Assessment Flow
1. Checks backend health via `GET /api/v1/health`.
2. Prompts for or validates the requested risk profile (`simulator/profile_validation.py`) — exiting cleanly on `[0]` or `Ctrl+C` before mutating backend state.
3. Requests an atomic identity allocation via `POST /api/v1/simulator/allocate` authenticated with `X-Ingestion-Token`:
   - Uses the backend-configured target assessment (`SimulatorConfig.target_assessment_id`, changeable from UI `Data Sources` page without affecting other browser tabs).
   - Rejects archived or out-of-scope target assessments (`422`).
   - Assigns sequential profile-appropriate hostnames (`LAPTOP-XXX`, `DESKTOP-XXX`, `SRV-XXX`), fresh UUIDs (`asset_uid`, `agent_uid`, `submission_id`), and an unused synthetic IP from the matching segment CIDR (failing clearly with `409 Conflict` if the segment IP pool is exhausted rather than wrapping modulo).
4. Generates calibrated synthetic telemetry (`simulator/profiles.py`, `simulator/generator.py`) with provenance fields (`requested_profile`, `profile_template_id`, `profile_template_version`, `simulator_execution_timestamp`) and submits `POST /api/v1/ingest` with automatic idempotent retry on network timeout.
5. Prints a summary comparing `Requested Profile` against the independently computed `Calculated Score`, `Calculated Risk`, `Profile Match` (`YES` or `MISMATCH`), `Potential CVEs`, and `Config Failures`.

## Safe Reset Utility (`reset_demo.py`)
To clear all synthetic assets, observations, findings, snapshots, and simulator sequence counters while preserving non-synthetic records, assessment metadata, reports, and the audit trail:
```powershell
cd red-team-recon
python reset_demo.py
```
It resolves the exact backend SQLite URL from `app.core.config.settings`, runs inside a `BEGIN IMMEDIATE` exclusive transaction, requires typing `RESET SYNTHETIC DATA`, and logs a `DEMO_DATA_RESET` audit event.
