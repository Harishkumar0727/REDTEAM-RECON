# RED TEAM RECON

**Internal Attack Surface Intelligence & Reconnaissance Platform**  
*Discover. Map. Analyze. Prioritize.*

RED TEAM RECON is a full-stack academic cybersecurity reconnaissance platform featuring a dark analyst workstation (React 18, TypeScript, Vite, Tailwind CSS, React Flow, ECharts), a persistent FastAPI + SQLite backend, a deterministic multi-stage Recon Intelligence Engine, an optional evidence-grounded AI assistant, immutable snapshot checkpoints, and server-rendered ReportLab A4 PDF reporting.

---

## Key Capabilities

- **Zero Inbuilt Demonstration Assets:** Fresh databases boot cleanly at `0` assets and `0` findings.
- **Interactive Risk-Profile Synthetic Simulator (`simulate_agent.py`):** Prompts for target risk profile (`[1] LOW`, `[2] MEDIUM`, `[3] HIGH`, `[4] CRITICAL`, `[0] EXIT`) or accepts `--risk <low|medium|high|critical>` (`--assessment <id>` optional), calibrates realistic raw telemetry across diverse Windows/Linux workstations and servers without ever injecting fake risk scores or findings, and allocates monotonic hostnames and RFC 5737 test IP spaces (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) via transactional `IpReservation`.
- **Deterministic Recon Intelligence Engine:** Normalizes telemetry, redacts sensitive tokens, logs immutable `EVD-*` provenance records, checks train-aware version boundaries (`fixed_versions_json`) and baseline hardening rules (`RTR-CFG-*`), computes `40/25/20/15` heuristic priority rankings with nullable missing factors and zero artificial correlation uplift, triggers cross-layer correlations (`RTR-CORR-001`..`004`), locks analyst triage states, and evaluates 5 explicit coverage dimensions (including `catalogProductCoveragePercent` and nullable `riskFactorCoveragePercent`).
- **Snapshot-Isolated Grounded AI Layer:** Supports 12+ bounded read-only analytical intents (`firewall_enabled`, `disabled_firewalls`, `software_cve_query`, `unsupported_question`, etc.), budgeted valid JSON serialization, request-specific hallucination rejection, clickable `EVD-*` provenance drawers, and deterministic fallback by default (`RTR_AI_ENABLED=false`).
- **Immutable Snapshots & ReportLab A4 PDF Reporting:** Freezes historical checkpoints, enforces snapshot and category/priority filters uniformly (including scoped AI narratives), and exports formula-neutralized CSV/JSON datasets and multi-page A4 PDFs.

---

## Quick Start

### 1. Backend Setup (`http://127.0.0.1:8000`)

```powershell
cd "red-team-recon"
Copy-Item .env.example .env
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

### 2. Frontend Setup (`http://127.0.0.1:5173`)

```powershell
cd "red-team-recon\frontend"
Copy-Item .env.example .env
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

### 3. Ingest Synthetic Endpoints

```powershell
cd "red-team-recon"
# Interactive risk-profile selection menu ([1] LOW .. [4] CRITICAL, [0] EXIT)
.\backend\.venv\Scripts\python.exe simulate_agent.py

# Or pass risk profile non-interactively
.\backend\.venv\Scripts\python.exe simulate_agent.py --risk critical
```

### 4. Safe Reset Back to `0` Assets

```powershell
cd "red-team-recon"
.\backend\.venv\Scripts\python.exe reset_demo.py
# Type: RESET SYNTHETIC DATA
```

---

## Automated Testing & Quality Checks

```powershell
# Backend Pytest Suite (33 / 33 PASSED)
cd "red-team-recon"
.\backend\.venv\Scripts\python.exe -m pytest -v

# Frontend TypeScript, ESLint, Vitest (11 / 11 PASSED) & Build
cd "red-team-recon\frontend"
npm run typecheck
npm run lint
npm test
npm run build
```

---

## Clean Distribution & Packaging Guide

When creating a distributable submission archive of `red-team-recon/`:

1. Run `.\backend\.venv\Scripts\python.exe reset_demo.py` so `backend/red_team_recon.db` (if included, or regenerated on boot) contains **0 synthetic endpoints**, or omit local `.db*` files so fresh boot initializes empty cleanly.
2. Exclude all generated/local environment directories and secret files enforced by `.gitignore`:
   - `frontend/node_modules/`, `frontend/dist/`, `.env`
   - `backend/.venv/`, `**/__pycache__/`, `.pytest_cache/`, `*.db-wal`, `*.db-shm`, `*.log`
3. Verify zero API keys or machine-specific local paths exist in `.env.example` or tracked source files before zipping.

> **Academic Scope Notice:** RED TEAM RECON simulates endpoint telemetry exclusively over RFC 5737 documentation IP blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). It performs zero real host probing, active network scanning, packet capture, or offensive exploitation. External AI provider calls are disabled by default (`RTR_AI_ENABLED=false`) and verified in offline tests via `httpx` mocks.
