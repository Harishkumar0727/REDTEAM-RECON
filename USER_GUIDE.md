# RED TEAM RECON — User Guide

## 1. Prerequisites
- Python **3.11+** (verified with Python `3.13.13` in `backend/.venv`)
- Node.js **18+** & npm

## 2. Starting the Application

### Backend (`http://127.0.0.1:8000`)
```powershell
cd "red-team-recon"
Copy-Item .env.example .env
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

### Frontend (`http://127.0.0.1:5173`)
```powershell
cd "red-team-recon\frontend"
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

## 3. Ingesting Synthetic Endpoints

From `red-team-recon/`:
```powershell
.\backend\.venv\Scripts\python.exe simulate_agent.py
```
Each invocation allocates the next sequential hostname (`LAPTOP-001`, `LAPTOP-002`, ...) and non-overlapping RFC 5737 test IP from `POST /api/v1/simulator/allocate`, builds an `rtr.observation.v2` bundle, and submits it to `POST /api/v1/ingest`.

## 4. Key Analyst Workflows

- **Overview (`/`):** Live KPI metrics, Assessment Coverage Summary strip, Attack Surface preview, severity/config/department charts, Priority Findings, Recent Changes, and AI-Assisted Intelligence.
- **Asset Detail (`/assets/:id`):** 14 tabs covering OS, Hardware, Software, Processes, Services, Network, Security Config, Vulnerabilities, Risk, **Correlations & Remediation** (with interactive Finding Lifecycle status updates), Topology Graph, History, Collection Evidence (`EVD-*`), plus contextual Asset AI analysis.
- **Recon History (`/history`):** Capture immutable checkpoints (`Capture Snapshot`), compare any baseline against `current` or another snapshot, and run AI snapshot diff comparison.
- **Reports (`/reports`):** Generate any of the 5 immutable report types, preview the frozen snapshot layout, download real A4 PDFs (`Download PDF`), and export filtered CSV/JSON datasets.
- **Safe Reset (`reset_demo.py`):** Run `python reset_demo.py` and type `RESET SYNTHETIC DATA` to wipe synthetic assets/findings back to 0 while keeping workspace metadata, assessments, rules, and reports intact.
