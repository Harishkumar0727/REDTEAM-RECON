# RED TEAM RECON — System Architecture

**Subtitle:** Internal Attack Surface Intelligence & Reconnaissance Platform  
**Tagline:** *Discover. Map. Analyze. Prioritize.*

## 1. High-Level Architecture

RED TEAM RECON is a persistent, local-first academic cybersecurity reconnaissance platform implemented with **React 18 + TypeScript + Vite**, **FastAPI**, **SQLAlchemy ORM**, **SQLite**, **ReportLab**, and an optional **Evidence-Grounded AI Layer**.

```mermaid
flowchart LR
    SIM["Single-Command Simulator<br/>(simulate_agent.py)"] -->|"1. POST /api/v1/simulator/allocate"| API
    SIM -->|"2. POST /api/v1/ingest<br/>(X-Ingestion-Token)"| API["FastAPI REST API<br/>(backend/app/api/routes.py)"]
    API --> ING["Ingestion Service<br/>(Validation, Scope, Chronology)"]
    ING --> RECON["Deterministic Recon Engine<br/>(Normalize, Vuln, Config, Risk,<br/>Correlation, Coverage, Lifecycle)"]
    RECON --> DB[("SQLite DB<br/>37 Models / WAL + FK")]
    API --> AI["Evidence-Grounded AI Service<br/>(Intent Router -> DB Retriever -> Validator)"]
    AI -.->|"Optional External / Local OpenAI-Compatible"| LLM["Configured LLM Provider"]
    AI -->|"When Unconfigured / Timeout"| DET["Deterministic Backend Fallback"]
    API --> RPT["Report Service & ReportLab PDF<br/>(Frozen structured_report_json)"]
    DB --> UI["React 18 Analyst Workstation<br/>(Vite + Tailwind + React Query + React Flow + ECharts)"]
```

## 2. Core Design Principles

1. **Zero Inbuilt Runtime Demo Data:** Fresh databases begin with **0 assets** and **0 findings**. Synthetic observations enter strictly through `POST /api/v1/ingest` (or `python simulate_agent.py`).
2. **Deterministic, Evidence-Grounded Analysis:** Every vulnerability match, baseline failure, correlation indicator, and weighted risk score links back to immutable `EvidenceRecord` (`EVD-*`) entries and discloses applicability limitations (e.g., distro backport uncertainty or missing host telemetry).
3. **Immutable Historical Snapshots & Reports:** `AssetSnapshot` and `SnapshotAssetRecord` preserve exact point-in-time state. `EvidenceRecord` and derived findings track `is_current` and `superseded_at` across observations without erasing historical provenance. Generated `ReportRecord` rows freeze `structured_report_json` at creation time.
4. **Honest AI Boundaries:** The AI layer never sends telemetry externally unless explicitly configured (`RTR_AI_ENABLED=true` + API key). Unconfigured or malformed provider calls fall back deterministically, and `response_validator.py` strips any unverified asset or evidence IDs.
5. **Strict Academic Scope:** All endpoint observations use RFC 5737 synthetic test IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and passive host-telemetry correlation; no network scanning or exploitation is performed.
