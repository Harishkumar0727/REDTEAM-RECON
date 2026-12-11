# RED TEAM RECON — Software Bill of Materials (SBOM Summary)

## Backend Python Dependencies (`backend/requirements.txt`)
- `fastapi`, `uvicorn[standard]`, `starlette` — ASGI web framework & server
- `sqlalchemy` (`2.x`), optional `psycopg[binary]` — Cross-dialect ORM (SQLite dev / PostgreSQL production)
- `pydantic`, `pydantic-settings` — Strict schema & environment profile validation
- `cryptography` — Ed25519 agent & export manifest signatures, Fernet encrypted agent queue, PBKDF2-HMAC-SHA256
- `httpx` — Asynchronous/controlled NVD, OSV, KEV, EPSS, and configured LLM client
- `networkx` — Graph data structures & path analysis
- `reportlab` — Defensive PDF security report generation

## Endpoint Agent Dependencies (`agents/rtr-agent/pyproject.toml`)
- `httpx>=0.27` — Outbound TLS/HTTPS submission client
- `cryptography>=42.0` — Ed25519 device signing & encrypted offline SQLite retry queue

## Frontend JavaScript Dependencies (`frontend/package.json`)
- `react`, `react-dom`, `react-router-dom` — UI & client routing
- `@tanstack/react-query`, `@tanstack/react-table` — Polling/cache isolation & tables
- `echarts` — Security posture visualization
- `@xyflow/react` — Attack surface & path topology canvas
- `lucide-react`, `tailwindcss` — UI icons & styling
