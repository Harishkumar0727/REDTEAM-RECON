# RED TEAM RECON — Frontend (Phase 1)

**INTERNAL ATTACK SURFACE INTELLIGENCE & RECONNAISSANCE PLATFORM**  
*Discover. Map. Analyze. Prioritize.*

## Local Development

```bash
cd red-team-recon/frontend
cp .env.example .env
npm install
npm run dev
```

## Verification Commands

```bash
npm run typecheck
npm run lint
npm test
npm run build
```

## Phase 1 Scope Notice
- Runs in `VITE_DATA_MODE=mock` using deterministic synthetic fixtures for **NEXORA TECHNOLOGIES** (100 assets across 3 historical snapshots: Dec 1, Dec 3, Dec 6, 2026).
- No FastAPI backend, database, live endpoint agent, network scanner, or external AI provider is connected in Phase 1.
