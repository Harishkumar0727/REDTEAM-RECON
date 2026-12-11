# RED TEAM RECON — Production Deployment & Operations Runbook

## 1. Environment Profiles (`dev`, `staging`, `production`)
- **Development (`RTR_ENV=development`)**: SQLite WAL mode, `RTR_REQUIRE_AUTH=false` for local walkthroughs, `RTR_CORS_ORIGINS=http://localhost:5173`.
- **Production (`RTR_ENV=production`)**:
  - `RTR_REQUIRE_AUTH=true`
  - `RTR_DATABASE_URL=postgresql+psycopg://...` (PostgreSQL 16+)
  - Explicit >=16 char `RTR_INGESTION_TOKEN` & `RTR_SESSION_SECRET` (startup rejects dev defaults!)
  - Explicit HTTPS origins in `RTR_CORS_ORIGINS` (no `*` wildcards)
  - Reverse proxy TLS 1.2/1.3 via `deploy/nginx/rtr-tls.conf`

## 2. Container Deployment
```bash
cd red-team-recon/deploy
cp .env.production.example .env
# Populate real secrets in .env
docker compose up -d --build
```

## 3. Readiness & Health Monitoring
- `GET /api/v1/health`: Lightweight liveness + asset/submission metrics.
- `GET /api/v1/ready`: Deep readiness probe verifying DB queryability, active Ed25519 signing keys, and production security policy validation.
- Every response includes `X-Request-ID` for end-to-end correlation with redacted structured logs.

## 4. Schema Migration & Backup/Restore Drills
- Pre-migration backup + versioned upgrade:
  ```bash
  python backend/migrate_db.py upgrade
  ```
- Backup & verified SHA-256 restore drill:
  ```bash
  python deploy/scripts/backup_restore.py backup --source backend/red_team_recon.db --target /var/backups/rtr
  python deploy/scripts/backup_restore.py restore --source /var/backups/rtr/red_team_recon.backup.db --target /tmp/restored.db
  ```

## 5. Key Rotation & Incident Response
- **Audit / Export Signing Keys**: `POST /api/v1/integrity/keys/rotate` retires the active key while retaining historical public keys so older manifests and checkpoints stay offline-verifiable (`python backend/verify_export.py --manifest ...`).
- **Compromised Endpoint Agent**: `POST /api/v1/agents/{id}/revoke` immediately blocks subsequent signed `rtr.observation.v3` ingestions and emits an audit chain event.
