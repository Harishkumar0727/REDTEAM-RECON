# RED TEAM RECON — API Contract (`/api/v1`)

All JSON endpoints live under `/api/v1` (`backend/app/api/routes.py`) and return `{ "data": ..., "meta": { "mode": "api", "isSynthetic": true, ... } }`.

## 1. Health, Workspace & Simulator
- `GET /api/v1/health` — Backend health, DB status, active `assetCount`, `syntheticAssetCount`, `realAssetCount`, `submissionCount`.
- `GET /api/v1/organization` — Workspace organization metadata.
- `GET /api/v1/segments` — Network segment definitions.
- `GET /api/v1/assessments`, `POST /api/v1/assessments`, `PATCH /api/v1/assessments/{id}`, `POST /api/v1/assessments/{id}/archive`
- `GET /api/v1/simulator/config`, `PUT /api/v1/simulator/config` — Persistent target `assessmentId`.
- `POST /api/v1/simulator/allocate` *(requires `X-Ingestion-Token`)* — Allocates monotonic hostname & transactional RFC 5737 `IpReservation`.

## 2. Ingestion & Snapshots
- `POST /api/v1/ingest` *(requires `X-Ingestion-Token`)* — Validates schema (`rtr.observation.v2`, optional per-category `category_statuses` including `Complete`/`Partial`/`Collected`/`Empty`/`NotCollected`/`Failed`/`Unsupported`/`NotApplicable`), scope boundary, chronological bounds, stores immutable observation bundle, and executes deterministic Recon Intelligence Pipeline (`Phase A + Phase B`).
- `POST /api/v1/ingestion/submissions/{submission_id}/reprocess` — Deterministically re-evaluates persisted observation (`HISTORICAL_OUT_OF_ORDER` protected).
- `GET /api/v1/ingestion/status`, `GET /api/v1/ingestion/submissions`, `GET /api/v1/agents` *(returns `isSynthetic` and `collectorMode` per asset/agent)*
- `GET /api/v1/snapshots`, `POST /api/v1/snapshots` — Lists and freezes immutable `AssetSnapshot` checkpoints.

## 3. Core & Phase B Intelligence Queries
- `GET /api/v1/overview?assessmentId=...&snapshotId=current`
- `GET /api/v1/assets`, `GET /api/v1/assets/{asset_id}?assessmentId=...&snapshotId=current`
- `GET /api/v1/attack-surface`, `GET /api/v1/exposures`
- `GET /api/v1/evidence?assessmentId=...&snapshotId=...&assetId=...&includeHistorical=false`
- `GET /api/v1/vulnerabilities`, `GET /api/v1/configurations`, `GET /api/v1/risks`
- `GET /api/v1/correlations`, `GET /api/v1/remediation`, `GET /api/v1/summary`, `GET /api/v1/investigate/search`
- `GET /api/v1/coverage?assessmentId=...&snapshotId=...&assetId=...` — Exposes `collectionCoveragePercent`, `configurationCoveragePercent`, `vulnerabilityCoveragePercent` (`versionParseabilityPercent`), `catalogProductCoveragePercent`, `advisoryEvaluationCoveragePercent`, `patchContextAvailabilityPercent`, and nullable `riskFactorCoveragePercent`.
- `GET /api/v1/finding-lifecycles`, `PATCH /api/v1/finding-lifecycles/{lifecycle_id}`
- `GET /api/v1/history/compare?assessmentId=...&fromSnapshotId=...&toSnapshotId=...`
- `GET /api/v1/audit-logs`

## 4. Phase C Grounded AI Endpoints *(Snapshot-Validated; `404` on Unknown `snapshotId`)*
- `GET /api/v1/ai/status` — Reports `aiEnabled`, `providerConfigured`, `connectionVerified`, `fallbackActive`, `aiState` (`AI_DISABLED` | `PROVIDER_NOT_CONFIGURED` | `PROVIDER_CONFIGURED`), `provider`, `model`, `modeLabel`, `externalTransmission`.
- `POST /api/v1/ai/ask` — Granular intent routing (`firewall_enabled`, `disabled_firewalls`, `firewall_unknown`, `firewall_coverage`, `firewall_changes`, `software_cve_query`, `unsupported_question`, `out_of_scope_safety`, etc.) + snapshot-isolated retrieval + request-scoped grounding validation.
- `POST /api/v1/ai/summarize-assessment`
- `POST /api/v1/ai/explain-finding`
- `POST /api/v1/ai/explain-risk`
- `POST /api/v1/ai/compare-snapshots`

## 5. Phase D Reporting & Export Endpoints
- `GET /api/v1/reports`, `POST /api/v1/reports` — Validates `findingCategories` & `priorityLevels` (`422` invalid), computes snapshot- and filter-scoped metrics/remediation/AI summary, freezes `structured_report_json`.
- `GET /api/v1/reports/{report_id}` — Immutable full frozen report object.
- `GET /api/v1/reports/{report_id}/download?format=pdf|json` — Streams binary A4 ReportLab PDF (`application/pdf`) or raw JSON.
- `GET /api/v1/reports/{report_id}/export?dataset=<assets|software|vulnerabilities|configurations|risks|history|correlations>&format=csv|json` — Streams formula-neutralized CSV/JSON datasets.

## 6. Phase 2 Agent Fleet, Enrollment & Signed `rtr.observation.v3` Endpoints
- `POST /api/v1/agents/enrollment-tokens`, `GET /api/v1/agents/enrollment-tokens` — Issues/lists single-use SHA-256 hashed enrollment tokens scoped to an assessment.
- `POST /api/v1/agents/enroll` — Exchanges a valid one-time token + Ed25519 public key for bound `EndpointAgent` (`AGT-*`) and initial `AgentPolicy`.
- `POST /api/v1/agents/ingest` (`POST /api/v1/ingest/v3`) — Verifies body size (<=2 MiB), Ed25519 canonical JSON signature, revocation status, replay nonce, monotonic sequence number, and scope before normalized pipeline execution.
- `GET /api/v1/fleet/agents`, `GET /api/v1/agents/{id}` — Fleet inventory and detail with separate `lastHeartbeatAt`, `lastTelemetryAt`, and configurable policy liveness (`online|stale|offline|unhealthy|revoked|enrolled`).
- `POST /api/v1/agents/{id}/heartbeat`, `GET/PUT /api/v1/agents/{id}/policy`, `POST /api/v1/agents/{id}/rotate-key`, `POST /api/v1/agents/{id}/revoke` — Signed heartbeat, policy management, key rotation, and immediate revocation.

## 7. Phase 3 Threat Intelligence Feeds & Advisory Provenance Endpoints
- `GET /api/v1/threat-feeds` — Upstream feed health (`Healthy|Stale|Error|NeverSynced`), sync history, record counts, and staleness thresholds.
- `POST /api/v1/threat-feeds/{source_id}/sync` — Controlled synchronization (`NVD`, `OSV`, `CISA_KEV`, `FIRST_EPSS`, `VENDOR_ADVISORY`) with ETag/If-Modified-Since, quarantining, outage safety, and automatic asset re-evaluation.
- `GET /api/v1/advisories`, `GET /api/v1/advisories/{advisory_id}` — Provenance-tracked advisory search and full detail (affected products, version ranges, fixed versions, distro patch status, EPSS, CISA KEV).

## 8. Phase 4 Declarative Configuration Policy Packs & Rule Exceptions
- `GET /api/v1/policies`, `POST /api/v1/policies` — Lists and validates/upserts declarative versioned `PolicyPack` bundles (`baseline`, `hardened`, `server`, `workstation`, `custom`) with advisory benchmark mapping references.
- `PUT /api/v1/assessments/{assessment_id}/policy-profile` — Sets an assessment's active `policyProfile` and `policyVersion` while preserving previously frozen historical snapshots untouched.
- `GET /api/v1/rule-exceptions`, `POST /api/v1/rule-exceptions`, `POST /api/v1/rule-exceptions/{id}/approve|revoke`, `POST /api/v1/rule-exceptions/expire-check` — Time-bounded, owner-attributed exception approval, linkage, expiry enforcement, and audit logging.

## 9. Phase 5 Explainable Risk Engine v2 & Non-Mutating What-If Endpoints
- `GET /api/v1/risk-policies`, `PUT /api/v1/risk-policies/{assessment_id}` — Configures per-assessment versioned risk weights (validated to sum to 1.0), `rtr.risk.v3.0` / `rtr.risk.v2.0`, and organizational risk appetite thresholds without altering frozen snapshots.
- `POST /api/v1/risks/what-if` — Pure non-mutating sensitivity simulation previewing weight adjustments, criticality overrides, appetite thresholds, or assumed remediations without altering persisted findings.

## 10. Phase 6 Multi-Asset Typed Graph & Bounded Attack Paths
- `GET /api/v1/attack-paths` — Computes bounded multi-hop exposure paths (`maxDepth`, `maxPaths`, `includeInferred`) to crown-jewel targets with provenance classification (`observed` vs `inferred`), explicit `unknown_control` upstream ACL/firewall caveats, and ranked remediation breakpoints.
- `GET /api/v1/graph/elements` — Returns typed graph nodes (`asset`, `network_segment`, `service`, `package`, `finding`, `unknown_control`) and provenance-qualified edges.
- `PUT /api/v1/assets/{asset_id}/crown-jewel` — Tags/untags an asset as a crown-jewel target with audit logging.

## 11. Phase 7 Drift Anomaly Detection, Suppression & Gated Predictive Risk
- `GET /api/v1/drift/alerts` — Lists deduplicated drift/anomaly alerts (`SECURITY_CONTROL_DISABLED`, `NEW_EXPOSURE_LISTENER`, `CRITICAL_FINDING_REGRESSION`, `RISK_SPIKE`) with suppression window counters.
- `POST /api/v1/drift/alerts/{alert_id}/feedback` — Records analyst feedback (`true_positive | false_positive | expected_change`) without altering raw telemetry/history.
- `GET /api/v1/drift/timeseries`, `GET /api/v1/drift/predictions` — Per-asset/department time series and strictly gated trend forecasts (`>=4` observations, `>=70%` coverage) labeled `Predicted Trend Estimate (Not Observed Fact)`.

## 12. Phase 8 Remediation Operations & Fresh-Telemetry Verification
- `GET /api/v1/remediation-tasks`, `POST /api/v1/remediation-tasks` — Lists and creates human-approved remediation tasks with severity-based SLA deadlines and idempotent outbox queuing.
- `POST /api/v1/remediation-tasks/{task_id}/transition` — Enforces state machine (`Proposed -> Assigned -> In Progress -> Awaiting Verification -> Blocked | Rejected | Risk Accepted`) with append-only transition logs.
- `POST /api/v1/remediation-tasks/{task_id}/verify` — Verifies resolution exclusively against fresh post-change `Complete` telemetry confirming the finding passes (blocks closure on `Partial` / `Stale` collection).
- `GET /api/v1/remediation-tasks/sla-summary` — Returns open, overdue, verified-resolved, and pending outbox event counts.

## 13. Phase 9 Evidence Integrity, Audit Hash Chaining & Export Manifest Verification
- `GET /api/v1/integrity/audit-verify` — Verifies canonical SHA-256 hash chain across `audit_events` and Ed25519 checkpoint signatures (detects tampering).
- `POST /api/v1/integrity/checkpoints`, `GET /api/v1/integrity/keys`, `POST /api/v1/integrity/keys/rotate` — Signs audit checkpoints and rotates Ed25519 keys while retaining retired public verification keys.
- `GET /api/v1/reports/{report_id}/manifest` — Emits Ed25519-signed export manifest verifiable offline via `backend/verify_export.py`.
- `GET /api/v1/retention-policies`, `PUT /api/v1/retention-policies/{assessment_id}` — Manages assessment retention days and legal hold protections.

## 14. Phase 10 Grounded AI v2 & Evaluation Harness
- `GET /api/v1/ai/policy`, `PUT /api/v1/ai/policy` — Enforces admin opt-in external transmission gate and strict citation requirements.
- `GET /api/v1/ai/eval` — Executes grounding, citation precision, unsupported-claim (`0%`), prompt-injection stripping, and latency corpus evaluation.

## 15. Phase 11 Enterprise Identity, RBAC, Multi-Tenant Isolation & Schema Migrations
- `POST /api/v1/auth/login`, `POST /api/v1/auth/oidc/callback`, `GET /api/v1/auth/me` — Local MFA + OIDC login issuing HMAC-SHA256 signed role/org-scoped bearer tokens.
- `GET/POST /api/v1/orgs`, `GET/POST /api/v1/users`, `GET /api/v1/roles`, `GET/POST /api/v1/jobs` — Tenant/RBAC directory and paginated background job tracking with strict cross-tenant and read-only role enforcement (`403 Forbidden`).
- `backend/migrate_db.py` — Versioned cross-dialect (SQLite / PostgreSQL) schema `upgrade`, `downgrade`, and pre-migration backup automation.

## 16. Phase 12 External Security Connectors (SIEM / ITSM / Notifications / Read-Only Cloud)
- `GET /api/v1/integrations`, `POST /api/v1/integrations` — Lists and registers SIEM (`wazuh`, `splunk`, `elastic`, `sentinel`), ITSM (`jira`, `servicenow`), notification (`slack`, `teams`, `email`), and read-only cloud (`aws`, `azure`, `gcp`) connectors while strictly masking credentials.
- `POST /api/v1/integrations/{id}/test`, `POST /api/v1/integrations/{id}/sync`, `POST /api/v1/integrations/{id}/dry-run-ticket`, `GET /api/v1/integrations/{id}/runs` — Tests connectivity, runs idempotent normalized syncs with rate-limit (429) tracking, and previews ITSM remediation ticket payloads.

## 17. Phase 13 Production Readiness & Observability
- `GET /api/v1/ready` — Deep readiness probe checking database queryability, active signing key status, and production profile hardening rules (`RTR_REQUIRE_AUTH`, non-default secrets, strict CORS origins).
- All `/api/v1/*` responses propagate `X-Request-ID` with secret-redacted HTTP audit logging.
