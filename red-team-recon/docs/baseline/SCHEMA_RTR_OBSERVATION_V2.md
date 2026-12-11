# `rtr.observation.v2` Schema & Ingestion Validation Rules (Baseline)

Source of truth:
- `backend/app/schemas/ingestion.py`
- `backend/app/services/ingestion_service.py`
- `backend/app/intelligence/asset_correlation.py`

## 1. Authentication & Request Contract
- Endpoint: `POST /api/v1/ingest` (returns `201 Created`).
- Credential: Header `X-Ingestion-Token` verified via constant-time `hmac.compare_digest` against `settings.rtr_ingestion_token`.
- Non-development enforcement (`backend/app/core/config.py`): Outside `RTR_ENV=development`, startup fails if `rtr_ingestion_token` equals `rtr-dev-ingest-token-2026` or has length `< 16`.

## 2. Top-Level `EndpointObservationIngestion` (`extra="forbid"`)
| Field | Type / Constraint | Notes |
| :--- | :--- | :--- |
| `schema_version` | `Literal["rtr.observation.v2"]` | Exact match required |
| `submission_id` | `str` (`8..128`) | Unique idempotency key |
| `assessment_id` | `str` (`2..64`) | Must exist and not be `"Archived"` |
| `data_source` | `str` (`2..160`) | Collector/source display identifier |
| `collected_at` | `datetime` (UTC) | Must be `>= 2020-01-01T00:00:00Z` and `<= now + 15 minutes` |
| `identity` | `IdentityPayload` | `asset_uid` (`8..64`), `agent_uid` (`8..64`), `hostname` (`2..120`), `device_type` (`Workstation\|Server\|NetworkDevice`), `department` (6 fixed enum values), `segment_id` (`3..64`), `business_criticality` (`Critical\|High\|Medium\|Low`) |
| `operating_system` | `OperatingSystemPayload` | `family` (`Windows\|Linux\|macOS\|NetworkOS`), `name`, `version`, `build`, `architecture` (`x86_64\|arm64\|mips64`), `uptime_hours` (`>=0 \| null`) |
| `hardware` | `HardwarePayload` | `manufacturer`, `model`, `cpu`, `cpu_cores` (`1..256`), `ram_gb` (`1..4096`), `available_ram_gb <= ram_gb`, `storage_gb` (`1..100000`), `available_storage_gb <= storage_gb`, `chassis` |
| `network_interfaces` | `list[NetworkInterfacePayload]` (`min_length=1`) | `name`, `ip_address`, `subnet_cidr`, `mac_synthetic` (`XX:XX:XX:XX:XX:XX`), `vlan_id` (`1..4094`), `status` (`Up\|Down\|Unknown`) |
| `installed_software` | `list[SoftwareItemPayload]` | `name`, `vendor`, `version`, `ecosystem` (`OS Package\|Runtime\|Application\|Driver\|Firmware`), `install_path` |
| `running_processes` | `list[ProcessItemPayload]` | `pid` (`1..999999`), `name`, `user_context`, `status` (`Running\|Sleeping\|Stopped`), `cpu_percent`, `memory_mb` |
| `system_services` | `list[ServiceItemPayload]` | `name`, `display_name`, `status` (`Running\|Stopped\|Unknown`), `startup_type` (`Automatic\|Manual\|Disabled`), `bound_port` (`1..65535 \| null`), `protocol` (`TCP\|UDP \| null`), `listen_scope` (`Localhost\|Segment\|AllInterfaces\|Unknown`), `associated_product` |
| `local_network_observations` | `list[LocalNetworkObservationPayload]` | `protocol` (`TCP\|UDP`), `local_port` (`1..65535`), `bind_address`, `process_name`, `listen_scope` |
| `security_configuration` | `list[SecurityConfigObservationPayload]` | `setting_key`, `category` (`Authentication\|Network\|Encryption\|Logging\|EndpointHardening`), `observed_value` (`str \| null`) |
| `access_policy` | `AccessPolicyPayload` | `privilege_model`, `mfa_enforced` (`Enabled\|Partial\|Unknown\|Disabled`), `remote_admin_policy`, `notes` |
| `collection_metadata` | `CollectionMetadataPayload` | `collection_status` (`Complete\|Partial\|Stale\|Unavailable`), `collector_mode` (`SYNTHETIC_SIMULATOR\|ENDPOINT_AGENT`), `is_synthetic`, `notes`, `category_statuses` (`Collected\|Empty\|NotCollected\|Failed\|Unsupported\|NotApplicable`), optional simulator profile fields |

## 3. Service-Layer Validation & State Rules (`ingestion_service.py`)
1. **Idempotency (`submission_id`)**:
   - Existing `submission_id` in different `assessment_id` -> `409 Conflict`.
   - Existing `submission_id` with different SHA-256 `payload_hash` -> `409 Conflict`.
   - Exact retry returns original status (`duplicate: True`) and records `DUPLICATE_SUBMISSION` audit.
2. **Scope & Segment Validation**:
   - Missing assessment -> `404`; `Archived` assessment -> `422`.
   - Missing `NetworkSegment` -> `422`.
   - `identity.segment_id` not in `AssessmentScope.segment_ids_json` or `identity.department` not in `AssessmentScope.departments_json` -> `422` + `INGESTION_REJECTED` audit.
3. **Chronological Ordering**:
   - If `collected_at < latest_prior_obs.observed_at`: marked `HISTORICAL_OUT_OF_ORDER`, appended to `AssetObservation` with `is_superseded=True`, emits `HistoricalObservation` evidence and `HistoricalEvent`, does **not** overwrite current normalized state.
4. **Asset & Agent Correlation**:
   - `asset_uid` / `agent_uid` cross-assessment reuse or `agent_uid` bound to a different `asset_uid` -> `409 Conflict`.
   - Duplicate `(assessment_id, hostname)` or `(assessment_id, primary_ip)` -> `409 Conflict`.
5. **Savepoint Isolation**:
   - Intelligence pipeline runs inside `db.begin_nested()`. Failure marks `analysis_status="FAILED"` while preserving the immutable `IngestionSubmission` and `AssetObservation`.
