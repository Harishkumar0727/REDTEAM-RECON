# RED TEAM RECON — Finding Lifecycle Management

Implemented in `backend/app/intelligence/finding_lifecycle.py` and exposed via `GET /api/v1/finding-lifecycles` and `PATCH /api/v1/finding-lifecycles/{lifecycle_id}`.

## 1. Dual-Track State Separation

Every vulnerability match and baseline configuration rule is assigned a deterministic key:

```text
stable_key = "{asset_id}::{finding_category}::{reference_or_rule_id}"
```

- **Automated Evidence State (`auto_status`)**: Updated deterministically on each observation ingestion:
  - Present again -> `Re-observed` (or `Initial` on first appearance).
  - Previously observed package/rule no longer failing with `Complete` telemetry -> `Resolved based on evidence`.
  - Observation returned `Partial` or missing rule -> `No longer assessed` (never silently marked fixed!).
- **Analyst Triage State (`analyst_status`)**: Controlled exclusively by analysts via `PATCH /api/v1/finding-lifecycles/{id}` (`backend/app/api/routes.py` + `AssetDetailPage.tsx`). When an analyst assigns a non-`Open` state, `analyst_locked = True` ensures subsequent re-ingestions preserve the analyst's decision (`status_history_json` + audit log preserved).

## 2. Supported Analyst Triage States

1. `Open`
2. `Under review`
3. `Resolved based on evidence`
4. `Accepted risk`
5. `Not applicable`
6. `No longer assessed`
