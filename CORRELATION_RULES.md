# RED TEAM RECON — Cross-Layer Correlation Rules

Implemented in `backend/app/intelligence/correlation_engine.py`, correlation rules identify compounded security indicators across already-verified evidence records without assuming external routability or active exploitability.

| Rule ID | Title | Deterministic Trigger Condition | Priority Logic | Key Limitation Disclosed |
| :--- | :--- | :--- | :--- | :--- |
| `RTR-CORR-001` | Vulnerable Software Co-Located with Non-Local Listener & Disabled Firewall | Asset has >=1 `VulnerabilityFinding` AND >=1 `AllInterfaces`/`Segment` listener (`AttackSurfaceExposure`) AND `RTR-CFG-001 == FAIL` | `Critical` on Critical/High business criticality assets, else `High` | Combined host telemetry only; does not verify perimeter firewalls or exploitability |
| `RTR-CORR-002` | Non-Local Service Listener Combined with Authentication Hardening Deviations | >=1 non-localhost remote/segment listener AND >=1 failed auth rule (`RTR-CFG-002`, `RTR-CFG-003`, `RTR-CFG-010`, `RTR-CFG-012`) | `High` | Host socket binding + auth setting do not confirm upstream VPN, jump host, or ACL controls |
| `RTR-CORR-003` | High-Criticality Endpoint with Compounded Vulnerability & Baseline Deviations | `business_criticality in (Critical, High)` AND `(len(vuln_findings) + len(failed_cfgs)) >= 3` | `Critical` if Critical criticality + vulns > 0, else `High` | Aggregates distinct asset indicators without summing duplicate CVSS scores |
| `RTR-CORR-004` | Potential Software Advisories Paired with Disabled Auto-Updates or Audit Forwarding | >=1 `VulnerabilityFinding` AND `FAIL` on `RTR-CFG-005` (auto-updates) or `RTR-CFG-007` (audit forwarding) | `Medium` | Advisory match still requires OS distribution security backport check |

All correlated indicators store `related_finding_ids_json`, deduplicated `evidence_references_json`, `evidence_coverage`, `analysis_policy_version`, and historical `is_current` lineage.
