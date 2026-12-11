# RED TEAM RECON — Intelligence Rules, Correlation & Normalization Reference

**Policy Version:** `rtr.intelligence.v2.0`  
**Reference Catalogs:**
- `red-team-recon/data/reference/configuration_rules.json` (12 OS-aware rules)
- `red-team-recon/data/reference/vulnerability_catalog.json` (Verified CVE + CVSS v3.1 catalog)

---

## 1. Observation Classification Taxonomy

`normalizer.py` assigns a deterministic status to every observed attribute:

| Classification | Semantics | Downstream Engine Behavior |
| :--- | :--- | :--- |
| `Observed` | Valid telemetry value present in payload | Evaluated deterministically against baselines and version ranges |
| `Unknown` | Explicitly reported `"unknown"`, `"n/a"`, or `"unspecified"` | Configuration rules yield `UNKNOWN`; missing risk factors become `null` |
| `Not collected` | Setting or field omitted by collector | Treated as missing telemetry (`UNKNOWN`), **never** auto-failed |
| `Not applicable` | Target system OS/type outside rule applicability | Evaluates to `NOT_APPLICABLE` |
| `Invalid observation` | Malformed version string or unparseable datum | Recorded in normalization warnings; drives `PARTIALLY_COMPLETED` lifecycle state |

---

## 2. Software & Service Classification (`software_classifier.py`)

Installed software records and system services are categorized prior to intelligence analysis:

- **Software Categories**: `Version Control`, `HTTP Client / Utility`, `Crypto Library`, `Remote Access`, `Browser`, `Database`, `Runtime`, `Security Agent`, `Application`
- **Service Classifications**:
  - `Remote Access Service` (e.g., `sshd`, OpenSSH, WinRM, RDP)
  - `Administrative Interface` (e.g., management UIs, Docker/Kubernetes control sockets)
  - `File Sharing / Directory Service` (e.g., SMB `445`, RPC)
  - `Database / Cache Service`
  - `Web / API Service`
  - `Endpoint Security Service`
  - `Local System Service`

---

## 3. Passive Attack Surface Analysis (`attack_surface.py`)

Derives host-side `AttackSurfaceExposure` indicators from observed system services and local socket bindings without probing or asserting remote network reachability:

| Listen Scope | Example Bind | Derived Classification | Confidence Coverage |
| :--- | :--- | :--- | :--- |
| `AllInterfaces` | `0.0.0.0:22` | `All-Interface Remote Access Listener` / `Administrative` / `Local Service` | `100%` |
| `Segment` | `192.0.2.10:445` | `Segment-Scoped Remote Access Listener` / `Local Service` | `100%` |
| `Localhost` | `127.0.0.1:*` | `Localhost-Only Listener` | `100%` |
| `Unknown` | Unverified bind | `Unverified Socket Scope` | `60%` |

Every exposure record embeds the disclosure:  
> *"Passive host-side listener observation only. Local binding scope does not confirm remote network reachability, firewall bypass, or Internet exposure."*

---

## 4. Configuration Baseline Rules (`configuration_rules.json`)

All 12 baseline rules (`rule_version: "2.0"`) enforce OS-family and device-type applicability before comparison:

| Rule ID | Title | Applicable Systems | Setting Key | Expected | Severity |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `RTR-CFG-001` | Host-Based Firewall Enforcement | All Workstations & Servers | `firewall_status` | `enabled` | `HIGH` |
| `RTR-CFG-002` | SMB Signing Required | Windows | `smb_signing` | `required` | `CRITICAL` |
| `RTR-CFG-003` | SSH Password Authentication Disabled | Linux,macOS | `ssh_password_auth` | `disabled` | `HIGH` |
| `RTR-CFG-004` | Full Disk Encryption Enabled | All Workstations | `disk_encryption` | `enabled` | `MEDIUM` |
| `RTR-CFG-005` | Centralized Security Event Forwarding | All Infrastructure Assets | `audit_log_forwarding` | `enabled` | `MEDIUM` |
| `RTR-CFG-006` | Managed Local Administrator Rotation | All Workstations | `local_admin_managed` | `enabled` | `CRITICAL` |
| `RTR-CFG-007` | Automatic Security Updates Enabled | All Workstations & Servers | `auto_updates` | `enabled` | `HIGH` |
| `RTR-CFG-008` | Endpoint Protection & Real-Time Defense Active | All Workstations & Servers | `realtime_protection` | `enabled` | `HIGH` |
| `RTR-CFG-009` | UEFI Secure Boot Enabled | All Workstations | `secure_boot` | `enabled` | `MEDIUM` |
| `RTR-CFG-010` | Built-In Guest Account Disabled | All Infrastructure Assets | `guest_account` | `disabled` | `HIGH` |
| `RTR-CFG-011` | Idle Screen Lock Policy Enforced | All Workstations | `screen_lock_policy` | `enabled` | `LOW` |
| `RTR-CFG-012` | Password Complexity & Account Lockout Policy | All Infrastructure Assets | `lockout_policy` | `enforced` | `MEDIUM` |

---

## 5. Vulnerability Correlation Logic (`vulnerability_engine.py`)

Verified CVE references stored in `vulnerability_catalog.json` carry NVD/advisory-verified CVSS v3.1 metadata and patch/backport notes:

| CVE ID | Product | Vulnerable Range | Patched | CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- |
| `CVE-2024-32002` | Git (`Git for Windows`) | `<= 2.45.0` | `2.45.1` | `9.0` (`CRITICAL`) |
| `CVE-2024-6387` | OpenSSH Server (`sshd`) | `8.5p1 – 9.7p1` | `9.8p1` | `8.1` (`HIGH`) |
| `CVE-2024-5535` | OpenSSL | `3.0.0 – 3.0.14` | `3.0.15` | `9.1` (`CRITICAL`) |
| `CVE-2023-38545` | curl / libcurl | `7.69.0 – 8.3.0` | `8.4.0` | `9.8` (`CRITICAL`) |

**Applicability Classification:**
- `POTENTIAL_MATCH`: Version falls inside documented range with `AllInterfaces` listener exposure and no compensating host firewall block.
- `NEEDS_VERIFICATION`: Version matches upstream vulnerable range, requiring OS package backport verification (e.g., Ubuntu/Debian security backports).
- `MITIGATED_BY_CONFIG`: Remote exploit vector reduced by active host firewall or local-only scope when applicable.
- `PARTIAL_EVIDENCE`: Exposure context incomplete or service listener telemetry missing.

---

## 6. Relationship Graph Rules (`relationship_engine.py`)

Only directly observed or derived structural edges are created:
- `BELONGS_TO_SEGMENT` (`asset` → `segment`)
- `INTERFACE_BELONGS_TO_ASSET` (`interface` → `asset`)
- `INSTALLED_ON_ASSET` (`software` → `asset`)
- `RUNS_ON_ASSET` (`service` → `asset`)
- `SERVICE_BOUND_TO_INTERFACE` (`service` → `interface`)
- `VULNERABILITY_AFFECTS_SOFTWARE` (`vulnerability` → `software`)
- `ASSOCIATED_WITH_FINDING` (`vulnerability`/`configuration` → `asset`)

Host-to-host `OBSERVED_COMMUNICATION` edges are never fabricated when packet/flow telemetry is absent.
