# `rtr-agent` — RED TEAM RECON Read-Only Endpoint Collector (Phase 1 MVP)

`rtr-agent` is a defensive, outbound-only, read-only endpoint inventory and security posture collector for **Windows** and **Linux** hosts.

## Security & Safety Boundary
- **Read-only by default:** Never modifies OS state, executes remediation commands, dumps credentials, or reads user documents/browser data/keystrokes.
- **Outbound-only:** Never binds a listening socket or accepts inbound commands.
- **No shell interpolation:** All OS queries use fixed static commands with `shell=False`.
- **Encrypted local queue:** Pending observations during offline periods are encrypted at rest with Fernet (`0600` key file) and capped by item count, byte size, and retention hours.

## Elevation & Least-Privilege Notes

| Platform | Category / Field | Unprivileged Behavior | Requires Elevation? |
| :--- | :--- | :--- | :--- |
| **Windows** | OS, Hardware, Registry Uninstall software, Processes, TCP/UDP ports | Collected via CIM/WMI & HKLM read | No |
| **Windows** | `disk_encryption` (BitLocker), `smb_signing`, `secure_boot` | Returns `Unknown` (`Partial` status) if access denied | Yes (Local Admin / SYSTEM read) |
| **Linux** | `/etc/os-release`, `/proc/*`, `dpkg-query`/`rpm`, `ip -j addr`, `systemctl`, `ps` | Collected as unprivileged service user `rtr-agent` | No |
| **Linux** | `ufw status` / `firewall-cmd`, `/etc/ssh/sshd_config` (if `0600`) | Returns `Unknown` (`Partial` status) if unreadable | Yes (specific read capability or `sudoers` read-only rule) |

## Usage

```powershell
# Inspect collector health & permissions without exposing secrets
rtr-agent diagnose

# Perform a dry-run collection (stdout JSON)
rtr-agent run-once --dry-run

# Collect and submit once (or queue encrypted offline)
rtr-agent run-once

# Remove local agent configuration and queue
rtr-agent uninstall
```
