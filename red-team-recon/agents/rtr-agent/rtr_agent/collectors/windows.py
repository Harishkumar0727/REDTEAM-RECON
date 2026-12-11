"""Read-only Windows endpoint collector using fixed PowerShell CIM/WMI/Registry commands."""

import ipaddress
import json
import re
from typing import Any

from rtr_agent.collectors.base import (
    BaseCollector,
    CommandRunner,
    classify_listen_scope,
    normalize_architecture,
)
from rtr_agent.models import (
    AccessPolicyInfo,
    CategoryResult,
    HardwareInfo,
    LocalSocketInfo,
    NetworkCollection,
    NetworkInterfaceInfo,
    OsInfo,
    ProcessItem,
    SecurityConfigItem,
    ServiceItem,
    SoftwareItem,
)

# Static read-only PowerShell commands; zero user-controlled string interpolation.
_PS_PREFIX = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]

_CMD_OS = (
    "$os = Get-CimInstance Win32_OperatingSystem; "
    "$uptime = [int][math]::Floor(((Get-Date) - $os.LastBootUpTime).TotalHours); "
    "@{Caption=$os.Caption; Version=$os.Version; BuildNumber=$os.BuildNumber; "
    "OSArchitecture=$os.OSArchitecture; UptimeHours=$uptime} | ConvertTo-Json -Compress"
)

_CMD_HARDWARE = (
    "$cs = Get-CimInstance Win32_ComputerSystem; "
    "$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1; "
    "$os = Get-CimInstance Win32_OperatingSystem; "
    "$disk = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | "
    "Measure-Object -Property Size,FreeSpace -Sum; "
    "$totalDisk = [int][math]::Max(1, [math]::Round(($disk | Where-Object {$_.Property -eq 'Size'}).Sum / 1GB)); "
    "$freeDisk = [int][math]::Round(($disk | Where-Object {$_.Property -eq 'FreeSpace'}).Sum / 1GB); "
    "@{Manufacturer=$cs.Manufacturer; Model=$cs.Model; Chassis=$cs.PCSystemType; "
    "Cpu=$cpu.Name; CpuCores=[int]$cs.NumberOfLogicalProcessors; "
    "RamGb=[int][math]::Max(1, [math]::Round($cs.TotalPhysicalMemory / 1GB)); "
    "AvailableRamGb=[int][math]::Round($os.FreePhysicalMemory / 1MB); "
    "StorageGb=$totalDisk; AvailableStorageGb=$freeDisk} | ConvertTo-Json -Compress"
)

_CMD_SOFTWARE = (
    "$paths = @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
    "'HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'); "
    "$items = Get-ItemProperty $paths -ErrorAction SilentlyContinue | "
    "Where-Object { $_.DisplayName } | "
    "Select-Object -First 250 @{n='name';e={$_.DisplayName}},@{n='vendor';e={$_.Publisher}},@{n='version';e={$_.DisplayVersion}},@{n='install_path';e={$_.InstallLocation}}; "
    "@($items) | ConvertTo-Json -Compress"
)

_CMD_NETWORK = (
    "$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object InterfaceIndex,Name,Status,MacAddress; "
    "$ips = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -ne '127.0.0.1' } | Select-Object InterfaceIndex,InterfaceAlias,IPAddress,PrefixLength; "
    "$tcp = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object -First 150 LocalAddress,LocalPort,OwningProcess; "
    "$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object -First 100 LocalAddress,LocalPort,OwningProcess; "
    "$procs = @{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[[string]$_.Id] = $_.ProcessName }; "
    "@{Adapters=@($adapters); Ips=@($ips); Tcp=@($tcp); Udp=@($udp); Procs=$procs} | ConvertTo-Json -Compress -Depth 4"
)

_CMD_SERVICES = (
    "$svcs = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object -First 200 Name,DisplayName,State,StartMode,ProcessId,PathName; "
    "$tcp = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess; "
    "@{Services=@($svcs); Tcp=@($tcp)} | ConvertTo-Json -Compress -Depth 4"
)

_CMD_PROCESSES = (
    "$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object -First 150 ProcessId,Name,WorkingSetSize; "
    "@($procs) | ConvertTo-Json -Compress"
)

_CMD_SECURITY_CONFIG = (
    "$fw = try { $p = Get-NetFirewallProfile -ErrorAction Stop; if (($p | Where-Object { -not $_.Enabled }).Count -eq 0) { 'enabled' } else { 'disabled' } } catch { 'unknown' }; "
    "$smb = try { $s = Get-SmbServerConfiguration -ErrorAction Stop; if ($s.RequireSecuritySignature) { 'required' } else { 'optional' } } catch { 'unknown' }; "
    "$mp = try { $m = Get-MpComputerStatus -ErrorAction Stop; if ($m.RealTimeProtectionEnabled) { 'enabled' } else { 'disabled' } } catch { 'unknown' }; "
    "$sb = try { if (Confirm-SecureBootUEFI -ErrorAction Stop) { 'enabled' } else { 'disabled' } } catch { 'unknown' }; "
    "$bl = try { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; if ($v.ProtectionStatus -eq 'On') { 'enabled' } else { 'disabled' } } catch { 'unknown' }; "
    "$guest = try { $g = Get-LocalUser -Name 'Guest' -ErrorAction Stop; if ($g.Enabled) { 'enabled' } else { 'disabled' } } catch { 'unknown' }; "
    "$au = try { $k = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -ErrorAction Stop; if ($k.NoAutoUpdate -eq 1) { 'disabled' } else { 'enabled' } } catch { 'enabled' }; "
    "$lock = try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction Stop; if ($p.InactivityTimeoutSecs -gt 0 -and $p.InactivityTimeoutSecs -le 900) { 'enabled' } else { 'disabled' } } catch { 'unknown' }; "
    "$evt = try { $svc = Get-Service -Name 'wecsvc' -ErrorAction SilentlyContinue; if ($svc -and $svc.Status -eq 'Running') { 'enabled' } else { 'unknown' } } catch { 'unknown' }; "
    "@{firewall_status=$fw; smb_signing=$smb; realtime_protection=$mp; secure_boot=$sb; disk_encryption=$bl; guest_account=$guest; auto_updates=$au; screen_lock_policy=$lock; audit_log_forwarding=$evt} | ConvertTo-Json -Compress"
)


def _normalize_mac(raw: str | None) -> str:
    if not raw:
        return "02:00:00:00:00:01"
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", raw)
    if len(cleaned) != 12:
        return "02:00:00:00:00:01"
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))


def _parse_json_safe(stdout: str) -> Any:
    text = (stdout or "").strip()
    if not text:
        return None
    return json.loads(text)


def _as_list(val: Any) -> list[dict]:
    if val is None:
        return []
    if isinstance(val, list):
        return [x for x in val if isinstance(x, dict)]
    if isinstance(val, dict):
        return [val]
    return []


class WindowsCollector(BaseCollector):
    """Read-only Windows endpoint collector."""

    def __init__(self, runner: CommandRunner | None = None, hostname_override: str | None = None):
        super().__init__(runner=runner, hostname_override=hostname_override)

    def _ps_json(self, script: str, timeout: float = 15.0) -> tuple[Any, str | None, bool]:
        out = self._run([*_PS_PREFIX, script], timeout)
        if out.not_found:
            return None, "PowerShell runtime not available", False
        if out.timed_out:
            return None, out.stderr or "PowerShell command timed out", False
        if out.returncode != 0:
            err = (out.stderr or f"PowerShell exited {out.returncode}").strip()
            needs_elev = "access is denied" in err.lower() or "privilege" in err.lower()
            return None, err, needs_elev
        try:
            return _parse_json_safe(out.stdout), None, False
        except json.JSONDecodeError as exc:
            return None, f"Invalid JSON output from Windows collector: {exc}", False

    def collect_os(self) -> CategoryResult[OsInfo | None]:
        data, err, elev = self._ps_json(_CMD_OS)
        if err or not isinstance(data, dict):
            return CategoryResult(
                status="Failed",
                data=None,
                error=err or "Empty OS response",
                requires_elevation=elev,
            )
        caption = str(data.get("Caption") or "Windows").strip()
        version = str(data.get("Version") or "Unknown").strip()
        build = str(data.get("BuildNumber") or version).strip()
        arch = normalize_architecture(str(data.get("OSArchitecture") or "x86_64"))
        uptime = data.get("UptimeHours")
        uptime_int = int(uptime) if isinstance(uptime, (int, float)) and uptime >= 0 else None
        return CategoryResult(
            status="Complete",
            data=OsInfo(
                family="Windows",
                name=caption[:160],
                version=version[:64],
                build=build[:120],
                architecture=arch,  # type: ignore[arg-type]
                uptime_hours=uptime_int,
            ),
        )

    def collect_hardware(self) -> CategoryResult[HardwareInfo | None]:
        data, err, elev = self._ps_json(_CMD_HARDWARE)
        if err or not isinstance(data, dict):
            return CategoryResult(
                status="Failed",
                data=None,
                error=err or "Empty hardware response",
                requires_elevation=elev,
            )
        ram_gb = max(1, int(data.get("RamGb") or 1))
        avail_ram = data.get("AvailableRamGb")
        avail_ram_int = min(ram_gb, max(0, int(avail_ram))) if isinstance(avail_ram, (int, float)) else None
        storage_gb = max(1, int(data.get("StorageGb") or 1))
        avail_disk = data.get("AvailableStorageGb")
        avail_disk_int = min(storage_gb, max(0, int(avail_disk))) if isinstance(avail_disk, (int, float)) else None
        chassis_code = data.get("Chassis")
        chassis = "Laptop / Mobile" if chassis_code == 2 else "Server" if chassis_code in (4, 5, 7) else "Workstation"
        return CategoryResult(
            status="Complete",
            data=HardwareInfo(
                manufacturer=str(data.get("Manufacturer") or "Unknown").strip()[:120],
                model=str(data.get("Model") or "Unknown").strip()[:120],
                cpu=str(data.get("Cpu") or "Unknown CPU").strip()[:160],
                cpu_cores=max(1, min(256, int(data.get("CpuCores") or 1))),
                ram_gb=min(4096, ram_gb),
                available_ram_gb=avail_ram_int,
                storage_gb=min(100000, storage_gb),
                available_storage_gb=avail_disk_int,
                chassis=chassis,
            ),
        )

    def collect_software(self) -> CategoryResult[list[SoftwareItem]]:
        data, err, elev = self._ps_json(_CMD_SOFTWARE, timeout=20.0)
        if err:
            return CategoryResult(status="Failed", data=[], error=err, requires_elevation=elev)
        rows = _as_list(data)
        if not rows:
            return CategoryResult(status="Empty", data=[])
        items: list[SoftwareItem] = []
        seen: set[tuple[str, str]] = set()
        for r in rows:
            name = str(r.get("name") or "").strip()[:160]
            if not name:
                continue
            version = str(r.get("version") or "unknown").strip()[:64] or "unknown"
            key = (name.lower(), version.lower())
            if key in seen:
                continue
            seen.add(key)
            vendor = str(r.get("vendor") or "Unknown").strip()[:160] or "Unknown"
            path = str(r.get("install_path") or "HKLM\\Uninstall").strip()[:300] or "HKLM\\Uninstall"
            items.append(
                SoftwareItem(
                    name=name,
                    vendor=vendor,
                    version=version,
                    ecosystem="Application",
                    install_path=path,
                )
            )
        return CategoryResult(status="Complete" if items else "Empty", data=items)

    def collect_network(self) -> CategoryResult[NetworkCollection]:
        data, err, elev = self._ps_json(_CMD_NETWORK)
        if err or not isinstance(data, dict):
            return CategoryResult(
                status="Failed",
                data=NetworkCollection(interfaces=[], local_sockets=[]),
                error=err or "Empty network response",
                requires_elevation=elev,
            )
        adapters_by_idx = {
            a.get("InterfaceIndex"): a for a in _as_list(data.get("Adapters")) if a.get("InterfaceIndex") is not None
        }
        interfaces: list[NetworkInterfaceInfo] = []
        for ip_row in _as_list(data.get("Ips")):
            ip_addr = str(ip_row.get("IPAddress") or "").strip()
            if not ip_addr:
                continue
            prefix = int(ip_row.get("PrefixLength") or 24)
            try:
                cidr = str(ipaddress.ip_network(f"{ip_addr}/{prefix}", strict=False))
            except ValueError:
                cidr = f"{ip_addr}/24"
            idx = ip_row.get("InterfaceIndex")
            ad = adapters_by_idx.get(idx, {})
            raw_status = str(ad.get("Status") or "Up").strip().lower()
            status: Any = "Up" if raw_status == "up" else "Down" if raw_status in {"disconnected", "down"} else "Unknown"
            interfaces.append(
                NetworkInterfaceInfo(
                    name=str(ip_row.get("InterfaceAlias") or ad.get("Name") or "eth0").strip()[:64],
                    ip_address=ip_addr[:64],
                    subnet_cidr=cidr[:64],
                    mac_address=_normalize_mac(ad.get("MacAddress")),
                    vlan_id=1,
                    status=status,
                )
            )

        procs = data.get("Procs") if isinstance(data.get("Procs"), dict) else {}
        sockets: list[LocalSocketInfo] = []
        seen_sock: set[tuple[str, int, str]] = set()
        for proto, rows in (("TCP", _as_list(data.get("Tcp"))), ("UDP", _as_list(data.get("Udp")))):
            for s in rows:
                port = s.get("LocalPort")
                if not isinstance(port, int) or not (1 <= port <= 65535):
                    continue
                bind_addr = str(s.get("LocalAddress") or "0.0.0.0").strip()[:64]
                k = (proto, port, bind_addr)
                if k in seen_sock:
                    continue
                seen_sock.add(k)
                pid_str = str(s.get("OwningProcess") or "")
                pname = str(procs.get(pid_str) or "system").strip()[:120] or "system"
                sockets.append(
                    LocalSocketInfo(
                        protocol=proto,  # type: ignore[arg-type]
                        local_port=port,
                        bind_address=bind_addr,
                        process_name=pname,
                        listen_scope=classify_listen_scope(bind_addr),  # type: ignore[arg-type]
                    )
                )
        status_val: Any = "Complete" if interfaces else "Partial"
        warnings = [] if interfaces else ["No non-loopback IPv4 interfaces detected."]
        return CategoryResult(
            status=status_val,
            data=NetworkCollection(interfaces=interfaces, local_sockets=sockets),
            warnings=warnings,
        )

    def collect_services(self) -> CategoryResult[list[ServiceItem]]:
        data, err, elev = self._ps_json(_CMD_SERVICES, timeout=20.0)
        if err or not isinstance(data, dict):
            return CategoryResult(status="Failed", data=[], error=err or "Empty services", requires_elevation=elev)
        tcp_by_pid: dict[int, tuple[int, str]] = {}
        for row in _as_list(data.get("Tcp")):
            pid = row.get("OwningProcess")
            port = row.get("LocalPort")
            addr = str(row.get("LocalAddress") or "0.0.0.0")
            if isinstance(pid, int) and isinstance(port, int) and 1 <= port <= 65535:
                tcp_by_pid.setdefault(pid, (port, addr))

        svcs: list[ServiceItem] = []
        for s in _as_list(data.get("Services")):
            name = str(s.get("Name") or "").strip()[:120]
            if not name:
                continue
            state_raw = str(s.get("State") or "Unknown").strip().lower()
            svc_status: Any = "Running" if state_raw == "running" else "Stopped" if state_raw == "stopped" else "Unknown"
            start_raw = str(s.get("StartMode") or "Manual").strip().lower()
            startup: Any = "Automatic" if start_raw == "auto" else "Disabled" if start_raw == "disabled" else "Manual"
            pid = s.get("ProcessId")
            bound = tcp_by_pid.get(pid) if isinstance(pid, int) and pid > 0 else None
            bound_port = bound[0] if bound else None
            protocol: Any = "TCP" if bound else None
            scope: Any = classify_listen_scope(bound[1]) if bound else "Localhost"
            svcs.append(
                ServiceItem(
                    name=name,
                    display_name=str(s.get("DisplayName") or name).strip()[:200],
                    status=svc_status,
                    startup_type=startup,
                    bound_port=bound_port,
                    protocol=protocol,
                    listen_scope=scope,
                    associated_product=str(s.get("DisplayName") or name).strip()[:160],
                )
            )
        return CategoryResult(status="Complete" if svcs else "Empty", data=svcs)

    def collect_processes(self) -> CategoryResult[list[ProcessItem]]:
        data, err, elev = self._ps_json(_CMD_PROCESSES)
        if err:
            return CategoryResult(status="Failed", data=[], error=err, requires_elevation=elev)
        rows = _as_list(data)
        if not rows:
            return CategoryResult(status="Empty", data=[])
        procs: list[ProcessItem] = []
        for r in rows:
            pid = r.get("ProcessId")
            name = str(r.get("Name") or "").strip()[:160]
            if not isinstance(pid, int) or pid < 1 or not name:
                continue
            ws = r.get("WorkingSetSize")
            mem_mb = max(0, int(ws // (1024 * 1024))) if isinstance(ws, (int, float)) else None
            procs.append(
                ProcessItem(
                    pid=min(999999, pid),
                    name=name,
                    user_context="WindowsUser",
                    status="Running",
                    cpu_percent=None,
                    memory_mb=mem_mb,
                )
            )
        return CategoryResult(status="Complete" if procs else "Empty", data=procs)

    def collect_security_config(self) -> CategoryResult[list[SecurityConfigItem]]:
        data, err, elev = self._ps_json(_CMD_SECURITY_CONFIG)
        if err or not isinstance(data, dict):
            return CategoryResult(
                status="Failed",
                data=[],
                error=err or "Empty security configuration",
                requires_elevation=elev,
            )
        category_map = {
            "firewall_status": "Network",
            "smb_signing": "Authentication",
            "realtime_protection": "EndpointHardening",
            "secure_boot": "Encryption",
            "disk_encryption": "Encryption",
            "guest_account": "Authentication",
            "auto_updates": "EndpointHardening",
            "screen_lock_policy": "EndpointHardening",
            "audit_log_forwarding": "Logging",
        }
        items: list[SecurityConfigItem] = []
        unknown_keys: list[str] = []
        for key, cat in category_map.items():
            raw = data.get(key)
            val = None if raw in (None, "", "unknown", "Unknown") else str(raw).strip().lower()
            if val is None:
                unknown_keys.append(key)
            items.append(SecurityConfigItem(setting_key=key, category=cat, observed_value=val))  # type: ignore[arg-type]

        status_val: Any = "Partial" if unknown_keys else "Complete"
        warnings = (
            [f"Unknown or unprivileged security fields: {', '.join(unknown_keys)}"]
            if unknown_keys
            else []
        )
        return CategoryResult(
            status=status_val,
            data=items,
            warnings=warnings,
            requires_elevation=bool(unknown_keys),
        )

    def collect_access_policy(self) -> CategoryResult[AccessPolicyInfo | None]:
        return CategoryResult(
            status="Complete",
            data=AccessPolicyInfo(
                privilege_model="Windows Local UAC / Standard vs Administrators",
                mfa_enforced="Unknown",
                remote_admin_policy="Passive host observation; remote WinRM/RDP ACLs require domain policy verification",
                notes="Read-only host metadata; MFA enforcement verified via identity provider integration.",
            ),
        )
