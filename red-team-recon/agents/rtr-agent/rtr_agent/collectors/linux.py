"""Read-only Linux endpoint collector using documented OS files and system tools."""

import ipaddress
import json
from pathlib import Path
import platform
import re
from typing import Any, Callable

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

FileReader = Callable[[str], str | None]


def _default_read_file(path: str) -> str | None:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _normalize_mac(raw: str | None) -> str:
    if not raw:
        return "02:00:00:00:00:01"
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", raw)
    if len(cleaned) != 12:
        return "02:00:00:00:00:01"
    return ":".join(cleaned[i : i + 2].upper() for i in range(0, 12, 2))


def _parse_os_release(content: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        parsed[k.strip()] = v.strip().strip('"').strip("'")
    return parsed


class LinuxCollector(BaseCollector):
    """Read-only Linux collector supporting Debian/Ubuntu (dpkg) and RHEL/Fedora (rpm)."""

    def __init__(
        self,
        runner: CommandRunner | None = None,
        file_reader: FileReader | None = None,
        hostname_override: str | None = None,
    ):
        super().__init__(runner=runner, hostname_override=hostname_override)
        self._read = file_reader or _default_read_file

    def collect_os(self) -> CategoryResult[OsInfo | None]:
        os_rel_raw = self._read("/etc/os-release")
        uname_out = self._run(["uname", "-rm"], 5.0)
        uptime_raw = self._read("/proc/uptime")

        if os_rel_raw is None and (uname_out.not_found or uname_out.returncode != 0):
            return CategoryResult(
                status="Failed",
                data=None,
                error="Unable to read /etc/os-release or execute uname.",
            )

        rel = _parse_os_release(os_rel_raw or "")
        name = rel.get("NAME") or rel.get("PRETTY_NAME") or "Linux"
        version = rel.get("VERSION_ID") or rel.get("VERSION") or "Unknown"
        kernel = "Unknown"
        arch = normalize_architecture(platform.machine())
        if uname_out.returncode == 0 and uname_out.stdout.strip():
            parts = uname_out.stdout.strip().split()
            kernel = parts[0]
            if len(parts) > 1:
                arch = normalize_architecture(parts[1])

        uptime_hours: int | None = None
        if uptime_raw:
            try:
                secs = float(uptime_raw.strip().split()[0])
                uptime_hours = max(0, int(secs // 3600))
            except (ValueError, IndexError):
                pass

        return CategoryResult(
            status="Complete" if os_rel_raw else "Partial",
            data=OsInfo(
                family="Linux",
                name=name[:160],
                version=version[:64],
                build=kernel[:120],
                architecture=arch,  # type: ignore[arg-type]
                uptime_hours=uptime_hours,
            ),
            warnings=[] if os_rel_raw else ["/etc/os-release missing; partial OS metadata."],
        )

    def collect_hardware(self) -> CategoryResult[HardwareInfo | None]:
        cpuinfo = self._read("/proc/cpuinfo")
        meminfo = self._read("/proc/meminfo")
        if cpuinfo is None and meminfo is None:
            return CategoryResult(status="Failed", data=None, error="Unable to read /proc/cpuinfo and /proc/meminfo.")

        cpu_model = "Unknown CPU"
        cores = 0
        for line in (cpuinfo or "").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                cpu_model = line.split(":", 1)[1].strip()[:160]
            if line.lower().startswith("processor") and ":" in line:
                cores += 1
        cores = max(1, min(256, cores or 1))

        mem_total_kb = 0
        mem_avail_kb = 0
        for line in (meminfo or "").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kb = int(re.findall(r"\d+", line)[0])
            elif line.startswith("MemAvailable:"):
                mem_avail_kb = int(re.findall(r"\d+", line)[0])
        ram_gb = max(1, min(4096, round(mem_total_kb / (1024 * 1024)) if mem_total_kb else 1))
        avail_ram_gb = min(ram_gb, max(0, round(mem_avail_kb / (1024 * 1024)))) if mem_avail_kb else None

        df_out = self._run(["df", "-BG", "--total", "/"], 5.0)
        storage_gb = 20
        avail_storage_gb: int | None = None
        if df_out.returncode == 0:
            for line in df_out.stdout.splitlines():
                if line.startswith("total") or line.startswith("/"):
                    nums = re.findall(r"(\d+)G", line)
                    if len(nums) >= 3:
                        storage_gb = max(1, min(100000, int(nums[0])))
                        avail_storage_gb = min(storage_gb, int(nums[2]))

        dmi_vendor = (self._read("/sys/class/dmi/id/sys_vendor") or "Linux Host").strip()[:120]
        dmi_product = (self._read("/sys/class/dmi/id/product_name") or "Server / VM").strip()[:120]
        return CategoryResult(
            status="Complete" if cpuinfo and meminfo else "Partial",
            data=HardwareInfo(
                manufacturer=dmi_vendor or "Linux Host",
                model=dmi_product or "Linux Endpoint",
                cpu=cpu_model,
                cpu_cores=cores,
                ram_gb=ram_gb,
                available_ram_gb=avail_ram_gb,
                storage_gb=storage_gb,
                available_storage_gb=avail_storage_gb,
                chassis="Linux Endpoint",
            ),
        )

    def collect_software(self) -> CategoryResult[list[SoftwareItem]]:
        # Try dpkg-query first (Debian/Ubuntu), then rpm (RHEL/Fedora/Rocky/SUSE)
        dpkg_out = self._run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"],
            15.0,
        )
        if not dpkg_out.not_found:
            if dpkg_out.returncode != 0:
                return CategoryResult(
                    status="Failed",
                    data=[],
                    error=dpkg_out.stderr.strip() or f"dpkg-query failed ({dpkg_out.returncode})",
                )
            items: list[SoftwareItem] = []
            for line in dpkg_out.stdout.splitlines()[:250]:
                parts = line.split("\t")
                if len(parts) < 2 or not parts[0].strip():
                    continue
                name = parts[0].strip()[:160]
                ver = parts[1].strip()[:64] or "unknown"
                maint = parts[2].strip()[:160] if len(parts) > 2 and parts[2].strip() else "Debian/Ubuntu"
                items.append(
                    SoftwareItem(
                        name=name,
                        vendor=maint,
                        version=ver,
                        ecosystem="OS Package",
                        install_path="/var/lib/dpkg",
                    )
                )
            return CategoryResult(status="Complete" if items else "Empty", data=items)

        rpm_out = self._run(
            ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
            15.0,
        )
        if not rpm_out.not_found:
            if rpm_out.returncode != 0:
                return CategoryResult(
                    status="Failed",
                    data=[],
                    error=rpm_out.stderr.strip() or f"rpm failed ({rpm_out.returncode})",
                )
            items = []
            for line in rpm_out.stdout.splitlines()[:250]:
                parts = line.split("\t")
                if len(parts) < 2 or not parts[0].strip():
                    continue
                name = parts[0].strip()[:160]
                ver = parts[1].strip()[:64] or "unknown"
                vendor = parts[2].strip()[:160] if len(parts) > 2 and parts[2].strip() else "RPM Distro"
                items.append(
                    SoftwareItem(
                        name=name,
                        vendor=vendor,
                        version=ver,
                        ecosystem="OS Package",
                        install_path="/var/lib/rpm",
                    )
                )
            return CategoryResult(status="Complete" if items else "Empty", data=items)

        return CategoryResult(
            status="Failed",
            data=[],
            error="Neither dpkg-query nor rpm package manager command was found.",
        )

    def collect_network(self) -> CategoryResult[NetworkCollection]:
        ip_out = self._run(["ip", "-j", "addr"], 10.0)
        ss_out = self._run(["ss", "-tulnp"], 10.0)
        if ip_out.not_found or ip_out.returncode != 0:
            return CategoryResult(
                status="Failed",
                data=NetworkCollection(interfaces=[], local_sockets=[]),
                error=ip_out.stderr.strip() or "Failed to run 'ip -j addr'",
            )

        interfaces: list[NetworkInterfaceInfo] = []
        try:
            raw_ifaces = json.loads(ip_out.stdout or "[]")
        except json.JSONDecodeError as exc:
            return CategoryResult(
                status="Failed",
                data=NetworkCollection(interfaces=[], local_sockets=[]),
                error=f"Malformed JSON from 'ip -j addr': {exc}",
            )

        for iface in raw_ifaces:
            if not isinstance(iface, dict):
                continue
            ifname = str(iface.get("ifname") or "")[:64]
            if not ifname or ifname == "lo":
                continue
            mac = _normalize_mac(iface.get("address"))
            opstate = str(iface.get("operstate") or "UNKNOWN").upper()
            st: Any = "Up" if opstate == "UP" else "Down" if opstate == "DOWN" else "Unknown"
            for addr_info in iface.get("addr_info") or []:
                if addr_info.get("family") != "inet":
                    continue
                ip_addr = str(addr_info.get("local") or "").strip()
                prefix = int(addr_info.get("prefixlen") or 24)
                if not ip_addr or ip_addr.startswith("127."):
                    continue
                try:
                    cidr = str(ipaddress.ip_network(f"{ip_addr}/{prefix}", strict=False))
                except ValueError:
                    cidr = f"{ip_addr}/24"
                interfaces.append(
                    NetworkInterfaceInfo(
                        name=ifname,
                        ip_address=ip_addr[:64],
                        subnet_cidr=cidr[:64],
                        mac_address=mac,
                        vlan_id=1,
                        status=st,
                    )
                )

        sockets: list[LocalSocketInfo] = []
        warnings: list[str] = []
        if ss_out.not_found or ss_out.returncode != 0:
            warnings.append("ss command unavailable or failed; listening socket list incomplete.")
        else:
            for line in ss_out.stdout.splitlines()[1:]:
                cols = line.split()
                if len(cols) < 5:
                    continue
                proto = "TCP" if cols[0].lower().startswith("tcp") else "UDP" if cols[0].lower().startswith("udp") else None
                if not proto:
                    continue
                local_ep = cols[4]
                if ":" not in local_ep:
                    continue
                bind_part, port_part = local_ep.rsplit(":", 1)
                bind_addr = bind_part.strip("[]") or "0.0.0.0"
                try:
                    port = int(port_part)
                except ValueError:
                    continue
                if not (1 <= port <= 65535):
                    continue
                proc_match = re.search(r'users:\(\("([^"]+)"', line)
                pname = proc_match.group(1)[:120] if proc_match else "unknown"
                sockets.append(
                    LocalSocketInfo(
                        protocol=proto,  # type: ignore[arg-type]
                        local_port=port,
                        bind_address=bind_addr[:64],
                        process_name=pname,
                        listen_scope=classify_listen_scope(bind_addr),  # type: ignore[arg-type]
                    )
                )

        if not interfaces:
            return CategoryResult(
                status="Partial",
                data=NetworkCollection(interfaces=[], local_sockets=sockets),
                warnings=warnings + ["No non-loopback IPv4 interfaces detected."],
            )
        return CategoryResult(
            status="Partial" if warnings else "Complete",
            data=NetworkCollection(interfaces=interfaces, local_sockets=sockets),
            warnings=warnings,
        )

    def collect_services(self) -> CategoryResult[list[ServiceItem]]:
        out = self._run(
            ["systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"],
            10.0,
        )
        if out.not_found or out.returncode != 0:
            return CategoryResult(
                status="Failed",
                data=[],
                error=out.stderr.strip() or "systemctl unavailable or failed.",
            )
        svcs: list[ServiceItem] = []
        for line in out.stdout.splitlines()[:200]:
            parts = line.split(None, 4)
            if len(parts) < 4:
                continue
            unit, _load, active, sub = parts[0], parts[1], parts[2], parts[3]
            desc = parts[4].strip() if len(parts) > 4 else unit
            name = unit.removesuffix(".service")[:120]
            svc_status: Any = "Running" if active == "active" and sub == "running" else "Stopped" if active == "inactive" else "Unknown"
            svcs.append(
                ServiceItem(
                    name=name,
                    display_name=desc[:200],
                    status=svc_status,
                    startup_type="Automatic" if active == "active" else "Manual",
                    bound_port=None,
                    protocol=None,
                    listen_scope="Localhost",
                    associated_product=name,
                )
            )
        return CategoryResult(status="Complete" if svcs else "Empty", data=svcs)

    def collect_processes(self) -> CategoryResult[list[ProcessItem]]:
        out = self._run(["ps", "-eo", "pid=,user=,stat=,pcpu=,rss=,comm="], 10.0)
        if out.not_found or out.returncode != 0:
            return CategoryResult(status="Failed", data=[], error=out.stderr.strip() or "ps command failed.")
        procs: list[ProcessItem] = []
        for line in out.stdout.splitlines()[:150]:
            parts = line.split(None, 5)
            if len(parts) < 6:
                continue
            try:
                pid = int(parts[0])
                cpu = min(100.0, max(0.0, float(parts[3])))
                mem_mb = max(0, int(int(parts[4]) // 1024))
            except ValueError:
                continue
            if pid < 1:
                continue
            stat_ch = parts[2][0].upper()
            p_status: Any = "Stopped" if stat_ch == "T" else "Sleeping" if stat_ch in {"S", "I", "D"} else "Running"
            procs.append(
                ProcessItem(
                    pid=min(999999, pid),
                    name=parts[5].strip()[:160],
                    user_context=parts[1].strip()[:120],
                    status=p_status,
                    cpu_percent=cpu,
                    memory_mb=mem_mb,
                )
            )
        return CategoryResult(status="Complete" if procs else "Empty", data=procs)

    def collect_security_config(self) -> CategoryResult[list[SecurityConfigItem]]:
        items: list[SecurityConfigItem] = []
        unknown_keys: list[str] = []

        # 1. Firewall status (ufw / firewall-cmd)
        fw_val: str | None = None
        ufw = self._run(["ufw", "status"], 5.0)
        if not ufw.not_found and ufw.returncode == 0:
            low = ufw.stdout.lower()
            if "status: active" in low:
                fw_val = "enabled"
            elif "status: inactive" in low:
                fw_val = "disabled"
        else:
            fwcmd = self._run(["firewall-cmd", "--state"], 5.0)
            if not fwcmd.not_found:
                if fwcmd.returncode == 0 and "running" in fwcmd.stdout.lower():
                    fw_val = "enabled"
                elif fwcmd.returncode in (252, 1):
                    fw_val = "disabled"
        if fw_val is None:
            unknown_keys.append("firewall_status")
        items.append(SecurityConfigItem("firewall_status", "Network", fw_val))

        # 2. SSH PasswordAuthentication
        ssh_val: str | None = None
        sshd_cfg = self._read("/etc/ssh/sshd_config")
        if sshd_cfg is not None:
            for line in sshd_cfg.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                m = re.match(r"^PasswordAuthentication\s+(yes|no)\b", s, flags=re.IGNORECASE)
                if m:
                    ssh_val = "disabled" if m.group(1).lower() == "no" else "enabled"
        if ssh_val is None:
            unknown_keys.append("ssh_password_auth")
        items.append(SecurityConfigItem("ssh_password_auth", "Authentication", ssh_val))

        # 3. Disk encryption (LUKS check via lsblk)
        disk_val: str | None = None
        lsblk = self._run(["lsblk", "-J", "-o", "NAME,TYPE"], 5.0)
        if not lsblk.not_found and lsblk.returncode == 0:
            if '"crypt"' in lsblk.stdout.lower():
                disk_val = "enabled"
            elif '"disk"' in lsblk.stdout.lower():
                disk_val = "disabled"
        if disk_val is None:
            unknown_keys.append("disk_encryption")
        items.append(SecurityConfigItem("disk_encryption", "Encryption", disk_val))

        # 4. Automatic security updates (unattended-upgrades / dnf-automatic)
        auto_upd: str | None = None
        apt_auto = self._read("/etc/apt/apt.conf.d/20auto-upgrades")
        if apt_auto is not None:
            if re.search(r'Unattended-Upgrade\s+"1"', apt_auto):
                auto_upd = "enabled"
            elif re.search(r'Unattended-Upgrade\s+"0"', apt_auto):
                auto_upd = "disabled"
        if auto_upd is None:
            unknown_keys.append("auto_updates")
        items.append(SecurityConfigItem("auto_updates", "EndpointHardening", auto_upd))

        # 5. Audit log forwarding (auditd / rsyslog)
        audit_val: str | None = None
        rsyslog = self._read("/etc/rsyslog.conf")
        if rsyslog is not None:
            has_remote = any(
                not ln.strip().startswith("#") and ("@@" in ln or "@" in ln)
                for ln in rsyslog.splitlines()
            )
            audit_val = "enabled" if has_remote else "disabled"
        if audit_val is None:
            unknown_keys.append("audit_log_forwarding")
        items.append(SecurityConfigItem("audit_log_forwarding", "Logging", audit_val))

        return CategoryResult(
            status="Partial" if unknown_keys else "Complete",
            data=items,
            warnings=[f"Unknown/uncollected Linux posture fields: {', '.join(unknown_keys)}"] if unknown_keys else [],
            requires_elevation="firewall_status" in unknown_keys,
        )

    def collect_access_policy(self) -> CategoryResult[AccessPolicyInfo | None]:
        return CategoryResult(
            status="Complete",
            data=AccessPolicyInfo(
                privilege_model="Linux POSIX UID / sudoers least-privilege",
                mfa_enforced="Unknown",
                remote_admin_policy="Passive host observation; PAM/SSO MFA status requires IAM verification",
                notes="Read-only host metadata; never reads password hashes or shadow files.",
            ),
        )
