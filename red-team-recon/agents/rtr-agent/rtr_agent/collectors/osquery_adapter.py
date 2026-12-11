"""Optional cross-platform osqueryi --json read-only source adapter."""

import json
import platform
from typing import Any

from rtr_agent.collectors.base import (
    BaseCollector,
    CommandRunner,
    classify_listen_scope,
    normalize_architecture,
)
from rtr_agent.models import (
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


class OsqueryCollector(BaseCollector):
    """Uses fixed static osqueryi SQL queries behind BaseCollector."""

    def __init__(
        self,
        osquery_bin: str = "osqueryi",
        runner: CommandRunner | None = None,
        hostname_override: str | None = None,
    ):
        super().__init__(runner=runner, hostname_override=hostname_override)
        self._bin = osquery_bin

    def _query(self, sql: str) -> tuple[list[dict] | None, str | None, bool]:
        out = self._run([self._bin, "--json", sql], 15.0)
        if out.not_found:
            return None, f"osquery binary '{self._bin}' not found", True
        if out.timed_out:
            return None, out.stderr or "osquery timed out", False
        if out.returncode != 0:
            return None, out.stderr.strip() or f"osquery exited {out.returncode}", False
        try:
            parsed = json.loads(out.stdout or "[]")
            return ([r for r in parsed if isinstance(r, dict)], None, False) if isinstance(parsed, list) else ([], None, False)
        except json.JSONDecodeError as exc:
            return None, f"Invalid osquery JSON: {exc}", False

    def collect_os(self) -> CategoryResult[OsInfo | None]:
        rows, err, missing_bin = self._query("SELECT name, version, major, minor, build, arch FROM os_version LIMIT 1;")
        if err or not rows:
            return CategoryResult(status="Unsupported" if missing_bin else "Failed", data=None, error=err or "No os_version rows")
        r = rows[0]
        raw_name = str(r.get("name") or platform.system())
        family: Any = "Windows" if "windows" in raw_name.lower() else "macOS" if "mac" in raw_name.lower() else "Linux"
        return CategoryResult(
            status="Complete",
            data=OsInfo(
                family=family,
                name=raw_name[:160],
                version=str(r.get("version") or "Unknown")[:64],
                build=str(r.get("build") or r.get("version") or "Unknown")[:120],
                architecture=normalize_architecture(str(r.get("arch") or platform.machine())),  # type: ignore[arg-type]
                uptime_hours=None,
            ),
        )

    def collect_hardware(self) -> CategoryResult[HardwareInfo | None]:
        rows, err, missing_bin = self._query(
            "SELECT hardware_vendor, hardware_model, cpu_brand, cpu_logical_cores, physical_memory FROM system_info LIMIT 1;"
        )
        if err or not rows:
            return CategoryResult(status="Unsupported" if missing_bin else "Failed", data=None, error=err or "No system_info rows")
        r = rows[0]
        mem_bytes = int(r.get("physical_memory") or 1073741824)
        return CategoryResult(
            status="Complete",
            data=HardwareInfo(
                manufacturer=str(r.get("hardware_vendor") or "Unknown")[:120],
                model=str(r.get("hardware_model") or "Unknown")[:120],
                cpu=str(r.get("cpu_brand") or "Unknown")[:160],
                cpu_cores=max(1, min(256, int(r.get("cpu_logical_cores") or 1))),
                ram_gb=max(1, min(4096, round(mem_bytes / (1024**3)))),
                available_ram_gb=None,
                storage_gb=64,
                available_storage_gb=None,
                chassis="osquery Endpoint",
            ),
        )

    def collect_software(self) -> CategoryResult[list[SoftwareItem]]:
        # Try deb_packages, rpm_packages, or programs depending on platform
        for tbl, eco in (("deb_packages", "OS Package"), ("rpm_packages", "OS Package"), ("programs", "Application")):
            sql = (
                f"SELECT name, version, {'publisher AS vendor' if tbl == 'programs' else 'maintainer AS vendor'} FROM {tbl} LIMIT 250;"
                if tbl != "rpm_packages"
                else "SELECT name, version, vendor FROM rpm_packages LIMIT 250;"
            )
            rows, err, missing_bin = self._query(sql)
            if missing_bin:
                return CategoryResult(status="Unsupported", data=[], error=err)
            if rows is not None and not err:
                items = [
                    SoftwareItem(
                        name=str(r.get("name") or "")[:160],
                        vendor=str(r.get("vendor") or "Unknown")[:160] or "Unknown",
                        version=str(r.get("version") or "unknown")[:64] or "unknown",
                        ecosystem=eco,  # type: ignore[arg-type]
                        install_path=f"osquery:{tbl}",
                    )
                    for r in rows
                    if str(r.get("name") or "").strip()
                ]
                return CategoryResult(status="Complete" if items else "Empty", data=items)
        return CategoryResult(status="Failed", data=[], error="No supported osquery package table returned results.")

    def collect_services(self) -> CategoryResult[list[ServiceItem]]:
        return CategoryResult(status="Unsupported", data=[], warnings=["Use native OS adapter for service startup telemetry."])

    def collect_processes(self) -> CategoryResult[list[ProcessItem]]:
        rows, err, missing_bin = self._query("SELECT pid, name, uid, resident_size FROM processes LIMIT 150;")
        if err or rows is None:
            return CategoryResult(status="Unsupported" if missing_bin else "Failed", data=[], error=err)
        items = [
            ProcessItem(
                pid=max(1, min(999999, int(r["pid"]))),
                name=str(r.get("name") or "proc")[:160],
                user_context=f"uid:{r.get('uid', 'unknown')}",
                status="Running",
                cpu_percent=None,
                memory_mb=max(0, int(int(r.get("resident_size") or 0) // (1024 * 1024))),
            )
            for r in rows
            if str(r.get("pid") or "").isdigit() and int(r["pid"]) > 0
        ]
        return CategoryResult(status="Complete" if items else "Empty", data=items)

    def collect_network(self) -> CategoryResult[NetworkCollection]:
        rows, err, missing_bin = self._query(
            "SELECT a.interface, a.address, a.mask, d.mac FROM interface_addresses a "
            "LEFT JOIN interface_details d ON a.interface = d.interface WHERE a.address != '127.0.0.1';"
        )
        if err or rows is None:
            return CategoryResult(
                status="Unsupported" if missing_bin else "Failed",
                data=NetworkCollection(interfaces=[], local_sockets=[]),
                error=err,
            )
        ifaces = [
            NetworkInterfaceInfo(
                name=str(r.get("interface") or "eth0")[:64],
                ip_address=str(r.get("address") or "")[:64],
                subnet_cidr=f"{r.get('address')}/24",
                mac_address=str(r.get("mac") or "02:00:00:00:00:01")[:32],
                vlan_id=1,
                status="Up",
            )
            for r in rows
            if str(r.get("address") or "").strip() and ":" not in str(r.get("address"))
        ]
        sock_rows, _serr, _ = self._query("SELECT protocol, port, address, pid FROM listening_ports LIMIT 150;")
        socks = [
            LocalSocketInfo(
                protocol="UDP" if str(s.get("protocol")) == "17" else "TCP",
                local_port=int(s["port"]),
                bind_address=str(s.get("address") or "0.0.0.0")[:64],
                process_name=f"pid:{s.get('pid', 0)}",
                listen_scope=classify_listen_scope(str(s.get("address") or "0.0.0.0")),  # type: ignore[arg-type]
            )
            for s in (sock_rows or [])
            if str(s.get("port") or "").isdigit() and 1 <= int(s["port"]) <= 65535
        ]
        return CategoryResult(
            status="Complete" if ifaces else "Partial",
            data=NetworkCollection(interfaces=ifaces, local_sockets=socks),
        )

    def collect_security_config(self) -> CategoryResult[list[SecurityConfigItem]]:
        return CategoryResult(
            status="Unsupported",
            data=[],
            warnings=["Security posture rules require native Windows/Linux collector."],
        )
