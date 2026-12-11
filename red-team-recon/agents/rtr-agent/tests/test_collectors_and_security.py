"""Unit & security tests for Windows, Linux, and osquery read-only collectors."""

import json
import subprocess
import sys
from pathlib import Path
import pytest

AGENT_DIR = Path(__file__).resolve().parents[1]
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from rtr_agent.collectors.base import CommandOutput, run_fixed_command
from rtr_agent.collectors.linux import LinuxCollector
from rtr_agent.collectors.osquery_adapter import OsqueryCollector
from rtr_agent.collectors.windows import WindowsCollector
from rtr_agent.config import AgentConfig
from rtr_agent.normalizer import bundle_to_v2_payload


def _ok(stdout: str) -> CommandOutput:
    return CommandOutput(returncode=0, stdout=stdout, stderr="")


def test_windows_collector_with_fixtures():
    def fake_runner(argv: list[str], _timeout: float) -> CommandOutput:
        cmd = argv[-1]
        if "Win32_OperatingSystem" in cmd and "UptimeHours" in cmd:
            return _ok(json.dumps({
                "Caption": "Microsoft Windows 11 Enterprise",
                "Version": "10.0.22631",
                "BuildNumber": "22631",
                "OSArchitecture": "64-bit",
                "UptimeHours": 42,
            }))
        if "Win32_ComputerSystem" in cmd:
            return _ok(json.dumps({
                "Manufacturer": "Lenovo",
                "Model": "ThinkPad T14",
                "Chassis": 2,
                "Cpu": "Intel Core Ultra 7",
                "CpuCores": 12,
                "RamGb": 32,
                "AvailableRamGb": 18,
                "StorageGb": 512,
                "AvailableStorageGb": 210,
            }))
        if "Uninstall" in cmd:
            return _ok(json.dumps([
                {"name": "Git", "vendor": "Git Project", "version": "2.44.0", "install_path": "C:\\Program Files\\Git"},
                {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "install_path": "C:\\Windows\\System32"},
            ]))
        if "Get-NetAdapter" in cmd:
            return _ok(json.dumps({
                "Adapters": [{"InterfaceIndex": 5, "Name": "Ethernet", "Status": "Up", "MacAddress": "AA-BB-CC-DD-EE-01"}],
                "Ips": [{"InterfaceIndex": 5, "InterfaceAlias": "Ethernet", "IPAddress": "10.20.30.40", "PrefixLength": 24}],
                "Tcp": [{"LocalAddress": "0.0.0.0", "LocalPort": 445, "OwningProcess": 4}],
                "Udp": [],
                "Procs": {"4": "System"},
            }))
        if "Win32_Service" in cmd:
            return _ok(json.dumps({
                "Services": [{"Name": "LanmanServer", "DisplayName": "Server", "State": "Running", "StartMode": "Auto", "ProcessId": 4}],
                "Tcp": [{"LocalAddress": "0.0.0.0", "LocalPort": 445, "OwningProcess": 4}],
            }))
        if "Win32_Process" in cmd:
            return _ok(json.dumps([{"ProcessId": 4, "Name": "System", "WorkingSetSize": 20971520}]))
        if "Get-NetFirewallProfile" in cmd:
            return _ok(json.dumps({
                "firewall_status": "disabled",
                "smb_signing": "optional",
                "realtime_protection": "enabled",
                "secure_boot": "enabled",
                "disk_encryption": "unknown",
                "guest_account": "disabled",
                "auto_updates": "enabled",
                "screen_lock_policy": "enabled",
                "audit_log_forwarding": "unknown",
            }))
        return CommandOutput(returncode=1, stdout="", stderr="Unexpected command")

    collector = WindowsCollector(runner=fake_runner, hostname_override="CORP-WIN-01")
    bundle = collector.collect_all()

    assert bundle.os_result.status == "Complete"
    assert bundle.os_result.data and bundle.os_result.data.family == "Windows"
    assert bundle.hardware_result.status == "Complete"
    assert bundle.software_result.status == "Complete"
    assert len(bundle.software_result.data) == 2
    assert bundle.network_result.data.interfaces[0].mac_address == "AA:BB:CC:DD:EE:01"
    # Partial because disk_encryption and audit_log_forwarding returned unknown
    assert bundle.security_config_result.status == "Partial"
    assert bundle.security_config_result.requires_elevation is True

    cfg = AgentConfig(asset_uid="11111111-1111-1111-1111-111111111111", agent_uid="22222222-2222-2222-2222-222222222222")
    payload = bundle_to_v2_payload(bundle, cfg)
    assert payload["collection_metadata"]["collector_mode"] == "ENDPOINT_AGENT"
    assert payload["collection_metadata"]["is_synthetic"] is False
    assert payload["network_interfaces"][0]["ip_address"] == "10.20.30.40"


def test_linux_ubuntu_and_rhel_collectors_and_empty_vs_failed():
    files = {
        "/etc/os-release": 'NAME="Ubuntu"\nVERSION_ID="24.04"\n',
        "/proc/uptime": "7200.5 100.0\n",
        "/proc/cpuinfo": "processor\t: 0\nmodel name\t: AMD EPYC\nprocessor\t: 1\n",
        "/proc/meminfo": "MemTotal:       16777216 kB\nMemAvailable:    8388608 kB\n",
        "/sys/class/dmi/id/sys_vendor": "QEMU\n",
        "/sys/class/dmi/id/product_name": "Standard PC\n",
        "/etc/ssh/sshd_config": "PasswordAuthentication no\n",
        "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
        "/etc/rsyslog.conf": "*.* @@siem.internal:6514\n",
    }

    def ubuntu_runner(argv: list[str], _t: float) -> CommandOutput:
        if argv[0] == "uname":
            return _ok("6.8.0-45-generic x86_64")
        if argv[0] == "df":
            return _ok("total 100G 40G 60G 40% -")
        if argv[0] == "dpkg-query":
            return _ok("openssh-server\t9.6p1-3ubuntu13\tUbuntu Developers\ncurl\t8.3.0-1\tUbuntu Developers\n")
        if argv[0] == "ip":
            return _ok(json.dumps([
                {"ifname": "lo", "operstate": "UNKNOWN", "address": "00:00:00:00:00:00", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
                {"ifname": "ens3", "operstate": "UP", "address": "52:54:00:12:34:56", "addr_info": [{"family": "inet", "local": "172.16.10.25", "prefixlen": 24}]},
            ]))
        if argv[0] == "ss":
            return _ok('Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=901,fd=3))\n')
        if argv[0] == "systemctl":
            return _ok("ssh.service loaded active running OpenBSD Secure Shell server\n")
        if argv[0] == "ps":
            return _ok("901 root Ss 0.0 8192 sshd\n")
        if argv[0] == "ufw":
            return _ok("Status: active\n")
        if argv[0] == "lsblk":
            return _ok('{"blockdevices":[{"name":"vda1","type":"crypt"}]}')
        return CommandOutput(returncode=127, stdout="", stderr="not found", not_found=True)

    linux = LinuxCollector(runner=ubuntu_runner, file_reader=files.get, hostname_override="app-linux-01")
    bundle = linux.collect_all()
    assert bundle.os_result.status == "Complete"
    assert bundle.software_result.status == "Complete"
    assert len(bundle.software_result.data) == 2
    assert bundle.security_config_result.status == "Complete"

    # Empty dpkg output -> Empty (not Failed!)
    def empty_pkg_runner(argv: list[str], t: float) -> CommandOutput:
        if argv[0] == "dpkg-query":
            return _ok("")
        return ubuntu_runner(argv, t)

    empty_res = LinuxCollector(runner=empty_pkg_runner, file_reader=files.get).collect_software()
    assert empty_res.status == "Empty"

    # Failed package manager -> Failed (never Empty!)
    def failed_pkg_runner(argv: list[str], t: float) -> CommandOutput:
        if argv[0] == "dpkg-query":
            return CommandOutput(returncode=2, stdout="", stderr="dpkg database locked")
        return ubuntu_runner(argv, t)

    fail_res = LinuxCollector(runner=failed_pkg_runner, file_reader=files.get).collect_software()
    assert fail_res.status == "Failed"
    assert "locked" in (fail_res.error or "")

    # RPM distro path
    def rpm_runner(argv: list[str], t: float) -> CommandOutput:
        if argv[0] == "dpkg-query":
            return CommandOutput(returncode=127, stdout="", stderr="", not_found=True)
        if argv[0] == "rpm":
            return _ok("openssl\t3.0.7-24.el9\tRed Hat, Inc.\n")
        return ubuntu_runner(argv, t)

    rpm_res = LinuxCollector(runner=rpm_runner, file_reader=files.get).collect_software()
    assert rpm_res.status == "Complete"
    assert rpm_res.data[0].ecosystem == "OS Package"
    assert rpm_res.data[0].install_path == "/var/lib/rpm"


def test_osquery_adapter_supported_and_missing_binary():
    def missing_runner(_argv: list[str], _t: float) -> CommandOutput:
        return CommandOutput(returncode=127, stdout="", stderr="missing", not_found=True)

    osq_missing = OsqueryCollector(runner=missing_runner)
    assert osq_missing.collect_os().status == "Unsupported"

    def osq_runner(argv: list[str], _t: float) -> CommandOutput:
        sql = argv[-1]
        if "os_version" in sql:
            return _ok(json.dumps([{"name": "Debian GNU/Linux", "version": "12", "build": "6.1", "arch": "x86_64"}]))
        if "system_info" in sql:
            return _ok(json.dumps([{"hardware_vendor": "Dell", "hardware_model": "R650", "cpu_brand": "Xeon", "cpu_logical_cores": 16, "physical_memory": 34359738368}]))
        if "deb_packages" in sql:
            return _ok(json.dumps([{"name": "git", "version": "2.39.2", "vendor": "Debian"}]))
        if "processes" in sql:
            return _ok(json.dumps([{"pid": "101", "name": "sshd", "uid": "0", "resident_size": "4194304"}]))
        if "interface_addresses" in sql:
            return _ok(json.dumps([{"interface": "eth0", "address": "10.0.0.15", "mac": "aa:bb:cc:dd:ee:ff"}]))
        if "listening_ports" in sql:
            return _ok(json.dumps([{"protocol": "6", "port": "22", "address": "0.0.0.0", "pid": "101"}]))
        return _ok("[]")

    osq = OsqueryCollector(runner=osq_runner, hostname_override="deb-host")
    assert osq.collect_os().status == "Complete"
    assert osq.collect_software().status == "Complete"
    assert osq.collect_security_config().status == "Unsupported"


def test_security_no_shell_interpolation_and_token_redaction(monkeypatch):
    # Ensure subprocess.run is always called with shell=False and rejects string command
    calls: list[dict] = []

    def fake_subproc_run(argv, **kwargs):
        calls.append({"argv": argv, "shell": kwargs.get("shell")})
        return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subproc_run)
    res = run_fixed_command(["uname", "-a"])
    assert res.returncode == 0
    assert calls[0]["shell"] is False

    with pytest.raises(ValueError):
        run_fixed_command("uname -a; rm -rf /")  # type: ignore[arg-type]

    cfg = AgentConfig(ingestion_token="super-secret-agent-token-xyz")
    assert cfg.redacted_summary()["ingestion_token"] == "<redacted>"
