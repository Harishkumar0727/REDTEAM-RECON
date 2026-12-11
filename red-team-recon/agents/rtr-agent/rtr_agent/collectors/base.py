"""Common read-only collector interface and safe fixed-command execution helper."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import socket
import subprocess
from typing import Callable

from rtr_agent.models import (
    AccessPolicyInfo,
    CategoryResult,
    CollectedTelemetryBundle,
    HardwareInfo,
    NetworkCollection,
    OsInfo,
    ProcessItem,
    SecurityConfigItem,
    ServiceItem,
    SoftwareItem,
)


@dataclass(frozen=True)
class CommandOutput:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    not_found: bool = False


CommandRunner = Callable[[list[str], float], CommandOutput]


def run_fixed_command(argv: list[str], timeout: float = 15.0) -> CommandOutput:
    """Execute a fixed, parameterized command list with shell=False.

    Rejects non-list arguments so untrusted data can never reach a shell.
    """
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise ValueError("Command argv must be a non-empty list of strings.")
    try:
        proc = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return CommandOutput(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    except FileNotFoundError as exc:
        return CommandOutput(returncode=127, stdout="", stderr=str(exc), not_found=True)
    except subprocess.TimeoutExpired as exc:
        return CommandOutput(
            returncode=124,
            stdout=str(exc.stdout or ""),
            stderr=f"Command timed out after {timeout}s",
            timed_out=True,
        )
    except OSError as exc:
        return CommandOutput(returncode=1, stdout="", stderr=str(exc))


def classify_listen_scope(bind_address: str | None) -> str:
    if not bind_address:
        return "Unknown"
    addr = bind_address.strip().lower()
    if addr in {"127.0.0.1", "::1", "localhost"} or addr.startswith("127."):
        return "Localhost"
    if addr in {"0.0.0.0", "::", "*"}:
        return "AllInterfaces"
    try:
        ip_obj = ipaddress.ip_address(addr.split("%", 1)[0])
        if ip_obj.is_loopback:
            return "Localhost"
        if ip_obj.is_unspecified:
            return "AllInterfaces"
        return "Segment"
    except ValueError:
        return "Unknown"


def normalize_architecture(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    if val in {"amd64", "x86_64", "x64"}:
        return "x86_64"
    if val in {"arm64", "aarch64"}:
        return "arm64"
    if "mips" in val:
        return "mips64"
    return "x86_64"


class BaseCollector(ABC):
    """Read-only collector interface required by Phase 1."""

    def __init__(self, runner: CommandRunner | None = None, hostname_override: str | None = None):
        self._run: CommandRunner = runner or run_fixed_command
        self._hostname_override = hostname_override

    def get_hostname(self) -> str:
        if self._hostname_override:
            return self._hostname_override
        return socket.gethostname() or "unknown-host"

    @abstractmethod
    def collect_os(self) -> CategoryResult[OsInfo | None]: ...

    @abstractmethod
    def collect_hardware(self) -> CategoryResult[HardwareInfo | None]: ...

    @abstractmethod
    def collect_software(self) -> CategoryResult[list[SoftwareItem]]: ...

    @abstractmethod
    def collect_services(self) -> CategoryResult[list[ServiceItem]]: ...

    @abstractmethod
    def collect_processes(self) -> CategoryResult[list[ProcessItem]]: ...

    @abstractmethod
    def collect_network(self) -> CategoryResult[NetworkCollection]: ...

    @abstractmethod
    def collect_security_config(self) -> CategoryResult[list[SecurityConfigItem]]: ...

    def collect_access_policy(self) -> CategoryResult[AccessPolicyInfo | None]:
        return CategoryResult(
            status="Unsupported",
            data=None,
            warnings=["Access policy collector not implemented for platform."],
        )

    def collect_all(self) -> CollectedTelemetryBundle:
        return CollectedTelemetryBundle(
            hostname=self.get_hostname(),
            collected_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            os_result=self.collect_os(),
            hardware_result=self.collect_hardware(),
            network_result=self.collect_network(),
            software_result=self.collect_software(),
            processes_result=self.collect_processes(),
            services_result=self.collect_services(),
            security_config_result=self.collect_security_config(),
            access_policy_result=self.collect_access_policy(),
        )
