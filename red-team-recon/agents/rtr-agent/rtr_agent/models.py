"""Typed data contracts for the read-only endpoint collector."""

from dataclasses import dataclass, field
from typing import Generic, Literal, TypeVar

CategoryStatus = Literal[
    "Complete",
    "Partial",
    "Empty",
    "Failed",
    "Unsupported",
    "NotApplicable",
]

T = TypeVar("T")


@dataclass(frozen=True)
class CategoryResult(Generic[T]):
    """Outcome of collecting one telemetry category with explicit completeness."""

    status: CategoryStatus
    data: T
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    requires_elevation: bool = False


@dataclass(frozen=True)
class OsInfo:
    family: Literal["Windows", "Linux", "macOS", "NetworkOS"]
    name: str
    version: str
    build: str
    architecture: Literal["x86_64", "arm64", "mips64"]
    uptime_hours: int | None = None


@dataclass(frozen=True)
class HardwareInfo:
    manufacturer: str
    model: str
    cpu: str
    cpu_cores: int
    ram_gb: int
    available_ram_gb: int | None
    storage_gb: int
    available_storage_gb: int | None
    chassis: str


@dataclass(frozen=True)
class NetworkInterfaceInfo:
    name: str
    ip_address: str
    subnet_cidr: str
    mac_address: str
    vlan_id: int
    status: Literal["Up", "Down", "Unknown"]


@dataclass(frozen=True)
class LocalSocketInfo:
    protocol: Literal["TCP", "UDP"]
    local_port: int
    bind_address: str
    process_name: str
    listen_scope: Literal["Localhost", "Segment", "AllInterfaces", "Unknown"]


@dataclass(frozen=True)
class NetworkCollection:
    interfaces: list[NetworkInterfaceInfo]
    local_sockets: list[LocalSocketInfo]


@dataclass(frozen=True)
class SoftwareItem:
    name: str
    vendor: str
    version: str
    ecosystem: Literal["OS Package", "Runtime", "Application", "Driver", "Firmware"]
    install_path: str


@dataclass(frozen=True)
class ProcessItem:
    pid: int
    name: str
    user_context: str
    status: Literal["Running", "Sleeping", "Stopped"]
    cpu_percent: float | None = None
    memory_mb: int | None = None


@dataclass(frozen=True)
class ServiceItem:
    name: str
    display_name: str
    status: Literal["Running", "Stopped", "Unknown"]
    startup_type: Literal["Automatic", "Manual", "Disabled"]
    bound_port: int | None
    protocol: Literal["TCP", "UDP"] | None
    listen_scope: Literal["Localhost", "Segment", "AllInterfaces", "Unknown"]
    associated_product: str


@dataclass(frozen=True)
class SecurityConfigItem:
    setting_key: str
    category: Literal["Authentication", "Network", "Encryption", "Logging", "EndpointHardening"]
    observed_value: str | None


@dataclass(frozen=True)
class AccessPolicyInfo:
    privilege_model: str
    mfa_enforced: Literal["Enabled", "Partial", "Unknown", "Disabled"]
    remote_admin_policy: str
    notes: str = ""


@dataclass(frozen=True)
class CollectedTelemetryBundle:
    hostname: str
    collected_at: str
    os_result: CategoryResult[OsInfo | None]
    hardware_result: CategoryResult[HardwareInfo | None]
    network_result: CategoryResult[NetworkCollection]
    software_result: CategoryResult[list[SoftwareItem]]
    processes_result: CategoryResult[list[ProcessItem]]
    services_result: CategoryResult[list[ServiceItem]]
    security_config_result: CategoryResult[list[SecurityConfigItem]]
    access_policy_result: CategoryResult[AccessPolicyInfo | None]

    def category_statuses(self) -> dict[str, CategoryStatus]:
        return {
            "operating_system": self.os_result.status,
            "hardware": self.hardware_result.status,
            "network_interfaces": self.network_result.status,
            "installed_software": self.software_result.status,
            "running_processes": self.processes_result.status,
            "system_services": self.services_result.status,
            "security_configuration": self.security_config_result.status,
            "access_policy": self.access_policy_result.status,
        }
