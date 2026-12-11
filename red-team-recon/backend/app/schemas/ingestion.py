from datetime import datetime, timedelta, timezone
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class IdentityPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_uid: str = Field(min_length=8, max_length=64)
    agent_uid: str = Field(min_length=8, max_length=64)
    hostname: str = Field(min_length=2, max_length=120)
    device_type: Literal["Workstation", "Server", "NetworkDevice"] = "Workstation"
    department: Literal[
        "Software Development",
        "IT Infrastructure",
        "Security Operations",
        "Human Resources",
        "Finance",
        "Administration",
    ]
    segment_id: str = Field(min_length=3, max_length=64)
    business_criticality: Literal["Critical", "High", "Medium", "Low"] = "Medium"


class OperatingSystemPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    family: Literal["Windows", "Linux", "macOS", "NetworkOS"]
    name: str = Field(min_length=2, max_length=160)
    version: str = Field(min_length=1, max_length=64)
    build: str = Field(min_length=1, max_length=120)
    architecture: Literal["x86_64", "arm64", "mips64"]
    uptime_hours: int | None = Field(default=None, ge=0)


class HardwarePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manufacturer: str = Field(min_length=1, max_length=120)
    model: str = Field(min_length=1, max_length=120)
    cpu: str = Field(min_length=2, max_length=160)
    cpu_cores: int = Field(ge=1, le=256)
    ram_gb: int = Field(ge=1, le=4096)
    available_ram_gb: int | None = Field(default=None, ge=0)
    storage_gb: int = Field(ge=1, le=100000)
    available_storage_gb: int | None = Field(default=None, ge=0)
    chassis: str = Field(min_length=2, max_length=80)

    @model_validator(mode="after")
    def check_memory_and_storage_bounds(self) -> "HardwarePayload":
        if self.available_ram_gb is not None and self.available_ram_gb > self.ram_gb:
            raise ValueError("available_ram_gb cannot exceed ram_gb")
        if self.available_storage_gb is not None and self.available_storage_gb > self.storage_gb:
            raise ValueError("available_storage_gb cannot exceed storage_gb")
        return self


class NetworkInterfacePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    ip_address: str = Field(min_length=7, max_length=64)
    subnet_cidr: str = Field(min_length=7, max_length=64)
    mac_synthetic: str = Field(pattern=r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
    vlan_id: int = Field(ge=1, le=4094)
    status: Literal["Up", "Down", "Unknown"] = "Up"


class SoftwareItemPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=160)
    vendor: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=64)
    ecosystem: Literal["OS Package", "Runtime", "Application", "Driver", "Firmware"]
    install_path: str = Field(min_length=1, max_length=300)


class ProcessItemPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pid: int = Field(ge=1, le=999999)
    name: str = Field(min_length=1, max_length=160)
    user_context: str = Field(min_length=1, max_length=120)
    status: Literal["Running", "Sleeping", "Stopped"]
    cpu_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    memory_mb: int | None = Field(default=None, ge=0)


class ServiceItemPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=200)
    status: Literal["Running", "Stopped", "Unknown"]
    startup_type: Literal["Automatic", "Manual", "Disabled"]
    bound_port: int | None = Field(default=None, ge=1, le=65535)
    protocol: Literal["TCP", "UDP"] | None = None
    listen_scope: Literal["Localhost", "Segment", "AllInterfaces", "Unknown"]
    associated_product: str = Field(min_length=1, max_length=160)


class LocalNetworkObservationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol: Literal["TCP", "UDP"]
    local_port: int = Field(ge=1, le=65535)
    bind_address: str = Field(min_length=1, max_length=64)
    process_name: str = Field(min_length=1, max_length=120)
    listen_scope: Literal["Localhost", "Segment", "AllInterfaces", "Unknown"]


class SecurityConfigObservationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    setting_key: str = Field(min_length=2, max_length=120)
    category: Literal["Authentication", "Network", "Encryption", "Logging", "EndpointHardening"]
    observed_value: str | None = Field(default=None, max_length=160)


class AccessPolicyPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    privilege_model: str = Field(min_length=2, max_length=120)
    mfa_enforced: Literal["Enabled", "Partial", "Unknown", "Disabled"]
    remote_admin_policy: str = Field(min_length=2, max_length=160)
    notes: str = Field(default="", max_length=500)


class CollectionMetadataPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    collection_status: Literal["Complete", "Partial", "Stale", "Unavailable"] = "Complete"
    collector_mode: Literal["SYNTHETIC_SIMULATOR", "ENDPOINT_AGENT"] = "SYNTHETIC_SIMULATOR"
    is_synthetic: bool = True
    notes: str = Field(default="", max_length=500)
    category_statuses: dict[
        str,
        Literal[
            "Collected",
            "Complete",
            "Partial",
            "Empty",
            "NotCollected",
            "Failed",
            "Unsupported",
            "NotApplicable",
        ],
    ] = Field(default_factory=dict)
    requested_profile: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = None
    profile_template_id: str | None = Field(default=None, max_length=64)
    profile_template_version: str | None = Field(default=None, max_length=32)
    simulator_execution_timestamp: datetime | None = None


class EndpointObservationIngestion(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["rtr.observation.v2"]
    submission_id: str = Field(min_length=8, max_length=128)
    assessment_id: str = Field(min_length=2, max_length=64)
    data_source: str = Field(min_length=2, max_length=160)
    collected_at: datetime
    identity: IdentityPayload
    operating_system: OperatingSystemPayload
    hardware: HardwarePayload
    network_interfaces: list[NetworkInterfacePayload] = Field(min_length=1)
    installed_software: list[SoftwareItemPayload] = Field(default_factory=list)
    running_processes: list[ProcessItemPayload] = Field(default_factory=list)
    system_services: list[ServiceItemPayload] = Field(default_factory=list)
    local_network_observations: list[LocalNetworkObservationPayload] = Field(default_factory=list)
    security_configuration: list[SecurityConfigObservationPayload] = Field(default_factory=list)
    access_policy: AccessPolicyPayload
    collection_metadata: CollectionMetadataPayload

    @field_validator("collected_at")
    @classmethod
    def validate_collected_at(cls, val: datetime) -> datetime:
        dt = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
        now = datetime.now(timezone.utc)
        if dt < datetime(2020, 1, 1, tzinfo=timezone.utc):
            raise ValueError("collected_at timestamp predates valid telemetry epoch (2020-01-01 UTC).")
        if dt > now + timedelta(minutes=15):
            raise ValueError("collected_at timestamp cannot be more than 15 minutes in the future.")
        return dt
