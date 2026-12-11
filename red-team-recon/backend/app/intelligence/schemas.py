from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

ANALYSIS_POLICY_VERSION = "rtr.intelligence.v2.0"
RISK_POLICY_VERSION = "rtr.risk.v2.0"

ObservationStatus = Literal[
    "Observed",
    "Unknown",
    "Not collected",
    "Not applicable",
    "Invalid observation",
]

ProcessingLifecycleState = Literal[
    "RECEIVED",
    "VALIDATED",
    "PROCESSING",
    "COMPLETED",
    "PARTIALLY_COMPLETED",
    "FAILED",
]


@dataclass(frozen=True)
class NormalizedSoftware:
    name: str
    normalized_name: str
    vendor: str
    normalized_vendor: str
    version: str
    version_valid: bool
    version_status: ObservationStatus
    ecosystem: str
    install_path: str
    category: str
    raw_record: dict


@dataclass(frozen=True)
class NormalizedService:
    name: str
    normalized_name: str
    display_name: str
    status: str
    startup_type: str
    bound_port: int | None
    protocol: str | None
    listen_scope: str
    associated_product: str
    category: str
    is_remote_access: bool
    is_admin_interface: bool
    raw_record: dict


@dataclass(frozen=True)
class NormalizedInterface:
    name: str
    ip_address: str
    subnet_cidr: str
    mac_synthetic: str
    vlan_id: int
    status: str
    raw_record: dict


@dataclass(frozen=True)
class NormalizedLocalNetwork:
    protocol: str
    local_port: int
    bind_address: str
    process_name: str
    listen_scope: str
    raw_record: dict


@dataclass(frozen=True)
class NormalizedConfigItem:
    setting_key: str
    category: str
    observed_value: str | None
    status: ObservationStatus
    raw_record: dict


@dataclass(frozen=True)
class NormalizedObservation:
    submission_id: str
    assessment_id: str
    asset_uid: str
    agent_uid: str
    hostname: str
    device_type: str
    department: str
    segment_id: str
    business_criticality: str
    data_source: str
    schema_version: str
    collected_at: datetime
    collection_status: str
    is_synthetic: bool
    os_family: str
    os_name: str
    os_version: str
    os_build: str
    os_architecture: str
    os_uptime_hours: int | None
    hardware: dict
    interfaces: list[NormalizedInterface]
    software: list[NormalizedSoftware]
    processes: list[dict]
    services: list[NormalizedService]
    local_network: list[NormalizedLocalNetwork]
    security_configs: dict[str, NormalizedConfigItem]
    access_policy: dict
    category_statuses: dict[str, str] = field(default_factory=dict)
    normalization_warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class EvidenceDraft:
    id: str
    asset_id: str
    observation_id: str
    observation_category: str
    observed_value: str
    collected_at: datetime
    data_source: str
    reference_or_rule_id: str
    analysis_version: str


@dataclass(frozen=True)
class ExposureIndicatorDraft:
    id: str
    asset_id: str
    service_id: str | None
    service_name: str
    protocol: str | None
    local_port: int | None
    bind_address: str
    listen_scope: str
    service_category: str
    exposure_classification: str
    confidence_coverage: int
    limitations: str
    observed_at: datetime
    evidence_id: str
