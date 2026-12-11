from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SequenceCounter(Base):
    __tablename__ = "sequence_counters"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    next_value: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    industry: Mapped[str] = mapped_column(String(160), nullable=False)
    domain: Mapped[str] = mapped_column(String(160), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class NetworkSegment(Base):
    __tablename__ = "network_segments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    vlan: Mapped[int] = mapped_column(Integer, nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    isolation_level: Mapped[str] = mapped_column(String(32), nullable=False)


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    objective: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Active")
    start_date: Mapped[str] = mapped_column(String(32), nullable=False)
    end_date: Mapped[str] = mapped_column(String(32), nullable=False)
    responsible_analyst: Mapped[str] = mapped_column(String(120), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    policy_profile: Mapped[str] = mapped_column(String(32), nullable=False, default="baseline")
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, default="2.1.0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scope: Mapped["AssessmentScope"] = relationship(
        back_populates="assessment", cascade="all, delete-orphan", uselist=False
    )


class AssessmentScope(Base):
    __tablename__ = "assessment_scopes"

    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), primary_key=True
    )
    departments_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    segment_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    excluded_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    authorized_boundary: Mapped[str] = mapped_column(String(200), nullable=False)

    assessment: Mapped[Assessment] = relationship(back_populates="scope")


class SimulatorConfig(Base):
    __tablename__ = "simulator_config"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="default")
    target_assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="RESTRICT"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False, default="System Default")


class DataSource(Base):
    __tablename__ = "data_sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # UUID
    display_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)  # AST-0001
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    device_type: Mapped[str] = mapped_column(String(32), nullable=False)
    primary_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    department: Mapped[str] = mapped_column(String(80), nullable=False)
    segment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("network_segments.id"), nullable=False
    )
    business_criticality: Mapped[str] = mapped_column(String(32), nullable=False)
    collection_status: Mapped[str] = mapped_column(String(32), nullable=False, default="Complete")
    data_source: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    vulnerability_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    config_failure_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    investigation_priority: Mapped[str] = mapped_column(String(48), nullable=False, default="Not Assessed")
    assessment_posture: Mapped[str] = mapped_column(String(64), nullable=False, default="Not Assessed")
    aggregation_rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    __table_args__ = (
        UniqueConstraint("assessment_id", "hostname", name="uq_asset_assessment_hostname"),
        UniqueConstraint("assessment_id", "primary_ip", name="uq_asset_assessment_ip"),
    )


class SimulatedAgent(Base):
    __tablename__ = "simulated_agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # agent UUID
    display_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    os_name: Mapped[str] = mapped_column(String(160), nullable=False)
    data_source: Mapped[str] = mapped_column(String(160), nullable=False)
    first_received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    submission_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_ingestion_status: Mapped[str] = mapped_column(String(32), nullable=False)


class AssetSnapshot(Base):
    __tablename__ = "asset_snapshots"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label: Mapped[str] = mapped_column(String(160), nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    is_immutable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    asset_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    workstation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    server_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    network_device_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    received_submissions: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    latest_ingestion_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    source_label: Mapped[str] = mapped_column(String(160), nullable=False)
    submission_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class SnapshotAssetRecord(Base):
    __tablename__ = "snapshot_asset_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("asset_snapshots.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    observation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    device_type: Mapped[str] = mapped_column(String(32), nullable=False)
    department: Mapped[str] = mapped_column(String(80), nullable=False)
    asset_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    vulnerabilities_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    configurations_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    risks_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    relationships_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    exposures_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    evidence_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    correlations_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    coverage_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    __table_args__ = (
        UniqueConstraint("snapshot_id", "asset_id", name="uq_snapshot_asset_membership"),
    )


class IngestionSubmission(Base):
    __tablename__ = "ingestion_submissions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    submission_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    data_source_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("data_sources.id"), nullable=True
    )
    agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(64), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ingestion_status: Mapped[str] = mapped_column(String(32), nullable=False)
    analysis_status: Mapped[str] = mapped_column(String(32), nullable=False)
    accepted_observations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_observations: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    validation_errors_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_payload_json: Mapped[dict] = mapped_column(JSON, nullable=False)
    analysis_policy_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    analyzed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    observation_order_status: Mapped[str] = mapped_column(String(32), nullable=False, default="CURRENT")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class IpReservation(Base):
    __tablename__ = "ip_reservations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    segment_id: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("assessment_id", "ip_address", name="uq_ip_res_assessment_ip"),
    )


class AssetObservation(Base):
    __tablename__ = "asset_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    submission_id: Mapped[str] = mapped_column(
        String(128), ForeignKey("ingestion_submissions.submission_id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False
    )
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    collection_status: Mapped[str] = mapped_column(String(32), nullable=False)
    is_superseded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    raw_evidence_json: Mapped[dict] = mapped_column(JSON, nullable=False)


class OperatingSystemObservation(Base):
    __tablename__ = "os_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    family: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    build: Mapped[str] = mapped_column(String(120), nullable=False)
    architecture: Mapped[str] = mapped_column(String(32), nullable=False)
    uptime_hours: Mapped[int | None] = mapped_column(Integer, nullable=True)


class HardwareObservation(Base):
    __tablename__ = "hardware_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    manufacturer: Mapped[str] = mapped_column(String(120), nullable=False)
    model: Mapped[str] = mapped_column(String(120), nullable=False)
    cpu: Mapped[str] = mapped_column(String(160), nullable=False)
    cpu_cores: Mapped[int] = mapped_column(Integer, nullable=False)
    ram_gb: Mapped[int] = mapped_column(Integer, nullable=False)
    available_ram_gb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    storage_gb: Mapped[int] = mapped_column(Integer, nullable=False)
    available_storage_gb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    chassis: Mapped[str] = mapped_column(String(80), nullable=False)


class NetworkInterfaceObservation(Base):
    __tablename__ = "network_interface_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    subnet_cidr: Mapped[str] = mapped_column(String(64), nullable=False)
    mac_synthetic: Mapped[str] = mapped_column(String(32), nullable=False)
    vlan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)


class SoftwareObservation(Base):
    __tablename__ = "software_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    vendor: Mapped[str] = mapped_column(String(160), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    install_path: Mapped[str] = mapped_column(String(300), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ProcessObservation(Base):
    __tablename__ = "process_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    pid: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    user_context: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)


class ServiceObservation(Base):
    __tablename__ = "service_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    display_name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    startup_type: Mapped[str] = mapped_column(String(32), nullable=False)
    bound_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    listen_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    associated_product: Mapped[str] = mapped_column(String(160), nullable=False)


class LocalNetworkObservation(Base):
    __tablename__ = "local_network_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    local_port: Mapped[int] = mapped_column(Integer, nullable=False)
    bind_address: Mapped[str] = mapped_column(String(64), nullable=False)
    process_name: Mapped[str] = mapped_column(String(120), nullable=False)
    listen_scope: Mapped[str] = mapped_column(String(32), nullable=False)


class SecurityConfigObservation(Base):
    __tablename__ = "security_config_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    setting_key: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_value: Mapped[str | None] = mapped_column(String(160), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AccessPolicyObservation(Base):
    __tablename__ = "access_policy_observations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    privilege_model: Mapped[str] = mapped_column(String(120), nullable=False)
    mfa_enforced: Mapped[str] = mapped_column(String(32), nullable=False)
    remote_admin_policy: Mapped[str] = mapped_column(String(160), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    observation_category: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_value: Mapped[str] = mapped_column(Text, nullable=False)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    data_source: Mapped[str] = mapped_column(String(160), nullable=False)
    reference_or_rule_id: Mapped[str] = mapped_column(String(120), nullable=False)
    analysis_version: Mapped[str] = mapped_column(String(64), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AttackSurfaceExposure(Base):
    __tablename__ = "attack_surface_exposures"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    service_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    service_name: Mapped[str] = mapped_column(String(120), nullable=False)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    local_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bind_address: Mapped[str] = mapped_column(String(64), nullable=False)
    listen_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    service_category: Mapped[str] = mapped_column(String(64), nullable=False)
    exposure_classification: Mapped[str] = mapped_column(String(80), nullable=False)
    confidence_coverage: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)


class ConfigurationRule(Base):
    __tablename__ = "configuration_rules"

    rule_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_title: Mapped[str] = mapped_column(String(200), nullable=False)
    rule_description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    applicable_systems: Mapped[str] = mapped_column(String(160), nullable=False)
    setting_key: Mapped[str] = mapped_column(String(120), nullable=False)
    expected_value: Mapped[str] = mapped_column(String(160), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    reference_doc: Mapped[str] = mapped_column(String(240), nullable=False, default="Project Security Baseline")
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False, default="2.0")


class VulnerabilityReference(Base):
    __tablename__ = "vulnerability_references"

    reference_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    is_verified_cve: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    vendor: Mapped[str] = mapped_column(String(120), nullable=False)
    product: Mapped[str] = mapped_column(String(160), nullable=False)
    product_aliases_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    affected_min: Mapped[str] = mapped_column(String(64), nullable=False)
    affected_max: Mapped[str] = mapped_column(String(64), nullable=False)
    patched_version: Mapped[str] = mapped_column(String(64), nullable=False)
    fixed_versions_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(120), nullable=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    patch_context: Mapped[str] = mapped_column(Text, nullable=False, default="")
    backport_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    applicability_limitation: Mapped[str] = mapped_column(Text, nullable=False)
    reference_source: Mapped[str] = mapped_column(String(200), nullable=False)
    reference_url: Mapped[str] = mapped_column(String(300), nullable=False)
    defensive_recommendation: Mapped[str] = mapped_column(Text, nullable=False)


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reference_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    software_evidence_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    affected_product: Mapped[str] = mapped_column(String(160), nullable=False)
    installed_version: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    applicability_status: Mapped[str] = mapped_column(String(64), nullable=False)
    matching_rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    patch_context: Mapped[str] = mapped_column(Text, nullable=False, default="")
    investigation_priority: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    advisory_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    vendor_patch_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    fixed_version_hint: Mapped[str | None] = mapped_column(String(64), nullable=True)


class ConfigurationFinding(Base):
    __tablename__ = "configuration_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("configuration_rules.rule_id"), nullable=False
    )
    rule_version: Mapped[str] = mapped_column(String(32), nullable=False, default="2.0")
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    observed_value: Mapped[str | None] = mapped_column(String(160), nullable=True)
    expected_value: Mapped[str] = mapped_column(String(160), nullable=False)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    policy_pack_id: Mapped[str] = mapped_column(String(64), nullable=False, default="baseline")
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, default="2.1.0")
    rule_family: Mapped[str] = mapped_column(String(64), nullable=False, default="General")
    unknown_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    exception_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    exception_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    benchmark_ref: Mapped[str | None] = mapped_column(String(240), nullable=True)


class InfrastructureRelationship(Base):
    __tablename__ = "infrastructure_relationships"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    evidence_ref: Mapped[str] = mapped_column(String(200), nullable=False)
    confidence_status: Mapped[str] = mapped_column(String(32), nullable=False, default="Observed")
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    note: Mapped[str] = mapped_column(Text, nullable=False)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    finding_title: Mapped[str] = mapped_column(String(240), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    business_criticality: Mapped[str] = mapped_column(String(32), nullable=False)
    severity_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    business_criticality_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observed_exposure_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    threat_context_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    original_weights_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    effective_weights_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    composite_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    priority_band: Mapped[str] = mapped_column(String(32), nullable=False)
    score_coverage_percent: Mapped[int] = mapped_column(Integer, nullable=False)
    insufficient_evidence: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False, default="rtr.risk.v2.0")
    missing_factors_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_confidence: Mapped[str] = mapped_column(String(32), nullable=False)
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    factor_breakdown_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    kev_applied: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    epss_signal: Mapped[float | None] = mapped_column(Float, nullable=True)
    appetite_status: Mapped[str] = mapped_column(String(32), nullable=False, default="Within Tolerance")


class HistoricalEvent(Base):
    __tablename__ = "historical_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    observation_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    asset_hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    department: Mapped[str] = mapped_column(String(80), nullable=False)
    snapshot_id: Mapped[str] = mapped_column(String(64), nullable=False, default="current")
    change_category: Mapped[str] = mapped_column(String(32), nullable=False)
    change_state: Mapped[str] = mapped_column(String(32), nullable=False)
    attribute: Mapped[str] = mapped_column(String(120), nullable=False)
    before_value: Mapped[str | None] = mapped_column(String(240), nullable=True)
    after_value: Mapped[str | None] = mapped_column(String(240), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    note: Mapped[str] = mapped_column(Text, nullable=False)


class ReportRecord(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    snapshot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    generated_by: Mapped[str] = mapped_column(String(120), nullable=False)
    includes_synthetic_disclaimer: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    data_revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    filter_params_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    structured_report_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    ai_narrative_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    summary_metrics_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class CorrelatedFinding(Base):
    __tablename__ = "correlated_findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    correlation_rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    related_finding_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_references_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    investigation_priority: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_coverage: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)
    analysis_policy_version: Mapped[str] = mapped_column(
        String(64), nullable=False, default="rtr.intelligence.v2.0"
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (
        UniqueConstraint(
            "asset_id", "observation_id", "correlation_rule_id", name="uq_corr_asset_obs_rule"
        ),
    )


class FindingLifecycle(Base):
    __tablename__ = "finding_lifecycles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    stable_key: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_category: Mapped[str] = mapped_column(String(32), nullable=False)
    reference_or_rule_id: Mapped[str] = mapped_column(String(120), nullable=False)
    current_finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    auto_status: Mapped[str] = mapped_column(String(48), nullable=False, default="Open")
    analyst_status: Mapped[str] = mapped_column(String(48), nullable=False, default="Open")
    analyst_locked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    resolution_evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    current_observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    historical_observations_json: Mapped[list[dict]] = mapped_column(
        JSON, nullable=False, default=list
    )
    status_history_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False, default="Recon Engine")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AssetCoverageRecord(Base):
    __tablename__ = "asset_coverage_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    collection_coverage_pct: Mapped[int] = mapped_column(Integer, nullable=False)
    config_coverage_pct: Mapped[int] = mapped_column(Integer, nullable=False)
    vulnerability_coverage_pct: Mapped[int] = mapped_column(Integer, nullable=False)
    catalog_coverage_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_factor_coverage_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEventRecord(Base):
    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    assessment_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    result: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AgentPolicy(Base):
    __tablename__ = "agent_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False, default="Default Collection Policy")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    collection_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    category_allowlist_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    heartbeat_online_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    heartbeat_stale_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=900)
    heartbeat_offline_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=3600)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False, default="System Default")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class EndpointAgent(Base):
    __tablename__ = "endpoint_agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    display_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    organization_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, default="ORG-NEXORA"
    )
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    asset_uid: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(120), nullable=False)
    os_family: Mapped[str] = mapped_column(String(32), nullable=False)
    os_name: Mapped[str] = mapped_column(String(160), nullable=False)
    agent_version: Mapped[str] = mapped_column(String(32), nullable=False, default="0.1.0")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Enrolled")  # Pending|Enrolled|Active|Suspended|Revoked
    policy_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("agent_policies.id", ondelete="SET NULL"), nullable=True
    )
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    pending_update_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_sequence_number: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_telemetry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_collector_statuses_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(Text, nullable=True)


class AgentEnrollment(Base):
    __tablename__ = "agent_enrollments"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    organization_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, default="ORG-NEXORA"
    )
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    allowed_segment_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    allowed_department: Mapped[str | None] = mapped_column(String(80), nullable=True)
    issued_by: Mapped[str] = mapped_column(String(120), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Pending")  # Pending|Enrolled|Expired|Revoked
    enrolled_agent_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AgentKey(Base):
    __tablename__ = "agent_keys"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoint_agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    key_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="Ed25519")
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Active")  # Active|Rotated|Revoked
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentHeartbeat(Base):
    __tablename__ = "agent_heartbeats"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoint_agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assessment_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    agent_version: Mapped[str] = mapped_column(String(32), nullable=False)
    os_name: Mapped[str] = mapped_column(String(160), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    collector_statuses_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    pending_update_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    queue_depth: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class AgentNonceRecord(Base):
    __tablename__ = "agent_nonces"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("endpoint_agents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    __table_args__ = (
        UniqueConstraint("agent_id", "nonce", name="uq_agent_nonce"),
    )


class AdvisorySource(Base):
    __tablename__ = "advisory_sources"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # NVD | OSV | CISA_KEV | FIRST_EPSS | VENDOR_ADVISORY
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    base_url: Mapped[str] = mapped_column(String(300), nullable=False)
    etag: Mapped[str | None] = mapped_column(String(200), nullable=True)
    last_modified_header: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    health_status: Mapped[str] = mapped_column(String(32), nullable=False, default="NeverSynced")  # Healthy|Stale|Error|NeverSynced
    stale_after_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    parser_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")


class FeedSyncRun(Base):
    __tablename__ = "feed_sync_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("advisory_sources.id", ondelete="CASCADE"), nullable=False, index=True
    )
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Running")
    records_fetched: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_upserted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    records_quarantined: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    triggered_by: Mapped[str] = mapped_column(String(120), nullable=False, default="Scheduler")


class Advisory(Base):
    __tablename__ = "advisories"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # CVE-2024-6387 or GHSA-...
    cve_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    source_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("advisory_sources.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    source_advisory_id: Mapped[str] = mapped_column(String(120), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="MEDIUM")
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(160), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Active")  # Active|Withdrawn|Disputed
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source_payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    parser_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0.0")
    reference_url: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    raw_payload_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class AffectedProduct(Base):
    __tablename__ = "affected_products"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    advisory_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    vendor: Mapped[str] = mapped_column(String(120), nullable=False)
    product: Mapped[str] = mapped_column(String(160), nullable=False)
    package_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    purl: Mapped[str | None] = mapped_column(String(300), nullable=True)
    cpe_uri: Mapped[str | None] = mapped_column(String(300), nullable=True)
    aliases_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class VersionRange(Base):
    __tablename__ = "version_ranges"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    affected_product_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("affected_products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    advisory_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    range_type: Mapped[str] = mapped_column(String(32), nullable=False, default="ECOSYSTEM")
    introduced: Mapped[str | None] = mapped_column(String(64), nullable=True)
    fixed: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_affected: Mapped[str | None] = mapped_column(String(64), nullable=True)
    branch_train: Mapped[str | None] = mapped_column(String(32), nullable=True)


class FixedVersion(Base):
    __tablename__ = "fixed_versions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    affected_product_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("affected_products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    advisory_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    branch_train: Mapped[str | None] = mapped_column(String(32), nullable=True)
    source_note: Mapped[str] = mapped_column(String(240), nullable=False, default="")


class VendorPatchStatus(Base):
    __tablename__ = "vendor_patch_statuses"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    advisory_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("advisories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    distro: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # Fixed|Affected|NotAffected|Unknown|BackportPossible|NeedsVerification
    fixed_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    advisory_ref: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class PolicyPack(Base):
    __tablename__ = "policy_packs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    profile: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    rules_json: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RuleException(Base):
    __tablename__ = "rule_exceptions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Pending")  # Pending|Approved|Rejected|Expired|Revoked
    approved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RiskPolicy(Base):
    __tablename__ = "risk_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False, default="rtr.risk.v2.0")
    weights_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    risk_appetite_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=70)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False, default="Initial Database Seed")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GraphNode(Base):
    __tablename__ = "graph_nodes"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    node_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)  # asset|identity|service|package|network_segment|cloud_resource|finding|unknown_control
    label: Mapped[str] = mapped_column(String(200), nullable=False)
    is_crown_jewel: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GraphEdge(Base):
    __tablename__ = "graph_edges"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    source_node_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_node_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    edge_type: Mapped[str] = mapped_column(String(64), nullable=False)
    provenance: Mapped[str] = mapped_column(String(32), nullable=False, default="observed")  # observed|inferred|unknown_control
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    evidence_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    valid_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)


class DriftAlert(Base):
    __tablename__ = "drift_alerts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dedup_key: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False)  # SECURITY_CONTROL_DISABLED|NEW_EXPOSURE_LISTENER|RISK_SPIKE|CRITICAL_FINDING_REGRESSION
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    historical_event_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    suppression_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    analyst_feedback: Mapped[str | None] = mapped_column(String(32), nullable=True)  # true_positive|false_positive|expected_change
    feedback_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    feedback_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RiskTimeSeriesPoint(Base):
    __tablename__ = "risk_timeseries_points"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    department: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    observation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vuln_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    config_fail_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    coverage_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False)  # Vulnerability|Configuration
    reference_or_rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Proposed", index=True)
    owner: Mapped[str] = mapped_column(String(120), nullable=False, default="Unassigned")
    team: Mapped[str] = mapped_column(String(120), nullable=False, default="IT Infrastructure")
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False, default="")
    approval_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    approved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    verification_evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    verification_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sla_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RemediationTransitionLog(Base):
    __tablename__ = "remediation_transition_logs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("remediation_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    verification_evidence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RemediationOutbox(Base):
    __tablename__ = "remediation_outbox"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("remediation_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    idempotency_key: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Pending")  # Pending|Dispatched|Failed
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntegritySigningKey(Base):
    __tablename__ = "integrity_signing_keys"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="Ed25519")
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    private_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Active")  # Active|Retired
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditCheckpoint(Base):
    __tablename__ = "audit_checkpoints"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tip_event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tip_event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RetentionPolicy(Base):
    __tablename__ = "retention_policies"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    assessment_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, unique=True, index=True
    )
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=365)
    legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    hold_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False, default="System Default")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AiRuntimePolicy(Base):
    __tablename__ = "ai_runtime_policies"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default="default")
    external_transmission_allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    require_strict_citations: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False, default="System Default")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)  # PlatformAdmin|OrgAdmin|SecurityAnalyst|AssetOwner|Auditor
    description: Mapped[str] = mapped_column(Text, nullable=False)
    permissions_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)


class Team(Base):
    __tablename__ = "teams"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(160), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    auth_provider: Mapped[str] = mapped_column(String(32), nullable=False, default="local")  # local|oidc
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OrganizationMembership(Base):
    __tablename__ = "organization_memberships"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organization_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    role_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("roles.id"), nullable=False
    )
    team_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("teams.id", ondelete="SET NULL"), nullable=True
    )
    allowed_assessment_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BackgroundJob(Base):
    __tablename__ = "background_jobs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(64), nullable=False, default="ORG-NEXORA", index=True)
    job_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="Queued", index=True)  # Queued|Running|Completed|Failed
    payload_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    result_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[str] = mapped_column(String(120), nullable=False, default="System")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SchemaMigration(Base):
    __tablename__ = "schema_migrations"

    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    description: Mapped[str] = mapped_column(String(240), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntegrationConnector(Base):
    __tablename__ = "integration_connectors"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(64), nullable=False, default="ORG-NEXORA", index=True)
    connector_type: Mapped[str] = mapped_column(String(32), nullable=False)  # siem|itsm|notification|cloud
    provider: Mapped[str] = mapped_column(String(32), nullable=False)  # wazuh|splunk|elastic|sentinel|jira|servicenow|slack|teams|email|aws|azure|gcp
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    endpoint_url: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    credential_ref: Mapped[str] = mapped_column(String(120), nullable=False, default="ENV_SECRET_REF")
    secret_masked: Mapped[str] = mapped_column(String(32), nullable=False, default="****")
    config_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    checkpoint_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    health_status: Mapped[str] = mapped_column(String(32), nullable=False, default="Configured")  # Configured|Healthy|RateLimited|Error|Disabled
    read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntegrationSyncRun(Base):
    __tablename__ = "integration_sync_runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    connector_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("integration_connectors.id", ondelete="CASCADE"), nullable=False, index=True
    )
    idempotency_key: Mapped[str] = mapped_column(String(160), unique=True, nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="sync")  # sync|dry_run|test
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # Succeeded|RateLimited|Failed|DryRun
    records_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


Index("ix_assets_assessment_priority", Asset.assessment_id, Asset.investigation_priority)
