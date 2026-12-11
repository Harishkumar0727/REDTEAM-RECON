import uuid
from sqlalchemy.orm import Session
from app.intelligence.evidence_service import record_evidence
from app.intelligence.schemas import NormalizedObservation
from app.models.db_models import (
    Asset,
    ConfigurationFinding,
    InfrastructureRelationship,
    LocalNetworkObservation,
    NetworkInterfaceObservation,
    ServiceObservation,
    SoftwareObservation,
    VulnerabilityFinding,
)


def build_relationships(
    db: Session,
    *,
    asset: Asset,
    norm: NormalizedObservation,
    observation_id: str,
    interface_rows: list[NetworkInterfaceObservation],
    software_rows: list[SoftwareObservation],
    service_rows: list[ServiceObservation],
    local_net_rows: list[LocalNetworkObservation],
    vuln_findings: list[VulnerabilityFinding],
    config_findings: list[ConfigurationFinding],
) -> list[InfrastructureRelationship]:
    """Create evidence-backed infrastructure relationships without fabricating
    endpoint-to-endpoint links or inferring attack paths from shared subnets.
    """
    rels: list[InfrastructureRelationship] = []

    seg_ev = record_evidence(
        db,
        assessment_id=asset.assessment_id,
        asset_id=asset.id,
        observation_id=observation_id,
        observation_category="SegmentMembership",
        observed_value=f"Primary interface {asset.primary_ip} mapped to segment {asset.segment_id}",
        collected_at=norm.collected_at,
        data_source=norm.data_source,
        reference_or_rule_id=asset.segment_id,
    )
    rels.append(
        InfrastructureRelationship(
            id=f"REL-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            source_id=asset.id,
            source_type="asset",
            target_id=asset.segment_id,
            target_type="segment",
            relationship_type="BELONGS_TO_SEGMENT",
            observed_at=norm.collected_at,
            evidence_id=seg_ev.id,
            evidence_ref=f"Primary IP {asset.primary_ip} in {asset.segment_id}",
            confidence_status="Observed",
            note="Segment membership derived from observed interface CIDR. Does not imply remote reachability.",
        )
    )

    for nic in interface_rows:
        nic_ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="Interface",
            observed_value=f"{nic.name}: {nic.ip_address} ({nic.subnet_cidr}, VLAN {nic.vlan_id}, {nic.status})",
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=nic.id,
        )
        rels.append(
            InfrastructureRelationship(
                id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=asset.assessment_id,
                asset_id=asset.id,
                source_id=nic.id,
                source_type="interface",
                target_id=asset.id,
                target_type="asset",
                relationship_type="INTERFACE_BELONGS_TO_ASSET",
                observed_at=norm.collected_at,
                evidence_id=nic_ev.id,
                evidence_ref=f"{nic.name} ({nic.ip_address})",
                confidence_status="Observed",
                note="Network interface directly observed in endpoint host inventory.",
            )
        )

    for sw in software_rows:
        sw_ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="Software",
            observed_value=f"{sw.name} {sw.version} ({sw.ecosystem}) installed at {sw.install_path}",
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=sw.id,
        )
        rels.append(
            InfrastructureRelationship(
                id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=asset.assessment_id,
                asset_id=asset.id,
                source_id=sw.id,
                source_type="software",
                target_id=asset.id,
                target_type="asset",
                relationship_type="INSTALLED_ON_ASSET",
                observed_at=norm.collected_at,
                evidence_id=sw_ev.id,
                evidence_ref=sw.install_path,
                confidence_status="Observed",
                note=f"{sw.name} {sw.version} observed in endpoint software inventory.",
            )
        )

    for svc in service_rows:
        svc_ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="Service",
            observed_value=f"{svc.name} ({svc.protocol or 'LOCAL'}:{svc.bound_port or 'N/A'}, scope={svc.listen_scope})",
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=svc.id,
        )
        rels.append(
            InfrastructureRelationship(
                id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=asset.assessment_id,
                asset_id=asset.id,
                source_id=svc.id,
                source_type="service",
                target_id=asset.id,
                target_type="asset",
                relationship_type="RUNS_ON_ASSET",
                observed_at=norm.collected_at,
                evidence_id=svc_ev.id,
                evidence_ref=f"{svc.name} ({svc.protocol or 'LOCAL'}:{svc.bound_port or 'N/A'})",
                confidence_status="Observed",
                note=f"Local service binding scope: {svc.listen_scope}. Not verified as remotely reachable.",
            )
        )

        # Evidence-backed service -> interface binding when bound_port maps to a local socket on an interface IP
        if svc.bound_port is not None:
            matching_ln = next(
                (ln for ln in local_net_rows if ln.local_port == svc.bound_port), None
            )
            if matching_ln:
                matched_nic = next(
                    (
                        nic
                        for nic in interface_rows
                        if matching_ln.bind_address in (nic.ip_address, "0.0.0.0")
                    ),
                    None,
                )
                if matched_nic is not None:
                    rels.append(
                        InfrastructureRelationship(
                            id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                            assessment_id=asset.assessment_id,
                            asset_id=asset.id,
                            source_id=svc.id,
                            source_type="service",
                            target_id=matched_nic.id,
                            target_type="interface",
                            relationship_type="SERVICE_BOUND_TO_INTERFACE",
                            observed_at=norm.collected_at,
                            evidence_id=svc_ev.id,
                            evidence_ref=f"{matching_ln.protocol}:{matching_ln.local_port}@{matching_ln.bind_address}",
                            confidence_status="Observed",
                            note=f"Local listener bound to {matching_ln.bind_address}:{matching_ln.local_port} ({svc.listen_scope}).",
                        )
                    )

    for vf in vuln_findings:
        rels.append(
            InfrastructureRelationship(
                id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=asset.assessment_id,
                asset_id=asset.id,
                source_id=vf.id,
                source_type="vulnerability",
                target_id=asset.id,
                target_type="asset",
                relationship_type="ASSOCIATED_WITH_FINDING",
                observed_at=norm.collected_at,
                evidence_id=vf.evidence_id,
                evidence_ref=vf.reference_id,
                confidence_status="Correlated",
                note=f"{vf.reference_id} correlated from {vf.affected_product} {vf.installed_version}.",
            )
        )
        rels.append(
            InfrastructureRelationship(
                id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                assessment_id=asset.assessment_id,
                asset_id=asset.id,
                source_id=vf.id,
                source_type="vulnerability",
                target_id=vf.software_evidence_id,
                target_type="software",
                relationship_type="VULNERABILITY_AFFECTS_SOFTWARE",
                observed_at=norm.collected_at,
                evidence_id=vf.evidence_id,
                evidence_ref=vf.reference_id,
                confidence_status="Correlated",
                note=f"Catalog range match links {vf.reference_id} to {vf.affected_product} {vf.installed_version}.",
            )
        )

    for cf in config_findings:
        if cf.result == "FAIL":
            rels.append(
                InfrastructureRelationship(
                    id=f"REL-{uuid.uuid4().hex[:12].upper()}",
                    assessment_id=asset.assessment_id,
                    asset_id=asset.id,
                    source_id=cf.id,
                    source_type="configuration",
                    target_id=asset.id,
                    target_type="asset",
                    relationship_type="ASSOCIATED_WITH_FINDING",
                    observed_at=norm.collected_at,
                    evidence_id=cf.evidence_id,
                    evidence_ref=cf.rule_id,
                    confidence_status="Observed",
                    note=f"Configuration rule {cf.rule_id} failed ({cf.observed_value or 'Unknown'}).",
                )
            )

    for rel in rels:
        rel.observation_id = observation_id
        rel.is_current = True
        db.add(rel)

    return rels
