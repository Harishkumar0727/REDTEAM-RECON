import uuid
from sqlalchemy.orm import Session
from app.intelligence.evidence_service import record_evidence
from app.intelligence.schemas import NormalizedObservation
from app.intelligence.software_classifier import classify_service
from app.models.db_models import (
    Asset,
    AttackSurfaceExposure,
    LocalNetworkObservation,
    NetworkSegment,
    ServiceObservation,
)


def _classification_for_scope(listen_scope: str, is_remote: bool, is_admin: bool) -> str:
    if listen_scope == "AllInterfaces":
        if is_remote:
            return "All-Interface Remote Access Listener"
        if is_admin:
            return "All-Interface Administrative Listener"
        return "All-Interface Local Service Listener"
    if listen_scope == "Segment":
        if is_remote:
            return "Segment-Scoped Remote Access Listener"
        if is_admin:
            return "Segment-Scoped Administrative Listener"
        return "Segment-Scoped Service Listener"
    if listen_scope == "Localhost":
        return "Localhost-Only Listener"
    return "Unverified Socket Scope"


def analyze_attack_surface(
    db: Session,
    *,
    asset: Asset,
    norm: NormalizedObservation,
    observation_id: str,
    service_rows: list[ServiceObservation],
    local_net_rows: list[LocalNetworkObservation],
    segment: NetworkSegment | None,
) -> tuple[list[AttackSurfaceExposure], int | None, list[str]]:
    """Derive documented endpoint exposure indicators from local service/socket bindings
    and compute observed exposure score without fabricating remote reachability.
    """
    isolation_level = segment.isolation_level if segment else None
    missing: list[str] = []
    if isolation_level is None:
        missing.append("Segment isolation metadata")

    exposures: list[AttackSurfaceExposure] = []
    covered_ports: set[tuple[str | None, int | None, str]] = set()
    limitation_note = (
        "Passive host-side listener observation only. Local binding scope does not confirm "
        "remote network reachability, firewall bypass, or Internet exposure."
    )

    for svc in service_rows:
        cat, is_remote, is_admin = classify_service(
            svc.name, svc.display_name, svc.bound_port, svc.associated_product
        )
        matching_ln = next(
            (ln for ln in local_net_rows if ln.local_port == svc.bound_port),
            None,
        )
        bind_addr = (
            matching_ln.bind_address
            if matching_ln
            else ("127.0.0.1" if svc.listen_scope == "Localhost" else asset.primary_ip)
        )
        classification = _classification_for_scope(svc.listen_scope, is_remote, is_admin)
        coverage = 60 if svc.listen_scope == "Unknown" else 100
        if svc.bound_port is not None:
            covered_ports.add((svc.protocol, svc.bound_port, svc.listen_scope))

        ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="Service",
            observed_value=(
                f"Service '{svc.name}' ({cat}) {svc.status} port={svc.protocol or 'LOCAL'}:{svc.bound_port or 'N/A'} "
                f"bind={bind_addr} scope={svc.listen_scope}"
            ),
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=f"EXP-SVC-{svc.name}",
        )
        exp = AttackSurfaceExposure(
            id=f"EXP-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            is_current=True,
            service_id=svc.id,
            service_name=svc.name,
            protocol=svc.protocol,
            local_port=svc.bound_port,
            bind_address=bind_addr,
            listen_scope=svc.listen_scope,
            service_category=cat,
            exposure_classification=classification,
            confidence_coverage=coverage,
            limitations=limitation_note,
            observed_at=norm.collected_at,
            evidence_id=ev.id,
        )
        db.add(exp)
        exposures.append(exp)

    # Also capture any raw local_network socket not directly matched to a Service row
    for ln in local_net_rows:
        if (ln.protocol, ln.local_port, ln.listen_scope) in covered_ports:
            continue
        cat, is_remote, is_admin = classify_service(ln.process_name, ln.process_name, ln.local_port, "")
        classification = _classification_for_scope(ln.listen_scope, is_remote, is_admin)
        ev = record_evidence(
            db,
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            observation_category="LocalNetwork",
            observed_value=(
                f"Socket process='{ln.process_name}' {ln.protocol}:{ln.local_port} "
                f"bind={ln.bind_address} scope={ln.listen_scope}"
            ),
            collected_at=norm.collected_at,
            data_source=norm.data_source,
            reference_or_rule_id=f"EXP-SOCK-{ln.protocol}-{ln.local_port}",
        )
        exp = AttackSurfaceExposure(
            id=f"EXP-{uuid.uuid4().hex[:12].upper()}",
            assessment_id=asset.assessment_id,
            asset_id=asset.id,
            observation_id=observation_id,
            is_current=True,
            service_id=None,
            service_name=ln.process_name,
            protocol=ln.protocol,
            local_port=ln.local_port,
            bind_address=ln.bind_address,
            listen_scope=ln.listen_scope,
            service_category=cat,
            exposure_classification=classification,
            confidence_coverage=60 if ln.listen_scope == "Unknown" else 100,
            limitations=limitation_note,
            observed_at=norm.collected_at,
            evidence_id=ev.id,
        )
        db.add(exp)
        exposures.append(exp)

    all_scopes = [s.listen_scope for s in service_rows] + [ln.listen_scope for ln in local_net_rows]
    if not all_scopes:
        if norm.collection_status != "Complete":
            missing.append("Service listening scope telemetry")
            return exposures, None, missing
        return exposures, (0 if isolation_level == "Restricted" else 10), missing

    if any(sc == "AllInterfaces" for sc in all_scopes):
        return exposures, 88, missing
    if any(sc == "Segment" for sc in all_scopes):
        return exposures, (62 if isolation_level == "Restricted" else 70), missing
    if any(sc == "Unknown" for sc in all_scopes):
        missing.append("Listener bind scope clarity")
        return exposures, None, missing

    return exposures, (0 if isolation_level == "Restricted" else 15), missing
