from app.intelligence.schemas import (
    NormalizedConfigItem,
    NormalizedInterface,
    NormalizedLocalNetwork,
    NormalizedObservation,
    NormalizedService,
    NormalizedSoftware,
    ObservationStatus,
)
from app.intelligence.software_classifier import classify_service, classify_software
from app.intelligence.version_utils import is_valid_version_format
from app.schemas.ingestion import EndpointObservationIngestion


def _norm_str(val: str | None, default: str = "") -> str:
    return val.strip() if isinstance(val, str) and val.strip() else default


def _classify_config_status(observed_value: str | None) -> tuple[str | None, ObservationStatus]:
    if observed_value is None:
        return None, "Not collected"
    cleaned = observed_value.strip()
    low = cleaned.lower()
    if low == "":
        return None, "Not collected"
    if low in {"unknown", "uncollected", "pending"}:
        return None, "Unknown"
    if low in {"parse_error", "parser_failure", "invalid"}:
        return None, "Invalid observation"
    if low in {"n/a", "na", "not_applicable", "not applicable", "unsupported"}:
        return "N/A", "Not applicable"
    return cleaned, "Observed"


def normalize_observation(payload: EndpointObservationIngestion) -> NormalizedObservation:
    """Deterministically normalize a validated rtr.observation.v2 ingestion payload
    without discarding unsupported versions or missing/unknown telemetry.
    """
    warnings: list[str] = []

    interfaces = [
        NormalizedInterface(
            name=_norm_str(nic.name, "eth0"),
            ip_address=_norm_str(nic.ip_address),
            subnet_cidr=_norm_str(nic.subnet_cidr),
            mac_synthetic=_norm_str(nic.mac_synthetic).upper(),
            vlan_id=nic.vlan_id,
            status=nic.status,
            raw_record=nic.model_dump(mode="json"),
        )
        for nic in payload.network_interfaces
    ]

    norm_software: list[NormalizedSoftware] = []
    for sw in payload.installed_software:
        clean_name, category = classify_software(sw.name, sw.vendor, sw.ecosystem)
        raw_ver = _norm_str(sw.version, "unknown")
        valid_ver = is_valid_version_format(raw_ver)
        if raw_ver.lower() in {"unknown", "n/a", "na", "none", "null", ""}:
            ver_status: ObservationStatus = "Unknown"
            warnings.append(f"Unknown software version reported for '{clean_name}'.")
        elif not valid_ver:
            ver_status = "Invalid observation"
            warnings.append(f"Unsupported version format '{raw_ver}' for '{clean_name}'.")
        else:
            ver_status = "Observed"

        norm_software.append(
            NormalizedSoftware(
                name=clean_name,
                normalized_name=clean_name.lower(),
                vendor=_norm_str(sw.vendor, "Unknown"),
                normalized_vendor=_norm_str(sw.vendor, "unknown").lower(),
                version=raw_ver,
                version_valid=valid_ver,
                version_status=ver_status,
                ecosystem=sw.ecosystem,
                install_path=_norm_str(sw.install_path),
                category=category,
                raw_record=sw.model_dump(mode="json"),
            )
        )

    norm_services: list[NormalizedService] = []
    for svc in payload.system_services:
        cat, is_remote, is_admin = classify_service(
            svc.name, svc.display_name, svc.bound_port, svc.associated_product
        )
        norm_services.append(
            NormalizedService(
                name=_norm_str(svc.name),
                normalized_name=_norm_str(svc.name).lower(),
                display_name=_norm_str(svc.display_name, svc.name),
                status=svc.status,
                startup_type=svc.startup_type,
                bound_port=svc.bound_port,
                protocol=svc.protocol,
                listen_scope=svc.listen_scope,
                associated_product=_norm_str(svc.associated_product),
                category=cat,
                is_remote_access=is_remote,
                is_admin_interface=is_admin,
                raw_record=svc.model_dump(mode="json"),
            )
        )

    norm_local_net = [
        NormalizedLocalNetwork(
            protocol=ln.protocol,
            local_port=ln.local_port,
            bind_address=_norm_str(ln.bind_address),
            process_name=_norm_str(ln.process_name),
            listen_scope=ln.listen_scope,
            raw_record=ln.model_dump(mode="json"),
        )
        for ln in payload.local_network_observations
    ]

    norm_configs: dict[str, NormalizedConfigItem] = {}
    for cfg in payload.security_configuration:
        key = _norm_str(cfg.setting_key).lower()
        clean_val, cfg_status = _classify_config_status(cfg.observed_value)
        if cfg_status in ("Unknown", "Not collected"):
            warnings.append(f"Configuration '{key}' status is '{cfg_status}'.")
        norm_configs[key] = NormalizedConfigItem(
            setting_key=key,
            category=cfg.category,
            observed_value=clean_val,
            status=cfg_status,
            raw_record=cfg.model_dump(mode="json"),
        )

    explicit_cats = dict(payload.collection_metadata.category_statuses or {})
    col_status = payload.collection_metadata.collection_status
    list_defaults = {
        "installed_software": len(norm_software) > 0,
        "running_processes": len(payload.running_processes) > 0,
        "system_services": len(norm_services) > 0,
        "security_configuration": len(norm_configs) > 0,
    }
    category_statuses: dict[str, str] = {
        "operating_system": explicit_cats.get("operating_system", "Collected" if payload.operating_system.name else "NotCollected"),
        "hardware": explicit_cats.get("hardware", "Collected" if payload.hardware.manufacturer else "NotCollected"),
        "network_interfaces": explicit_cats.get("network_interfaces", "Collected" if len(interfaces) > 0 else "NotCollected"),
        "access_policy": explicit_cats.get("access_policy", "Collected" if payload.access_policy else "NotCollected"),
    }
    for cat_key, has_items in list_defaults.items():
        if cat_key in explicit_cats:
            category_statuses[cat_key] = explicit_cats[cat_key]
        elif has_items:
            category_statuses[cat_key] = "Collected"
        elif col_status == "Complete":
            # Explicitly collected empty result under Complete metadata is not a missing observation
            category_statuses[cat_key] = "Empty"
        else:
            category_statuses[cat_key] = "NotCollected"

    return NormalizedObservation(
        submission_id=payload.submission_id,
        assessment_id=payload.assessment_id,
        asset_uid=payload.identity.asset_uid,
        agent_uid=payload.identity.agent_uid,
        hostname=_norm_str(payload.identity.hostname),
        device_type=payload.identity.device_type,
        department=payload.identity.department,
        segment_id=payload.identity.segment_id,
        business_criticality=payload.identity.business_criticality,
        data_source=_norm_str(payload.data_source),
        schema_version=payload.schema_version,
        collected_at=payload.collected_at,
        collection_status=col_status,
        is_synthetic=payload.collection_metadata.is_synthetic,
        os_family=payload.operating_system.family,
        os_name=_norm_str(payload.operating_system.name),
        os_version=_norm_str(payload.operating_system.version),
        os_build=_norm_str(payload.operating_system.build),
        os_architecture=payload.operating_system.architecture,
        os_uptime_hours=payload.operating_system.uptime_hours,
        hardware=payload.hardware.model_dump(mode="json"),
        interfaces=interfaces,
        software=norm_software,
        processes=[p.model_dump(mode="json") for p in payload.running_processes],
        services=norm_services,
        local_network=norm_local_net,
        security_configs=norm_configs,
        access_policy=payload.access_policy.model_dump(mode="json"),
        category_statuses=category_statuses,
        normalization_warnings=warnings,
    )
