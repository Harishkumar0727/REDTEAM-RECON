"""Normalizes collected host telemetry into the backend rtr.observation.v2 contract."""

import re

from rtr_agent import AGENT_SCHEMA_VERSION, __version__
from rtr_agent.config import AgentConfig, generate_submission_id
from rtr_agent.models import CategoryStatus, CollectedTelemetryBundle

_SECRET_PATTERN = re.compile(
    r"(?i)(token|password|passwd|secret|apikey|api_key|bearer)\s*[:=]\s*\S+"
)


def _redact_text(val: str) -> str:
    return _SECRET_PATTERN.sub(r"\1=[REDACTED]", val)


def _map_category_status_v2(status: CategoryStatus) -> str:
    if status in ("Complete", "Partial"):
        return "Collected"
    if status == "Empty":
        return "Empty"
    if status == "Failed":
        return "Failed"
    if status == "Unsupported":
        return "Unsupported"
    if status == "NotApplicable":
        return "NotApplicable"
    return "NotCollected"


def _overall_collection_status(statuses: dict[str, CategoryStatus]) -> str:
    vals = list(statuses.values())
    if all(v in ("Failed", "Unsupported") for v in vals):
        return "Unavailable"
    if any(v in ("Partial", "Failed", "Unsupported") for v in vals):
        return "Partial"
    return "Complete"


def bundle_to_v2_payload(
    bundle: CollectedTelemetryBundle,
    cfg: AgentConfig,
    *,
    submission_id: str | None = None,
) -> dict:
    """Convert raw CollectedTelemetryBundle into strict rtr.observation.v2 JSON."""
    sub_id = submission_id or generate_submission_id()
    cat_statuses = bundle.category_statuses()

    os_data = bundle.os_result.data
    os_payload = (
        {
            "family": os_data.family,
            "name": os_data.name,
            "version": os_data.version,
            "build": os_data.build,
            "architecture": os_data.architecture,
            "uptime_hours": os_data.uptime_hours,
        }
        if os_data is not None
        else {
            "family": "Linux",
            "name": "Unknown OS",
            "version": "Unknown",
            "build": "Unknown",
            "architecture": "x86_64",
            "uptime_hours": None,
        }
    )

    hw_data = bundle.hardware_result.data
    hw_payload = (
        {
            "manufacturer": hw_data.manufacturer,
            "model": hw_data.model,
            "cpu": hw_data.cpu,
            "cpu_cores": hw_data.cpu_cores,
            "ram_gb": hw_data.ram_gb,
            "available_ram_gb": hw_data.available_ram_gb,
            "storage_gb": hw_data.storage_gb,
            "available_storage_gb": hw_data.available_storage_gb,
            "chassis": hw_data.chassis,
        }
        if hw_data is not None
        else {
            "manufacturer": "Unknown",
            "model": "Unknown",
            "cpu": "Unknown",
            "cpu_cores": 1,
            "ram_gb": 1,
            "available_ram_gb": None,
            "storage_gb": 1,
            "available_storage_gb": None,
            "chassis": "Workstation",
        }
    )

    nics = [
        {
            "name": nic.name,
            "ip_address": nic.ip_address,
            "subnet_cidr": nic.subnet_cidr,
            "mac_synthetic": nic.mac_address,
            "vlan_id": nic.vlan_id,
            "status": nic.status,
        }
        for nic in bundle.network_result.data.interfaces
    ]
    if not nics:
        nics = [
            {
                "name": "lo0",
                "ip_address": "127.0.0.1",
                "subnet_cidr": "127.0.0.0/8",
                "mac_synthetic": "02:00:00:00:00:01",
                "vlan_id": 1,
                "status": "Unknown",
            }
        ]

    ap_data = bundle.access_policy_result.data
    ap_payload = (
        {
            "privilege_model": ap_data.privilege_model,
            "mfa_enforced": ap_data.mfa_enforced,
            "remote_admin_policy": ap_data.remote_admin_policy,
            "notes": ap_data.notes,
        }
        if ap_data is not None
        else {
            "privilege_model": "Least-privilege host context",
            "mfa_enforced": "Unknown",
            "remote_admin_policy": "Not collected",
            "notes": "Access policy metadata unavailable.",
        }
    )

    notes_parts = [f"rtr-agent v{__version__} collector statuses={cat_statuses}"]
    for res in (
        bundle.os_result,
        bundle.hardware_result,
        bundle.network_result,
        bundle.software_result,
        bundle.processes_result,
        bundle.services_result,
        bundle.security_config_result,
    ):
        if res.error:
            notes_parts.append(_redact_text(res.error))

    return {
        "schema_version": AGENT_SCHEMA_VERSION,
        "submission_id": sub_id,
        "assessment_id": cfg.assessment_id,
        "data_source": f"RTR Endpoint Agent ({os_payload['family']} v{__version__})",
        "collected_at": bundle.collected_at,
        "identity": {
            "asset_uid": cfg.asset_uid,
            "agent_uid": cfg.agent_uid,
            "hostname": bundle.hostname[:120],
            "device_type": cfg.device_type,
            "department": cfg.department,
            "segment_id": cfg.segment_id,
            "business_criticality": cfg.business_criticality,
        },
        "operating_system": os_payload,
        "hardware": hw_payload,
        "network_interfaces": nics,
        "installed_software": [
            {
                "name": s.name,
                "vendor": s.vendor,
                "version": s.version,
                "ecosystem": s.ecosystem,
                "install_path": _redact_text(s.install_path),
            }
            for s in bundle.software_result.data
        ],
        "running_processes": [
            {
                "pid": p.pid,
                "name": _redact_text(p.name),
                "user_context": p.user_context,
                "status": p.status,
                "cpu_percent": p.cpu_percent,
                "memory_mb": p.memory_mb,
            }
            for p in bundle.processes_result.data
        ],
        "system_services": [
            {
                "name": svc.name,
                "display_name": svc.display_name,
                "status": svc.status,
                "startup_type": svc.startup_type,
                "bound_port": svc.bound_port,
                "protocol": svc.protocol,
                "listen_scope": svc.listen_scope,
                "associated_product": svc.associated_product,
            }
            for svc in bundle.services_result.data
        ],
        "local_network_observations": [
            {
                "protocol": ln.protocol,
                "local_port": ln.local_port,
                "bind_address": ln.bind_address,
                "process_name": ln.process_name,
                "listen_scope": ln.listen_scope,
            }
            for ln in bundle.network_result.data.local_sockets
        ],
        "security_configuration": [
            {
                "setting_key": c.setting_key,
                "category": c.category,
                "observed_value": c.observed_value,
            }
            for c in bundle.security_config_result.data
        ],
        "access_policy": ap_payload,
        "collection_metadata": {
            "collection_status": _overall_collection_status(cat_statuses),
            "collector_mode": "ENDPOINT_AGENT",
            "is_synthetic": False,
            "notes": "; ".join(notes_parts)[:500],
            "category_statuses": {k: _map_category_status_v2(v) for k, v in cat_statuses.items()},
        },
    }


def bundle_to_v3_signed_payload(
    bundle: CollectedTelemetryBundle,
    cfg: AgentConfig,
    private_key_pem: str,
    *,
    submission_id: str | None = None,
    sequence_number: int | None = None,
    nonce: str | None = None,
) -> dict:
    """Build signed rtr.observation.v3 canonical envelope bound to enrolled agent_id + key_id."""
    from rtr_agent.crypto import generate_nonce, sign_payload_dict, utc_now_iso

    v2 = bundle_to_v2_payload(bundle, cfg, submission_id=submission_id)
    cat_statuses = bundle.category_statuses()
    seq = sequence_number if sequence_number is not None else cfg.next_sequence_number()
    fam_raw = str(v2["operating_system"]["family"]).lower()
    plat_family = fam_raw if fam_raw in ("windows", "linux", "macos") else "linux"

    unsigned = {
        "schema_version": "rtr.observation.v3",
        "submission_id": v2["submission_id"],
        "agent_id": cfg.enrolled_agent_id or cfg.agent_uid,
        "agent_version": __version__,
        "assessment_id": cfg.assessment_id,
        "asset_uid": cfg.asset_uid,
        "collected_at": bundle.collected_at,
        "sent_at": utc_now_iso(),
        "sequence_number": seq,
        "nonce": nonce or generate_nonce(),
        "platform": {
            "family": plat_family,
            "version": v2["operating_system"]["version"],
        },
        "category_statuses": cat_statuses,
        "telemetry": {
            "identity": {
                **v2["identity"],
                "agent_uid": cfg.enrolled_agent_id or cfg.agent_uid,
            },
            "operating_system": v2["operating_system"],
            "hardware": v2["hardware"],
            "network_interfaces": v2["network_interfaces"],
            "installed_software": v2["installed_software"],
            "running_processes": v2["running_processes"],
            "system_services": v2["system_services"],
            "local_network_observations": v2["local_network_observations"],
            "security_configuration": v2["security_configuration"],
            "access_policy": v2["access_policy"],
        },
    }
    signature = sign_payload_dict(private_key_pem, unsigned)
    return {
        **unsigned,
        "integrity": {
            "canonicalization": "RFC8785-canonical-json-v1",
            "key_id": cfg.active_key_id,
            "signature": signature,
        },
    }
