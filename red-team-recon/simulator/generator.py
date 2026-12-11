from dataclasses import dataclass, field
from datetime import datetime, timezone
import uuid

from simulator.profile_validation import RiskProfile, parse_risk_flag
from simulator.profiles import (
    PROFILE_TEMPLATE_VERSION,
    select_profile_variant,
)


@dataclass(frozen=True)
class GeneratedEndpoint:
    sequence_num: int
    asset_uid: str
    agent_uid: str
    submission_id: str
    hostname: str
    device_type: str
    department: str
    segment_id: str
    subnet_cidr: str
    vlan_id: int
    ip_address: str
    mac_synthetic: str
    business_criticality: str
    collected_at: str
    os_data: dict
    hardware_data: dict
    interfaces: list[dict]
    software: list[dict]
    processes: list[dict]
    services: list[dict]
    local_network: list[dict]
    security_config: list[dict]
    access_policy: dict
    collection_metadata: dict
    requested_profile: RiskProfile | None = None
    profile_template_id: str | None = None
    profile_template_version: str = field(default=PROFILE_TEMPLATE_VERSION)


_SEGMENT_DEFAULTS: dict[str, tuple[str, int, str]] = {
    "SEG-ENG-DEV": ("192.0.2.0/26", 110, "192.0.2"),
    "SEG-CORP-WS": ("198.51.100.0/26", 120, "198.51.100"),
    "SEG-INFRA-CORE": ("203.0.113.0/26", 130, "203.0.113"),
    "SEG-SEC-OPS": ("192.0.2.64/26", 140, "192.0.2"),
    "SEG-FIN-HR": ("198.51.100.64/26", 150, "198.51.100"),
    "SEG-NET-MGMT": ("203.0.113.64/26", 190, "203.0.113"),
}


def _generate_legacy_endpoint(
    sequence_num: int,
    allocated: dict | None = None,
) -> GeneratedEndpoint:
    """Preserve exact sequence-based generation when no explicit profile is supplied."""
    asset_uid = allocated["assetUid"] if allocated else str(uuid.uuid4())
    agent_uid = allocated["agentUid"] if allocated else str(uuid.uuid4())
    submission_id = allocated["submissionId"] if allocated else str(uuid.uuid4())
    collected_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    hostname = allocated["hostname"] if allocated else f"LAPTOP-{sequence_num:03d}"

    profile_idx = (
        int(allocated["profileIndex"])
        if allocated and "profileIndex" in allocated
        else (sequence_num - 1) % 4
    )
    offset_within_block = ((sequence_num - 1) // 4) % 50
    host_octet = 10 + offset_within_block

    if profile_idx == 0:
        segment_id = "SEG-ENG-DEV"
        subnet_cidr = "192.0.2.0/26"
        vlan_id = 110
        ip_address = f"192.0.2.{host_octet}"
        department = "Software Development"
        criticality = "High"
        os_data = {
            "family": "Windows",
            "name": "Windows 11 Pro",
            "version": "23H2",
            "build": "22631.4317",
            "architecture": "x86_64",
            "uptime_hours": 14 + (sequence_num % 48),
        }
        hardware_data = {
            "manufacturer": "Lenovo",
            "model": "ThinkPad T14 Gen 5",
            "cpu": "Intel Core Ultra 7 155U",
            "cpu_cores": 12,
            "ram_gb": 16,
            "available_ram_gb": 9,
            "storage_gb": 512,
            "available_storage_gb": 310,
            "chassis": "Mobile Workstation",
        }
        software = [
            {"name": "Git", "vendor": "Git Project", "version": "2.44.0" if sequence_num % 2 == 1 else "2.45.2", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.3.0" if sequence_num % 3 == 1 else "8.6.0", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.6", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Python312\\python.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
        ]
        services = [
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "Segment" if sequence_num % 2 == 1 else "Localhost", "associated_product": "Windows SMB Stack"},
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ]
        processes = [
            {"pid": 1420, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 1.2, "memory_mb": 148},
            {"pid": 4812, "name": "MsMpEng.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.8, "memory_mb": 212},
            {"pid": 6120, "name": "git.exe", "user_context": "CORP\\dev-user", "status": "Sleeping", "cpu_percent": 0.1, "memory_mb": 34},
        ]
        local_network = [
            {"protocol": "TCP", "local_port": 445, "bind_address": ip_address, "process_name": "System", "listen_scope": "Segment" if sequence_num % 2 == 1 else "Localhost"},
        ]
        security_config = [
            {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled" if sequence_num % 3 != 0 else "disabled"},
            {"setting_key": "smb_signing", "category": "Authentication", "observed_value": "optional" if sequence_num % 2 == 1 else "required"},
            {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
            {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
            {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "realtime_protection", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "secure_boot", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
            {"setting_key": "screen_lock_policy", "category": "Authentication", "observed_value": "enabled"},
            {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced" if sequence_num % 5 != 0 else "disabled"},
        ]
        nic_name = "Ethernet0"

    elif profile_idx == 1:
        segment_id = "SEG-ENG-DEV"
        subnet_cidr = "192.0.2.0/26"
        vlan_id = 110
        ip_address = f"192.0.2.{host_octet}"
        department = "Software Development"
        criticality = "High"
        os_data = {
            "family": "Linux",
            "name": "Ubuntu Desktop",
            "version": "24.04 LTS",
            "build": "6.8.0-45-generic",
            "architecture": "x86_64",
            "uptime_hours": 36 + (sequence_num % 72),
        }
        hardware_data = {
            "manufacturer": "Dell",
            "model": "Precision 5490",
            "cpu": "Intel Core Ultra 7 165H",
            "cpu_cores": 16,
            "ram_gb": 32,
            "available_ram_gb": 21,
            "storage_gb": 1024,
            "available_storage_gb": 640,
            "chassis": "Mobile Workstation",
        }
        software = [
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.6p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.13", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "curl", "vendor": "curl Project", "version": "8.5.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "Git", "vendor": "Git Project", "version": "2.43.0", "ecosystem": "OS Package", "install_path": "/usr/bin/git"},
        ]
        services = [
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "AllInterfaces" if sequence_num % 2 == 0 else "Segment", "associated_product": "OpenSSH Server"},
            {"name": "systemd-journald", "display_name": "Journal Logging Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "systemd"},
        ]
        processes = [
            {"pid": 982, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.2, "memory_mb": 22},
            {"pid": 1245, "name": "systemd-journald", "user_context": "root", "status": "Running", "cpu_percent": 0.4, "memory_mb": 46},
        ]
        local_network = [
            {"protocol": "TCP", "local_port": 22, "bind_address": "0.0.0.0", "process_name": "sshd", "listen_scope": "AllInterfaces" if sequence_num % 2 == 0 else "Segment"},
        ]
        security_config = [
            {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
            {"setting_key": "ssh_password_auth", "category": "Authentication", "observed_value": "enabled" if sequence_num % 2 == 0 else "disabled"},
            {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
            {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "unknown" if sequence_num % 4 == 2 else "enabled"},
            {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "secure_boot", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
            {"setting_key": "screen_lock_policy", "category": "Authentication", "observed_value": "enabled"},
            {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced"},
        ]
        nic_name = "eth0"

    elif profile_idx == 2:
        segment_id = "SEG-CORP-WS"
        subnet_cidr = "198.51.100.0/26"
        vlan_id = 120
        ip_address = f"198.51.100.{host_octet}"
        department = "Administration"
        criticality = "Medium"
        os_data = {
            "family": "Windows",
            "name": "Windows 11 Enterprise",
            "version": "24H2",
            "build": "26100.2161",
            "architecture": "x86_64",
            "uptime_hours": 9 + (sequence_num % 24),
        }
        hardware_data = {
            "manufacturer": "HP",
            "model": "EliteBook 840 G11",
            "cpu": "Intel Core Ultra 5 135U",
            "cpu_cores": 12,
            "ram_gb": 16,
            "available_ram_gb": 10,
            "storage_gb": 512,
            "available_storage_gb": 380,
            "chassis": "Enterprise Laptop",
        }
        software = [
            {"name": "curl", "vendor": "curl Project", "version": "8.9.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Common Files\\OpenSSL\\openssl.exe"},
        ]
        services = [
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ]
        processes = [
            {"pid": 1840, "name": "MsMpEng.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.6, "memory_mb": 190},
        ]
        local_network = []
        security_config = [
            {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
            {"setting_key": "smb_signing", "category": "Authentication", "observed_value": "required"},
            {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
            {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
            {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "static"},
            {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "disabled"},
            {"setting_key": "realtime_protection", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "secure_boot", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
            {"setting_key": "screen_lock_policy", "category": "Authentication", "observed_value": "disabled"},
            {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced"},
        ]
        nic_name = "Wi-Fi"

    else:
        segment_id = "SEG-INFRA-CORE"
        subnet_cidr = "203.0.113.0/26"
        vlan_id = 130
        ip_address = f"203.0.113.{host_octet}"
        department = "IT Infrastructure"
        criticality = "Critical"
        os_data = {
            "family": "Linux",
            "name": "Debian GNU/Linux",
            "version": "12 (Bookworm)",
            "build": "6.1.0-26-amd64",
            "architecture": "x86_64",
            "uptime_hours": 112 + (sequence_num % 90),
        }
        hardware_data = {
            "manufacturer": "Lenovo",
            "model": "ThinkStation P3 Tiny",
            "cpu": "Intel Core i7-14700T",
            "cpu_cores": 20,
            "ram_gb": 32,
            "available_ram_gb": 24,
            "storage_gb": 1024,
            "available_storage_gb": 780,
            "chassis": "Admin Workstation",
        }
        software = [
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.2p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "curl", "vendor": "curl Project", "version": "8.1.2", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.14", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
        ]
        services = [
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "OpenSSH Server"},
        ]
        processes = [
            {"pid": 845, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.1, "memory_mb": 19},
        ]
        local_network = [
            {"protocol": "TCP", "local_port": 22, "bind_address": ip_address, "process_name": "sshd", "listen_scope": "Segment"},
        ]
        security_config = [
            {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
            {"setting_key": "ssh_password_auth", "category": "Authentication", "observed_value": "disabled"},
            {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
            {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
            {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "secure_boot", "category": "EndpointHardening", "observed_value": "enabled"},
            {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
            {"setting_key": "screen_lock_policy", "category": "Authentication", "observed_value": "enabled"},
            {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced"},
        ]
        nic_name = "ens192"

    mac = f"02:00:5E:{vlan_id:02X}:{(sequence_num >> 8) & 0xFF:02X}:{sequence_num & 0xFF:02X}"
    interfaces = [
        {"name": nic_name, "ip_address": ip_address, "subnet_cidr": subnet_cidr, "mac_synthetic": mac, "vlan_id": vlan_id, "status": "Up"}
    ]

    if allocated:
        segment_id = allocated["segmentId"]
        subnet_cidr = allocated["subnetCidr"]
        vlan_id = int(allocated["vlanId"])
        ip_address = allocated["ipAddress"]
        department = allocated["department"]
        interfaces[0]["ip_address"] = ip_address
        interfaces[0]["subnet_cidr"] = subnet_cidr
        interfaces[0]["vlan_id"] = vlan_id
        for ln in local_network:
            if ln.get("bind_address") not in ("0.0.0.0", "127.0.0.1"):
                ln["bind_address"] = ip_address

    return GeneratedEndpoint(
        sequence_num=sequence_num,
        asset_uid=asset_uid,
        agent_uid=agent_uid,
        submission_id=submission_id,
        hostname=hostname,
        device_type="Workstation",
        department=department,
        segment_id=segment_id,
        subnet_cidr=subnet_cidr,
        vlan_id=vlan_id,
        ip_address=ip_address,
        mac_synthetic=mac,
        business_criticality=criticality,
        collected_at=collected_at,
        os_data=os_data,
        hardware_data=hardware_data,
        interfaces=interfaces,
        software=software,
        processes=processes,
        services=services,
        local_network=local_network,
        security_config=security_config,
        access_policy={
            "privilege_model": "Standard User + Managed Elevation",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Restricted to Jump Host",
            "notes": "Synthetic access policy profile for local demonstration.",
        },
        collection_metadata={
            "collection_status": "Complete",
            "collector_mode": "SYNTHETIC_SIMULATOR",
            "is_synthetic": True,
            "notes": f"Generated by single-command simulator execution #{sequence_num}.",
        },
    )


def generate_synthetic_endpoint(
    sequence_num: int,
    allocated: dict | None = None,
    *,
    risk_profile: str | None = None,
    variant_seed: int | None = None,
) -> GeneratedEndpoint:
    """Generate one internally consistent synthetic endpoint observation.

    When risk_profile ('low', 'medium', 'high', 'critical') is provided, selects
    from calibrated synthetic raw-observation variants for that profile while keeping
    backend intelligence calculations completely authoritative.
    """
    if not risk_profile:
        return _generate_legacy_endpoint(sequence_num, allocated=allocated)

    norm_profile = parse_risk_flag(risk_profile)
    seed = variant_seed if variant_seed is not None else sequence_num
    variant = select_profile_variant(norm_profile, seed)

    asset_uid = allocated["assetUid"] if allocated else str(uuid.uuid4())
    agent_uid = allocated["agentUid"] if allocated else str(uuid.uuid4())
    submission_id = allocated["submissionId"] if allocated else str(uuid.uuid4())
    collected_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    hostname = (
        allocated["hostname"]
        if allocated and allocated.get("hostname")
        else f"{variant.hostname_prefix}-{sequence_num:03d}"
    )

    segment_id = variant.preferred_segment
    subnet_cidr, vlan_id, ip_prefix = _SEGMENT_DEFAULTS[segment_id]
    offset_within_block = ((sequence_num - 1) // 5) % 50
    host_octet = 10 + offset_within_block
    ip_address = f"{ip_prefix}.{host_octet}"
    department = variant.preferred_department

    if allocated:
        segment_id = allocated["segmentId"]
        subnet_cidr = allocated["subnetCidr"]
        vlan_id = int(allocated["vlanId"])
        ip_address = allocated["ipAddress"]
        department = allocated["department"]

    mac = f"02:00:5E:{vlan_id:02X}:{(sequence_num >> 8) & 0xFF:02X}:{sequence_num & 0xFF:02X}"

    hw_pool = variant.hardware_pool
    hw_base = dict(hw_pool[(sequence_num - 1) % len(hw_pool)])

    os_data = {
        **variant.os_data,
        "uptime_hours": 8 + ((sequence_num * 17) % 180),
    }

    interfaces = [
        {
            "name": variant.nic_name,
            "ip_address": ip_address,
            "subnet_cidr": subnet_cidr,
            "mac_synthetic": mac,
            "vlan_id": vlan_id,
            "status": "Up",
        }
    ]

    local_network = []
    for ln in variant.local_network:
        copy_ln = dict(ln)
        if copy_ln.get("bind_address") not in ("0.0.0.0", "127.0.0.1"):
            copy_ln["bind_address"] = ip_address
        local_network.append(copy_ln)

    processes = [
        {**p, "pid": int(p["pid"]) + ((sequence_num * 13) % 400)}
        for p in variant.processes
    ]

    return GeneratedEndpoint(
        sequence_num=sequence_num,
        asset_uid=asset_uid,
        agent_uid=agent_uid,
        submission_id=submission_id,
        hostname=hostname,
        device_type=variant.device_type,
        department=department,
        segment_id=segment_id,
        subnet_cidr=subnet_cidr,
        vlan_id=vlan_id,
        ip_address=ip_address,
        mac_synthetic=mac,
        business_criticality=variant.business_criticality,
        collected_at=collected_at,
        os_data=os_data,
        hardware_data=hw_base,
        interfaces=interfaces,
        software=[dict(s) for s in variant.software],
        processes=processes,
        services=[dict(s) for s in variant.services],
        local_network=local_network,
        security_config=[dict(c) for c in variant.security_config],
        access_policy=dict(variant.access_policy),
        collection_metadata={
            "collection_status": "Complete",
            "collector_mode": "SYNTHETIC_SIMULATOR",
            "is_synthetic": True,
            "requested_profile": norm_profile,
            "profile_template_id": variant.template_id,
            "profile_template_version": PROFILE_TEMPLATE_VERSION,
            "simulator_execution_timestamp": collected_at,
            "notes": (
                f"Generated by simulator execution #{sequence_num} "
                f"(target template {variant.template_id} v{PROFILE_TEMPLATE_VERSION})."
            ),
        },
        requested_profile=norm_profile,
        profile_template_id=variant.template_id,
        profile_template_version=PROFILE_TEMPLATE_VERSION,
    )
