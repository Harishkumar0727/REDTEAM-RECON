from __future__ import annotations

from dataclasses import dataclass
from simulator.profile_validation import RiskProfile


PROFILE_TEMPLATE_VERSION = "2.0"


@dataclass(frozen=True)
class ProfileVariantSpec:
    """Calibrated synthetic raw observation blueprint targeting an investigation priority band.

    All scores and priority bands are computed strictly by the backend Recon Intelligence Engine;
    never hardcoded on generated endpoints.
    """

    template_id: str
    risk_profile: RiskProfile
    hostname_prefix: str
    device_type: str  # Workstation | Server
    preferred_segment: str
    preferred_department: str
    business_criticality: str  # Low | Medium | High | Critical
    os_data: dict
    hardware_pool: tuple[dict, ...]
    nic_name: str
    software: tuple[dict, ...]
    services: tuple[dict, ...]
    processes: tuple[dict, ...]
    local_network: tuple[dict, ...]
    security_config: tuple[dict, ...]
    access_policy: dict


_PASS_WINDOWS_BASE: tuple[dict, ...] = (
    {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
    {"setting_key": "smb_signing", "category": "Authentication", "observed_value": "required"},
    {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
    {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
    {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "realtime_protection", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "secure_boot", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
    {"setting_key": "screen_lock_policy", "category": "Authentication", "observed_value": "enabled"},
    {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced"},
)

_PASS_UNIX_BASE: tuple[dict, ...] = (
    {"setting_key": "firewall_status", "category": "Network", "observed_value": "enabled"},
    {"setting_key": "ssh_password_auth", "category": "Authentication", "observed_value": "disabled"},
    {"setting_key": "disk_encryption", "category": "Encryption", "observed_value": "enabled"},
    {"setting_key": "audit_log_forwarding", "category": "Logging", "observed_value": "enabled"},
    {"setting_key": "local_admin_managed", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "auto_updates", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "realtime_protection", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "secure_boot", "category": "EndpointHardening", "observed_value": "enabled"},
    {"setting_key": "guest_account", "category": "Authentication", "observed_value": "disabled"},
    {"setting_key": "screen_lock_policy", "category": "Authentication", "observed_value": "enabled"},
    {"setting_key": "lockout_policy", "category": "Authentication", "observed_value": "enforced"},
)


def _with_overrides(base: tuple[dict, ...], **overrides: str) -> tuple[dict, ...]:
    items = []
    seen = set()
    for row in base:
        key = row["setting_key"]
        seen.add(key)
        if key in overrides:
            items.append({**row, "observed_value": overrides[key]})
        else:
            items.append(dict(row))
    for key, val in overrides.items():
        if key not in seen:
            items.append({"setting_key": key, "category": "EndpointHardening", "observed_value": val})
    return tuple(items)


LOW_VARIANTS: tuple[ProfileVariantSpec, ...] = (
    ProfileVariantSpec(
        template_id="PROF-LOW-WIN11-WS",
        risk_profile="LOW",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-CORP-WS",
        preferred_department="Administration",
        business_criticality="Medium",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Enterprise",
            "version": "24H2",
            "build": "26100.2454",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "HP", "model": "EliteBook 840 G11", "cpu": "Intel Core Ultra 5 135U", "cpu_cores": 12, "ram_gb": 16, "available_ram_gb": 10, "storage_gb": 512, "available_storage_gb": 360, "chassis": "Enterprise Laptop"},
            {"manufacturer": "Lenovo", "model": "ThinkPad X1 Carbon Gen 12", "cpu": "Intel Core Ultra 7 155U", "cpu_cores": 12, "ram_gb": 32, "available_ram_gb": 22, "storage_gb": 1024, "available_storage_gb": 740, "chassis": "Mobile Workstation"},
        ),
        nic_name="Wi-Fi",
        software=(
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.9.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.7", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Python312\\python.exe"},
        ),
        services=(
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ),
        processes=(
            {"pid": 1840, "name": "MsMpEng.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.5, "memory_mb": 182},
        ),
        local_network=(),
        security_config=_PASS_WINDOWS_BASE,
        access_policy={
            "privilege_model": "Standard User + Managed Elevation",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Disabled on Workstation",
            "notes": "Managed corporate baseline enforced via policy.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-LOW-UBUNTU-WS",
        risk_profile="LOW",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-ENG-DEV",
        preferred_department="Software Development",
        business_criticality="Low",
        os_data={
            "family": "Linux",
            "name": "Ubuntu Desktop",
            "version": "24.04 LTS",
            "build": "6.8.0-49-generic",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "XPS 14 9440", "cpu": "Intel Core Ultra 7 155H", "cpu_cores": 16, "ram_gb": 32, "available_ram_gb": 21, "storage_gb": 1024, "available_storage_gb": 690, "chassis": "Developer Laptop"},
            {"manufacturer": "Framework", "model": "Laptop 13 Core Ultra", "cpu": "Intel Core Ultra 5 125H", "cpu_cores": 14, "ram_gb": 16, "available_ram_gb": 11, "storage_gb": 512, "available_storage_gb": 350, "chassis": "Mobile Workstation"},
        ),
        nic_name="wlp0s20f3",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.8p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "OS Package", "install_path": "/usr/bin/git"},
        ),
        services=(
            {"name": "systemd-journald", "display_name": "Journal Logging Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "systemd"},
        ),
        processes=(
            {"pid": 1044, "name": "systemd-journald", "user_context": "root", "status": "Running", "cpu_percent": 0.3, "memory_mb": 42},
        ),
        local_network=(),
        security_config=_PASS_UNIX_BASE,
        access_policy={
            "privilege_model": "Standard User + Sudo Audit",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Localhost Loopback Only",
            "notes": "Patched packages and hardened local configuration baseline.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-LOW-DEBIAN-SRV",
        risk_profile="LOW",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-INFRA-CORE",
        preferred_department="IT Infrastructure",
        business_criticality="Medium",
        os_data={
            "family": "Linux",
            "name": "Debian GNU/Linux",
            "version": "12 (Bookworm)",
            "build": "6.1.0-28-amd64",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "PowerEdge R660xs", "cpu": "Intel Xeon Silver 4416+", "cpu_cores": 20, "ram_gb": 64, "available_ram_gb": 46, "storage_gb": 2048, "available_storage_gb": 1620, "chassis": "1U Rack Server"},
            {"manufacturer": "HPE", "model": "ProLiant DL360 Gen11", "cpu": "Intel Xeon Gold 5416S", "cpu_cores": 16, "ram_gb": 64, "available_ram_gb": 48, "storage_gb": 2048, "available_storage_gb": 1540, "chassis": "1U Rack Server"},
        ),
        nic_name="ens192",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.8p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.2.3", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "curl", "vendor": "curl Project", "version": "8.8.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "PostgreSQL", "vendor": "PostgreSQL Global Development Group", "version": "16.4", "ecosystem": "Application", "install_path": "/usr/lib/postgresql/16/bin/postgres"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "Localhost", "associated_product": "OpenSSH Server"},
            {"name": "systemd-journald", "display_name": "Journal Logging Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "systemd"},
        ),
        processes=(
            {"pid": 740, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.1, "memory_mb": 18},
            {"pid": 910, "name": "postgres", "user_context": "postgres", "status": "Running", "cpu_percent": 1.1, "memory_mb": 256},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "127.0.0.1", "process_name": "sshd", "listen_scope": "Localhost"},
        ),
        security_config=_PASS_UNIX_BASE,
        access_policy={
            "privilege_model": "Key-Based Bastion SSH",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Loopback Tunnel Only",
            "notes": "Hardened internal infrastructure server.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-LOW-MACOS-WS",
        risk_profile="LOW",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-FIN-HR",
        preferred_department="Finance",
        business_criticality="Low",
        os_data={
            "family": "macOS",
            "name": "macOS Sequoia",
            "version": "15.1.1",
            "build": "24B91",
            "architecture": "arm64",
        },
        hardware_pool=(
            {"manufacturer": "Apple", "model": "MacBook Pro 14 M3 Pro", "cpu": "Apple M3 Pro", "cpu_cores": 11, "ram_gb": 18, "available_ram_gb": 11, "storage_gb": 512, "available_storage_gb": 340, "chassis": "Mobile Workstation"},
            {"manufacturer": "Apple", "model": "MacBook Air 15 M3", "cpu": "Apple M3", "cpu_cores": 8, "ram_gb": 16, "available_ram_gb": 9, "storage_gb": 512, "available_storage_gb": 380, "chassis": "Ultrabook"},
        ),
        nic_name="en0",
        software=(
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.3.2", "ecosystem": "Runtime", "install_path": "/opt/homebrew/opt/openssl@3/bin/openssl"},
            {"name": "curl", "vendor": "curl Project", "version": "8.7.1", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "Application", "install_path": "/usr/bin/git"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.7", "ecosystem": "Runtime", "install_path": "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3"},
        ),
        services=(),
        processes=(
            {"pid": 512, "name": "EndpointSecurityD", "user_context": "root", "status": "Running", "cpu_percent": 0.4, "memory_mb": 94},
        ),
        local_network=(),
        security_config=_PASS_UNIX_BASE,
        access_policy={
            "privilege_model": "Standard User + MDM Compliance",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Disabled",
            "notes": "FileVault and firewall enforced via MDM.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-LOW-WIN11-DESK",
        risk_profile="LOW",
        hostname_prefix="DESKTOP",
        device_type="Workstation",
        preferred_segment="SEG-CORP-WS",
        preferred_department="Human Resources",
        business_criticality="Low",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Pro",
            "version": "23H2",
            "build": "22631.4460",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "OptiPlex 7020 Micro", "cpu": "Intel Core i5-14500T", "cpu_cores": 14, "ram_gb": 16, "available_ram_gb": 10, "storage_gb": 512, "available_storage_gb": 390, "chassis": "Desktop"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "curl", "vendor": "curl Project", "version": "8.9.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Common Files\\OpenSSL\\openssl.exe"},
        ),
        services=(
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ),
        processes=(
            {"pid": 1680, "name": "MsMpEng.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.4, "memory_mb": 175},
        ),
        local_network=(),
        # Genuinely minor LOW severity finding (RTR-CFG-011 = 23/100 LOW)
        security_config=_with_overrides(_PASS_WINDOWS_BASE, screen_lock_policy="disabled"),
        access_policy={
            "privilege_model": "Standard User + Managed Elevation",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Disabled",
            "notes": "Single low-severity idle screen lock deviation.",
        },
    ),
)

MEDIUM_VARIANTS: tuple[ProfileVariantSpec, ...] = (
    ProfileVariantSpec(
        template_id="PROF-MED-UBUNTU-WS",
        risk_profile="MEDIUM",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-ENG-DEV",
        preferred_department="Software Development",
        business_criticality="Medium",
        os_data={
            "family": "Linux",
            "name": "Ubuntu Desktop",
            "version": "24.04 LTS",
            "build": "6.8.0-45-generic",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "Precision 5490", "cpu": "Intel Core Ultra 7 165H", "cpu_cores": 16, "ram_gb": 32, "available_ram_gb": 20, "storage_gb": 1024, "available_storage_gb": 620, "chassis": "Mobile Workstation"},
            {"manufacturer": "Lenovo", "model": "ThinkPad P14s Gen 5", "cpu": "AMD Ryzen 7 PRO 8840HS", "cpu_cores": 8, "ram_gb": 32, "available_ram_gb": 19, "storage_gb": 1024, "available_storage_gb": 580, "chassis": "Mobile Workstation"},
        ),
        nic_name="eth0",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.6p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "OS Package", "install_path": "/usr/bin/git"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "OpenSSH Server"},
            {"name": "systemd-journald", "display_name": "Journal Logging Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "systemd"},
        ),
        processes=(
            {"pid": 982, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.2, "memory_mb": 22},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "192.0.2.20", "process_name": "sshd", "listen_scope": "Segment"},
        ),
        # Host firewall enabled -> MITIGATED_BY_CONFIG (score 63-64) + audit_log_forwarding disabled (54-56)
        security_config=_with_overrides(_PASS_UNIX_BASE, audit_log_forwarding="disabled", screen_lock_policy="disabled"),
        access_policy={
            "privilege_model": "Standard User + Sudo Policy",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Segment Key-Only SSH",
            "notes": "Firewall mitigates segment SSH listener; log forwarding pending.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-MED-WIN11-WS",
        risk_profile="MEDIUM",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-CORP-WS",
        preferred_department="Administration",
        business_criticality="Medium",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Enterprise",
            "version": "23H2",
            "build": "22631.4169",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "HP", "model": "ProBook 450 G10", "cpu": "Intel Core i7-1355U", "cpu_cores": 10, "ram_gb": 16, "available_ram_gb": 8, "storage_gb": 512, "available_storage_gb": 290, "chassis": "Enterprise Laptop"},
            {"manufacturer": "Dell", "model": "Latitude 5450", "cpu": "Intel Core Ultra 5 125U", "cpu_cores": 12, "ram_gb": 16, "available_ram_gb": 9, "storage_gb": 512, "available_storage_gb": 310, "chassis": "Enterprise Laptop"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.9.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Common Files\\OpenSSL\\openssl.exe"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.6", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Python312\\python.exe"},
        ),
        services=(
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "Windows SMB Stack"},
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ),
        processes=(
            {"pid": 1420, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 1.0, "memory_mb": 144},
            {"pid": 4812, "name": "MsMpEng.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.7, "memory_mb": 205},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 445, "bind_address": "198.51.100.20", "process_name": "System", "listen_scope": "Segment"},
        ),
        # auto_updates disabled (66-68 Medium) + audit_log_forwarding disabled (54-56 Medium)
        security_config=_with_overrides(_PASS_WINDOWS_BASE, auto_updates="disabled", audit_log_forwarding="disabled"),
        access_policy={
            "privilege_model": "Standard User + Managed Elevation",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Restricted to Jump Host",
            "notes": "Automatic patch agent paused; SMB signing remains enforced.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-MED-WINSRV-APP",
        risk_profile="MEDIUM",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-CORP-WS",
        preferred_department="Finance",
        business_criticality="Medium",
        os_data={
            "family": "Windows",
            "name": "Windows Server 2022 Standard",
            "version": "21H2",
            "build": "20348.2762",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "HPE", "model": "ProLiant DL380 Gen10", "cpu": "Intel Xeon Silver 4314", "cpu_cores": 16, "ram_gb": 64, "available_ram_gb": 42, "storage_gb": 2048, "available_storage_gb": 1350, "chassis": "2U Rack Server"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "Git", "vendor": "Git Project", "version": "2.44.0", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
        ),
        services=(
            {"name": "W3SVC", "display_name": "Internal Reporting Worker Service", "status": "Running", "startup_type": "Automatic", "bound_port": 8080, "protocol": "TCP", "listen_scope": "Localhost", "associated_product": "Internal Web App"},
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ),
        processes=(
            {"pid": 3120, "name": "w3wp.exe", "user_context": "IIS APPPOOL\\InternalPortal", "status": "Running", "cpu_percent": 1.4, "memory_mb": 280},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 8080, "bind_address": "127.0.0.1", "process_name": "w3wp.exe", "listen_scope": "Localhost"},
        ),
        # Localhost exposure (0 or 15) + Medium crit (50) + Git 2.44.0 -> 62-65 Medium!
        security_config=_with_overrides(_PASS_WINDOWS_BASE, lockout_policy="disabled"),
        access_policy={
            "privilege_model": "Tiered Server Admin",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Jump Host Only",
            "notes": "Build tooling package pending point-release update.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-MED-DEBIAN-SRV",
        risk_profile="MEDIUM",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-INFRA-CORE",
        preferred_department="IT Infrastructure",
        business_criticality="High",
        os_data={
            "family": "Linux",
            "name": "Debian GNU/Linux",
            "version": "12 (Bookworm)",
            "build": "6.1.0-26-amd64",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Lenovo", "model": "ThinkSystem SR630 V3", "cpu": "Intel Xeon Gold 5418Y", "cpu_cores": 24, "ram_gb": 128, "available_ram_gb": 92, "storage_gb": 4096, "available_storage_gb": 3120, "chassis": "1U Rack Server"},
        ),
        nic_name="ens192",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.2p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "Localhost", "associated_product": "OpenSSH Server"},
        ),
        processes=(
            {"pid": 845, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.1, "memory_mb": 20},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "127.0.0.1", "process_name": "sshd", "listen_scope": "Localhost"},
        ),
        # Localhost (0 or 15) + High crit (75) + MITIGATED_BY_CONFIG OpenSSH 9.2p1 -> 57-60 Medium!
        security_config=_with_overrides(_PASS_UNIX_BASE, audit_log_forwarding="disabled", lockout_policy="disabled"),
        access_policy={
            "privilege_model": "Role-Separated Sudo + SSH Key",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Loopback Bastion Tunnel",
            "notes": "Debian package release requires dpkg backport verification; logging disabled.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-MED-WIN11-DESK",
        risk_profile="MEDIUM",
        hostname_prefix="DESKTOP",
        device_type="Workstation",
        preferred_segment="SEG-SEC-OPS",
        preferred_department="Security Operations",
        business_criticality="High",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Pro",
            "version": "24H2",
            "build": "26100.2161",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Lenovo", "model": "ThinkStation P3 Tiny", "cpu": "Intel Core i7-14700T", "cpu_cores": 20, "ram_gb": 32, "available_ram_gb": 22, "storage_gb": 1024, "available_storage_gb": 710, "chassis": "Workstation"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "curl", "vendor": "curl Project", "version": "8.9.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.7", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Python312\\python.exe"},
        ),
        services=(
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ),
        processes=(
            {"pid": 1920, "name": "MsMpEng.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.6, "memory_mb": 198},
        ),
        local_network=(),
        # auto_updates disabled (59-62 Medium) + disk_encryption disabled (46-50 Medium)
        security_config=_with_overrides(_PASS_WINDOWS_BASE, auto_updates="disabled", disk_encryption="disabled"),
        access_policy={
            "privilege_model": "Standard User + Managed Elevation",
            "mfa_enforced": "Enabled",
            "remote_admin_policy": "Disabled",
            "notes": "Auto-update policy and BitLocker encryption pending remediation.",
        },
    ),
)

HIGH_VARIANTS: tuple[ProfileVariantSpec, ...] = (
    ProfileVariantSpec(
        template_id="PROF-HIGH-WIN11-WS",
        risk_profile="HIGH",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-ENG-DEV",
        preferred_department="Software Development",
        business_criticality="High",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Pro",
            "version": "23H2",
            "build": "22631.3880",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Lenovo", "model": "ThinkPad T14 Gen 5", "cpu": "Intel Core Ultra 7 155U", "cpu_cores": 12, "ram_gb": 16, "available_ram_gb": 8, "storage_gb": 512, "available_storage_gb": 240, "chassis": "Mobile Workstation"},
            {"manufacturer": "Dell", "model": "Latitude 7450", "cpu": "Intel Core Ultra 7 165U", "cpu_cores": 12, "ram_gb": 32, "available_ram_gb": 18, "storage_gb": 1024, "available_storage_gb": 610, "chassis": "Mobile Workstation"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "Git", "vendor": "Git Project", "version": "2.44.0", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.4", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Python312\\python.exe"},
        ),
        services=(
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "Windows SMB Stack"},
            {"name": "WinDefend", "display_name": "Microsoft Defender Antivirus Service", "status": "Running", "startup_type": "Automatic", "bound_port": None, "protocol": None, "listen_scope": "Localhost", "associated_product": "Windows Security"},
        ),
        processes=(
            {"pid": 1420, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 1.2, "memory_mb": 148},
            {"pid": 6120, "name": "git.exe", "user_context": "CORP\\dev-user", "status": "Sleeping", "cpu_percent": 0.1, "memory_mb": 34},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 445, "bind_address": "192.0.2.30", "process_name": "System", "listen_scope": "Segment"},
        ),
        # Git 2.44.0 (81-82 High) + firewall/auto_updates disabled (73-75 High)
        security_config=_with_overrides(
            _PASS_WINDOWS_BASE,
            firewall_status="disabled",
            auto_updates="disabled",
            audit_log_forwarding="disabled",
            screen_lock_policy="disabled",
        ),
        access_policy={
            "privilege_model": "Developer Local Elevation",
            "mfa_enforced": "Partial",
            "remote_admin_policy": "Segment Access Allowed",
            "notes": "Host firewall and automatic updates disabled on dev workstation.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-HIGH-UBUNTU-WS",
        risk_profile="HIGH",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-ENG-DEV",
        preferred_department="Software Development",
        business_criticality="High",
        os_data={
            "family": "Linux",
            "name": "Ubuntu Desktop",
            "version": "24.04 LTS",
            "build": "6.8.0-41-generic",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "Precision 5690", "cpu": "Intel Core Ultra 9 185H", "cpu_cores": 16, "ram_gb": 32, "available_ram_gb": 19, "storage_gb": 1024, "available_storage_gb": 540, "chassis": "Mobile Workstation"},
        ),
        nic_name="eth0",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.6p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "curl", "vendor": "curl Project", "version": "8.3.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "OS Package", "install_path": "/usr/bin/git"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "OpenSSH Server"},
        ),
        processes=(
            {"pid": 1104, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.4, "memory_mb": 26},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "0.0.0.0", "process_name": "sshd", "listen_scope": "AllInterfaces"},
        ),
        # AllInterfaces (exp=88) + crit=High (75) + Linux curl 8.3.0 (thr=56 -> 83 High) + ssh_password_auth enabled (80 High)
        security_config=_with_overrides(
            _PASS_UNIX_BASE,
            ssh_password_auth="enabled",
            auto_updates="disabled",
            lockout_policy="disabled",
        ),
        access_policy={
            "privilege_model": "Standard User + Sudo Password",
            "mfa_enforced": "Partial",
            "remote_admin_policy": "All-Interface SSH Password Auth Enabled",
            "notes": "sshd accepts password login across all bound interfaces.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-HIGH-WINSRV-BUILD",
        risk_profile="HIGH",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-CORP-WS",
        preferred_department="IT Infrastructure",
        business_criticality="High",
        os_data={
            "family": "Windows",
            "name": "Windows Server 2022 Datacenter",
            "version": "21H2",
            "build": "20348.2582",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "HPE", "model": "ProLiant DL360 Gen10", "cpu": "Intel Xeon Gold 6326", "cpu_cores": 32, "ram_gb": 128, "available_ram_gb": 88, "storage_gb": 4096, "available_storage_gb": 2950, "chassis": "1U Rack Server"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "curl", "vendor": "curl Project", "version": "8.2.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
            {"name": "Python", "vendor": "Python Software Foundation", "version": "3.12.3", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\Python312\\python.exe"},
        ),
        services=(
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "Windows SMB Stack"},
            {"name": "W3SVC", "display_name": "Internal Artifact Web Service", "status": "Running", "startup_type": "Automatic", "bound_port": 8080, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "Internal Web App"},
        ),
        processes=(
            {"pid": 2240, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 1.3, "memory_mb": 168},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 445, "bind_address": "198.51.100.30", "process_name": "System", "listen_scope": "Segment"},
            {"protocol": "TCP", "local_port": 8080, "bind_address": "198.51.100.30", "process_name": "w3wp.exe", "listen_scope": "Segment"},
        ),
        # Segment (62/70) + High crit (75) + curl 8.2.1 (81-82 High) + firewall/auto_updates/realtime_protection disabled (73-75 High)
        security_config=_with_overrides(
            _PASS_WINDOWS_BASE,
            firewall_status="disabled",
            auto_updates="disabled",
            realtime_protection="disabled",
            audit_log_forwarding="disabled",
        ),
        access_policy={
            "privilege_model": "Domain Admin Delegation",
            "mfa_enforced": "Partial",
            "remote_admin_policy": "Segment Remote SMB",
            "notes": "Endpoint defender real-time inspection and auto updates disabled.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-HIGH-DEBIAN-SRV",
        risk_profile="HIGH",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-INFRA-CORE",
        preferred_department="IT Infrastructure",
        business_criticality="Critical",
        os_data={
            "family": "Linux",
            "name": "Debian GNU/Linux",
            "version": "12 (Bookworm)",
            "build": "6.1.0-21-amd64",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "PowerEdge R760", "cpu": "Intel Xeon Gold 6430", "cpu_cores": 32, "ram_gb": 128, "available_ram_gb": 84, "storage_gb": 4096, "available_storage_gb": 2640, "chassis": "2U Rack Server"},
        ),
        nic_name="ens192",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.2p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "OpenSSH Server"},
        ),
        processes=(
            {"pid": 864, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.3, "memory_mb": 21},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "203.0.113.30", "process_name": "sshd", "listen_scope": "Segment"},
        ),
        # Segment (62/70) + Critical crit (95) + HIGH config rules (79-81 High) + OpenSSH 9.2p1 (76-77 High)
        security_config=_with_overrides(
            _PASS_UNIX_BASE,
            firewall_status="disabled",
            ssh_password_auth="enabled",
            auto_updates="disabled",
        ),
        access_policy={
            "privilege_model": "Root Sudo + Legacy SSH Auth",
            "mfa_enforced": "Partial",
            "remote_admin_policy": "Segment SSH Enabled",
            "notes": "Firewall disabled and SSH password login enabled on infrastructure server.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-HIGH-MACOS-DESK",
        risk_profile="HIGH",
        hostname_prefix="DESKTOP",
        device_type="Workstation",
        preferred_segment="SEG-CORP-WS",
        preferred_department="Security Operations",
        business_criticality="High",
        os_data={
            "family": "macOS",
            "name": "macOS Sonoma",
            "version": "14.6.1",
            "build": "23G93",
            "architecture": "arm64",
        },
        hardware_pool=(
            {"manufacturer": "Apple", "model": "Mac Studio M2 Ultra", "cpu": "Apple M2 Ultra", "cpu_cores": 24, "ram_gb": 64, "available_ram_gb": 44, "storage_gb": 2048, "available_storage_gb": 1480, "chassis": "Workstation Desktop"},
        ),
        nic_name="en0",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.6p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "Git", "vendor": "Git Project", "version": "2.45.2", "ecosystem": "Application", "install_path": "/usr/bin/git"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.15", "ecosystem": "Runtime", "install_path": "/opt/homebrew/opt/openssl@3/bin/openssl"},
        ),
        services=(
            {"name": "sshd", "display_name": "Remote Login SSH Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "Segment", "associated_product": "OpenSSH Server"},
        ),
        processes=(
            {"pid": 620, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.2, "memory_mb": 18},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "198.51.100.32", "process_name": "sshd", "listen_scope": "Segment"},
        ),
        # macOS firewall disabled -> thr=78 -> OpenSSH 9.6p1 (74-76 High), config fails (73-75 High)
        security_config=_with_overrides(
            _PASS_UNIX_BASE,
            firewall_status="disabled",
            ssh_password_auth="enabled",
            auto_updates="disabled",
        ),
        access_policy={
            "privilege_model": "Local Admin Account",
            "mfa_enforced": "Partial",
            "remote_admin_policy": "Remote Login Allowed on Segment",
            "notes": "Application firewall off; password-based SSH remote login exposed.",
        },
    ),
)

CRITICAL_VARIANTS: tuple[ProfileVariantSpec, ...] = (
    ProfileVariantSpec(
        template_id="PROF-CRIT-WINSRV-CORE",
        risk_profile="CRITICAL",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-INFRA-CORE",
        preferred_department="IT Infrastructure",
        business_criticality="Critical",
        os_data={
            "family": "Windows",
            "name": "Windows Server 2022 Standard",
            "version": "21H2",
            "build": "20348.2227",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Dell", "model": "PowerEdge R750", "cpu": "Intel Xeon Gold 6338", "cpu_cores": 32, "ram_gb": 128, "available_ram_gb": 76, "storage_gb": 4096, "available_storage_gb": 2380, "chassis": "2U Rack Server"},
            {"manufacturer": "HPE", "model": "ProLiant DL380 Gen11", "cpu": "Intel Xeon Gold 6434", "cpu_cores": 16, "ram_gb": 128, "available_ram_gb": 84, "storage_gb": 4096, "available_storage_gb": 2590, "chassis": "2U Rack Server"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.13", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.2.1", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "Git", "vendor": "Git Project", "version": "2.44.0", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
        ),
        services=(
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "Windows SMB Stack"},
            {"name": "W3SVC", "display_name": "TLS Edge Web Service", "status": "Running", "startup_type": "Automatic", "bound_port": 443, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "OpenSSL"},
        ),
        processes=(
            {"pid": 1440, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 1.6, "memory_mb": 190},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 445, "bind_address": "0.0.0.0", "process_name": "System", "listen_scope": "AllInterfaces"},
            {"protocol": "TCP", "local_port": 443, "bind_address": "0.0.0.0", "process_name": "w3wp.exe", "listen_scope": "AllInterfaces"},
        ),
        # smb_signing optional (93 Critical) + OpenSSL/curl/Git CVEs (91 Critical) + firewall disabled (RTR-CORR-001 Critical)
        security_config=_with_overrides(
            _PASS_WINDOWS_BASE,
            firewall_status="disabled",
            smb_signing="optional",
            auto_updates="disabled",
            realtime_protection="disabled",
            audit_log_forwarding="disabled",
        ),
        access_policy={
            "privilege_model": "Shared Local Administrator",
            "mfa_enforced": "Disabled",
            "remote_admin_policy": "Unrestricted SMB/TLS Listeners",
            "notes": "Firewall disabled, SMB signing optional, MFA not enforced.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-CRIT-UBUNTU-SRV",
        risk_profile="CRITICAL",
        hostname_prefix="SRV",
        device_type="Server",
        preferred_segment="SEG-INFRA-CORE",
        preferred_department="IT Infrastructure",
        business_criticality="Critical",
        os_data={
            "family": "Linux",
            "name": "Ubuntu Server",
            "version": "22.04 LTS",
            "build": "5.15.0-119-generic",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Supermicro", "model": "SYS-111C-NR", "cpu": "Intel Xeon Silver 4410Y", "cpu_cores": 24, "ram_gb": 64, "available_ram_gb": 38, "storage_gb": 2048, "available_storage_gb": 1120, "chassis": "1U Rack Server"},
        ),
        nic_name="ens160",
        software=(
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.13", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.4p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "curl", "vendor": "curl Project", "version": "8.3.0", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "OpenSSH Server"},
            {"name": "nginx", "display_name": "Nginx Reverse Proxy", "status": "Running", "startup_type": "Automatic", "bound_port": 443, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "OpenSSL"},
        ),
        processes=(
            {"pid": 1020, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.4, "memory_mb": 24},
            {"pid": 2048, "name": "nginx", "user_context": "www-data", "status": "Running", "cpu_percent": 2.1, "memory_mb": 140},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "0.0.0.0", "process_name": "sshd", "listen_scope": "AllInterfaces"},
            {"protocol": "TCP", "local_port": 443, "bind_address": "0.0.0.0", "process_name": "nginx", "listen_scope": "AllInterfaces"},
        ),
        # OpenSSL/curl Critical CVEs on Linux (88 Critical) + firewall/ssh_password_auth/guest_account/auto_updates FAIL
        security_config=_with_overrides(
            _PASS_UNIX_BASE,
            firewall_status="disabled",
            ssh_password_auth="enabled",
            auto_updates="disabled",
            realtime_protection="disabled",
            guest_account="enabled",
            audit_log_forwarding="disabled",
        ),
        access_policy={
            "privilege_model": "Root SSH Password Login Enabled",
            "mfa_enforced": "Disabled",
            "remote_admin_policy": "All Interfaces Port 22 & 443 Exposed",
            "notes": "Firewall disabled, guest account active, multiple vulnerable packages.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-CRIT-WIN11-WS",
        risk_profile="CRITICAL",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-ENG-DEV",
        preferred_department="Software Development",
        business_criticality="Critical",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Pro",
            "version": "23H2",
            "build": "22631.3447",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Lenovo", "model": "ThinkPad P16 Gen 2", "cpu": "Intel Core i9-13980HX", "cpu_cores": 24, "ram_gb": 64, "available_ram_gb": 41, "storage_gb": 2048, "available_storage_gb": 1280, "chassis": "Mobile Workstation"},
        ),
        nic_name="Ethernet0",
        software=(
            {"name": "Git", "vendor": "Git Project", "version": "2.43.0", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.3.0", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.13", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
        ),
        services=(
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "Windows SMB Stack"},
            {"name": "sshd", "display_name": "OpenSSH Server for Windows", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "OpenSSH"},
        ),
        processes=(
            {"pid": 1444, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 1.1, "memory_mb": 142},
            {"pid": 5210, "name": "git.exe", "user_context": "CORP\\admin-dev", "status": "Running", "cpu_percent": 0.4, "memory_mb": 48},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 445, "bind_address": "0.0.0.0", "process_name": "System", "listen_scope": "AllInterfaces"},
            {"protocol": "TCP", "local_port": 22, "bind_address": "0.0.0.0", "process_name": "sshd.exe", "listen_scope": "AllInterfaces"},
        ),
        # Critical workstation: smb_signing + local_admin_managed (93 Critical) + 3 Critical CVEs (91 Critical)
        security_config=_with_overrides(
            _PASS_WINDOWS_BASE,
            firewall_status="disabled",
            smb_signing="optional",
            local_admin_managed="static",
            auto_updates="disabled",
            disk_encryption="disabled",
            realtime_protection="disabled",
        ),
        access_policy={
            "privilege_model": "Static Shared Local Admin",
            "mfa_enforced": "Disabled",
            "remote_admin_policy": "All-Interface SMB & SSH Listeners",
            "notes": "Static administrator credential, disabled firewall and defender, optional SMB signing.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-CRIT-DEBIAN-WS",
        risk_profile="CRITICAL",
        hostname_prefix="DESKTOP",
        device_type="Workstation",
        preferred_segment="SEG-INFRA-CORE",
        preferred_department="IT Infrastructure",
        business_criticality="Critical",
        os_data={
            "family": "Linux",
            "name": "Debian GNU/Linux",
            "version": "12 (Bookworm)",
            "build": "6.1.0-18-amd64",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "Lenovo", "model": "ThinkStation P3 Ultra", "cpu": "Intel Core i9-13900T", "cpu_cores": 24, "ram_gb": 64, "available_ram_gb": 44, "storage_gb": 2048, "available_storage_gb": 1390, "chassis": "Admin Workstation"},
        ),
        nic_name="ens192",
        software=(
            {"name": "OpenSSH Server", "vendor": "OpenBSD", "version": "9.2p1", "ecosystem": "OS Package", "install_path": "/usr/sbin/sshd"},
            {"name": "curl", "vendor": "curl Project", "version": "8.1.2", "ecosystem": "OS Package", "install_path": "/usr/bin/curl"},
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.13", "ecosystem": "OS Package", "install_path": "/usr/lib/x86_64-linux-gnu/libssl.so.3"},
        ),
        services=(
            {"name": "sshd", "display_name": "OpenSSH Secure Shell Daemon", "status": "Running", "startup_type": "Automatic", "bound_port": 22, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "OpenSSH Server"},
        ),
        processes=(
            {"pid": 890, "name": "sshd", "user_context": "root", "status": "Running", "cpu_percent": 0.4, "memory_mb": 26},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 22, "bind_address": "0.0.0.0", "process_name": "sshd", "listen_scope": "AllInterfaces"},
        ),
        # local_admin_managed static (93 Critical) + curl/OpenSSL Critical CVEs (88 Critical)
        security_config=_with_overrides(
            _PASS_UNIX_BASE,
            firewall_status="disabled",
            ssh_password_auth="enabled",
            local_admin_managed="static",
            auto_updates="disabled",
            guest_account="enabled",
            lockout_policy="disabled",
        ),
        access_policy={
            "privilege_model": "Static Root/Admin Password",
            "mfa_enforced": "Disabled",
            "remote_admin_policy": "Unrestricted SSH Password Auth",
            "notes": "Privilege rotation disabled and critical TLS/curl libraries unpatched.",
        },
    ),
    ProfileVariantSpec(
        template_id="PROF-CRIT-WIN11-FIN",
        risk_profile="CRITICAL",
        hostname_prefix="LAPTOP",
        device_type="Workstation",
        preferred_segment="SEG-FIN-HR",
        preferred_department="Finance",
        business_criticality="High",
        os_data={
            "family": "Windows",
            "name": "Windows 11 Enterprise",
            "version": "23H2",
            "build": "22631.3593",
            "architecture": "x86_64",
        },
        hardware_pool=(
            {"manufacturer": "HP", "model": "EliteBook 860 G10", "cpu": "Intel Core i7-1365U", "cpu_cores": 10, "ram_gb": 32, "available_ram_gb": 20, "storage_gb": 1024, "available_storage_gb": 690, "chassis": "Enterprise Laptop"},
        ),
        nic_name="Wi-Fi",
        software=(
            {"name": "OpenSSL", "vendor": "OpenSSL Project", "version": "3.0.13", "ecosystem": "Runtime", "install_path": "C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe"},
            {"name": "Git", "vendor": "Git Project", "version": "2.44.0", "ecosystem": "Application", "install_path": "C:\\Program Files\\Git\\cmd\\git.exe"},
            {"name": "curl", "vendor": "curl Project", "version": "8.6.0", "ecosystem": "OS Package", "install_path": "C:\\Windows\\System32\\curl.exe"},
        ),
        services=(
            {"name": "LanmanServer", "display_name": "Server (SMB File Sharing)", "status": "Running", "startup_type": "Automatic", "bound_port": 445, "protocol": "TCP", "listen_scope": "AllInterfaces", "associated_product": "Windows SMB Stack"},
        ),
        processes=(
            {"pid": 2080, "name": "svchost.exe", "user_context": "NT AUTHORITY\\SYSTEM", "status": "Running", "cpu_percent": 0.9, "memory_mb": 138},
        ),
        local_network=(
            {"protocol": "TCP", "local_port": 445, "bind_address": "0.0.0.0", "process_name": "System", "listen_scope": "AllInterfaces"},
        ),
        # High crit (75) + AllInterfaces (88) + smb_signing/local_admin_managed (87 Critical) + OpenSSL/Git CVEs (86 Critical)
        security_config=_with_overrides(
            _PASS_WINDOWS_BASE,
            firewall_status="disabled",
            smb_signing="optional",
            local_admin_managed="static",
            auto_updates="disabled",
            realtime_protection="disabled",
        ),
        access_policy={
            "privilege_model": "Static Local Admin",
            "mfa_enforced": "Disabled",
            "remote_admin_policy": "All-Interface SMB Exposed",
            "notes": "Firewall disabled and SMB signing optional on finance workstation.",
        },
    ),
)

PROFILE_VARIANTS: dict[RiskProfile, tuple[ProfileVariantSpec, ...]] = {
    "LOW": LOW_VARIANTS,
    "MEDIUM": MEDIUM_VARIANTS,
    "HIGH": HIGH_VARIANTS,
    "CRITICAL": CRITICAL_VARIANTS,
}


def select_profile_variant(risk_profile: RiskProfile, sequence_num: int) -> ProfileVariantSpec:
    """Deterministically rotate through calibrated templates for the requested profile."""
    pool = PROFILE_VARIANTS[risk_profile]
    return pool[(max(1, sequence_num) - 1) % len(pool)]
