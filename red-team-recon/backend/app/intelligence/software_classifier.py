def classify_software(name: str, vendor: str, ecosystem: str) -> tuple[str, str]:
    """Return canonical product label and functional classification category."""
    low = f"{name} {vendor}".lower()
    if any(k in low for k in ("openssh", "sshd", "rdp", "vnc", "winrm", "telnet")):
        return name.strip(), "Remote Access"
    if any(k in low for k in ("openssl", "libssl", "gnupg", "certbot")):
        return name.strip(), "Cryptography / TLS"
    if any(k in low for k in ("curl", "wget", "nginx", "apache", "caddy", "haproxy")):
        return name.strip(), "Networking / HTTP"
    if any(k in low for k in ("git", "python", "node", "jdk", "go ", "rust", "docker")):
        return name.strip(), "Developer Tooling & Runtime"
    if any(k in low for k in ("postgres", "mysql", "mariadb", "redis", "mongodb", "sqlite")):
        return name.strip(), "Database / Storage"
    if any(k in low for k in ("defender", "crowdstrike", "wazuh", "osquery", "clamav")):
        return name.strip(), "Endpoint Security"
    if ecosystem == "Driver" or ecosystem == "Firmware":
        return name.strip(), "Platform / Firmware"
    return name.strip(), "System / Application"


def classify_service(
    name: str, display_name: str, bound_port: int | None, associated_product: str
) -> tuple[str, bool, bool]:
    """Return (category, is_remote_access, is_admin_interface) for a local service."""
    low = f"{name} {display_name} {associated_product}".lower()
    is_remote = any(
        k in low for k in ("ssh", "rdp", "termservice", "winrm", "vnc", "telnet")
    ) or bound_port in {22, 3389, 5985, 5986, 5900}
    is_admin = (
        is_remote
        or any(k in low for k in ("smb", "lanmanserver", "wmi", "cockpit", "webmin", "admin"))
        or bound_port in {445, 135, 139, 9090}
    )

    if is_remote:
        return "Remote Access", True, True
    if any(k in low for k in ("smb", "lanmanserver", "nfs", "ftp")):
        return "File & Administrative Sharing", False, True
    if any(k in low for k in ("defender", "windefend", "auditd", "journald", "syslog", "wazuh")):
        return "Security & Telemetry", False, False
    if any(k in low for k in ("http", "nginx", "apache", "iis", "docker", "kube")):
        return "Application / Web Service", False, False
    if bound_port is not None:
        return "Local Network Daemon", False, is_admin
    return "Background Host Service", False, False
