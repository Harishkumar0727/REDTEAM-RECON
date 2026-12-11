"""Phase 1 contract & end-to-end integration tests between rtr-agent and FastAPI backend."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

AGENT_DIR = Path(__file__).resolve().parents[2] / "agents" / "rtr-agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from rtr_agent.collectors.base import CommandOutput
from rtr_agent.collectors.linux import LinuxCollector
from rtr_agent.collectors.windows import WindowsCollector
from rtr_agent.config import AgentConfig
from rtr_agent.normalizer import bundle_to_v2_payload
from app.core.config import DEV_DEFAULT_TOKEN
from app.database.seed import initialize_database
from app.database.session import Base, get_db
from app.main import app


def _make_test_client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    initialize_database(db, target_engine=engine)
    db.close()

    def override_get_db():
        s = TestingSessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_windows_and_linux_real_agents_ingest_and_separate_from_synthetic():
    client = _make_test_client()
    headers = {"X-Ingestion-Token": DEV_DEFAULT_TOKEN}
    try:
        # 1. Windows real agent observation (enterprise non-RFC5737 IP 10.20.30.40)
        def win_runner(argv: list[str], _t: float) -> CommandOutput:
            import json

            cmd = argv[-1]
            if "Win32_OperatingSystem" in cmd and "UptimeHours" in cmd:
                return CommandOutput(0, json.dumps({"Caption": "Windows 11 Enterprise", "Version": "24H2", "BuildNumber": "26100", "OSArchitecture": "x86_64", "UptimeHours": 10}), "")
            if "Win32_ComputerSystem" in cmd:
                return CommandOutput(0, json.dumps({"Manufacturer": "Dell", "Model": "Latitude 5540", "Chassis": 2, "Cpu": "i7", "CpuCores": 8, "RamGb": 16, "AvailableRamGb": 8, "StorageGb": 512, "AvailableStorageGb": 200}), "")
            if "Uninstall" in cmd:
                return CommandOutput(0, json.dumps([{"name": "Git", "vendor": "Git Project", "version": "2.44.0", "install_path": "C:\\Program Files\\Git"}]), "")
            if "Get-NetAdapter" in cmd:
                return CommandOutput(0, json.dumps({"Adapters": [{"InterfaceIndex": 1, "Name": "Ethernet", "Status": "Up", "MacAddress": "AA-BB-CC-11-22-33"}], "Ips": [{"InterfaceIndex": 1, "InterfaceAlias": "Ethernet", "IPAddress": "10.20.30.40", "PrefixLength": 24}], "Tcp": [{"LocalAddress": "0.0.0.0", "LocalPort": 445, "OwningProcess": 4}], "Udp": [], "Procs": {"4": "System"}}), "")
            if "Win32_Service" in cmd:
                return CommandOutput(0, json.dumps({"Services": [{"Name": "LanmanServer", "DisplayName": "Server", "State": "Running", "StartMode": "Auto", "ProcessId": 4}], "Tcp": [{"LocalAddress": "0.0.0.0", "LocalPort": 445, "OwningProcess": 4}]}), "")
            if "Win32_Process" in cmd:
                return CommandOutput(0, json.dumps([{"ProcessId": 4, "Name": "System", "WorkingSetSize": 10485760}]), "")
            return CommandOutput(0, json.dumps({"firewall_status": "disabled", "smb_signing": "optional", "realtime_protection": "enabled", "secure_boot": "enabled", "disk_encryption": "enabled", "guest_account": "disabled", "auto_updates": "enabled", "screen_lock_policy": "enabled", "audit_log_forwarding": "enabled"}), "")

        win_cfg = AgentConfig(
            asset_uid="aaaaaaaa-1111-1111-1111-111111111111",
            agent_uid="bbbbbbbb-1111-1111-1111-111111111111",
            segment_id="SEG-CORP-WS",
            department="IT Infrastructure",
        )
        win_payload = bundle_to_v2_payload(
            WindowsCollector(runner=win_runner, hostname_override="REAL-WIN-01").collect_all(),
            win_cfg,
        )
        r_win = client.post("/api/v1/ingest", json=win_payload, headers=headers)
        assert r_win.status_code == 201, r_win.text
        d_win = r_win.json()["data"]
        assert d_win["agent_display_id"] == "AGT-001"
        assert d_win["engine_summary"]["vulnerabilities"] >= 1  # Git 2.44.0 -> CVE-2024-32002

        # Duplicate submission retry with exact same submission_id -> no duplicate asset/findings
        r_dup = client.post("/api/v1/ingest", json=win_payload, headers=headers)
        assert r_dup.status_code == 201
        assert r_dup.json()["data"]["duplicate"] is True

        # 2. Linux real agent with FAILED package manager -> must NOT report Assessed - No Identified Findings / 0 Low
        files = {
            "/etc/os-release": 'NAME="Ubuntu"\nVERSION_ID="24.04"\n',
            "/proc/uptime": "1200 10\n",
            "/proc/cpuinfo": "processor\t: 0\nmodel name\t: Xeon\n",
            "/proc/meminfo": "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n",
        }

        def linux_fail_runner(argv: list[str], _t: float) -> CommandOutput:
            if argv[0] == "uname":
                return CommandOutput(0, "6.8.0 x86_64", "")
            if argv[0] == "dpkg-query":
                return CommandOutput(2, "", "dpkg failed")
            if argv[0] == "ip":
                return CommandOutput(0, '[{"ifname":"eth0","operstate":"UP","address":"52:54:00:aa:bb:cc","addr_info":[{"family":"inet","local":"172.16.10.25","prefixlen":24}]}]', "")
            if argv[0] == "ss":
                return CommandOutput(0, "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n", "")
            if argv[0] == "systemctl":
                return CommandOutput(0, "ssh.service loaded active running OpenSSH\n", "")
            if argv[0] == "ps":
                return CommandOutput(0, "1 root Ss 0.0 1024 systemd\n", "")
            if argv[0] == "ufw":
                return CommandOutput(0, "Status: active\n", "")
            return CommandOutput(127, "", "not found", not_found=True)

        lin_cfg = AgentConfig(
            asset_uid="cccccccc-2222-2222-2222-222222222222",
            agent_uid="dddddddd-2222-2222-2222-222222222222",
            segment_id="SEG-INFRA-CORE",
            department="IT Infrastructure",
            device_type="Server",
        )
        lin_payload = bundle_to_v2_payload(
            LinuxCollector(runner=linux_fail_runner, file_reader=files.get, hostname_override="REAL-LIN-01").collect_all(),
            lin_cfg,
        )
        assert lin_payload["collection_metadata"]["category_statuses"]["installed_software"] == "Failed"
        r_lin = client.post("/api/v1/ingest", json=lin_payload, headers=headers)
        assert r_lin.status_code == 201, r_lin.text
        d_lin = r_lin.json()["data"]
        assert d_lin["analysis_status"] == "PARTIALLY_COMPLETED"
        assert d_lin["calculated_score"] is None
        assert d_lin["calculated_priority"] == "Insufficient Evidence"

        # 3. Verify API exposes real vs synthetic markers accurately
        assets = client.get("/api/v1/assets").json()["data"]
        assert len(assets) == 2
        assert all(a["isSynthetic"] is False and a["collectorMode"] == "ENDPOINT_AGENT" for a in assets)

        agents = client.get("/api/v1/agents").json()["data"]
        assert len(agents) == 2
        assert all(ag["isSynthetic"] is False and ag["displayId"].startswith("AGT-") for ag in agents)

        health = client.get("/api/v1/health").json()["data"]
        assert health["assetCount"] == 2
        assert health["realAssetCount"] == 2
        assert health["syntheticAssetCount"] == 0

        # 4. Future clock skew > 15m rejected (422)
        bad_payload = dict(win_payload)
        bad_payload["submission_id"] = "SUB-FUTURE-SKEW-1"
        bad_payload["collected_at"] = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
        assert client.post("/api/v1/ingest", json=bad_payload, headers=headers).status_code == 422

        # 5. Malformed extra field rejected (422)
        bad_extra = dict(win_payload)
        bad_extra["submission_id"] = "SUB-EXTRA-FIELD-1"
        bad_extra["unexpected_field"] = "injection"
        assert client.post("/api/v1/ingest", json=bad_extra, headers=headers).status_code == 422
    finally:
        app.dependency_overrides.clear()
