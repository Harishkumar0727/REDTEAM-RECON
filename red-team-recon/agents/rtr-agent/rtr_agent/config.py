"""Secure local configuration and stable device identity management."""

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import platform
import secrets
import uuid


def default_state_dir() -> Path:
    if platform.system() == "Windows":
        base = Path(os.environ.get("ProgramData") or os.environ.get("LOCALAPPDATA") or Path.home())
        return base / "RedTeamRecon" / "agent"
    return Path(os.environ.get("XDG_STATE_HOME") or (Path.home() / ".local" / "state")) / "rtr-agent"


def _restrict_file_permissions(path: Path) -> None:
    if platform.system() != "Windows":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


@dataclass
class AgentConfig:
    backend_url: str = "http://127.0.0.1:8000"
    assessment_id: str = "ASM-INTERNAL-BASELINE"
    segment_id: str = "SEG-CORP-WS"
    department: str = "IT Infrastructure"
    device_type: str = "Workstation"
    business_criticality: str = "Medium"
    ingestion_token: str = ""
    asset_uid: str = ""
    agent_uid: str = ""
    enrolled_agent_id: str = ""
    active_key_id: str = ""
    sequence_number: int = 0
    policy_version: int = 1
    category_allowlist: list[str] | None = None
    collection_interval_seconds: int = 300
    use_osquery: bool = False
    osquery_path: str = "osqueryi"
    verify_tls: bool = True
    ca_bundle_path: str = ""
    max_queue_bytes: int = 25 * 1024 * 1024
    max_queue_items: int = 200
    queue_retention_hours: int = 72
    max_retries: int = 4
    base_backoff_seconds: float = 1.0
    state_dir: str = ""

    def resolved_state_dir(self) -> Path:
        return Path(self.state_dir) if self.state_dir else default_state_dir()

    def redacted_summary(self) -> dict:
        data = asdict(self)
        data["ingestion_token"] = "<redacted>" if self.ingestion_token else "<unset>"
        return data

    def next_sequence_number(self) -> int:
        self.sequence_number += 1
        return self.sequence_number


def load_or_init_config(config_path: Path | None = None, state_dir: Path | None = None) -> AgentConfig:
    target_dir = state_dir or default_state_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    cfg_file = config_path or (target_dir / "agent_config.json")

    raw: dict = {}
    if cfg_file.exists():
        raw = json.loads(cfg_file.read_text(encoding="utf-8"))

    env_overrides = {
        "backend_url": os.environ.get("RTR_BACKEND_URL"),
        "assessment_id": os.environ.get("RTR_ASSESSMENT_ID"),
        "segment_id": os.environ.get("RTR_SEGMENT_ID"),
        "department": os.environ.get("RTR_DEPARTMENT"),
        "device_type": os.environ.get("RTR_DEVICE_TYPE"),
        "business_criticality": os.environ.get("RTR_BUSINESS_CRITICALITY"),
        "ingestion_token": os.environ.get("RTR_INGESTION_TOKEN"),
        "use_osquery": os.environ.get("RTR_USE_OSQUERY"),
        "ca_bundle_path": os.environ.get("RTR_CA_BUNDLE"),
    }

    cfg = AgentConfig(
        backend_url=str(env_overrides["backend_url"] or raw.get("backend_url") or "http://127.0.0.1:8000"),
        assessment_id=str(env_overrides["assessment_id"] or raw.get("assessment_id") or "ASM-INTERNAL-BASELINE"),
        segment_id=str(env_overrides["segment_id"] or raw.get("segment_id") or "SEG-CORP-WS"),
        department=str(env_overrides["department"] or raw.get("department") or "IT Infrastructure"),
        device_type=str(env_overrides["device_type"] or raw.get("device_type") or "Workstation"),
        business_criticality=str(env_overrides["business_criticality"] or raw.get("business_criticality") or "Medium"),
        ingestion_token=str(env_overrides["ingestion_token"] or raw.get("ingestion_token") or ""),
        asset_uid=str(raw.get("asset_uid") or uuid.uuid4()),
        agent_uid=str(raw.get("agent_uid") or uuid.uuid4()),
        enrolled_agent_id=str(raw.get("enrolled_agent_id") or ""),
        active_key_id=str(raw.get("active_key_id") or ""),
        sequence_number=int(raw.get("sequence_number", 0)),
        policy_version=int(raw.get("policy_version", 1)),
        category_allowlist=list(raw["category_allowlist"]) if isinstance(raw.get("category_allowlist"), list) else None,
        collection_interval_seconds=max(30, int(raw.get("collection_interval_seconds", 300))),
        use_osquery=(
            str(env_overrides["use_osquery"]).lower() in {"1", "true", "yes"}
            if env_overrides["use_osquery"] is not None
            else bool(raw.get("use_osquery", False))
        ),
        osquery_path=str(raw.get("osquery_path") or "osqueryi"),
        verify_tls=bool(raw.get("verify_tls", True)),
        ca_bundle_path=str(env_overrides["ca_bundle_path"] or raw.get("ca_bundle_path") or ""),
        max_queue_bytes=int(raw.get("max_queue_bytes", 25 * 1024 * 1024)),
        max_queue_items=int(raw.get("max_queue_items", 200)),
        queue_retention_hours=int(raw.get("queue_retention_hours", 72)),
        max_retries=int(raw.get("max_retries", 4)),
        base_backoff_seconds=float(raw.get("base_backoff_seconds", 1.0)),
        state_dir=str(target_dir),
    )

    if not cfg_file.exists():
        save_config(cfg, cfg_file)
    return cfg


def save_config(cfg: AgentConfig, config_path: Path | None = None) -> Path:
    target_dir = cfg.resolved_state_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    cfg_file = config_path or (target_dir / "agent_config.json")
    payload = asdict(cfg)
    cfg_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    _restrict_file_permissions(cfg_file)
    return cfg_file


def get_or_create_queue_key(state_dir: Path) -> bytes:
    """Create or load a 32-byte URL-safe base64 Fernet key in a restricted local file."""
    from cryptography.fernet import Fernet

    state_dir.mkdir(parents=True, exist_ok=True)
    key_file = state_dir / ".queue.key"
    if key_file.exists():
        raw = key_file.read_bytes().strip()
        if raw:
            return raw
    key = Fernet.generate_key()
    key_file.write_bytes(key)
    _restrict_file_permissions(key_file)
    return key


def generate_submission_id() -> str:
    return f"SUB-AGT-{uuid.uuid4().hex[:16]}-{secrets.token_hex(4)}"
