"""Tests for encrypted offline queue, backoff retries, and idempotent recovery."""

import sys
from pathlib import Path
import httpx

AGENT_DIR = Path(__file__).resolve().parents[1]
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from rtr_agent.collectors.linux import LinuxCollector
from rtr_agent.collectors.base import CommandOutput
from rtr_agent.config import AgentConfig
from rtr_agent.queue import EncryptedLocalQueue
from rtr_agent.scheduler import run_collection_cycle
from rtr_agent.transport import OutboundTransport


def _fixture_linux() -> LinuxCollector:
    files = {
        "/etc/os-release": 'NAME="Ubuntu"\nVERSION_ID="24.04"\n',
        "/proc/uptime": "3600 10\n",
        "/proc/cpuinfo": "processor\t: 0\nmodel name\t: vCPU\n",
        "/proc/meminfo": "MemTotal: 4194304 kB\nMemAvailable: 2097152 kB\n",
    }

    def runner(argv: list[str], _t: float) -> CommandOutput:
        if argv[0] == "uname":
            return CommandOutput(0, "6.8.0 x86_64", "")
        if argv[0] == "dpkg-query":
            return CommandOutput(0, "curl\t8.2.0\tCanonical\n", "")
        if argv[0] == "ip":
            return CommandOutput(0, '[{"ifname":"eth0","operstate":"UP","address":"aa:bb:cc:dd:ee:11","addr_info":[{"family":"inet","local":"10.1.2.3","prefixlen":24}]}]', "")
        if argv[0] == "ss":
            return CommandOutput(0, "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n", "")
        if argv[0] == "systemctl":
            return CommandOutput(0, "ssh.service loaded active running OpenSSH\n", "")
        if argv[0] == "ps":
            return CommandOutput(0, "1 root Ss 0.0 1024 systemd\n", "")
        if argv[0] == "ufw":
            return CommandOutput(0, "Status: active\n", "")
        return CommandOutput(127, "", "not found", not_found=True)

    return LinuxCollector(runner=runner, file_reader=files.get, hostname_override="offline-node-01")


def test_encrypted_queue_caps_and_ciphertext(tmp_path: Path):
    q = EncryptedLocalQueue(tmp_path, max_items=2, max_bytes=50_000, retention_hours=24)
    p1 = q.enqueue({"submission_id": "SUB-1", "secret_check": "sensitive_hostname_marker"})
    raw_bytes = p1.read_bytes()
    assert b"sensitive_hostname_marker" not in raw_bytes
    assert b"SUB-1" not in raw_bytes

    q.enqueue({"submission_id": "SUB-2", "data": 2})
    q.enqueue({"submission_id": "SUB-3", "data": 3})

    # Reload from disk with a new queue instance -> only 2 newest remain
    q2 = EncryptedLocalQueue(tmp_path, max_items=2, max_bytes=50_000, retention_hours=24)
    items = q2.list_items()
    assert [i.submission_id for i in items] == ["SUB-2", "SUB-3"]


def test_offline_queue_exponential_backoff_and_recovery(tmp_path: Path):
    cfg = AgentConfig(
        backend_url="https://recon.internal",
        ingestion_token="test-token-12345678",
        asset_uid="33333333-3333-3333-3333-333333333333",
        agent_uid="44444444-4444-4444-4444-444444444444",
        max_retries=2,
        base_backoff_seconds=0.5,
        state_dir=str(tmp_path),
    )
    sleeps: list[float] = []
    seen_submission_ids: list[str] = []
    online = {"flag": False}

    def handler(request: httpx.Request) -> httpx.Response:
        import json as _json

        body = _json.loads(request.content.decode("utf-8"))
        seen_submission_ids.append(body["submission_id"])
        if not online["flag"]:
            return httpx.Response(503, text="Service Unavailable")
        return httpx.Response(201, json={"data": {"submission_id": body["submission_id"], "duplicate": False}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    tr = OutboundTransport(cfg, client=client, sleep_fn=sleeps.append, jitter_fn=lambda a, b: 0.1)
    collector = _fixture_linux()
    q = EncryptedLocalQueue(tmp_path)

    # Cycle 1 while offline -> retries 3 attempts (2 sleeps: 0.6, 1.1) and queues encrypted payload
    res1 = run_collection_cycle(cfg, collector=collector, queue=q, transport=tr)
    assert res1["delivered"] is False
    assert res1["queued"] is True
    assert len(sleeps) == 2
    assert sleeps == [0.6, 1.1]
    queued_sub_id = res1["submissionId"]
    assert q.stats()["pendingCount"] == 1

    # Cycle 2 after coming online -> flushes queued submission with exact same submission_id, then sends fresh one
    online["flag"] = True
    res2 = run_collection_cycle(cfg, collector=collector, queue=q, transport=tr)
    assert res2["delivered"] is True
    assert res2["flushedQueuedCount"] == 1
    assert q.stats()["pendingCount"] == 0
    assert queued_sub_id in seen_submission_ids
    assert res2["submissionId"] != queued_sub_id


def test_permanent_401_is_not_retried(tmp_path: Path):
    cfg = AgentConfig(ingestion_token="bad", max_retries=3, state_dir=str(tmp_path))
    attempts = {"n": 0}

    def handler(_req: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(401, text="Unauthorized")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    tr = OutboundTransport(cfg, client=client, sleep_fn=lambda _: None)
    res = tr.send_observation({"submission_id": "SUB-BAD"})
    assert res.delivered is False
    assert res.retryable is False
    assert res.status_code == 401
    assert attempts["n"] == 1
