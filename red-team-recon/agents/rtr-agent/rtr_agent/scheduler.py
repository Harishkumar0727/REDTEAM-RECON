"""Agent collection cycle scheduler with durable offline queue flushing."""

import platform
import time
from typing import Callable

from rtr_agent import __version__
from rtr_agent.collectors.base import BaseCollector
from rtr_agent.collectors.linux import LinuxCollector
from rtr_agent.collectors.osquery_adapter import OsqueryCollector
from rtr_agent.collectors.windows import WindowsCollector
from rtr_agent.config import AgentConfig, save_config
from rtr_agent.crypto import load_private_key
from rtr_agent.normalizer import bundle_to_v2_payload, bundle_to_v3_signed_payload
from rtr_agent.queue import EncryptedLocalQueue
from rtr_agent.transport import OutboundTransport


def select_collector(cfg: AgentConfig) -> BaseCollector:
    if cfg.use_osquery:
        return OsqueryCollector(osquery_bin=cfg.osquery_path)
    sys_name = platform.system()
    if sys_name == "Windows":
        return WindowsCollector()
    return LinuxCollector()


def run_collection_cycle(
    cfg: AgentConfig,
    *,
    collector: BaseCollector | None = None,
    queue: EncryptedLocalQueue | None = None,
    transport: OutboundTransport | None = None,
) -> dict:
    """Collect telemetry, flush any queued offline payloads, and send current payload."""
    active_collector = collector or select_collector(cfg)
    active_queue = queue or EncryptedLocalQueue(
        cfg.resolved_state_dir(),
        max_bytes=cfg.max_queue_bytes,
        max_items=cfg.max_queue_items,
        retention_hours=cfg.queue_retention_hours,
    )
    active_transport = transport or OutboundTransport(cfg)
    owns_transport = transport is None

    try:
        # 1. Drain previously queued payloads first in chronological order
        flushed = 0
        for item in active_queue.list_items():
            res = active_transport.send_observation(item.payload)
            if res.delivered or not res.retryable:
                active_queue.remove(item)
                if res.delivered:
                    flushed += 1
            else:
                break

        # 2. Collect fresh endpoint telemetry
        bundle = active_collector.collect_all()
        priv_pem = load_private_key(cfg.resolved_state_dir())
        if cfg.enrolled_agent_id and cfg.active_key_id and priv_pem:
            payload = bundle_to_v3_signed_payload(bundle, cfg, priv_pem)
            save_config(cfg)
        else:
            payload = bundle_to_v2_payload(bundle, cfg)

        # 3. Attempt immediate delivery; queue encrypted payload on retryable failure
        res = active_transport.send_observation(payload)
        queued = False
        if not res.delivered and res.retryable:
            active_queue.enqueue(payload)
            queued = True

        # 4. Send signed heartbeat if enrolled (keeps heartbeat separate from telemetry)
        if cfg.enrolled_agent_id and cfg.active_key_id and priv_pem:
            try:
                os_name = bundle.os_result.data.name if bundle.os_result.data else "Unknown"
                hb_res = active_transport.send_heartbeat(
                    agent_id=cfg.enrolled_agent_id,
                    key_id=cfg.active_key_id,
                    private_key_pem=priv_pem,
                    agent_version=__version__,
                    os_name=os_name,
                    policy_version=cfg.policy_version,
                    collector_statuses=bundle.category_statuses(),
                    queue_depth=active_queue.stats()["pendingCount"],
                )
                pol = hb_res.get("policy") or {}
                if pol.get("version") and int(pol["version"]) != cfg.policy_version:
                    cfg.policy_version = int(pol["version"])
                    cfg.collection_interval_seconds = int(
                        pol.get("collectionIntervalSeconds", cfg.collection_interval_seconds)
                    )
                    cfg.category_allowlist = pol.get("categoryAllowlist")
                    save_config(cfg)
            except Exception:
                pass

        return {
            "delivered": res.delivered,
            "queued": queued,
            "flushedQueuedCount": flushed,
            "statusCode": res.status_code,
            "submissionId": payload["submission_id"],
            "categoryStatuses": bundle.category_statuses(),
            "queueStats": active_queue.stats(),
            "error": res.error,
        }
    finally:
        if owns_transport:
            active_transport.close()


def run_daemon(
    cfg: AgentConfig,
    *,
    max_cycles: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> None:
    cycles = 0
    while max_cycles is None or cycles < max_cycles:
        run_collection_cycle(cfg)
        cycles += 1
        if max_cycles is not None and cycles >= max_cycles:
            break
        sleep_fn(cfg.collection_interval_seconds)
