"""Agent collection cycle scheduler with durable offline queue flushing."""

import platform
import time
from typing import Callable

from rtr_agent.collectors.base import BaseCollector
from rtr_agent.collectors.linux import LinuxCollector
from rtr_agent.collectors.osquery_adapter import OsqueryCollector
from rtr_agent.collectors.windows import WindowsCollector
from rtr_agent.config import AgentConfig
from rtr_agent.normalizer import bundle_to_v2_payload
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
        payload = bundle_to_v2_payload(bundle, cfg)

        # 3. Attempt immediate delivery; queue encrypted payload on retryable failure
        res = active_transport.send_observation(payload)
        queued = False
        if not res.delivered and res.retryable:
            active_queue.enqueue(payload)
            queued = True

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
