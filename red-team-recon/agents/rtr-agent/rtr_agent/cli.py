"""CLI entrypoint for RED TEAM RECON read-only endpoint agent."""

import argparse
import json
from pathlib import Path
import platform
import shutil
import sys

from rtr_agent import __version__
from rtr_agent.config import load_or_init_config, save_config
from rtr_agent.queue import EncryptedLocalQueue
from rtr_agent.scheduler import run_collection_cycle, run_daemon, select_collector
from rtr_agent.transport import OutboundTransport


def cmd_diagnose(cfg_path: Path | None, state_dir: Path | None) -> int:
    cfg = load_or_init_config(cfg_path, state_dir)
    collector = select_collector(cfg)
    bundle = collector.collect_all()
    q = EncryptedLocalQueue(
        cfg.resolved_state_dir(),
        max_bytes=cfg.max_queue_bytes,
        max_items=cfg.max_queue_items,
        retention_hours=cfg.queue_retention_hours,
    )
    tr = OutboundTransport(cfg)
    try:
        reachable, health_msg = tr.check_health()
    finally:
        tr.close()

    report = {
        "agentVersion": __version__,
        "platform": platform.platform(),
        "collectorClass": type(collector).__name__,
        "config": cfg.redacted_summary(),
        "categoryStatuses": bundle.category_statuses(),
        "requiresElevation": {
            "os": bundle.os_result.requires_elevation,
            "hardware": bundle.hardware_result.requires_elevation,
            "network": bundle.network_result.requires_elevation,
            "software": bundle.software_result.requires_elevation,
            "services": bundle.services_result.requires_elevation,
            "processes": bundle.processes_result.requires_elevation,
            "securityConfig": bundle.security_config_result.requires_elevation,
        },
        "queue": q.stats(),
        "backendReachable": reachable,
        "backendStatus": health_msg,
    }
    print(json.dumps(report, indent=2))
    return 0


def cmd_uninstall(state_dir: Path | None) -> int:
    cfg = load_or_init_config(state_dir=state_dir)
    target = cfg.resolved_state_dir()
    if target.exists():
        shutil.rmtree(target)
    print(f"Removed agent local state directory: {target}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rtr-agent",
        description="RED TEAM RECON read-only endpoint collector (outbound-only).",
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to agent_config.json")
    parser.add_argument("--state-dir", type=Path, default=None, help="Override agent state directory")

    sub = parser.add_subparsers(dest="command", required=True)
    p_once = sub.add_parser("run-once", help="Collect once and submit (or queue offline)")
    p_once.add_argument("--dry-run", action="store_true", help="Print normalized JSON without sending")

    p_daemon = sub.add_parser("daemon", help="Run continuous read-only collection loop")
    p_daemon.add_argument("--interval", type=int, default=None, help="Override interval seconds")

    sub.add_parser("diagnose", help="Inspect collector health and status without secrets")
    sub.add_parser("uninstall", help="Remove local agent configuration and encrypted queue")

    args = parser.parse_args(argv)
    if args.command == "diagnose":
        return cmd_diagnose(args.config, args.state_dir)
    if args.command == "uninstall":
        return cmd_uninstall(args.state_dir)

    cfg = load_or_init_config(args.config, args.state_dir)
    if args.command == "run-once":
        if args.dry_run:
            from rtr_agent.normalizer import bundle_to_v2_payload

            bundle = select_collector(cfg).collect_all()
            print(json.dumps(bundle_to_v2_payload(bundle, cfg), indent=2))
            return 0
        res = run_collection_cycle(cfg)
        print(json.dumps(res, indent=2))
        return 0 if (res["delivered"] or res["queued"]) else 1

    if args.command == "daemon":
        if args.interval:
            cfg.collection_interval_seconds = max(30, args.interval)
            save_config(cfg, args.config)
        run_daemon(cfg)
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
