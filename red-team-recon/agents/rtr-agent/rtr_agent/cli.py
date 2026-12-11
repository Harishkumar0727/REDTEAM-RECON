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
    p_enroll = sub.add_parser("enroll", help="Enroll device with a one-time admin enrollment token")
    p_enroll.add_argument("--token", required=True, help="One-time enrollment token")

    p_once = sub.add_parser("run-once", help="Collect once and submit (or queue offline)")
    p_once.add_argument("--dry-run", action="store_true", help="Print normalized JSON without sending")

    p_daemon = sub.add_parser("daemon", help="Run continuous read-only collection loop")
    p_daemon.add_argument("--interval", type=int, default=None, help="Override interval seconds")

    sub.add_parser("heartbeat", help="Send one signed agent heartbeat")
    sub.add_parser("diagnose", help="Inspect collector health and status without secrets")
    sub.add_parser("uninstall", help="Remove local agent configuration and encrypted queue")

    args = parser.parse_args(argv)
    if args.command == "diagnose":
        return cmd_diagnose(args.config, args.state_dir)
    if args.command == "uninstall":
        return cmd_uninstall(args.state_dir)

    cfg = load_or_init_config(args.config, args.state_dir)
    if args.command == "enroll":
        from rtr_agent.crypto import generate_ed25519_keypair, save_private_key

        collector = select_collector(cfg)
        os_res = collector.collect_os()
        os_family = os_res.data.family if os_res.data else "Linux"
        os_name = f"{os_res.data.name} {os_res.data.version}".strip() if os_res.data else "Unknown"
        priv_pem, pub_pem = generate_ed25519_keypair()
        tr = OutboundTransport(cfg)
        try:
            res = tr.enroll(
                enrollment_token=args.token,
                asset_uid=cfg.asset_uid,
                hostname=collector.get_hostname(),
                os_family=os_family,
                os_name=os_name,
                agent_version=__version__,
                public_key_pem=pub_pem,
            )
        finally:
            tr.close()
        save_private_key(cfg.resolved_state_dir(), priv_pem)
        cfg.enrolled_agent_id = res["agentId"]
        cfg.active_key_id = res["keyId"]
        cfg.assessment_id = res["assessmentId"]
        pol = res.get("policy") or {}
        cfg.policy_version = int(pol.get("version", 1))
        cfg.collection_interval_seconds = int(pol.get("collectionIntervalSeconds", 300))
        cfg.category_allowlist = pol.get("categoryAllowlist")
        save_config(cfg, args.config)
        print(json.dumps({"enrolled": True, "agentId": cfg.enrolled_agent_id, "keyId": cfg.active_key_id}, indent=2))
        return 0

    if args.command == "heartbeat":
        from rtr_agent.crypto import load_private_key

        priv_pem = load_private_key(cfg.resolved_state_dir())
        if not cfg.enrolled_agent_id or not cfg.active_key_id or not priv_pem:
            print("Agent is not enrolled yet. Run `rtr-agent enroll --token <token>` first.")
            return 1
        collector = select_collector(cfg)
        os_res = collector.collect_os()
        os_name = f"{os_res.data.name} {os_res.data.version}".strip() if os_res.data else "Unknown"
        q = EncryptedLocalQueue(cfg.resolved_state_dir())
        tr = OutboundTransport(cfg)
        try:
            hb_res = tr.send_heartbeat(
                agent_id=cfg.enrolled_agent_id,
                key_id=cfg.active_key_id,
                private_key_pem=priv_pem,
                agent_version=__version__,
                os_name=os_name,
                policy_version=cfg.policy_version,
                collector_statuses={},
                queue_depth=q.stats()["pendingCount"],
            )
        finally:
            tr.close()
        print(json.dumps(hb_res, indent=2))
        return 0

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
