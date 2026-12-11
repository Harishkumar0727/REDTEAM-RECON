#!/usr/bin/env python3
"""RED TEAM RECON — Interactive Risk-Based Synthetic Endpoint Simulator.

Usage:
    python simulate_agent.py
    python simulate_agent.py --risk low
    python simulate_agent.py --risk medium --assessment ASM-INTERNAL-BASELINE
"""
import argparse
import os
from pathlib import Path
import sys
from typing import Callable, TextIO

ROOT_DIR = Path(__file__).resolve().parent


def _load_dotenv() -> None:
    env_file = ROOT_DIR / ".env"
    if not env_file.exists():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def run_simulator(
    argv: list[str] | None = None,
    *,
    input_fn: Callable[[str], str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    from simulator.api_client import (
        SimulatorApiError,
        allocate_simulator_identity,
        check_backend_health,
        get_asset_details,
        submit_observation,
    )
    from simulator.generator import generate_synthetic_endpoint
    from simulator.payload_builder import build_ingestion_payload
    from simulator.profile_validation import (
        RiskProfile,
        parse_risk_flag,
        prompt_profile_interactively,
    )
    from simulator.profiles import select_profile_variant

    out = stdout or sys.stdout

    def _p(text: str = "") -> None:
        out.write(text + "\n")
        out.flush()

    parser = argparse.ArgumentParser(
        description="Submit one synthetic endpoint observation to RED TEAM RECON."
    )
    parser.add_argument(
        "--risk",
        dest="risk_profile",
        default=None,
        help="Optional target risk profile (low, medium, high, critical). Omit for interactive menu.",
    )
    parser.add_argument(
        "--assessment",
        dest="assessment_id",
        default=None,
        help="Optional target assessment override (defaults to backend simulator target configuration).",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    selected_profile: RiskProfile | None = None
    if args.risk_profile is not None:
        try:
            selected_profile = parse_risk_flag(args.risk_profile)
        except ValueError as exc:
            _p(f"Argument error: {exc}")
            return 2

    _load_dotenv()
    backend_url = os.environ.get("RTR_BACKEND_URL", "http://127.0.0.1:8000")
    token = os.environ.get("RTR_INGESTION_TOKEN", "rtr-dev-ingest-token-2026")

    _p("==================================================")
    _p(" RED TEAM RECON")
    _p(" Synthetic Endpoint Simulator")
    _p("==================================================")
    _p()
    _p("Connecting to backend...")

    try:
        health = check_backend_health(backend_url)
        if health.get("data", {}).get("status") != "ok":
            _p("Connection failed: unexpected backend health response.")
            return 1
    except SimulatorApiError as exc:
        _p(f"Connection failed: {exc}")
        return 1

    _p("[OK] Connection established.")

    if selected_profile is None:
        try:
            selected_profile = prompt_profile_interactively(
                input_fn=input_fn,
                stdin=stdin,
                out=out,
            )
        except KeyboardInterrupt:
            _p("\nOperation cancelled by user. Exiting cleanly.")
            return 0
        except RuntimeError as exc:
            _p(f"Error: {exc}")
            return 2

        if selected_profile is None:
            return 0

    health_data = health.get("data", {})
    variant_seed = max(1, int(health_data.get("submissionCount", 0)) + 1)
    preview_variant = select_profile_variant(selected_profile, variant_seed)

    _p()
    _p(f"Selected profile  : {selected_profile}")
    _p("Allocating unique synthetic endpoint identity...")

    try:
        allocated = allocate_simulator_identity(
            backend_url,
            token,
            assessment_id=args.assessment_id,
            risk_profile=selected_profile,
            preferred_segment=preview_variant.preferred_segment,
            preferred_department=preview_variant.preferred_department,
            hostname_prefix=preview_variant.hostname_prefix,
        )
    except SimulatorApiError as exc:
        _p(f"Identity allocation failed [{exc.kind}]: {exc}")
        return 1

    seq = int(allocated["sequenceNumber"])
    target_assessment_id = str(allocated["assessmentId"])
    endpoint = generate_synthetic_endpoint(
        seq,
        allocated=allocated,
        risk_profile=selected_profile,
        variant_seed=variant_seed,
    )
    payload = build_ingestion_payload(endpoint, assessment_id=target_assessment_id)

    _p("Submitting raw endpoint observations...")

    try:
        resp = submit_observation(backend_url, token, payload)
    except SimulatorApiError as exc:
        _p(f"Submission rejected [{exc.kind}]: {exc}")
        return 1

    data = resp.get("data", {})
    engine_sum = data.get("engine_summary") or {}
    calc_score = data.get("calculated_score", engine_sum.get("riskScore"))
    calc_prio = data.get("calculated_priority", engine_sum.get("investigationPriority"))
    vuln_count = engine_sum.get("vulnerabilities")
    cfg_fail_count = engine_sum.get("configFailures")

    # Fallback lookup from asset details endpoint if ingestion response omits derived intelligence fields
    if calc_prio is None or vuln_count is None or cfg_fail_count is None:
        asset_id = data.get("asset_id")
        if asset_id:
            try:
                detail = get_asset_details(backend_url, asset_id, target_assessment_id)
                asset_obj = detail.get("asset", {})
                calc_score = asset_obj.get("riskScore", calc_score)
                calc_prio = asset_obj.get("investigationPriority", calc_prio)
                vuln_count = asset_obj.get("vulnerabilityCount", vuln_count)
                cfg_fail_count = asset_obj.get("configFailureCount", cfg_fail_count)
            except SimulatorApiError:
                pass

    calc_prio_display = str(calc_prio or "UNKNOWN").upper()
    calc_score_display = f"{calc_score}/100" if calc_score is not None else "N/A"
    profile_match = (
        calc_prio_display == selected_profile
        if calc_prio is not None
        else False
    )
    match_label = (
        "YES"
        if profile_match
        else f"MISMATCH (Requested {selected_profile}, Calculated {calc_prio_display})"
    )

    os_label = f"{endpoint.os_data['name']} {endpoint.os_data['version']}"
    _p()
    _p("==================================================")
    _p(" ENDPOINT REGISTERED")
    _p("==================================================")
    _p()
    _p(f"Hostname          : {endpoint.hostname}")
    _p(f"Asset ID          : {data.get('asset_display_id')}")
    _p(f"Assessment        : {target_assessment_id}")
    _p(f"Operating System  : {os_label}")
    _p(f"IP Address        : {endpoint.ip_address} ({endpoint.segment_id})")
    _p(f"Requested Profile : {selected_profile}")
    _p()
    _p(f"Recon Processing  : {data.get('analysis_status')}")
    _p(f"Calculated Score  : {calc_score_display}")
    _p(f"Calculated Risk   : {calc_prio_display}")
    _p(f"Profile Match     : {match_label}")
    _p()
    _p(f"Potential CVEs    : {vuln_count if vuln_count is not None else 0}")
    _p(f"Config Failures   : {cfg_fail_count if cfg_fail_count is not None else 0}")
    _p()
    _p(f"Total Assets      : {data.get('total_assets_in_assessment')}")
    _p("Data Source       : SYNTHETIC")
    _p("==================================================")
    if not profile_match:
        _p(
            f"[!] Notice: Calculated investigation priority ({calc_prio_display}) "
            f"differs from requested generation profile ({selected_profile})."
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        return run_simulator(argv)
    except KeyboardInterrupt:
        print("\nOperation cancelled by user. Exiting cleanly.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
