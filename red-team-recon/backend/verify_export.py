"""Standalone zero-DB offline CLI to verify signed RED TEAM RECON export manifests."""

import argparse
import json
from pathlib import Path
import sys

from app.services.integrity_service import verify_manifest_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a signed RED TEAM RECON export manifest offline.")
    parser.add_argument("--manifest", required=True, type=Path, help="Path to signed manifest JSON.")
    parser.add_argument("--report", type=Path, default=None, help="Optional exported report JSON content to hash-check.")
    args = parser.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    report_content = json.loads(args.report.read_text(encoding="utf-8")) if args.report else None
    result = verify_manifest_bundle(manifest, report_content=report_content)
    print(json.dumps(result, indent=2))
    return 0 if result["overallValid"] else 1


if __name__ == "__main__":
    sys.exit(main())
