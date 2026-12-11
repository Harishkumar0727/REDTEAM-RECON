"""Backup, SHA-256 verification, and restore utility for RED TEAM RECON databases."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys


def create_verified_backup(db_path: Path, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    backup_file = output_dir / f"{db_path.stem}.backup{db_path.suffix}"
    shutil.copy2(db_path, backup_file)
    digest = hashlib.sha256(backup_file.read_bytes()).hexdigest()
    meta_file = backup_file.with_suffix(backup_file.suffix + ".sha256.json")
    meta_file.write_text(json.dumps({"file": backup_file.name, "sha256": digest}, indent=2), encoding="utf-8")
    return backup_file


def verify_and_restore_backup(backup_file: Path, restore_target: Path) -> bool:
    meta_file = backup_file.with_suffix(backup_file.suffix + ".sha256.json")
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    actual = hashlib.sha256(backup_file.read_bytes()).hexdigest()
    if actual != meta["sha256"]:
        raise ValueError(f"Backup checksum mismatch: expected {meta['sha256']}, got {actual}")
    restore_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(backup_file, restore_target)
    return hashlib.sha256(restore_target.read_bytes()).hexdigest() == actual


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RED TEAM RECON backup & verified restore utility.")
    parser.add_argument("action", choices=["backup", "restore"])
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--target", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.action == "backup":
        out = create_verified_backup(args.source, args.target)
        print(f"Created verified backup: {out}")
        return 0
    ok = verify_and_restore_backup(args.source, args.target)
    print(f"Verified & restored to {args.target}: {ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
