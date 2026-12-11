"""Production-safe database migration CLI with automatic SQLite backup copy before upgrade/downgrade."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys

from app.core.config import settings
from app.database.schema_migrations import downgrade_schema, list_applied_migrations, upgrade_schema
from app.database.session import _build_engine


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RED TEAM RECON database schema migration tool.")
    parser.add_argument("action", choices=["upgrade", "downgrade", "status"])
    parser.add_argument("--database-url", default=settings.rtr_database_url)
    parser.add_argument("--no-backup", action="store_true")
    args = parser.parse_args(argv)

    db_url: str = args.database_url
    if args.action in ("upgrade", "downgrade") and not args.no_backup and db_url.startswith("sqlite:///"):
        db_path = Path(db_url.removeprefix("sqlite:///"))
        if db_path.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            backup = db_path.with_suffix(f".{stamp}.bak")
            shutil.copy2(db_path, backup)
            print(f"Created pre-migration backup: {backup}")

    eng = _build_engine(db_url)
    try:
        if args.action == "upgrade":
            added = upgrade_schema(eng)
            print(f"Applied migrations: {added}")
        elif args.action == "downgrade":
            removed = downgrade_schema(eng)
            print(f"Rolled back migrations: {removed}")
        else:
            print(f"Applied migrations: {list_applied_migrations(eng)}")
    finally:
        eng.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
