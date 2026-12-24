"""
Safe, non-destructive CLI utility to backfill missing Admin sandbox ResourceScopes.

Usage (from backend/):
  python backfill_admin_scopes.py --dry-run
  python backfill_admin_scopes.py --apply
"""
import argparse
import json
import os
import sys
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.core.config import settings
from app.core.database import SessionLocal
from app.services.scope_backfill import backfill_admin_resource_scopes


def _safe_db_label(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme.startswith("sqlite"):
        return f"{parsed.scheme}:{parsed.path}"
    host = parsed.hostname or "unknown-host"
    port = f":{parsed.port}" if parsed.port else ""
    return f"{parsed.scheme}://{host}{port}{parsed.path}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotent, non-destructive Admin sandbox ResourceScope backfill."
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect existing scopes and report missing/duplicate entries without writing.",
    )
    mode_group.add_argument(
        "--apply",
        action="store_true",
        help="Insert only missing Admin sandbox ResourceScopes without modifying existing records.",
    )
    args = parser.parse_args(argv)

    with SessionLocal() as db:
        summary = backfill_admin_resource_scopes(db, dry_run=bool(args.dry_run), commit=True)

    output = {
        "database": _safe_db_label(settings.DATABASE_URL),
        **summary,
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
