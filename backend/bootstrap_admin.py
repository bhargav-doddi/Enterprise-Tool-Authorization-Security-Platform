"""
Secure, one-time, invitation-only initial production Administrator bootstrap CLI.

Usage (from backend/ directory after `alembic upgrade head` and `python seed.py`):
    python bootstrap_admin.py --username sec_admin --email admin@yourcompany.com --full-name "Security Admin"

Security rules:
- Invitation-only: passwords are NEVER accepted via CLI flags or environment variables.
- Fails if an Admin account already exists (one-time guard) and writes an audit record.
- Never prints raw invitation tokens, passwords, or configuration secrets.
"""
import argparse
import os
import sys

# Allow running directly as `python bootstrap_admin.py` from backend/
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app.core.config import settings
from app.core.database import SessionLocal
from app.services.bootstrap_service import BootstrapError, bootstrap_initial_admin


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="One-time invitation-only initial Administrator bootstrap for ETASP."
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("ETASP_BOOTSTRAP_ADMIN_USERNAME", ""),
        help="Initial Administrator username (or set ETASP_BOOTSTRAP_ADMIN_USERNAME).",
    )
    parser.add_argument(
        "--email",
        default=os.environ.get("ETASP_BOOTSTRAP_ADMIN_EMAIL", ""),
        help="Initial Administrator company email (or set ETASP_BOOTSTRAP_ADMIN_EMAIL).",
    )
    parser.add_argument(
        "--full-name",
        default=os.environ.get("ETASP_BOOTSTRAP_ADMIN_FULL_NAME", "Initial Platform Administrator"),
        help="Display name (or set ETASP_BOOTSTRAP_ADMIN_FULL_NAME).",
    )
    return parser


def main(argv=None) -> int:
    if any(arg == "--password" or arg.startswith("--password=") for arg in (argv or sys.argv[1:])):
        print(
            "ERROR: Password arguments are forbidden. Production Admin bootstrap is invitation-only.",
            file=sys.stderr,
        )
        return 2

    if os.environ.get("ETASP_BOOTSTRAP_ADMIN_PASSWORD"):
        print(
            "ERROR: ETASP_BOOTSTRAP_ADMIN_PASSWORD is forbidden. Production Admin bootstrap is invitation-only.",
            file=sys.stderr,
        )
        return 2

    if not settings.is_production:
        print(
            "ERROR: Production Admin bootstrap requires APP_ENV=production.",
            file=sys.stderr,
        )
        return 2

    if (settings.EMAIL_BACKEND or "").strip().lower() != "smtp":
        print(
            "ERROR: Production Admin bootstrap requires EMAIL_BACKEND=smtp.",
            file=sys.stderr,
        )
        return 2

    args = _build_parser().parse_args(argv)
    if not args.username or not args.email:
        print("ERROR: Both --username and --email are required.", file=sys.stderr)
        return 2

    db = SessionLocal()
    try:
        user = bootstrap_initial_admin(
            db,
            username=args.username,
            email=args.email,
            full_name=args.full_name,
            cfg=settings,
        )
        print(
            f"Bootstrap invitation created for Admin '{user.username}' (id={user.id}, status='{user.account_status}'). "
            "Check your configured email inbox to accept the invitation and set a private password."
        )
        return 0
    except BootstrapError as exc:
        print(f"BOOTSTRAP DENIED: {exc}", file=sys.stderr)
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
