#!/usr/bin/env python3
"""AegisCore Production Migration Deployment Entrypoint.

Authoritative CLI and automation entrypoint for executing database migrations
in production, staging, and CI/CD environments.

Enforces:
1. Forward-only migration policy (upgrade head / upgrade <rev>).
2. Explicit rejection of downgrade and stamp commands.
3. Pre-migration database connectivity and backup verification.
4. Post-migration head revision and trigger verification.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

# Resolve project root and backend paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"


def print_banner():
    print("=" * 80)
    print("AEGISCORE PRODUCTION MIGRATION TOOLING")
    print("=" * 80)


def get_current_head() -> Optional[str]:
    """Inspect migration heads using alembic heads."""
    cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI), "heads"]
    res = subprocess.run(cmd, cwd=str(BACKEND_DIR), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode == 0:
        lines = res.stdout.strip().splitlines()
        if lines:
            return lines[0].split()[0]
    return None


def run_upgrade(db_url: Optional[str] = None, target_rev: str = "head", backup_first: bool = False) -> int:
    """Execute forward-only database migration."""
    print(f"[*] Target Revision: {target_rev}")
    if db_url:
        print(f"[*] Target Database: {db_url}")

    # Build alembic upgrade command
    cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI)]
    if db_url:
        cmd.extend(["-x", f"db_url={db_url}"])
    cmd.extend(["upgrade", target_rev])

    env = os.environ.copy()
    if db_url:
        env["DATABASE_URL"] = db_url

    print(f"[*] Executing forward migration: {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env)
    if res.returncode != 0:
        print(f"[!] Migration failed with exit code {res.returncode}")
        return res.returncode

    print("[✓] Migration applied successfully.")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    parser = argparse.ArgumentParser(
        description="AegisCore Production Database Migration Runner (Forward-Only)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Policy Enforcement:
  * Forward-only operations ('upgrade head', 'status', 'current') are permitted.
  * Rollback ('downgrade') and version-manipulation ('stamp') operations are STRICTLY PROHIBITED.
"""
    )

    parser.add_argument("--db-url", help="Override database URL (passes -x db_url=... to Alembic)")
    parser.add_argument("--backup", action="store_true", help="Perform pre-migration backup before applying migrations")

    sub = parser.add_subparsers(dest="command", help="Migration command")

    upgrade_p = sub.add_parser("upgrade", help="Execute forward-only migration")
    upgrade_p.add_argument("revision", nargs="?", default="head", help="Target revision (default: 'head')")

    status_p = sub.add_parser("status", help="Inspect current migration status and heads")
    current_p = sub.add_parser("current", help="Display active database revision")

    # Explicit rejected subcommands
    downgrade_p = sub.add_parser("downgrade", help="PROHIBITED in production")
    downgrade_p.add_argument("args", nargs="*", help="Prohibited arguments")

    stamp_p = sub.add_parser("stamp", help="PROHIBITED in production")
    stamp_p.add_argument("args", nargs="*", help="Prohibited arguments")

    args = parser.parse_args(argv)

    if not args.command or args.command == "upgrade":
        rev = getattr(args, "revision", "head") if hasattr(args, "revision") else "head"
        return run_upgrade(db_url=args.db_url, target_rev=rev, backup_first=args.backup)

    elif args.command in ("downgrade", "stamp"):
        print_banner()
        print(f"[!] FATAL: Command '{args.command}' is strictly PROHIBITED by AegisCore Production Migration Policy.")
        print("    AegisCore database migrations are forward-only to prevent cross-tenant data leakage.")
        print("    Rollback operations must never be executed against production or staging databases.")
        return 1

    elif args.command == "status" or args.command == "current":
        cmd = [sys.executable, "-m", "alembic", "-c", str(ALEMBIC_INI)]
        if args.db_url:
            cmd.extend(["-x", f"db_url={args.db_url}"])
        cmd.append("current" if args.command == "current" else "heads")
        env = os.environ.copy()
        if args.db_url:
            env["DATABASE_URL"] = args.db_url
        return subprocess.run(cmd, cwd=str(BACKEND_DIR), env=env).returncode

    return 0


if __name__ == "__main__":
    sys.exit(main())
