#!/usr/bin/env python3
"""Seed the database with an initial admin user.

Usage:
    python3 seed_admin.py                 # securely prompt on a terminal
    printf '%s' "$PASSWORD" | python3 seed_admin.py --password-stdin

Passwords are intentionally never accepted as command-line arguments: process
listings and shell history can expose them.
"""
import argparse
import getpass
import sys
import os

_ROOT = os.path.dirname(os.path.abspath(__file__))
_VENV_PY = os.path.join(_ROOT, ".venv", "bin", "python")
if sys.prefix == sys.base_prefix and os.path.isfile(_VENV_PY):
    try:
        import sqlalchemy  # noqa: F401
    except ImportError:
        os.execv(_VENV_PY, [_VENV_PY] + sys.argv)

sys.path.insert(0, os.path.join(_ROOT, "backend"))

from app.db.session import SessionLocal, engine, Base
from app.db import models
from app.db.bootstrap import ensure_default_admin_tenant
from app.core import security

def _read_password() -> str:
    parser = argparse.ArgumentParser(description="Create or reset the local admin account.")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="read one password from standard input (for non-interactive automation)",
    )
    args = parser.parse_args()

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
        if not password:
            parser.error("--password-stdin requires one non-empty line on standard input")
        return password

    if not sys.stdin.isatty():
        parser.error("use --password-stdin for non-interactive use; passwords are not accepted as arguments")
    password = getpass.getpass("Admin password: ")
    confirmation = getpass.getpass("Confirm admin password: ")
    if password != confirmation:
        parser.error("password confirmation does not match")
    return password


def main():
    password = _read_password()
    if len(password) < 12 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        print("ERROR: password must be >= 12 chars and contain letters and digits", file=sys.stderr)
        sys.exit(1)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    existing = db.query(models.User).filter(models.User.username == "admin").first()
    if existing:
        existing.hashed_password = security.hash_password(password)
        db.commit()
        target_admin = existing
        print(f"Admin user password updated for: {existing.username}")
    else:
        target_admin = models.User(
            username="admin",
            hashed_password=security.hash_password(password),
            role="admin",
            plan="enterprise",
            email="admin@cyberai.local",
        )
        db.add(target_admin)
        db.commit()
        db.refresh(target_admin)
        print(f"Admin user created: {target_admin.username}")
    if ensure_default_admin_tenant(db, target_admin, force=True):
        print("Default Organization & Default Workspace provisioned for admin.")
    else:
        print("Default Organization & Default Workspace already active for admin.")
    db.close()

if __name__ == "__main__":
    main()
