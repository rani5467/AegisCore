#!/usr/bin/env python3
"""Seed the database with an initial admin user.
Usage: python3 seed_admin.py <strong-password>

A password argument is REQUIRED — the weak default is no longer allowed.
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "backend"))

from app.db.session import SessionLocal, engine, Base
from app.db import models
from app.db.bootstrap import ensure_default_admin_tenant
from app.core import security

def main():
    if len(sys.argv) < 2:
        print("ERROR: a strong password argument is required: python3 seed_admin.py <password>", file=sys.stderr)
        sys.exit(1)
    password = sys.argv[1]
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
        print(f"Admin user created with password: {password}")
    if ensure_default_admin_tenant(db, target_admin, force=True):
        print("Default Organization & Default Workspace provisioned for admin.")
    else:
        print("Default Organization & Default Workspace already active for admin.")
    db.close()

if __name__ == "__main__":
    main()
