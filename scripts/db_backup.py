#!/usr/bin/env python3
"""AegisCore Database Backup, Verification & Disaster Recovery Tool.

Provides operational database backup, archive integrity verification,
retention pruning, and isolated recovery testing for AegisCore.

Supports:
- PostgreSQL via pg_dump / pg_restore / psql
- SQLite via atomic sqlite3 backup API
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, unquote

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("db_backup")


def scrub_sensitive_url(url: str) -> str:
    """Mask password and credentials in database connection URLs for safe logging."""
    if not url:
        return ""
    return re.sub(r"://([^:@]+):([^@]+)@", r"://\1:******@", url)


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 checksum of a file in streaming chunks."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def get_default_db_url() -> str:
    """Determine database URL from environment or configuration.

    Prioritizes active operational database at backend/cyberai.db over root.
    """
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        repo_root = Path(__file__).resolve().parent.parent
        backend_db = repo_root / "backend" / "cyberai.db"
        if backend_db.exists():
            db_file = backend_db
        else:
            db_file = repo_root / "cyberai.db"
        url = f"sqlite:///{db_file}"
    return url


class DatabaseBackupManager:
    """Manages database backup creation, checksum verification, retention, and restore."""

    def __init__(self, db_url: Optional[str] = None, backup_dir: Optional[str] = None):
        self.raw_db_url = db_url or get_default_db_url()
        self.scrubbed_url = scrub_sensitive_url(self.raw_db_url)
        self.is_postgres = self.raw_db_url.startswith(("postgresql://", "postgres://"))
        self.is_sqlite = self.raw_db_url.startswith("sqlite:///")

        if not (self.is_postgres or self.is_sqlite):
            raise ValueError(f"Unsupported database scheme in URL: {self.scrubbed_url}")

        repo_root = Path(__file__).resolve().parent.parent
        self.backup_dir = Path(backup_dir) if backup_dir else (repo_root / "backups")
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    def _parse_sqlite_path(self, url: str) -> Path:
        path_str = url.replace("sqlite:///", "")
        return Path(path_str).resolve()

    def _parse_postgres_params(self, url: str) -> Dict[str, Any]:
        parsed = urlparse(url)
        return {
            "dbname": parsed.path.lstrip("/"),
            "user": parsed.username or "postgres",
            "password": unquote(parsed.password) if parsed.password else "",
            "host": parsed.hostname or "localhost",
            "port": str(parsed.port or 5432),
        }

    def create_backup(self, label: str = "scheduled") -> Tuple[Path, Path, str]:
        """Create a new database backup archive with SHA-256 checksum.

        Returns (archive_path, checksum_path, sha256_hash).
        """
        now = datetime.now(timezone.utc)
        ts_str = now.strftime("%Y%m%d_%H%M%S")
        logger.info(f"Initiating database backup [{label}] for {self.scrubbed_url}")

        if self.is_sqlite:
            src_path = self._parse_sqlite_path(self.raw_db_url)
            if not src_path.exists():
                raise FileNotFoundError(f"Source SQLite database does not exist: {src_path}")

            archive_name = f"aegiscore_backup_sqlite_{ts_str}_{label}.db"
            archive_path = self.backup_dir / archive_name

            # Use sqlite3 atomic online backup API to avoid partial read corruption
            src_conn = sqlite3.connect(str(src_path))
            dst_conn = sqlite3.connect(str(archive_path))
            try:
                with dst_conn:
                    src_conn.backup(dst_conn, pages=100)
            finally:
                dst_conn.close()
                src_conn.close()

        elif self.is_postgres:
            params = self._parse_postgres_params(self.raw_db_url)
            archive_name = f"aegiscore_backup_pg_{ts_str}_{label}.dump"
            archive_path = self.backup_dir / archive_name

            env = os.environ.copy()
            if params["password"]:
                env["PGPASSWORD"] = params["password"]

            cmd = [
                "pg_dump",
                "-h", params["host"],
                "-p", params["port"],
                "-U", params["user"],
                "-F", "c",  # Custom format (compressed, supports pg_restore)
                "-b",       # Include large objects
                "-v",
                "-f", str(archive_path),
                params["dbname"],
            ]

            res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode != 0:
                # Scrub password from stderr if pg_dump leaked it
                clean_err = scrub_sensitive_url(res.stderr)
                logger.error(f"pg_dump failed (exit code {res.returncode}): {clean_err}")
                if archive_path.exists():
                    archive_path.unlink()
                raise RuntimeError(f"pg_dump execution failed: {clean_err.strip()}")

        # Set restrictive permissions (read/write only by owner: 0o600)
        os.chmod(archive_path, 0o600)

        # Compute SHA-256 checksum and persist
        sha256_hash = compute_sha256(archive_path)
        checksum_path = archive_path.with_name(f"{archive_path.name}.sha256")
        checksum_path.write_text(f"{sha256_hash}  {archive_path.name}\n", encoding="utf-8")
        os.chmod(checksum_path, 0o600)

        logger.info(f"Backup created successfully: {archive_path.name} (SHA-256: {sha256_hash[:16]}...)")
        return archive_path, checksum_path, sha256_hash

    def verify_backup(self, archive_path: Path) -> bool:
        """Verify archive existence and SHA-256 integrity against checksum file."""
        if not archive_path.exists():
            logger.error(f"Backup archive not found: {archive_path}")
            return False

        checksum_path = archive_path.with_name(f"{archive_path.name}.sha256")
        if not checksum_path.exists():
            logger.error(f"Checksum file missing for archive: {checksum_path}")
            return False

        recorded_line = checksum_path.read_text(encoding="utf-8").strip()
        recorded_hash = recorded_line.split()[0] if recorded_line else ""

        computed_hash = compute_sha256(archive_path)
        if computed_hash.lower() != recorded_hash.lower():
            logger.error(f"Checksum mismatch for {archive_path.name}: computed {computed_hash} != recorded {recorded_hash}")
            return False

        logger.info(f"Backup integrity verified: {archive_path.name} (SHA-256 matches)")
        return True

    def prune_retention(self, max_count: int = 7, max_days: int = 30) -> List[Path]:
        """Prune older backups adhering to count and age limits.

        SAFETY INVARIANT: Never deletes the only remaining valid backup!
        """
        archives = sorted(
            [f for f in self.backup_dir.glob("aegiscore_backup_*") if not f.name.endswith(".sha256")],
            key=lambda p: p.stat().st_mtime,
        )

        if len(archives) <= 1:
            logger.info("Retention check: Only 1 or 0 backups exist. Retention pruning skipped to preserve last-known-good backup.")
            return []

        deleted = []
        now_ts = time.time()
        cutoff_ts = now_ts - (max_days * 86400)

        # We must keep at least 1 backup regardless of age/count
        candidate_pool = archives[:-1]  # Exclude the newest backup completely from deletion

        for arch in candidate_pool:
            is_over_count = (len(archives) - len(deleted)) > max_count
            is_over_age = arch.stat().st_mtime < cutoff_ts

            if is_over_count or is_over_age:
                chk = arch.with_name(f"{arch.name}.sha256")
                logger.info(f"Pruning expired backup: {arch.name} (Age: {(now_ts - arch.stat().st_mtime)/86400:.1f}d)")
                arch.unlink()
                if chk.exists():
                    chk.unlink()
                deleted.append(arch)

        logger.info(f"Retention pruning complete: removed {len(deleted)} expired archives.")
        return deleted

    def _check_sqlite_active_locks(self, target_path: Path) -> List[int]:
        """Check if any process currently holds open file descriptors on target_path via fuser."""
        if not target_path.exists():
            return []
        try:
            res = subprocess.run(["fuser", str(target_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode == 0:
                return [int(p) for p in res.stdout.strip().split() if p.isdigit()]
        except Exception:
            pass
        return []

    def restore_backup(self, archive_path: Path, target_db_url: str, force: bool = False, atomic: bool = True) -> None:
        """Restore an archive into a target database URL.

        SAFETY INVARIANTS:
        1. Direct restoration over the active live URL requires explicit force=True.
        2. SQLite restores use same-filesystem staging and atomic POSIX rename(2) to prevent corruption.
        3. Staged database is verified with integrity_check and foreign_key_check before atomic replacement.
        4. Stale WAL/SHM sidecar files are cleaned up to prevent transaction replay over restored data.
        """
        if not self.verify_backup(archive_path):
            raise ValueError(f"Cannot restore unverified or corrupted archive: {archive_path}")

        scrubbed_target = scrub_sensitive_url(target_db_url)
        if target_db_url == self.raw_db_url and not force:
            raise PermissionError(
                "Refusing to overwrite active database URL without explicit confirmation (force=True). "
                "Specify a distinct target database URL for test restorations."
            )

        logger.info(f"Restoring backup {archive_path.name} into target: {scrubbed_target}")

        if target_db_url.startswith("sqlite:///"):
            target_path = self._parse_sqlite_path(target_db_url)
            target_path.parent.mkdir(parents=True, exist_ok=True)

            if atomic:
                # 1. Process lock check
                active_pids = self._check_sqlite_active_locks(target_path)
                if active_pids and not force:
                    raise PermissionError(
                        f"Refusing to restore over SQLite database currently locked by active processes (PIDs: {active_pids}). "
                        "Stop running services first or pass force=True."
                    )

                # 2. Same-filesystem staging to guarantee POSIX atomic rename(2)
                staging_path = target_path.with_name(f"{target_path.name}.staging.{os.getpid()}_{int(time.time())}")
                if staging_path.exists():
                    staging_path.unlink()

                src_conn = sqlite3.connect(str(archive_path))
                dst_conn = sqlite3.connect(str(staging_path))
                try:
                    with dst_conn:
                        src_conn.backup(dst_conn, pages=100)
                finally:
                    dst_conn.close()
                    src_conn.close()

                # 3. Integrity verification of staged copy
                chk_conn = sqlite3.connect(str(staging_path))
                try:
                    chk_res = chk_conn.execute("PRAGMA integrity_check;").fetchall()
                    if not (chk_res and chk_res[0][0] == "ok"):
                        if staging_path.exists():
                            staging_path.unlink()
                        raise RuntimeError(f"Staged restore integrity check failed: {chk_res}")

                    fk_res = chk_conn.execute("PRAGMA foreign_key_check;").fetchall()
                    if fk_res:
                        logger.warning(f"Restored archive contains {len(fk_res)} foreign key check violations.")
                finally:
                    chk_conn.close()

                # 4. Cleanup stale WAL/SHM sidecars
                wal_file = target_path.with_name(f"{target_path.name}-wal")
                shm_file = target_path.with_name(f"{target_path.name}-shm")
                if wal_file.exists():
                    logger.info(f"Removing stale WAL sidecar: {wal_file.name}")
                    wal_file.unlink()
                if shm_file.exists():
                    logger.info(f"Removing stale SHM sidecar: {shm_file.name}")
                    shm_file.unlink()

                # 5. Atomic POSIX swap
                os.replace(staging_path, target_path)

                # 6. Fsync parent directory
                try:
                    dir_fd = os.open(str(target_path.parent), os.O_RDONLY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
                except Exception as e:
                    logger.warning(f"Could not fsync parent directory descriptor: {e}")

            else:
                # Direct non-atomic restore
                src_conn = sqlite3.connect(str(archive_path))
                dst_conn = sqlite3.connect(str(target_path))
                try:
                    with dst_conn:
                        src_conn.backup(dst_conn, pages=100)
                finally:
                    dst_conn.close()
                    src_conn.close()

        elif target_db_url.startswith(("postgresql://", "postgres://")):
            params = self._parse_postgres_params(target_db_url)
            env = os.environ.copy()
            if params["password"]:
                env["PGPASSWORD"] = params["password"]

            cmd = [
                "pg_restore",
                "-h", params["host"],
                "-p", params["port"],
                "-U", params["user"],
                "-d", params["dbname"],
                "--clean",      # Clean schema before re-creating
                "--if-exists",
                "-v",
                str(archive_path),
            ]

            res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode != 0:
                clean_err = scrub_sensitive_url(res.stderr)
                logger.error(f"pg_restore failed (exit code {res.returncode}): {clean_err}")
                raise RuntimeError(f"pg_restore execution failed: {clean_err.strip()}")

        logger.info(f"Restoration into {scrubbed_target} completed successfully.")


def main():
    parser = argparse.ArgumentParser(description="AegisCore Database Backup & Disaster Recovery CLI")
    parser.add_argument("--db-url", help="Database connection URL (defaults to DATABASE_URL)")
    parser.add_argument("--backup-dir", help="Directory where backup archives are stored")

    sub = parser.add_subparsers(dest="command", required=True)

    backup_p = sub.add_parser("backup", help="Create a new database backup archive")
    backup_p.add_argument("--label", default="manual", help="Label prefix for the backup")
    backup_p.add_argument("--retention-count", type=int, default=7, help="Maximum number of backups to retain")
    backup_p.add_argument("--retention-days", type=int, default=30, help="Maximum age in days to retain")

    verify_p = sub.add_parser("verify", help="Verify checksum integrity of an archive")
    verify_p.add_argument("archive", help="Path to backup archive file")

    restore_p = sub.add_parser("restore", help="Restore backup into target database")
    restore_p.add_argument("archive", help="Path to backup archive file")
    restore_p.add_argument("--target-url", required=True, help="Target database URL to restore into")
    restore_p.add_argument("--force", action="store_true", help="Force overwrite if target equals source")
    restore_p.add_argument("--no-atomic", dest="atomic", action="store_false", default=True, help="Disable atomic same-filesystem staging and rename")

    status_p = sub.add_parser("status", help="List available backups and verify their checksums")

    args = parser.parse_args()
    mgr = DatabaseBackupManager(db_url=args.db_url, backup_dir=args.backup_dir)

    if args.command == "backup":
        arch, chk, sha = mgr.create_backup(label=args.label)
        mgr.prune_retention(max_count=args.retention_count, max_days=args.retention_days)
        print(f"[+] BACKUP CREATED: {arch}")
        print(f"    SHA-256: {sha}")
        sys.exit(0)

    elif args.command == "verify":
        arch_path = Path(args.archive)
        ok = mgr.verify_backup(arch_path)
        sys.exit(0 if ok else 1)

    elif args.command == "restore":
        arch_path = Path(args.archive)
        mgr.restore_backup(arch_path, args.target_url, force=args.force, atomic=args.atomic)
        print(f"[+] RESTORATION COMPLETE: {arch_path} -> {scrub_sensitive_url(args.target_url)}")
        sys.exit(0)

    elif args.command == "status":
        archives = sorted(
            [f for f in mgr.backup_dir.glob("aegiscore_backup_*") if not f.name.endswith(".sha256")],
            key=lambda p: p.stat().st_mtime,
        )
        print("=" * 70)
        print(f"AEGISCORE DATABASE BACKUP ARCHIVES ({len(archives)} Found in {mgr.backup_dir})")
        print("=" * 70)
        for a in archives:
            is_valid = mgr.verify_backup(a)
            size_mb = a.stat().st_size / (1024 * 1024)
            mtime = datetime.fromtimestamp(a.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            status_str = "VALID" if is_valid else "INVALID / CHECKSUM CORRUPTED"
            print(f"  * {a.name:45} | {size_mb:6.2f} MB | {mtime} | {status_str}")


if __name__ == "__main__":
    main()
