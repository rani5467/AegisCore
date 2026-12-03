"""Automated Test Suite for Database Backup, Checksum Verification & Disaster Recovery.

Exercises scripts/db_backup.py against disposable isolated databases:
- Online backup creation
- SHA-256 checksum verification
- Tamper detection
- Safe restoration into a distinct target database
- Schema and representative data integrity verification
- Retention pruning without deleting the last remaining backup
- Refusal to overwrite live database without explicit force flag
"""
from __future__ import annotations

import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

# Add project root and scripts/ to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from db_backup import DatabaseBackupManager, scrub_sensitive_url, compute_sha256


class TestDatabaseBackupAndRecovery(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="aegis_test_backup_")
        self.backup_dir = Path(self.test_dir) / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)

        # 1. Create a disposable source database
        self.source_db_file = Path(self.test_dir) / "source_test.db"
        self.source_url = f"sqlite:///{self.source_db_file}"

        conn = sqlite3.connect(str(self.source_db_file))
        cursor = conn.cursor()
        # Seed representative AegisCore tables
        cursor.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT);")
        cursor.execute("CREATE TABLE missions (id TEXT PRIMARY KEY, target TEXT, status TEXT, findings_count INT);")
        cursor.execute("CREATE TABLE target_profiles (target TEXT PRIMARY KEY, suppressed_findings TEXT);")

        cursor.execute("INSERT INTO users VALUES (1, 'admin', 'admin'), (2, 'analyst', 'analyst');")
        cursor.execute("INSERT INTO missions VALUES ('m-001', 'https://example.com', 'COMPLETED', 3);")
        cursor.execute("INSERT INTO target_profiles VALUES ('https://example.com', '[\"FIND-01\", \"FIND-02\"]');")
        conn.commit()
        conn.close()

        self.mgr = DatabaseBackupManager(db_url=self.source_url, backup_dir=str(self.backup_dir))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_backup_creation_and_checksum(self):
        """Verify backup archive and matching SHA-256 checksum are created."""
        arch, chk, sha = self.mgr.create_backup(label="unit_test")
        self.assertTrue(arch.exists(), "Backup archive must exist")
        self.assertTrue(chk.exists(), "Checksum file must exist")

        # Verify permissions: 0o600
        mode = arch.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600, "Backup file permissions must be 0600")

        # Verify calculated hash matches
        computed = compute_sha256(arch)
        self.assertEqual(sha, computed)
        self.assertTrue(self.mgr.verify_backup(arch))

    def test_02_checksum_tamper_detection(self):
        """Verify that any modification to the archive causes verify_backup to fail."""
        arch, chk, _ = self.mgr.create_backup(label="tamper_test")
        self.assertTrue(self.mgr.verify_backup(arch))

        # Tamper with archive
        with open(arch, "ab") as f:
            f.write(b"CORRUPTED_BYTES")

        # Verification must now return False
        self.assertFalse(self.mgr.verify_backup(arch), "Tampered backup must fail verification")

    def test_03_restore_into_disposable_database(self):
        """Verify restoration into a distinct target DB preserves all tables and records."""
        arch, _, _ = self.mgr.create_backup(label="restore_test")

        target_db_file = Path(self.test_dir) / "restored_test.db"
        target_url = f"sqlite:///{target_db_file}"

        self.mgr.restore_backup(arch, target_url)
        self.assertTrue(target_db_file.exists(), "Restored database file must exist")

        # Verify data inside restored DB
        conn = sqlite3.connect(str(target_db_file))
        cursor = conn.cursor()

        users = cursor.execute("SELECT id, username, role FROM users ORDER BY id;").fetchall()
        self.assertEqual(users, [(1, "admin", "admin"), (2, "analyst", "analyst")])

        missions = cursor.execute("SELECT id, target, status, findings_count FROM missions;").fetchall()
        self.assertEqual(missions, [("m-001", "https://example.com", "COMPLETED", 3)])

        profiles = cursor.execute("SELECT target, suppressed_findings FROM target_profiles;").fetchall()
        self.assertEqual(profiles, [("https://example.com", '["FIND-01", "FIND-02"]')])

        conn.close()

    def test_04_refusal_to_overwrite_live_without_force(self):
        """Verify that restore_backup refuses to overwrite source database without force=True."""
        arch, _, _ = self.mgr.create_backup(label="safety_test")
        with self.assertRaises(PermissionError):
            self.mgr.restore_backup(arch, self.source_url, force=False)

    def test_05_retention_preserves_only_known_good_backup(self):
        """Verify retention pruning never deletes the only remaining backup archive."""
        arch, chk, _ = self.mgr.create_backup(label="single_backup")
        # Attempt pruning with max_count=0, max_days=0
        deleted = self.mgr.prune_retention(max_count=0, max_days=0)
        self.assertEqual(len(deleted), 0, "Retention must never prune when only 1 backup exists")
        self.assertTrue(arch.exists(), "Single known-good backup must be preserved")

    def test_06_url_scrubbing(self):
        """Verify credentials are masked from database URLs in logs and diagnostics."""
        dirty_pg = "postgresql://myuser:SuperSecretPassword123@db.example.com:5432/aegiscore"
        clean_pg = scrub_sensitive_url(dirty_pg)
        self.assertNotIn("SuperSecretPassword123", clean_pg)
        self.assertIn("myuser:******@db.example.com:5432/aegiscore", clean_pg)


if __name__ == "__main__":
    unittest.main()
