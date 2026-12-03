# AegisCore Enterprise Database Disaster Recovery Runbook
## Production Recovery Procedures, Migration Target Isolation & Filesystem Safety

**Document Version:** 2.0.0  
**Target Systems:** SQLite 3.46+, PostgreSQL 18.3, Alembic 1.13.1  
**Authoritative Revision:** `c5d6e7f8a9b0` (Security Rollback Barrier)  

---

### 1. Authoritative System Identity & Invariants

| Component | Authoritative Identifier / Invariant | Source of Truth |
| :--- | :--- | :--- |
| **Legacy Organization ID** | `00000000-0000-4000-8000-000000000001` | `cyberai.db:organizations`, `app/db/models.py:LEGACY_ORG_ID`, migration `e1a2b3c4d5e6` |
| **Legacy Workspace ID** | `00000000-0000-4000-8000-000000000002` | `cyberai.db:workspaces`, `app/db/models.py:LEGACY_WS_ID`, migrations `e1a2b3c4d5e6`, `b4c5d6e7f8a9` |
| **Alembic Migration Head** | `c5d6e7f8a9b0` | `alembic_version:version_num` |
| **Workspace Immutability Trigger** | `trg_workspace_immutable_org` | SQLite & PostgreSQL triggers (unconditionally rejects `UPDATE organization_id`) |
| **Migration Policy** | **Forward-Only (No Downgrades, No Stamps)** | Enforced in `backend/migrations/env.py` and `scripts/production_migrate.py` |

> [!IMPORTANT]
> **Resolution of Documentation Inconsistencies:** Previous audit drafting occasionally used truncated placeholders (`00000000-0000-0000-0000-000000000001`). As verified by read-only query of `backend/cyberai.db` and the codebase constants, the authoritative RFC 4122 UUIDv4 identifiers are `00000000-0000-4000-8000-000000000001` (Organization) and `00000000-0000-4000-8000-000000000002` (Workspace).

---

### 2. Threat Model & Recovery Failure Hazards

#### Hazard 1: Cross-Device Non-Atomic Move (`EXDEV`)
- **Vulnerability:** Restoring into `/tmp/cyberai_staging_restore.db` (`tmpfs`) followed by `mv /tmp/... backend/cyberai.db` (`ext4`) spans distinct mount points.
- **Consequence:** POSIX `rename(2)` cannot operate across filesystem boundaries. The Linux kernel returns `EXDEV`, causing `mv` to fall back to an unbuffered byte-by-byte read/write copy loop. Any power failure, OS kill signal, or process interruption leaves `cyberai.db` truncated and corrupted.
- **Enforced Control:** Restores must be staged in the **same directory and filesystem** as the target database (e.g. `backend/cyberai.db.staging_restore`). Atomic POSIX `rename(2)` (`mv -T` in bash or `os.replace()` in Python) guarantees zero-byte corruption risk, followed by directory descriptor `fsync`.

#### Hazard 2: SQLite WAL & SHM Sidecar Collision
- **Vulnerability:** If the operational SQLite database operated in Write-Ahead Log mode (`PRAGMA journal_mode=WAL;`), replacing `cyberai.db` while `cyberai.db-wal` or `cyberai.db-shm` exist on disk will cause SQLite to replay stale WAL frames over the restored database upon the first connection.
- **Consequence:** Silent corruption or data reversion.
- **Enforced Control:** All recovery procedures mandate that running processes are stopped, and any pre-existing `-wal` and `-shm` sidecar files are unlinked before the atomic database file replacement.

#### Hazard 3: Migration Redirection Failure (`-x db_url`)
- **Vulnerability:** Running `alembic -x db_url=...` without support in `env.py` caused Alembic to silently ignore the argument and run against the default live database.
- **Enforced Control:** `backend/migrations/env.py` extracts `context.get_x_argument(as_dictionary=True).get("db_url")` and overrides `sqlalchemy.url`. Both `DATABASE_URL` and `-x db_url=...` are validated to ensure only the target database is migrated.

#### Hazard 4: Alembic Stamp / Downgrade Rollback Bypass
- **Vulnerability:** `alembic stamp` rewrites `alembic_version` directly without executing downgrade guards, permitting subsequent downgrades to strip immutability triggers.
- **Enforced Control:** Production migration policy in `env.py` and `scripts/production_migrate.py` strictly blocks `stamp`, `stamp --purge`, and `downgrade` in production, staging, and any unconfigured environment (fail-closed).

---

### 3. Step-by-Step SQLite Disaster Recovery Procedure

#### Step 1: Pre-Flight Safety & Service Shutdown
Before touching any database files, terminate all services accessing the SQLite database to release all OS locks:
```bash
# 1. Check for active processes holding locks on the live database
fuser backend/cyberai.db || echo "No active processes found."

# 2. Stop the AegisCore backend service (if running via systemd or process runner)
# systemctl stop aegiscore.service || pkill -f "uvicorn app.main:app"
```

#### Step 2: Select & Verify Backup Archive
Inspect available backups and verify the SHA-256 integrity checksum:
```bash
# List available backup archives
python3 scripts/db_backup.py status

# Verify checksum of selected archive
python3 scripts/db_backup.py verify backups/aegiscore_backup_sqlite_<TIMESTAMP>_<LABEL>.db
```

#### Step 3: Automated Atomic Restore (Recommended)
Use `scripts/db_backup.py` with built-in atomic same-filesystem staging, lock checking, and WAL cleanup:
```bash
python3 scripts/db_backup.py restore \
    backups/aegiscore_backup_sqlite_<TIMESTAMP>_<LABEL>.db \
    --target-url sqlite:///$(pwd)/backend/cyberai.db \
    --force
```

#### Step 4: Manual Restore with Staging & Migration Application (Alternative)
If restoring an older backup that requires forward migrations before activation:

1. **Stage restore on the same filesystem:**
   ```bash
   python3 scripts/db_backup.py restore \
       backups/aegiscore_backup_sqlite_<TIMESTAMP>_<LABEL>.db \
       --target-url sqlite:///$(pwd)/backend/cyberai_restore.staging.db
   ```

2. **Verify staged database integrity:**
   ```bash
   sqlite3 backend/cyberai_restore.staging.db "PRAGMA integrity_check;"
   sqlite3 backend/cyberai_restore.staging.db "PRAGMA foreign_key_check;"
   ```

3. **Apply pending migrations to the staged copy:**
   ```bash
   python3 -m alembic -x db_url=sqlite:///$(pwd)/backend/cyberai_restore.staging.db upgrade head
   ```

4. **Verify head revision and triggers on staged copy:**
   ```bash
   sqlite3 backend/cyberai_restore.staging.db "SELECT version_num FROM alembic_version;"
   # Expected: c5d6e7f8a9b0

   sqlite3 backend/cyberai_restore.staging.db "SELECT name FROM sqlite_master WHERE type='trigger' AND name='trg_workspace_immutable_org';"
   # Expected: trg_workspace_immutable_org
   ```

5. **Safety backup of existing live database (if present):**
   ```bash
   if [ -f backend/cyberai.db ]; then
       cp -p backend/cyberai.db backend/cyberai.db.pre_restore.$(date +%s)
   fi
   ```

6. **Clean stale WAL/SHM sidecars:**
   ```bash
   rm -f backend/cyberai.db-wal backend/cyberai.db-shm
   ```

7. **Atomic POSIX replacement via `mv -T` (`rename(2)`):**
   ```bash
   mv -T backend/cyberai_restore.staging.db backend/cyberai.db
   sync backend/
   ```

#### Step 5: Post-Restore Operational Verification
```bash
# 1. Integrity check on restored database
sqlite3 backend/cyberai.db "PRAGMA integrity_check;"

# 2. Check tenant and operational row counts
sqlite3 backend/cyberai.db "SELECT count(*) FROM organizations;"
sqlite3 backend/cyberai.db "SELECT count(*) FROM workspaces;"
sqlite3 backend/cyberai.db "SELECT count(*) FROM audit_log;"

# 3. Start backend service
# systemctl start aegiscore.service
```

---

### 4. Step-by-Step PostgreSQL Disaster Recovery Procedure

#### Step 1: Pre-Flight Safety & Database Drain
```bash
# Terminate client connections to cyberai database
sudo -u postgres psql -c "
SELECT pg_terminate_backend(pid) 
FROM pg_stat_activity 
WHERE datname = 'cyberai' AND pid <> pg_backend_pid();
"
```

#### Step 2: Select & Verify Backup Archive
```bash
python3 scripts/db_backup.py status
python3 scripts/db_backup.py verify backups/aegiscore_backup_pg_<TIMESTAMP>_<LABEL>.dump
```

#### Step 3: Restore Archive into PostgreSQL
```bash
python3 scripts/db_backup.py restore \
    backups/aegiscore_backup_pg_<TIMESTAMP>_<LABEL>.dump \
    --target-url postgresql://cyberai:cyberai@localhost:5432/cyberai \
    --force
```

#### Step 4: Apply Forward Migrations
```bash
python3 scripts/production_migrate.py --db-url postgresql://cyberai:cyberai@localhost:5432/cyberai upgrade head
```

#### Step 5: Post-Restore Verification
```bash
sudo -u postgres psql -d cyberai -c "SELECT version_num FROM alembic_version;"
sudo -u postgres psql -d cyberai -c "SELECT trigger_name FROM information_schema.triggers WHERE event_object_table = 'workspaces';"
```

---

### 5. Production Migration Governance Policy Summary

1. **Forward-Only Migrations:** All production deployments run `scripts/production_migrate.py upgrade head` or `alembic upgrade head`.
2. **Fail-Closed Rollback Rejection:** `alembic downgrade`, `alembic stamp`, and `alembic stamp --purge` are unconditionally rejected by `env.py` and deployment CLI tools unless `AEGISCORE_ENV` is explicitly set to an authorized test/dev environment.
3. **Target Isolation:** Staging runs must specify `-x db_url=<TARGET>` or `DATABASE_URL=<TARGET>`.
4. **Append-Only History:** Historical migrations must never be rewritten or modified.
