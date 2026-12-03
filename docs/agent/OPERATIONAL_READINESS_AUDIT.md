# AegisCore Operational Readiness & Deployment Audit

> **Authoritative Operations & Infrastructure Specification**  
> *Last Verified*: 2026-10-20  
> *Target Modules*: [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py), [`backend/app/core/config.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/config.py), [`backend/app/core/unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py), [`backend/app/services/mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py)  
> *Evidence Classification*: **Source Verified & Partially Test Verified**

---

## 1. Executive Summary & Readiness Classification

This audit evaluates AegisCore's readiness for operational deployment. 

> [!CAUTION]
> **Readiness Rating: CONDITIONAL PASS (Lab & Bounded Pentest Ready; Broad Production Deployment Gated)**  
> While the core NEXUS execution engine, ExecGate security policy, deterministic validators, and persistent memory subsystems are highly hardened and covered by automated regression suites, full production enterprise readiness is gated by operational gaps in automated database backup procedures, external vector database clustering, and dynamic secret rotation.

---

## 2. Configuration & Startup Architecture

### 2.1 Configuration Invariants & Environment Variables
Defined in [`backend/app/core/config.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/config.py):
- **`RUNTIME_ENV`**: `development` (default) vs `production`. Controls database schema initialization and unrestricted mode invariants.
- **`DATABASE_URL`**: Defaults to SQLite (`sqlite:///./aegiscore.db` or `./cyberai.db`); supports PostgreSQL connection URIs in production.
- **`JWT_SECRET` / `SECRET_KEY`**: Cryptographic secret for session authentication and validator HMAC signing. If unset, a fallback secret is generated with a startup warning.
- **`AEGISCORE_CONTAINER_ISOLATION`**: Boolean flag controlling Docker container sandbox enforcement.
- **`HEXSTRIKE_UNRESTRICTED_MODE`**: Boolean safety override.
  - In `production`, this flag is **unconditionally forced to `False`** by [`unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py#L22) regardless of environment variable settings.

### 2.2 Boot-Time Lifecycle Sequence
During FastAPI startup in [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py):
1. **Production Mode Enforcement**: Inspects `RUNTIME_ENV`. If `production`, forces `HEXSTRIKE_UNRESTRICTED_MODE = False` and logs a critical security banner.
2. **Database Schema Initialization**:
   - In `development`: Executes `Base.metadata.create_all(bind=engine)` for instant developer setup.
   - In `production`: Skips `create_all` and delegates all schema migrations to **Alembic**.
3. **Stale Running Mission Sweep**:
   - Calls [`reconcile_stale_running()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L76).
   - Scans the `missions` SQL table for rows in `status = "running"`.
   - Transitions all orphaned rows to `status = "interrupted"` with `stopped_reason = "PROCESS_RESTARTED"`.
4. **Default Admin Bootstrap**:
   - If the database contains zero users, creates an admin account with credentials from `DEFAULT_ADMIN_USER` and `DEFAULT_ADMIN_PASSWORD` (or generates a random 12-character token).
5. **CORS Configuration**:
   - Binds allowed origins from `config.CORS_ORIGINS`, guarding against insecure wildcard (`*`) credentials configurations.

---

## 3. Operational Subsystem Audit

### 3.1 Relational Persistence (SQL)
- **Supported Engines**: SQLite (tested thoroughly in local environments) and PostgreSQL (via SQLAlchemy connection string).
- **Migration Ownership**: Alembic scripts in [`backend/migrations/versions/`](file:///home/kam/Desktop/files%20(6)/backend/migrations/versions/). Migration `c8e3f1095b22` defines the persistent security memory tables (`target_profiles`, `finding_memories`, `test_ledgers`).
- **Readiness Gap**: No automated backup/snapshot cron is bundled in the application code. Database backup must be handled at the host/container level by an external orchestrator.

### 3.2 Vector Storage (ChromaDB)
- **Engine**: Disk-backed ChromaDB `PersistentClient` located at `backend/nexus_memory`.
- **Degraded Operation Behavior**: If ChromaDB throws an exception on initialization or vector query, the NEXUS planner catches the fault gracefully and continues execution in deterministic mode without vector acceleration.
- **Readiness Gap**: ChromaDB operates in embedded, single-node mode. Concurrent writes across multiple backend replicas would require a standalone Chroma server container.

### 3.3 Health Checks & Heartbeats
Exposed on two endpoints:
- **`GET /api/health`**: Legacy unauthenticated heartbeat returning `{"status": "operational"}`.
- **`GET /api/v1/health`**: Modern monitoring endpoint returning:
  ```json
  {
    "status": "operational",
    "version": "5.1.0",
    "platform": "Linux",
    "engine": "NEXUS v4.1",
    "mode": "RESTRICTED"
  }
  ```

---

## 4. Operational Gaps & Readiness Register

| Subsystem Area | Operational Status | Gap Description | Recommended Fix |
| :--- | :--- | :--- | :--- |
| **Database Migrations** | **Ready** | Handled by Alembic in production; local SQLite fallback in dev. | Enforce CI migration check before releases. |
| **Restart Recovery** | **Ready** | `reconcile_stale_running()` automatically cleans stale runs. | Verified by automated tests. |
| **Secret Redaction** | **Ready** | Multi-layer redaction across tools, reports, logs, and state. | Verified in regression suites. |
| **Production Mode Gating**| **Ready** | Unrestricted mode disabled in production; auto-ACKs rejected. | Verified by USQ-2 tests. |
| **Process Tree Cleanup** | **Ready** | `subprocess_runner.py` uses session groups (`os.killpg`). | Verified by USQ-1 tests. |
| **Browser Container Sandbox** | **Contained** | Rejects `--no-sandbox` under root context (UID 0). | Deploy dedicated browser sidecar container for full unprivileged operation. |
| **Database Backups** | **Gap** | No native automated backup command in CLI. | Deploy host-level SQLite WAL backup or pg_dump cron. |
| **Distributed Scaling** | **Gap** | ChromaDB and in-memory DAGs are tied to a single process. | Deploy dedicated ChromaDB service if multi-worker scaling is required. |
