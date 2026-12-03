# AegisCore — Remediation Deployment & Operations Guide

> **Authoritative Operations Manual for Deploying the Remediated Stack**  
> *Release Target*: AegisCore 1.0.0 Single-Node Production  
> *Last Updated*: 2026-10-21  

---

## 1. Overview of Architecture Changes

The remediation sprint introduces two major architectural enhancements and fixes runtime stability:

```mermaid
flowchart TD
    Client["Browser / Operator"] -->|HTTPS 3001| Nginx["Frontend (Nginx / Vite dist)"]
    Client -->|HTTPS 8005| Backend["Backend API (FastAPI / Uvicorn)"]
    Backend -->|PostgreSQL Port 5432| DB[("PostgreSQL Database")]
    Backend -->|CDP HTTP/WS Port 9222\nToken Authenticated| Sidecar["browser-sidecar\n(Alpine 3.20, UID 1000 chrome)\nChromium Sandboxed"]
    
    subgraph Operational Scripts
        BackupTool["scripts/db_backup.py\n(Cron / Scheduled)"] -->|pg_dump / SQLite| DB
        BackupTool -->|0o600 archives + .sha256| Storage[("Backup Storage\n/var/backups/aegiscore")]
    end
```

---

## 2. Docker Compose Deployment (Production Profile)

### 2.1 Prerequisites & Environment Configuration

Create or update `.env` in the repository root:

```bash
# Core Environment
AEGISCORE_ENV=production
SECRET_KEY=change-this-to-a-very-secure-random-string-at-least-32-chars

# Database Configuration
POSTGRES_USER=cyberai
POSTGRES_PASSWORD=secure-production-db-password-here
POSTGRES_DB=cyberai
DATABASE_URL=postgresql://cyberai:secure-production-db-password-here@db:5432/cyberai

# Browser Sidecar Configuration (USQ-4 Remediation)
AEGISCORE_BROWSER_MODE=sidecar
AEGISCORE_BROWSER_SIDECAR_URL=http://browser-sidecar:9222
AEGISCORE_BROWSER_SIDECAR_TOKEN=generate-a-secure-sidecar-token-here
AEGISCORE_BROWSER_CONNECT_TIMEOUT=10.0

# Frontend & Network Ports
AEGISCORE_FRONTEND_PORT=3001
PORT=8005

# LLM Providers (At least one required for mission execution)
GEMINI_API_KEY=your-gemini-api-key
OPENROUTER_API_KEY=your-openrouter-key
```

### 2.2 Starting the Production Stack

```bash
# Build and start all production services with healthchecks
docker compose --profile production up -d --build

# Verify all containers are running and healthy
docker compose --profile production ps
```

Expected output:
- `backend`: Up (healthy)
- `frontend`: Up
- `db`: Up (healthy)
- `browser-sidecar`: Up (healthy)

### 2.3 Sidecar Health Verification

Test the browser sidecar endpoint from within the backend container or Docker network:

```bash
# Check version endpoint with authentication token
curl -H "X-AegisCore-Browser-Token: your-token-here" http://localhost:9222/json/version
```

Expected JSON response:
```json
{
  "Browser": "Chrome/...",
  "Protocol-Version": "1.3",
  "User-Agent": "...",
  "V8-Version": "...",
  "WebKit-Version": "...",
  "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/..."
}
```

---

## 3. Database Backup & Recovery Operations

AegisCore includes an operational database backup engine in [`scripts/db_backup.py`](file:///home/kam/Desktop/files%20(6)/scripts/db_backup.py).

### 3.1 Creating Backups

```bash
# Manual backup of current configured database
python3 scripts/db_backup.py backup --tag manual_pre_upgrade

# Specify custom destination and retention limit
python3 scripts/db_backup.py backup --dest /var/backups/aegiscore --keep 7 --tag daily
```

**Security Characteristics**:
- Database passwords in URIs are automatically scrubbed from stdout and logs.
- Backups are written with `0o600` permissions (readable only by the owner).
- A matching `.sha256` checksum file is created atomically alongside each archive.
- Retention pruning will never delete the last remaining backup.

### 3.2 Verifying Backup Integrity

```bash
# Verify specific backup against its SHA-256 manifest
python3 scripts/db_backup.py verify /var/backups/aegiscore/aegiscore_backup_postgres_20261021_120000_daily.dump

# View backup inventory and status
python3 scripts/db_backup.py status --dir /var/backups/aegiscore
```

### 3.3 Restoring Backups

```bash
# Restore into an empty or disposable database
python3 scripts/db_backup.py restore /var/backups/aegiscore/aegiscore_backup_postgres_...dump --target postgresql://cyberai:password@db:5432/cyberai_restore
```

### 3.4 Automated Backup Scheduling (Cron / Systemd)

Add a crontab entry for user `cyberai` to take daily backups at 02:00 AM retaining 14 days of history:

```cron
0 2 * * * cd /opt/aegiscore && /opt/aegiscore/venv/bin/python3 scripts/db_backup.py backup --dest /var/backups/aegiscore --keep 14 --tag scheduled >> /var/log/aegiscore_backup.log 2>&1
```

---

## 4. Frontend Production Build & Deployment

### 4.1 Production Build Pipeline

```bash
cd cyberai-frontend

# Run strict type checking (must exit with 0 errors)
npx tsc --noEmit

# Run complete Vitest suite (85 tests)
npm test -- --run

# Compile optimized static bundle
npm run build
```

Output is generated into `cyberai-frontend/dist/`. In Docker, the `frontend` container serves this directory via Nginx with configured reverse proxy headers to the backend API.

---

## 5. Deployment Constraints & Known Limitations

1. **Single-Node Mode Only**:
   - Single-node deployment is fully supported and hardened.
   - **Do not** deploy AegisCore with multiple clustered backend worker instances accessing the same ChromaDB directory. Item `F-P5-04` tracks embedded ChromaDB SQLite concurrency contention; multi-worker clustering remains blocked until the HTTP client migration is performed.
2. **Root Execution Safeguard**:
   - If the backend is executed directly on the host (outside Docker) under UID 0, Chromium automation will fail-closed. Deploy the sidecar container or run the backend as a non-root user (e.g. UID 1000).
