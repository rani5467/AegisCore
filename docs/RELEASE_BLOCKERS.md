# AegisCore Release Blockers and Deployment Gate Register

> **Authoritative Operational Gate Document — Release Blockers & Accepted Limitations**  
> *Evaluation Date*: 2026-10-21  
> *Git Commit*: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (Branch: `main`)  
> *Evaluation Engine*: `scripts/living_doc.py release-gate`  
> *Authoritative Registry*: [`docs/RELEASE_ACCEPTANCE_REGISTRY.json`](file:///home/kam/Desktop/files%20(6)/docs/RELEASE_ACCEPTANCE_REGISTRY.json)  

---

## 1. Executive Deployment Decision Summary

Every release candidate is evaluated against target deployment profiles using the machine-readable acceptance registry. Completion is not declared globally; it is strictly partitioned by architectural capability:

| Deployment Profile | Release Decision | Total Requirements | Blocking Requirements | Verified Controls | Accepted Limitations | Active Blockers |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Single-Node Production** | **GO** | 27 | 15 | 19 | 4 | **0** |
| **Clustered Multi-Worker** | **NO-GO** | 27 | 19 | 19 | 4 | **2** |

---

## 2. Active Release Blockers (Clustered Multi-Worker Profile)

Clustered deployment (horizontal scaling behind a load balancer with multiple Uvicorn workers or Kubernetes pods) is strictly **PROHIBITED** and blocked by two architectural limitations:

### 2.1 Blocker 1: ChromaDB Concurrency File Lock Contention (`REQ-VEC-02` / `F-P5-04`)
- **Requirement ID**: `REQ-VEC-02`
- **Linked Finding**: `F-P5-04`
- **Severity**: **HIGH**
- **Category**: Storage & Scalability
- **Affected Component**: [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py)
- **Status**: **`BLOCKED`**
- **Evidence Artifact**: [`docs/.manifest/evidence/REQ-VEC-02.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/evidence/REQ-VEC-02.json)
- **Architectural Root Cause**:
  `SecurityMemory` instantiates an embedded ChromaDB persistent client pointing to a local directory (`.chroma/`). ChromaDB's underlying SQLite index does not support multi-process concurrent write locking. Under concurrent mission execution across multiple backend worker processes, write transactions will fail with `sqlite3.OperationalError: database is locked`.
- **Operational Impact**:
  High probability of mission failure, vector memory corruption, or dropped cross-mission findings when running more than one worker process.
- **Acceptance Criteria to Unblock**:
  1. Refactor `SecurityMemory.__init__` in `backend/app/services/security_memory.py` to instantiate `chromadb.HttpClient(host=..., port=...)` when running in clustered mode (`AEGISCORE_CHROMA_MODE=client`).
  2. Add a standalone ChromaDB container service to `docker-compose.yml`.
  3. Author an automated multi-process concurrency test suite verifying 50 parallel vector write operations without lock collisions.

---

### 2.2 Blocker 2: Process-Local WebSocket Connection State (`REQ-WS-01`)
- **Requirement ID**: `REQ-WS-01`
- **Linked Finding**: `F-P5-04` (Clustered State Subsystem)
- **Severity**: **HIGH**
- **Category**: Storage & Scalability
- **Affected Components**: [`backend/app/api/ws.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ws.py), [`backend/app/api/nexus_ws.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/nexus_ws.py)
- **Status**: **`BLOCKED`**
- **Evidence Artifact**: [`docs/.manifest/evidence/REQ-WS-01.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/evidence/REQ-WS-01.json)
- **Architectural Root Cause**:
  `CONNECTED_WS` in `ws.py` and `ConnectionManager` in `nexus_ws.py` store active client WebSocket connections in-memory within the Python process heap (`list` and `dict`). In a multi-worker or Kubernetes deployment, WebSocket connections from frontend clients are distributed across pods. When Worker A executes a mission step, its broadcast events only reach clients connected to Worker A; clients connected to Worker B or C never receive telemetry updates.
- **Operational Impact**:
  Analysts viewing the frontend HUD experience frozen mission progress, missed approval modal prompts, and disconnected live logs.
- **Acceptance Criteria to Unblock**:
  1. Implement an asynchronous distributed event backplane using Redis Pub/Sub (`broadcaster` or `redis.asyncio`).
  2. Ensure every backend worker publishes mission events to the Redis channel, and a background task on each worker subscribes and forwards messages to local WebSockets.
  3. Validate cross-worker message delivery with an end-to-end multi-worker integration test.

---

## 3. Accepted Limitations Register (Single-Node Profile Waivers)

For single-node / vertically scaled production deployments, the following requirements are marked **`ACCEPTED_LIMITATION`** with approved waivers. Each waiver provides an explicit rationale, bounded operational impact, verified mitigation, and review condition:

```mermaid
flowchart TD
    subgraph ACCEPTED_WAIVERS [Single-Node Accepted Limitations]
        W1["REQ-DB-02: DB Backup Scheduler Daemon\n(Mitigation: Host Crontab / Systemd Timer)"]
        W2["REQ-API-03: 219 Auxiliary Endpoint Per-Route Tests\n(Mitigation: 35 Routers Auth-Gated, 25 High-Risk Tested)"]
        W3["REQ-FE-04: Headless Playwright Live-DOM Suite\n(Mitigation: 85 Vitest Tests Verify Lifecycle & State)"]
        W4["REQ-SCH-01: Legacy Pre-NEXUS Database Models\n(Mitigation: Models Isolated, Zero Runtime Impact)"]
    end
```

### 3.1 `REQ-DB-02`: In-Process Automated Backup Scheduling Daemon
- **Requirement ID**: `REQ-DB-02`
- **Category**: Operational Readiness
- **Severity**: Medium (P2)
- **Status**: **`ACCEPTED_LIMITATION`**
- **Evidence Artifact**: [`docs/.manifest/evidence/REQ-DB-02.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/evidence/REQ-DB-02.json)
- **Rationale**: The backup engine ([`scripts/db_backup.py`](file:///home/kam/Desktop/files%20(6)/scripts/db_backup.py)) is implemented as a standalone CLI tool to preserve web process stability and avoid running unmonitored background threads inside the FastAPI process.
- **Impact**: Automatic backups require external invocation; failure alerting relies on host syslog rather than in-app notifications.
- **Mitigation**: Standard system runbook prescribes host cron configuration (`0 2 * * * python3 /path/scripts/db_backup.py backup --retention 7`) with log rotation and exit code monitoring.
- **Approver**: Lead Architect & Release Lead
- **Review Condition**: Author optional async background backup scheduler in next minor release.

### 3.2 `REQ-API-03`: Individual Per-Endpoint Behavioral Coverage for 219 Informational Routers
- **Requirement ID**: `REQ-API-03`
- **Category**: Attack Surface
- **Severity**: Low (P3)
- **Status**: **`ACCEPTED_LIMITATION`**
- **Evidence Artifact**: [`docs/.manifest/evidence/REQ-API-03.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/evidence/REQ-API-03.json)
- **Rationale**: All 35 auxiliary router modules enforce JWT token authentication, and 25 execution-triggering endpoints are behaviorally verified with mock isolation. The remaining 219 endpoints perform read-only queries with Pydantic schema validation.
- **Impact**: Subtle edge-case parameter formatting bugs in untested informational endpoints could escape automated regression detection.
- **Mitigation**: Structural JWT authentication barrier eliminates unauthorized access across 100% of routes; Pydantic models validate input types statically.
- **Approver**: API Engineering Lead
- **Review Condition**: Implement automated OpenAPI fuzzer in Phase 10 / v1.1.

### 3.3 `REQ-FE-04`: Real Headless Browser (Playwright) Live-DOM E2E Automated Suite
- **Requirement ID**: `REQ-FE-04`
- **Category**: User Interface Reliability
- **Severity**: Medium (P3)
- **Status**: **`ACCEPTED_LIMITATION`**
- **Evidence Artifact**: [`docs/.manifest/evidence/REQ-FE-04.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/evidence/REQ-FE-04.json)
- **Rationale**: Frontend workflow testing is performed via Vitest in jsdom (85 passing tests). Standalone Playwright runner requires running web server, database, and browser binaries in CI runners.
- **Impact**: Browser engine layout bugs or browser-specific WebSocket quirks are not tested continuously in headless CI.
- **Mitigation**: Mock-backed integration tests in `e2eFlows.test.jsx` verify state transitions, WebSocket events, and auth lifecycle; manual smoke verification is performed on staging.
- **Approver**: Frontend Lead & Release Lead
- **Review Condition**: Stand up Playwright container in release candidate testing pipeline.

### 3.4 `REQ-SCH-01`: Deprecation and Migration Plan for 7 Legacy Pre-NEXUS Database Models
- **Requirement ID**: `REQ-SCH-01`
- **Category**: Technical Debt
- **Severity**: Low (P4)
- **Status**: **`ACCEPTED_LIMITATION`**
- **Evidence Artifact**: [`docs/.manifest/evidence/REQ-SCH-01.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/evidence/REQ-SCH-01.json)
- **Rationale**: 7 models (`scans`, `vulnerabilities`, `reports`, `hosts`, `credentials`, `workflow_executions`, `agent_memories`) exist for legacy backward compatibility but are unused by NEXUS. Dropping them requires a database migration script that could break legacy systems.
- **Impact**: Relational schema bloat (~7 unused tables); zero runtime impact on NEXUS core engine.
- **Mitigation**: Models are isolated; NEXUS queries exclusively active models (`missions`, `target_profiles`, `audit_logs`, `users`).
- **Approver**: Database Architect
- **Review Condition**: Execute Alembic migration dropping legacy tables in v2.0 breaking release.

---

## 4. Release Evaluation Verification Summary

```
======================================================================
AEGISCORE INTEGRATED RELEASE GATE (Target: single_node)
======================================================================
[+] Gate 1: Manifest snapshot present and loaded.
[+] Gate 2: Documentation link integrity verified (0 broken links across 137 docs).
[+] Gate 3: Acceptance registry and evidence artifacts verified.
[+] Gate 4: Release criteria satisfied for 'single_node' (Decision: GO).

======================================================================
[+] ALL RELEASE GATES PASSED: AegisCore candidate is RELEASE-READY for 'single_node'.
======================================================================
```
