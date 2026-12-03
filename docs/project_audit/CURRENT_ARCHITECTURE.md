# AegisCore — Current System Architecture & Runtime Topology

> **Authoritative Technical Audit Document**  
> **Evaluation Date**: November 19, 2026  
> **Repository Commit**: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (Branch: `main`)  
> **Evaluator**: Combined Architecture, Security, Engineering & QA Audit Team  

---

## 1. System Topology & Architecture Diagram

AegisCore couples an asynchronous Python backend, an isolated execution sandbox, a persistent vector store, and a modern TypeScript React frontend:

```mermaid
flowchart TB
    subgraph CLIENT_LAYER ["Client Layer (Browser & CLI)"]
        UI["CyberAI Frontend (React 19 / TSX)"]
        CLI["AegisCore CLI (cyberai / bash)"]
        WS_CLIENT["WebSocket Telemetry Client"]
    end

    subgraph INGRESS_LAYER ["FastAPI Application (Port 8005)"]
        MAIN["backend/app/main.py"]
        CORS["CORS & RequestLog Middleware"]
        RATE["Rate Limiter (app/core/rate_limiter.py)"]
        ROUTER_REG["45 Versioned API Routers (/api/v1/*)"]
        WS_HUB["WebSocket Hubs (/ws, /api/nexus/ws)"]
        SPA_ROUTER["Intelligent SPA Handover (/* -> index.html)"]
    end

    subgraph AGENT_LAYER ["NEXUS Autonomous Agent Engine v4.1"]
        PLANNER["Planner (app/nexus/planner.py)"]
        STATE["MissionState (app/nexus/models.py)"]
        VAL_CTRL["Validation Controller (app/nexus/validation.py)"]
        SURF["Surface Tracker & soft-404 (surface_tracker.py)"]
        CHAIN["Deterministic Attack Chain (attack_chain.py)"]
        SYNTH["Synthesis & Reporting (synthesis.py)"]
        RECON["Adaptive Recon Scheduler (recon_scheduler.py)"]
    end

    subgraph SECURITY_KERNEL ["Execution Kernel (ExecGate)"]
        GATE["validate_exec_request() (app/core/exec_gate.py)"]
        POLICY["SSRF & URL Policy (app/core/url_policy.py)"]
        SAFEPATH["SafePath File Policy (app/core/paths.py)"]
        HITL["Human-in-the-Loop Gate (enterprise/gate.py)"]
        AUDIT["Structured Exec Audit (app/services/audit.py)"]
    end

    subgraph RUNTIME_ADAPTERS ["Tool Execution Adapters"]
        FETCH["local_http_fetch (In-process Policy Fetcher)"]
        KALI["run_kali_tool (Subprocess Launcher)"]
        SANDBOX["sandbox_python (Container Isolation Runner)"]
        BROWSER["browser_observe (Chromium CDP Sidecar)"]
        TCP["tcp_interact / tcp_client / tcp_hex"]
    end

    subgraph STORAGE_LAYER ["Persistence & Storage"]
        SQL_DB[("SQL Database: cyberai.db (SQLite) / PostgreSQL")]
        CHROMA[("ChromaDB Vector Store (nexus_memory/)")]
        FILES[("File System: reports/, loot/, evidence_log.md")]
    end

    subgraph DAEMONS ["Autonomous Background Daemons"]
        NET_DAEMON["Network Discovery Daemon (60s loop)"]
    end

    %% Wiring
    UI --> CORS
    CLI --> MAIN
    WS_CLIENT --> WS_HUB
    MAIN --> CORS --> RATE --> ROUTER_REG
    MAIN --> SPA_ROUTER
    ROUTER_REG --> PLANNER
    PLANNER <--> STATE
    PLANNER --> VAL_CTRL
    VAL_CTRL --> GATE
    PLANNER --> GATE
    GATE --> POLICY
    GATE --> SAFEPATH
    GATE --> HITL
    GATE --> AUDIT
    GATE --> RUNTIME_ADAPTERS
    RUNTIME_ADAPTERS --> FETCH
    RUNTIME_ADAPTERS --> KALI
    RUNTIME_ADAPTERS --> SANDBOX
    RUNTIME_ADAPTERS --> BROWSER
    RUNTIME_ADAPTERS --> TCP
    PLANNER --> SQL_DB
    PLANNER --> CHROMA
    PLANNER --> SYNTH
    SYNTH --> FILES
    MAIN --> NET_DAEMON
    NET_DAEMON -.-> WS_HUB
    PLANNER -.-> WS_HUB
```

---

## 2. Component Dependency & Subsystem Map

The following table details the primary subsystems, their codebase locations, interfaces, dependencies, and verification status:

| Subsystem | Entry Point File | Primary Responsibilities | External / Internal Dependencies | Current Implementation Status |
| :--- | :--- | :--- | :--- | :--- |
| **Ingress & Boot** | [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py) | Application boot, router mounting, static asset serving, CORS, admin bootstrapping, and stale-mission reconciliation. | FastAPI, Starlette, Uvicorn, SQLAlchemy | **100% Operational** (Verified by 363 backend unit tests) |
| **Execution Gate (ExecGate)** | [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) | Strict validation of 169 registered tools, argument grammar parsing, SafePath containment, SSRF policy, and audit logging. | `subprocess_runner`, `url_policy`, `paths`, `kali` | **100% Operational** (Comprehensive regression suite in `test_p0_*.py`, `test_p1_*.py`) |
| **NEXUS Planner** | [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py) | Goal intake, initial plan sizing, ReAct execution loop, validation preemption, time budget watchdog, and replanning. | `models`, `validation`, `surface_tracker`, `provider_router` | **100% Operational** (Tested in `test_p40_planner_l6.py`, `test_p48_targeted_reasoning.py`) |
| **Validation Engine** | [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py) | Deterministic candidate evaluation, category-to-validator mapping, payload variant generation, and authoritative confirmation standards. | `evidence`, `models`, `surface_tracker`, `exec_gate` | **100% Operational** (Tested across `test_p6e_validation_intent.py`, `test_p6b_application_facts.py`) |
| **Generalization Engines** | [`backend/app/nexus/dynamic_crawler.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/dynamic_crawler.py), [`tech_fingerprinter.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/tech_fingerprinter.py), [`dynamic_session_manager.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/dynamic_session_manager.py), [`ast_remediation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/ast_remediation.py) | Client-side AST asset crawling, runtime/DBMS fingerprinting, dual-user account synthesis for IDOR/BOLA, and AST source code remediation. | BeautifulSoup4, urllib, native Python AST | **100% Operational** (29 unit tests passing in `test_p60`–`test_p64`) |
| **Network Supervision** | [`backend/app/services/network_daemon.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/network_daemon.py) | 60-second background cycle scanning local subnets, ARP caches, SSDP/UPnP multicast, and banner grabbing. | Linux socket API, `/proc/net/arp`, `ip neigh` | **Operational** (In-memory discovery verified; lacks SQL persistence) |
| **Database Layer** | [`backend/app/db/session.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/session.py), [`models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py) | Relational storage for users, missions, target profiles, and security memories. Alembic migrations manage schema updates. | SQLAlchemy 2.0, Alembic, SQLite / PostgreSQL | **Operational** (4 Alembic migrations; SQLite local / PostgreSQL prod) |
| **Vector Memory** | [`backend/app/nexus/memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py) | Vector storage for tool output telemetry and cross-mission solved challenge techniques using cosine HNSW indexing. | ChromaDB PersistentClient, `.chroma/` / `nexus_memory/` | **Operational for Single-Node** (Multi-worker blocked by SQLite lock contention) |
| **Frontend HUD** | [`cyberai-frontend/src/App.tsx`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/App.tsx) | Single-page SOC application with 64 components, state reducers, and real-time WebSocket listeners. | React 19, TypeScript, Vite 8, TailwindCSS 4 | **Operational** (86 Vitest tests passing; 389 static `tsc` type warnings) |

---

## 3. Application Lifecycle & Boot Sequence

When the backend initializes via `uvicorn app.main:app` or `docker compose up backend`:

1. **Environment & Identity Initialization**:
   - `backend/app/core/config.py` loads environment variables from `.env`.
   - Boot mode is evaluated (`_effective_mode` in [`backend/app/core/unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py)). Restricted mode is enforced by default.
2. **Database Bootstrap & Stale-Mission Reconciliation**:
   - In non-production environments, `Base.metadata.create_all()` verifies table existence; in production, schema management is strictly delegated to Alembic.
   - `reconcile_stale_running()` ([`backend/app/services/mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py)) queries the database for any missions left in `running` or `reflecting` states by a previously crashed process and marks them `interrupted`.
   - Default administrator account (`admin`) is created or password-synchronized if no users exist.
3. **Middleware & Route Attachment**:
   - Ingress security is established via `CORSMiddleware`, rate limiting, and structured JSON request logging (`RequestLogMiddleware`).
   - 45 versioned API routers (`/api/v1/*`) and legacy unversioned aliases (`/api/*`) are mounted.
   - Model Context Protocol (MCP) bridge is mounted at `/mcp` with token gate middleware.
4. **Daemon Startup**:
   - The `@app.on_event("startup")` lifecycle hook triggers `network_daemon.start_background_loop()`, spawning a non-blocking 60-second network discovery cycle.
5. **Static Asset Handover**:
   - The root (`/`) and catch-all (`/{full_path:path}`) handlers resolve frontend assets from `cyberai-frontend/dist/`.
   - Traversal containment blocks any `..` path segments, and SPA client-side routes fallback cleanly to `index.html`.

---

## 4. WebSocket & Real-Time Event Architecture

AegisCore provides dual WebSocket routers:
1. **System & Terminal WS** (`/ws` in [`backend/app/api/ws.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ws.py)): Streams live terminal command outputs, process statistics, and broadcast events to connected clients.
2. **NEXUS Mission WS** (`/api/nexus/ws` in [`backend/app/api/nexus_ws.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/nexus_ws.py)): Delivers structured agent state changes, step executions, candidate updates, and approval modal triggers.

### The Serialization Pipeline
All events emitted by the agent pass through:
```python
def _json_default(o):
    if isinstance(o, (set, frozenset)):
        return list(o)
    return str(o)

msg = json.dumps({"type": event_type, "data": data, "ts": datetime.now().isoformat()}, default=_json_default)
```
This ensures graph structures, attack chains, and evidence sets serialize safely without raising JSON encoding exceptions.

---

## 5. Execution Adapters & Tool Invocation Flow

When an execution proposal reaches `exec_gate(req: ExecRequest)`:

```
ExecRequest(argv, target, source)
   │
   ▼
validate_exec_request()
   ├─ Checks argv[0] against TOOL_SPECS (169 tools)
   ├─ Validates options against FlagSpec rules
   ├─ Rejects dangerous arguments (e.g. semicolon, pipes in flagtext)
   ├─ Validates targets against TargetScope (SSRF Policy)
   └─ Validates file paths against SafePath boundaries
   │
   ▼
Risk Classification (SAFE_READ, NETWORK, CODE_EXECUTION, FILE_WRITE, PRIVILEGED, DESTRUCTIVE)
   │
   ▼
Human-in-the-Loop (HITL) Check:
   └─ If risk > SAFE_READ and HITL enabled: wait for operator approval modal
   │
   ▼
_run_argv() Dispatch:
   ├─ "local_http_fetch"  ──> In-process fetch_with_policy() (SSRF-contained HTTP fetcher)
   ├─ "sandbox_python"    ──> Container isolation execution (Docker ephemeral container)
   ├─ "http_request"      ──> Safe non-loopback HTTP client
   ├─ "browser_observe"   ──> Headless Chromium CDP automation
   ├─ "tcp_*"             ──> Raw TCP interaction service
   └─ External tools      ──> run_kali_tool() via subprocess_runner (argv-only, no shell)
   │
   ▼
Audit Logging & Result Enrichment (HMAC signature, elapsed time, evidence record)
```

This strict architectural boundary guarantees that the AI agent never has access to an unrestricted, unmonitored raw shell.
