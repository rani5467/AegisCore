# AegisCore Phase 7 — Dependency Graph and Blast Radius Guide

> **Document Status:** Authoritative Architectural Dependency & Change-Impact Guide  
> **Repository Root:** `/home/kam/Desktop/files (6)`  
> **Git HEAD:** `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (`main`)  
> **Related Architecture Documents:**  
> - [`NEXUS_EXECUTION_FLOW.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/NEXUS_EXECUTION_FLOW.md)  
> - [`EXECUTION_ADAPTERS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/EXECUTION_ADAPTERS.md)  
> - [`ISOLATION_AND_TRUST_BOUNDARIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md)  
> - [`MEMORY_ARCHITECTURE.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_ARCHITECTURE.md)

---

## 1. System Execution & Data Flow Topology

The diagram below maps the complete execution flow, critical caller-callee relationships, and trust boundaries across AegisCore during a mission lifecycle.

```mermaid
flowchart TD
    subgraph UI ["Operator / UI Plane"]
        WebUI["React Frontend (MissionDashboard / TerminalView)"]
        CLI["CLI / REST Client"]
    end

    subgraph Ingress ["API & Ingress Gate (FastAPI)"]
        AI_Route["backend/app/api/ai.py (POST /api/ai/mission)"]
        Mission_API["backend/app/api/mission_api.py"]
        Decision_API["backend/app/api/decision_api.py (Human Approval)"]
    end

    subgraph Nexus ["NEXUS Autonomous Core"]
        Planner["planner.py (run_mission)"]
        AttackChain["attack_chain.py (DAG Attack Graph)"]
        ExecGate["core/exec_gate.py (Safety & Scope Validation)"]
        ValCtrl["validation.py (Validation & Provenance Signer)"]
        StateSer["services/state_serializer.py (Snapshot & Hydration)"]
        ReportGen["report_mission.py (Report Builder)"]
    end

    subgraph Adapters ["Execution Adapters (Isolation Layer)"]
        SubprocessRunner["subprocess_runner.py (setsid + killpg)"]
        NetAdapter["tcp_client.py / gated_exec.py"]
        KaliProvider["services/kali.py (Tool Dispatcher)"]
        BrowserSvc["browser_agent.py (Chromium Playwright)"]
    end

    subgraph Storage ["Persistence & Memory Tier"]
        SQLStore["PostgreSQL / SQLite (models.py)"]
        ChromaStore["ChromaDB Vector Store (findings)"]
    end

    WebUI -->|HTTP / WebSocket| AI_Route
    CLI -->|REST| AI_Route
    AI_Route -->|BackgroundTasks / Async| Planner
    Decision_API -->|Operator Approval Signal| ExecGate

    Planner --> AttackChain
    Planner --> ExecGate
    ExecGate -->|Approved Command| SubprocessRunner
    ExecGate -->|Approved Network| NetAdapter
    ExecGate -->|Approved Playbook| KaliProvider

    SubprocessRunner -->|Raw Output| ValCtrl
    NetAdapter -->|Raw Response| ValCtrl
    KaliProvider -->|Raw Output| ValCtrl

    ValCtrl -->|Signed Record| Planner
    Planner --> AttackChain
    Planner --> StateSer
    StateSer --> SQLStore
    StateSer --> ChromaStore

    Planner --> ReportGen
    ReportGen -->|Signed Validated Report| AI_Route
    AI_Route -->|Streaming SSE / WebSocket| WebUI
```

---

## 2. Core Callers, Callees, and Security Dependencies

### 2.1 Mission Ingress & Control Plane
- **Primary Modules:**  
  [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py),  
  [`backend/app/api/mission_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/mission_api.py),  
  [`backend/app/api/decision_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/decision_api.py)
- **Direct Callers:** External HTTP clients, React Frontend (`MissionDashboard`), WebSocket streaming listeners.
- **Direct Callees:** [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L120) (`run_mission`), [`backend/app/services/state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py).
- **Security Invariant:** Mission authorization token and target scope parameters MUST be validated before invoking `run_mission()`.

### 2.2 Autonomous ReAct Planning & Execution Loop
- **Primary Module:**  
  [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py)
- **Direct Callers:** `api/ai.py` (`run_mission_background`).
- **Direct Callees:**  
  - [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) (`ExecGate`)
  - [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py) (`AttackChain`)
  - [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py)
  - [`backend/app/nexus/stop_reason.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/stop_reason.py) (`StopReason`)
- **Security Invariant:** The planner cannot directly execute shell or network calls; all external actions MUST be routed through `ExecGate`. The loop MUST abort immediately upon budget exhaustion or operator stop signal.

### 2.3 Execution Isolation & Process Control
- **Primary Modules:**  
  [`backend/app/services/subprocess_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py),  
  [`backend/app/services/tcp_client.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/tcp_client.py),  
  [`backend/app/services/gated_exec.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/gated_exec.py)
- **Direct Callers:** `ExecGate`, `backend/app/services/kali.py`.
- **Direct Callees:** OS kernel via Python `asyncio.subprocess` (`setsid`, `os.killpg`), standard network sockets.
- **Security Invariant:** Subprocesses MUST run in independent session/process groups (`preexec_fn=os.setsid`). Hard timeouts and cancellation MUST terminate the entire process group using `os.killpg(os.getpgid(proc.pid), signal.SIGKILL)`.

### 2.4 Evidence Validation & Cryptographic Provenance
- **Primary Modules:**  
  [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py),  
  [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py)
- **Direct Callers:** `planner.py` post-execution step validation.
- **Direct Callees:** Cryptographic primitives (`hashlib`, `hmac`).
- **Security Invariant:** Finding records and tool outputs cannot be marked as "verified" without passing regex/deterministic validators and receiving an HMAC-SHA256 signature generated with the server-side execution auth token. Unsigned or mismatched records are strictly filtered out of final mission reports.

### 2.5 State Persistence & Vector Memory
- **Primary Modules:**  
  [`backend/app/services/state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py),  
  [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py),  
  [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py)
- **Direct Callers:** `planner.py` at mission checkpoint intervals and mission completion.
- **Direct Callees:** SQLAlchemy session (`models.Mission`, `models.TargetProfile`, `models.FindingMemory`), ChromaDB client collection.
- **Security Invariant:** Cross-mission finding retrieval MUST filter out suppressed findings (`is_suppressed=True`) and strictly match target scope.

---

## 3. Blast Radius & Change Impact Analysis

When modifying components within AegisCore, engineering agents must evaluate the cascading impacts outlined below.

| Subsystem Under Change | Direct & Transitive Dependents | Failure Modes & Safety Risks | Mandatory Verification Tests |
|---|---|---|---|
| **Subprocess Runner** (`subprocess_runner.py`) | `kali.py`<br>`gated_exec.py`<br>`ExecGate`<br>All 1,039 skill scripts | - Orphaned background processes consuming CPU/RAM.<br>- Hangs on hanging pipe I/O.<br>- Scope escape if working directory is mutable. | `pytest backend/tests/test_usq1_subprocess_cleanup.py` |
| **Validation Controller** (`validation.py`) | `planner.py`<br>`report_mission.py` | - Hallucinated/unverified tool outputs accepted as real vulnerabilities.<br>- Missing evidence validation leads to invalid compliance reports. | `pytest backend/tests/test_report_validity.py`<br>`pytest backend/tests/test_phase5_e2e_readiness.py` |
| **Planner & Timing Budget** (`planner.py`) | `planner.py`<br>`stop_reason.py` | - Infinite loop in ReAct planner.<br>- Uncontrolled resource exhaustion against targets.<br>- Inaccurate mission stop classification. | `pytest backend/tests/test_mission_report_redaction_and_timing_budget.py` |
| **Attack Chain DAG** (`attack_chain.py`) | `planner.py`<br>`state_serializer.py`<br>`Frontend (AttackGraph)` | - Cyclic dependency causing infinite traversal.<br>- In-memory state loss on crash if uncheckpointed.<br>- Node state mismatch with validated evidence. | `pytest backend/tests/test_p13_attack_chain.py` |
| **Execution Gate** (`exec_gate.py`) | `planner.py`<br>`api/ai.py`<br>`api/decision_api.py` | - Out-of-scope targets attacked without authorization.<br>- Bypassing human-in-the-loop approval gates.<br>- Unrestricted mode leakage in production environments. | `pytest backend/tests/test_usq2_production_mode_regression.py`<br>`pytest backend/tests/test_phase6_mission_e2e.py` |
| **State Serializer** (`state_serializer.py`) | `api/mission_api.py`<br>`db/models.py`<br>`security_memory.py` | - Database schema corruption on mission resumption.<br>- Suppressed findings leaked across missions.<br>- Cross-target memory contamination. | `pytest backend/tests/test_persistent_security_memory.py`<br>`pytest backend/tests/test_p2_mission_persistence.py` |
| **FastAPI Ingress Routers** (`backend/app/api/`) | Frontend UI<br>CLI Tools<br>External API consumers | - Unauthenticated access to Kali tool endpoints.<br>- Input injection into command-line parameters.<br>- Denial of service via unbounded file uploads. | `pytest backend/tests/test_auth.py` |

---

## 4. Blast Radius Mitigation Guidelines for Developers

1. **Isolation First:** Never remove `preexec_fn=os.setsid` or `os.killpg` in `subprocess_runner.py`. Any new tool adapter must adhere to process-group termination semantics.
2. **Deterministic Provenance:** Do not bypass `validation.py` HMAC signing in test fixtures or mock objects. Always use `_add_signed_validator_record()` with the configured auth token.
3. **Atomic State Snapshots:** When adding fields to the mission state or attack chain, update both `state_serializer.py` and the SQLAlchemy database model schema simultaneously.
4. **Target Scoping:** Every command string generated by skills or the ReAct planner must be validated against target domain/IP bounds before execution.
