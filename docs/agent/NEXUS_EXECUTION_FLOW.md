# NEXUS Mission Execution Architecture & Flow Map

> **Authoritative Technical Specification & Execution Trace**  
> *Module Version*: AegisCore NEXUS Engine V5.1  
> *Status*: **VERIFIED AGAINST REPOSITORY SOURCE**  
> *Primary Code Anchors*: [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py), [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py), [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py), [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py), [`backend/app/services/mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py)  

---

## 1. Executive Summary & Flow Architecture

The NEXUS Engine is AegisCore's autonomous mission planning and execution subsystem. It implements a strict **Validation-First ReAct (Reasoning + Acting)** loop designed specifically for offensive security assessment, CTF challenge resolution, and defensive auditing.

Unlike unstructured agent loops, NEXUS operates under rigorous architectural constraints:
1. **Zero Unaudited Execution**: Every command must pass declarative validation and risk classification through [`ExecGate`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2204).
2. **Deterministic Validation First**: Suspected vulnerabilities cannot be confirmed by LLM observations alone. Confirmation requires cryptographically signed HMAC records issued by dedicated oracle validators ([`validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L2881)).
3. **Guaranteed Audit Trail**: Every mission creates a persistent state row upon launch ([`mark_running`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L35)), ensuring no mission disappears silently even if interrupted by crash, cancellation, or container termination.
4. **Hard Bounded Time Budgets**: Execution adheres to reserved reporting time budgets ([`PLAN_REPORT_RESERVE_SECONDS = 45.0s`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4337)), preventing hard supervisor kills during report compilation.

---

## 2. High-Level Lifecycle Diagrams

### Normal Mission Execution Flow (Mermaid Sequence)

```mermaid
sequenceDiagram
    autonumber
    actor Operator as Operator / UI
    participant API as FastAPI (app/api/ai.py)
    participant Persist as Persistence (mission_persistence.py)
    participant Resolver as TargetResolver (target_resolver.py)
    participant Memory as SecurityMemory (security_memory.py)
    participant Planner as NEXUS Planner (planner.py)
    participant Gate as ExecGate (exec_gate.py)
    participant Executor as Execution Adapter (kali/httpx/docker)
    participant Obs as Observer (observer.py)
    participant Val as Validation Engine (validation.py)
    participant WS as WebSocket (nexus_ws.py)

    Operator->>API: POST /api/v1/ai/chat (mode="mission", goal, target)
    API->>API: Score complexity & check diagnostic filter
    API->>Persist: mark_running(user, goal, target) -> mission_id
    API->>Resolver: resolve_target_pipeline(target, goal)
    Resolver-->>API: ResolvedTarget (TargetScope, canonical_asset)
    API->>Planner: Planner.create_initial_plan(goal, target)
    API->>WS: Broadcast mission plan & status="executing"
    API->>Planner: run_mission(goal, target, initial_state, mission_id)
    
    Planner->>Memory: load_target_memory(active_target)
    Memory-->>Planner: Target profile & prior coverage matrix
    Planner->>Planner: Trim plan for budget headroom (reserve 45s)
    
    loop ReAct Execution Loop (bounded by max_duration & budget)
        Planner->>Planner: Select step or prioritize pending validation probe
        Planner->>Planner: Preflight check & construct ExecRequest
        Planner->>Gate: validate_exec_request(ExecRequest)
        Gate->>Gate: Verify RiskClass, syntax, tool allowlist, and sandbox
        Gate->>Executor: _run_argv(argv, timeout, vault_headers)
        Executor-->>Gate: ExecutionResult (stdout, stderr, returncode)
        Gate-->>Planner: ExecutionOutcome (classified)
        
        Planner->>Obs: observe(step, output, outcome)
        Obs-->>Planner: Findings & facts
        
        alt Suspected Vulnerability Candidate
            Planner->>Val: evaluate_validation_intent() / oracle probe
            Val->>Val: sign_validator_record() [HMAC-SHA256]
            Val->>Val: register_validator_result(CONFIRMED)
        end
        
        Planner->>Planner: synthesize_findings() & update_objective_phase()
        Planner->>WS: Emit step_end, findings, objective progress
        Planner->>Planner: reflect(state) (LLM reasoning / next step proposal)
    end
    
    Planner->>Planner: Shielded finalization (_execute_finalization)
    Planner->>Persist: persist_final_state(username, state, mission_id)
    Planner->>Memory: sync_mission_to_persistent_memory(state)
    Planner->>WS: Broadcast "mission_complete" event
    Planner-->>API: final_state dict
    API-->>Operator: Chat response with synthesized report
```

---

### Mission State Transition Diagram (Mermaid State)

```mermaid
stateDiagram-v2
    [*] --> CREATED: POST /api/v1/ai/chat
    CREATED --> RUNNING: mark_running() in SQLite
    
    state RUNNING {
        [*] --> TARGET_RESOLUTION
        TARGET_RESOLUTION --> TARGET_MISMATCH: Invalid scope agreement
        TARGET_RESOLUTION --> PLANNING: Valid target scope
        PLANNING --> AWAITING_APPROVAL: Plan generated
        
        AWAITING_APPROVAL --> EXECUTING: Approved (HITL or Auto)
        AWAITING_APPROVAL --> FAILED: Rejected by supervisor
        
        EXECUTING --> OBSERVING: Tool output captured
        OBSERVING --> VALIDATING: Vulnerability suspected
        VALIDATING --> EXECUTING: Oracle proof registered
        OBSERVING --> REFLECTING: Facts synthesized
        REFLECTING --> EXECUTING: Next step queued
        
        EXECUTING --> TIME_BUDGET_HALT: remaining_time <= reserve (45s)
        EXECUTING --> OBJECTIVE_COMPLETE: Flag captured or confirmed
    }

    RUNNING --> PERSISTING: Shielded finalization
    RUNNING --> CANCELLED: asyncio.CancelledError
    RUNNING --> INTERRUPTED: Process killed / restart

    PERSISTING --> COMPLETE: status="complete"
    PERSISTING --> INCOMPLETE: status="incomplete" (budget/plateau)
    PERSISTING --> FAILED: status="failed" (error/rejected)
    
    INTERRUPTED --> RECONCILED: reconcile_stale_running() at boot
    CANCELLED --> RECONCILED: reconcile_interrupted()
    
    COMPLETE --> [*]
    INCOMPLETE --> [*]
    FAILED --> [*]
    RECONCILED --> [*]
```

---

## 3. The 19 Stages of NEXUS Mission Execution

The table below catalogs every step of the real execution pipeline, referencing the exact source files and line ranges.

| Stage # | Stage Name | Primary Source File & Lines | Key Symbols & Functions | Output Artifact / Transition |
| :--- | :--- | :--- | :--- | :--- |
| **1** | Mission Creation & Input Validation | [`backend/app/api/ai.py#L106-L262`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py#L106-L262) | `ai_chat`, `ChatRequest`, `score_complexity` | Evaluates message complexity, enforces rate limit, identifies mode (`chat`, `mission`, `auto`). |
| **2** | Target & Authorization Context | [`backend/app/nexus/target_resolver.py#L359-L590`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L359-L590) | `resolve_target_pipeline`, `validate_canonical_target_agreement` | Generates `ResolvedTarget`, constructs `TargetScope`, verifies displayed vs execution host. |
| **3** | Mission State & Lifecycle Tracking | [`backend/app/services/mission_persistence.py#L35-L60`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L35-L60) | `mark_running`, `MISSION_REGISTRY`, `_mission_heartbeat` | Creates initial database row in `missions` table (`status="running"`), cancels prior active mission for user. |
| **4** | Planner & Initial Plan Sizing | [`backend/app/nexus/planner.py#L1563-L1750`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L1563-L1750), [`#L4334-L4379`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4334-L4379) | `Planner.create_initial_plan`, `PLAN_REPORT_RESERVE_SECONDS` | Generates step sequence, trims over-budget steps to `deferred_plan_steps` using 45s headroom reserve. |
| **5** | Prior State & Security Memory Retrieval | [`backend/app/services/security_memory.py#L417-L590`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L417-L590) | `load_target_memory`, `TargetCoverageMatrix` | Retrieves known findings, skipped test signatures, and untested vulnerability families for the target. |
| **6** | Scanner Artifact Processing | [`backend/app/nexus/scanner_artifacts.py#L30-L180`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/scanner_artifacts.py#L30-L180) | `process_scanner_artifacts` | Parses output files from Nmap, Gobuster, FFuf, and Dirsearch; populates surface discovery ledger. |
| **7** | Work-Item Creation & Queue Selection | [`backend/app/nexus/work_item.py#L43-L150`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/work_item.py#L43-L150) | `register_work_item`, `get_eligible_work_items`, `is_path_exhausted` | Prioritizes pending exploration surfaces; prevents duplicate probing of dead paths. |
| **8** | Capability Admission & Cooldowns | [`backend/app/nexus/capability_admission.py#L1235-L1650`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/capability_admission.py#L1235-L1650) | `admit_candidate`, `record_capability_cooldown` | Checks container compatibility; enforces cooldowns for failed tools (`TOOL_POLICY_DENIED`, etc.). |
| **9** | Execution Request Construction | [`backend/app/nexus/planner.py#L2355-L2365`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L2355-L2365) | `ExecRequest`, `proposal_from_command_string` | Maps step to typed argv, attaches vaulted session headers (Auth/Cookie), binds target scope. |
| **10** | ExecGate Validation & Risk Check | [`backend/app/core/exec_gate.py#L1419-L1550`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1419-L1550) | `validate_exec_request`, `RiskClass`, `SafePath` | Assigns `RiskClass` (`SAFE_READ`..`DESTRUCTIVE`); validates argument regex; rejects dangerous flags. |
| **11** | Human Approval Paths (HITL) | [`backend/app/nexus/enterprise/gate.py#L20-L55`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/enterprise/gate.py#L20-L55) | `ApprovalStore.request_approval`, `_request_hitl` | Broadcasts `approval_required` over WebSocket; awaits operator confirmation for up to 600s. |
| **12** | Execution Adapters & Sandboxing | [`backend/app/core/exec_gate.py#L2150-L2200`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150-L2200) | `_run_argv`, `run_in_sandbox`, `run_kali_tool` | Routes to in-process `httpx`, Docker sandbox (`sandbox_python`), Playwright, or Kali CLI subprocess. |
| **13** | Timeouts, Failover & Provider Cooldown | [`backend/app/services/provider_router.py#L107-L225`](file:///home/kam/Desktop/files%20(6)/backend/app/services/provider_router.py#L107-L225) | `ProviderRouter.select_model`, `ModelHealth` | Monitors API error rates; fails over to local deterministic rules on quota exhaustion. |
| **14** | Output Capture & Redaction | [`backend/app/nexus/observer.py#L60-L110`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/observer.py#L60-L110), [`backend/app/core/secret_redaction.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) | `observe`, `deep_redact`, `vault_capture` | Captures stdout/stderr, extracts session tokens into memory vault, redacts sensitive credentials. |
| **15** | Validator Selection & HMAC Signing | [`backend/app/nexus/validation.py#L2881-L3080`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L2881-L3080) | `sign_validator_record`, `register_validator_result` | Verifies oracle findings; signs proof record using HMAC-SHA256; marks finding `CONFIRMED`. |
| **16** | Finding Creation & Deduplication | [`backend/app/nexus/synthesis.py#L219-L350`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L219-L350) | `synthesize_findings`, `is_benchmark_metadata_endpoint` | Filters negative scan statements and soft-404 false positives; updates monotonic finding state. |
| **17** | Synthesis & Final Report Generation | [`backend/app/nexus/report_mission.py#L86-L160`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L86-L160) | `build_mission_report`, `_validator_backed` | Formats comprehensive Markdown audit report separating confirmed vulnerabilities from observations. |
| **18** | Completion, Persistence & WebSocket | [`backend/app/services/mission_persistence.py#L107-L170`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L107-L170) | `persist_final_state`, `sync_mission_to_persistent_memory` | Updates SQLite row with final status, duration, and report; syncs memory matrix; notifies UI. |
| **19** | Interrupted-Mission Recovery | [`backend/app/services/mission_persistence.py#L84-L105`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L84-L105) | `reconcile_stale_running`, `reconcile_interrupted` | Lifespan boot hook sweeps orphaned `running` rows, marking them `interrupted` (`process_restart`). |

---

## 4. In-Depth Technical Breakdown by Stage

### Stages 1–3: Mission Intake, Target Verification, and Launch Auditing
- **Entry Point**: `POST /api/v1/ai/chat` in [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py#L106).
- **Target Resolution**: The raw target is passed to [`resolve_target_pipeline`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L359). The resolver parses IPv4, IPv6, URLs, and SSH endpoints into a structured [`TargetScope`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L932).
- **Canonical Agreement Gate**: [`validate_canonical_target_agreement`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L553) ensures that the displayed target in the UI matches the network target and the scope bounds. Any discrepancy aborts immediately with `CANONICAL_TARGET_MISMATCH`.
- **Pre-Execution Persistence**: Before the planner loop executes a single command, [`mark_running`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L35) inserts a record into SQLite with `status="running"`.

### Stages 4–7: Objective Setup, Prior Memory, and Queue Sizing
- **Headroom Trimming**: To ensure reports are never truncated by timeouts, [`run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4334) enforces:
  $$\text{usable\_budget} = \max\left(0.0, \text{budget} \times \text{HEADROOM} - \text{PLAN\_REPORT\_RESERVE\_SECONDS}\right)$$
  Where `PLAN_REPORT_RESERVE_SECONDS = 45.0`. Any steps exceeding this threshold are deferred to `state.deferred_plan_steps`.
- **Target Memory**: [`load_target_memory`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L417) inspects [`TargetProfile`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L133) and [`TestLedger`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L196) tables. Previously confirmed findings or exhausted tests are skipped immediately to prevent redundant attacks.

### Stages 8–11: Capability Admission, ExecGate, and HITL
- **Admission**: [`admit_candidate`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/capability_admission.py#L1235) checks tool cooldowns and environment suitability. If container isolation is active (`AEGISCORE_CONTAINER_ISOLATION=true`), unisolated CLI execution is rejected.
- **Request Construction**: The step is normalized into an [`ExecRequest`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L894) with typed argv, target scope, and session vault headers.
- **ExecGate**: [`validate_exec_request`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1419) assigns a [`RiskClass`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L33) (`SAFE_READ`, `NETWORK`, `CODE_EXECUTION`, `FILE_WRITE`, `PRIVILEGED`, `DESTRUCTIVE`). If `RiskClass` is ambiguous, the system fails closed (`RiskClassError`).
- **HITL Gate**: If required by policy or `RiskClass`, [`ApprovalStore.request_approval`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/enterprise/gate.py#L25) pauses execution for operator authorization.

### Stages 12–14: Execution Adapters, Timeouts, and Redaction
- **Adapters**: ExecGate's `_run_argv` routes requests:
  - `local_http_fetch` $\rightarrow$ In-process asynchronous `httpx.AsyncClient`.
  - `sandbox_python` $\rightarrow$ Docker container runner ([`container_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py)).
  - Native Kali CLI $\rightarrow$ [`run_kali_tool`](file:///home/kam/Desktop/files%20(6)/backend/app/services/kali.py).
- **Timeouts & Watchdogs**: Monitored at loop-top (`remaining_mission_time(state) <= reserve + min_tool_duration`).
- **Redaction**: Sensitive tokens, captured flags, and authorization headers are sanitized by [`deep_redact`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) before reaching logs, WebSocket streams, or persistent storage.

### Stages 15–17: Validation Oracles, Synthesis, and Monotonic Status
- **Validation Oracles**: Located in [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py). Raw observations cannot confirm vulnerabilities. Only designated oracles (e.g. `sqli_error_oracle`) invoking [`sign_validator_record`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L2881) with HMAC-SHA256 signatures can promote candidates to `CONFIRMED`.
- **Finding Synthesis**: [`synthesize_findings`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L219) strips negative-polarity scans and soft-404 responses. Status transitions are strictly monotonic: once validated or confirmed, a finding is never demoted.
- **Reporting**: [`build_mission_report`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L86) aggregates structured findings, evidence chains, and MITRE/CWE classifications into Markdown.

### Stages 18–19: Completion, Persistent Memory Sync, and Recovery
- **Shielded Finalization**: [`run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4819-L4915) runs `_execute_finalization()` wrapped in `asyncio.shield()`. This guarantees that state serialization and persistence finish even if the task receives a cancellation signal.
- **Persistent State**: [`persist_final_state`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L107) updates the SQLite `missions` row with final findings, telemetry, and timing breakdowns.
- **Persistent Memory**: [`sync_mission_to_persistent_memory`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L788) updates target profiles and test ledgers for cross-mission intelligence.
- **Startup Crash Sweep**: At application boot, [`backend/app/main.py#L45`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py#L45) executes [`reconcile_stale_running()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L84), converting any lingering `running` missions from crashed sessions into `interrupted` (`stopped_reason="process_restart"`).

---

## 5. Verification & Testing

Every stage of this execution flow is tested by the backend test suite:

- **Intake & Target Resolution**: [`backend/tests/test_p18_target_resolution_architecture.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p18_target_resolution_architecture.py)
- **ExecGate & Security Boundary**: [`backend/tests/test_p1_exec_gate_interpreters.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p1_exec_gate_interpreters.py)
- **Plan Budget & Sizing**: [`backend/tests/test_plan_fits_budget.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_plan_fits_budget.py)
- **Validation Oracles & Signing**: [`backend/tests/test_validator_authenticity_and_signing_audit.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_validator_authenticity_and_signing_audit.py)
- **Persistence & Recovery**: [`backend/tests/test_p2_mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p2_mission_persistence.py)
- **Persistent Memory Matrix**: [`backend/tests/test_persistent_security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_persistent_security_memory.py)
