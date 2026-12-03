# AegisCore Phase 6: End-to-End Mission Verification

> **Authoritative Technical Specification & Verification Report**  
> *Last Verified*: 2026-10-21  
> *Scope*: Complete NEXUS Mission Lifecycle, 12 Discrete Execution Transitions, Invariant Preservation, and Failure Resilience  
> *Baseline Git Commit*: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89`  

---

## 1. Executive Summary

This document establishes the verified, source-grounded architecture of the end-to-end mission execution lifecycle in AegisCore. While individual unit tests verify isolated functions, this specification traces how state, trust, evidence, and security invariants survive across all twelve (12) discrete runtime transitions—from initial HTTP API ingestion to post-mission persistent reporting.

```mermaid
flowchart TD
    subgraph Intake ["Intake & Authorization"]
        T01["T01: API Ingestion<br/>(JWT / RBAC)"] --> T02["T02: Scope Auth<br/>(Boundary Enforcement)"]
        T02 --> T03["T03: Target Resolution<br/>(Canonical Agreement)"]
    end
    subgraph Planning ["Planning & Reflection"]
        T03 --> T04["T04: Mission Init<br/>(State Setup)"]
        T04 --> T05["T05: Planning & AI<br/>(Switchboard / Fallback)"]
    end
    subgraph Execution ["Execution & Isolation"]
        T05 --> T06["T06: ExecGate Preflight<br/>(Safety Contract)"]
        T06 --> T07["T07: Adapter Exec<br/>(Subprocess / Tool Isolation)"]
    end
    subgraph Feedback ["Observation & Evidence"]
        T07 --> T08["T08: Evidence Ingestion<br/>(Normalization & Fact Extraction)"]
        T08 --> T09["T09: Deterministic Validation<br/>(Cryptographic Provenance)"]
    end
    subgraph Synthesis ["Graph & Knowledge"]
        T09 --> T10["T10: Attack Chain Update<br/>(DAG & Cycle-Free Reasoning)"]
        T10 --> T11["T11: Finding Synthesis<br/>(Hypothesis vs Validated Split)"]
        T11 --> T12["T12: Finalization & Persistence<br/>(SQL / Vector / Redacted Report)"]
    end
    T11 -.->|Next Iteration| T05
```

---

## 2. The 12 Discrete Mission Transitions

### Transition T01: API Ingestion & Authentication
- **Entry Point**: [`backend/app/api/ai.py#L320-L360`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py#L320-L360) and [`backend/app/api/mission_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/mission_api.py).
- **Inputs**: User mission request payload (`goal: str`, `target: str`, `scope: Optional[List[str]]`, `max_duration: Optional[float]`).
- **Security Gates**:
  - `get_current_active_user` enforces valid JWT bearer token.
  - Role-Based Access Control (RBAC) verifies caller permissions.
- **State Mutation**:
  - Instantiates persistent row in SQL database table `missions` with `status="incomplete"`.
  - Dispatches background mission execution via `run_mission()`.
- **Failure Behavior**: Missing/expired token returns HTTP 401; invalid payload schema returns HTTP 422.

---

### Transition T02: Scope Authorization & Boundary Enforcement
- **Entry Point**: [`backend/app/nexus/target_resolver.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py) and [`backend/app/core/browser_scope.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/browser_scope.py).
- **Inputs**: User-provided `target` string and optional `scope` boundaries.
- **Security Gates**:
  - `is_in_scope(url, target_scope)`: Verifies IP CIDR, hostname matches, and port limits.
  - Private IP blocking: Unless `allow_private_ips=True` (or unrestricted mode), loops back (`127.0.0.1`), LAN subnets (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), and link-local (`169.254.0.0/16`) are blocked.
  - Multi-host boundary: If input target contains multiple hosts, each must match authorized scope entries.
- **State Mutation**: Attaches canonical `target_scope` object to mission configuration.
- **Failure Behavior**: If target is outside authorized scope, mission immediately terminates with `status="failed"`, `stopped_reason="scope_rejected"`.

---

### Transition T03: Target Resolution & Canonical Target Agreement
- **Entry Point**: [`backend/app/nexus/target_resolver.py#L12-L95`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L12-L95) (`resolve_target_pipeline`).
- **Inputs**: Raw target string and mission goal text.
- **Security Gates**:
  - `validate_canonical_target_agreement()` ([`target_resolver.py#L180-L240`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L180-L240)): Enforces four-way agreement:
    1. Displayed target (`state.target`)
    2. Execution target (`resolved.execution_target`)
    3. Canonical asset host (`canonical_asset.host`)
    4. Authorized scope (`state.target_scope`)
- **State Mutation**:
  - Sets `state.canonical_asset = CanonicalAsset(...)`.
  - Normalizes target scheme, host, and port (e.g. `http://127.0.0.1:3000`).
- **Failure Behavior**: Mismatch triggers `CANONICAL_TARGET_MISMATCH`, halting mission with `status="failed"`, `stopped_reason="target_context_mismatch"`.

---

### Transition T04: Mission Initialization & State Construction
- **Entry Point**: [`backend/app/nexus/planner.py#L1800-L1950`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L1800-L1950) (`create_initial_plan`).
- **Inputs**: Validated goal, resolved target, wall-clock start time, monotonic timing baseline.
- **Security Gates**:
  - Budget headroom calculation: Calculates `usable = budget * PLAN_BUDGET_HEADROOM - PLAN_REPORT_RESERVE_SECONDS`.
  - Hard step cap: Enforces `PLAN_HARD_CAP_STEPS` (default 50). Steps exceeding budget are trimmed into `state.deferred_plan_steps`.
  - Persistent security memory ingestion: Loads historical facts via `load_target_memory(active_target)` ([`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py)).
- **State Mutation**:
  - Instantiates `MissionState` with unique `mission_id`.
  - Seeds initial baseline recon steps (`local_http_fetch /`, `/robots.txt`, `/sitemap.xml`).
  - Sets `state.status = "planning"`.

---

### Transition T05: Planning Cycle & AI / Fallback Reflection
- **Entry Point**: [`backend/app/nexus/planner.py#L3750-L3900`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L3750-L3900) (`reflect`).
- **Inputs**: Current `MissionState`, step execution outcomes, and unassessed candidate findings.
- **Execution Path**:
  1. Primary LLM Generation: Invokes `generate_validated()` across active providers (`gemini-3.8-flash`, `openrouter/auto`, `deepseek-chat`, etc.) with structured JSON schema (`ReflectionResult`).
  2. Provider Failure Recovery (Phase 41 Hardening): If all LLM providers fail or time out (`AI_COMPLETION_TIMEOUT`):
     - Checkpoint state durably via `save_mission_state(state)`.
     - Check for pending steps in `state.steps`.
     - Check eligible persisted work items via `get_eligible_work_items(state)`.
     - Check actionable validation candidates via `evaluate_candidate_readiness(state, cand)`.
     - Check unassessed multi-port services via `next_service_assessment_step(state)`.
     - If all fallbacks exhausted, record `record_actual_stop(state, "PROVIDER_UNAVAILABLE")`, transitioning cleanly to resumable `status="blocked"`, `terminal_classification="BLOCKED"`.
- **State Mutation**: Enqueues new `MissionStep` objects or marks mission complete.

---

### Transition T06: Safety Contract & Execution Gate Preflight
- **Entry Point**: [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) and [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py).
- **Inputs**: Queued `MissionStep` (`tool`, `command`, `target`).
- **Security Gates**:
  1. `_mission_scope_allowed(step, state)`: Validates that step command parameters do not escape mission scope.
  2. `validate_exec_request(req)`: Classifies command risk (`SAFE_READ`, `ACTIVE_PROBE`, `POTENTIALLY_DISRUPTIVE`).
  3. Denylist Enforcement: Strict command parameter validation blocks shell injection (`|`, `;`, `&&`, `` ` ``, `$(...)`).
  4. Human-In-The-Loop (HITL) Gate: Disruptive or high-risk actions require interactive supervisor approval via `approval_store.request_approval()` unless running in non-interactive benchmark mode.
- **State Mutation**: Records `ExecutionOutcome` with policy decisions.
- **Failure Behavior**: Policy violations terminate the step with `status="failed"`, `policy_rule="SCOPE_DENIED"` without subprocess spawn.

---

### Transition T07: Adapter Execution & Subprocess Isolation
- **Entry Point**: [`backend/app/core/exec_gate.py#L2150-L2200`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150-L2200) and [`backend/app/services/subprocess_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py).
- **Execution Primitive**: Dedicated adapter execution based on step tool (e.g. `LocalHttpFetchAdapter`, `SubprocessRunner`).
- **Security Isolation & Containment**:
  - `SubprocessRunner.run()`:
    - Sets `start_new_session=True` (`setsid()`), placing child process in a distinct process group.
    - Termination cleanup uses `os.killpg(pgid, signal.SIGKILL)`, guaranteeing complete process-tree termination without orphan processes (verified in USQ-1 remediation).
    - Hard timeouts enforced via `asyncio.wait_for`.
  - Browser Automation Isolation: Unprivileged browser sidecar execution; root `--no-sandbox` strictly prohibited (`check_browser_sandbox_safety`).
- **Output**: Returns structured dictionary `{returncode, stdout, stderr, duration, error}`.

---

### Transition T08: Evidence Ingestion & Normalization
- **Entry Point**: [`backend/app/nexus/evidence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/evidence.py) and [`backend/app/nexus/models.py#L336-L390`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L336-L390) (`EvidenceItem`).
- **Inputs**: Raw tool execution output (`stdout`, `stderr`, HTTP response body/headers).
- **Processing**:
  - Normalizes facts into structured `EvidenceItem`.
  - Assigns unique `evidence_id` (`ev-<sha256>`).
  - Records cryptographic hash of raw observation to detect modification.
  - Multi-source corroboration tracking: Appends source adapter identifier to `evidence.sources`.
- **State Mutation**: Appends verified evidence to `state.evidence_items`.

---

### Transition T09: Deterministic Validation & Provenance Signing
- **Entry Point**: [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py) and [`backend/app/nexus/validation_controller.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation_controller.py).
- **Inputs**: Suspected candidate (`PotentialFinding`) and corroborating `EvidenceItem`.
- **Validation Pipeline**:
  1. Candidate selection: Evaluates candidates against `VALIDATOR_REGISTRY` (e.g. `sqli_error_oracle`, `auth_bypass_probe`, `flag_capture`).
  2. Execution: Runs deterministic validation probe under dedicated validator constraints.
  3. Provenance Signing:
     - `sign_validator_record()` requires genuine `VerifiedExecutionRecord` with internal `_EXECUTION_AUTH_TOKEN`.
     - Generates HMAC-SHA256 signature binding `candidate_id`, `target`, `mission_id`, `run_id`, `tool`, `outcome`, `fact`, and `evidence_ids`.
- **State Mutation**:
  - Adds signed record to `state.validator_results`.
  - Promotes candidate to `state.findings` with `validation_status="confirmed"`, `validator_id="<registered_id>"`.
- **Failure Behavior**: Unvalidated or non-reproducible findings remain `validation_status="suspected"` or transition to `REFUTED`.

---

### Transition T10: Attack Chain & Asset Graph Maintenance
- **Entry Point**: [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py) and [`backend/app/nexus/asset_graph.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py).
- **Inputs**: Current `MissionState.surfaces`, `potential_findings`, `findings`, and `ctf_objective`.
- **Graph Invariants Enforced**:
  - Purity: Module performs zero I/O, subprocess execution, or LLM querying.
  - Evidence Backing: Every edge carries concrete `evidence_refs`.
  - Cycle Freedom: `_walk` enforces `nxt not in path`, strictly preventing circular attack paths.
  - Bounded Growth: Node count capped at `CHAIN_MAX_NODES` (50), chains capped at `CHAIN_MAX_CHAINS` (10).
  - Multi-step Causal Pivot: Confirmed finding on surface A creates `ENABLES` edge to untested surface B on the same host.
- **State Mutation**: Updates `state.attack_chains` with ranked, scored attack paths.

---

### Transition T11: Finding Synthesis & Separation of Hypotheses
- **Entry Point**: [`backend/app/nexus/synthesis.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py) and [`backend/app/nexus/report_mission.py#L35-L75`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L35-L75).
- **Core Invariant (RULE 3 Provenance)**:
  - `_validator_backed(findings, state)`: Evaluates every finding claiming `validation_status == "confirmed"`.
  - Requires:
    1. `validator_id` is registered in `VALIDATOR_REGISTRY`.
    2. Matching record exists in `state.validator_results` with `is_trusted=True`.
    3. `verify_record_signature()` successfully validates HMAC-SHA256 signature matching target and mission.
  - Demotion: Any finding failing these checks is demoted to `validation_status="suspected"` and rendered under "Synthesised / Unvalidated Findings".
- **State Mutation**: Prepares two strictly segregated finding collections for operator reporting.

---

### Transition T12: Bounded Persistence & Operator Delivery
- **Entry Point**: [`backend/app/services/state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py), [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py), and [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py).
- **Execution Path**:
  1. Report Generation: `build_mission_report(state)` constructs human-readable Markdown assessment.
  2. Secret Redaction: `redact_mission_payload()` and `_redact_mission_text()` sanitize passwords, JWTs, API keys, and session tokens (`****`).
  3. SQL Persistence: Serializes state to SQL database `missions` table (`state_json`, `report`, `duration_seconds`).
  4. Cross-Mission Memory: `sync_mission_to_persistent_memory(state)` writes confirmed vulnerabilities and skipped tests to `TargetProfile`, `FindingMemory`, and `TestLedger`.
  5. WebSocket Notification: Broadcasts `mission_complete` event with truthful terminal classification (`COMPLETE`, `PARTIAL`, `BLOCKED`, `FAILED`).
- **Resilience**: Finalization runs inside `asyncio.shield()` with reserved budget (`PLAN_REPORT_RESERVE_SECONDS = 45s`), preventing data loss even on cancellation or timeout.

---

## 3. End-to-End State Invariants Across Transitions

| Transition | Primary Source File | State Inputs | State Outputs | Key Invariant Enforced |
|---|---|---|---|---|
| **T01** | `missions.py` | HTTP Request | `MissionDB` record | Authenticated JWT & valid schema |
| **T02** | `scope.py` | Target & Scope list | `TargetScope` | Fail-closed network boundary (no unauthorized LAN/WAN) |
| **T03** | `target_resolver.py` | Raw Target string | `CanonicalAsset` | 4-way canonical target agreement |
| **T04** | `planner.py` | Resolved Target | `MissionState` | Budget headroom & hard cap on initial steps |
| **T05** | `planner.py` | `MissionState` | Enqueued Steps | AI timeout triggers deterministic provider fallback |
| **T06** | `exec_gate.py` | Queued `MissionStep` | Approved / Denied Step | Safe parameter validation & scope check |
| **T07** | `subprocess_runner.py` | Step Command | Process Execution Result | Process group session isolation (`killpg`) |
| **T08** | `evidence_ingestion.py`| Raw Process Output | `EvidenceItem` | Normalized evidence with SHA256 observation hash |
| **T09** | `validation.py` | Candidate & Evidence | Signed `ValidatorRecord` | Cryptographic HMAC-SHA256 signature binding |
| **T10** | `attack_chain.py` | State Findings/Surfaces | `state.attack_chains` | Cycle-free DAG; evidence-backed causal links |
| **T11** | `report_mission.py` | `state.findings` | Segregated Finding Lists| Fail-closed demotion of unsigned findings to suspected |
| **T12** | `state_serializer.py` | Final `MissionState` | Redacted SQL & Memory DB | Finalization shield & cross-mission memory sync |

---

## 4. Empirical Failure Mode Verification

### 1. Scope Rejection Scenario
- **Test**: Target `http://192.168.1.50/` submitted under public assessment scope.
- **Result**: Transition T02 rejects immediately. No subprocess runner spawned. Zero network packets emitted. State persists with `stopped_reason="scope_rejected"`.

### 2. Provider Timeout & Fallback Scenario
- **Test**: Gemini provider mocked with 50.0s delay (`AI_COMPLETION_TIMEOUT=1.0s`).
- **Result**: Reflection cancels cleanly at 1.0s. Planner attempts fallback to queue/work-items. When fallbacks exhausted, `record_actual_stop(state, "PROVIDER_UNAVAILABLE")` sets `status="blocked"`, `terminal_classification="BLOCKED"`. Verified in `backend/tests/test_mission_report_redaction_and_timing_budget.py`.

### 3. Cryptographic Signature Tampering Scenario
- **Test**: Finding submitted with `validation_status="confirmed"`, but validator signature modified (`deadbeef...`).
- **Result**: `_validator_backed()` strictly rejects signature. Finding is demoted to `validation_status="suspected"` and rendered under "Synthesised / Unvalidated Findings". Verified in `backend/tests/test_report_validity.py`.

---

## 5. Verification Status

```
[Test Verified] Transition T01 — Missions API Endpoint & Auth (backend/tests/test_p3c_ui_nexus.py)
[Test Verified] Transition T02 — Scope Boundary Enforcement (backend/tests/test_p1d_url_scope_unification.py)
[Test Verified] Transition T03 — Canonical Target Agreement (backend/tests/test_p18_target_resolution_architecture.py)
[Test Verified] Transition T04 — Sizing & Deferred Plan Trimming (backend/tests/test_mission_report_redaction_and_timing_budget.py)
[Test Verified] Transition T05 — Resumable Blocked Provider Recovery (backend/tests/test_provider_failure_recovery.py)
[Test Verified] Transition T06 — Execution Gate Scope Preflight (backend/tests/test_p1_exec_gate_interpreters.py)
[Test Verified] Transition T07 — Process Group Kill Containment (backend/tests/test_usq1_subprocess_cleanup.py)
[Test Verified] Transition T08 — Normalized Evidence Ingestion (backend/tests/test_evidence_structured_identity.py)
[Test Verified] Transition T09 — Cryptographic Provenance HMAC Signing (backend/tests/test_validator_authenticity_and_signing_audit.py)
[Test Verified] Transition T10 — Cycle-Free Attack Chain Engine (backend/tests/test_p13_attack_chain.py)
[Test Verified] Transition T11 — Report Provenance Segregation (backend/tests/test_report_validity.py)
[Test Verified] Transition T12 — Shielded Persistence & Cross-Mission Memory (backend/tests/test_persistent_security_memory.py)
```
