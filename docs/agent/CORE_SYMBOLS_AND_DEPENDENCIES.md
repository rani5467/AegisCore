# AegisCore Core Symbols and Bi-Directional Dependency Catalog

> **Architectural Reference & Blast Radius Matrix**  
> *Module Version*: AegisCore V5.1  
> *Status*: **VERIFIED AGAINST REPOSITORY SOURCE**  
> *Manifest Cross-Reference*: [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json)  

---

## 1. Catalog Overview

This document provides a comprehensive bi-directional cross-reference of the primary symbols governing AegisCore's execution, planning, security gating, validation, and persistence subsystems.

Future coding agents must consult this catalog before modifying any of these symbols to understand:
1. **Who calls this symbol** (inward dependencies).
2. **What this symbol calls** (outward dependencies).
3. **Which API routes trigger it**.
4. **Which database tables it modifies or reads**.
5. **Which regression tests guard it**.
6. **The blast radius** if changed improperly.

---

## 2. Core Symbol Inventory

### 2.1 `run_mission`

- **Qualified Symbol**: [`backend/app/nexus/planner.py:run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4146-L4948)
- **Signature**:
  ```python
  async def run_mission(
      goal: str,
      target: str = None,
      callback: Optional[Callable] = None,
      ai_analysis: str = "",
      initial_state: MissionState = None,
      explicit_mission: bool = False,
      mission_id: str = "",
  ) -> dict
  ```
- **Architectural Purpose**: The primary execution harness for autonomous ReAct operations. Manages the outer mission lifecycle, target scope agreement checks, loop-top time budget watchdogs, plan trimming, deterministic validation chains, reflection rounds, shielded finalization, and technique storage.
- **Direct Inward Callers**:
  - [`backend/app/api/ai.py:mission_wrapper`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py#L335)
  - Benchmark runners: `backend/tests/benchmarks/test_benchmark_harness.py`, `backend/tests/benchmarks/test_live_runner.py`
- **Direct Outward Callees**:
  - [`resolve_target_pipeline`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L359)
  - [`validate_canonical_target_agreement`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L553)
  - [`load_target_memory`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L417)
  - [`Planner.execute_step`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L2100)
  - [`synthesize_findings`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L219)
  - [`build_mission_report`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L86)
  - [`sync_mission_to_persistent_memory`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L788)
- **Associated Routes**: `POST /api/v1/ai/chat` (via background task).
- **Associated DB Models**: [`Mission`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L101), [`TargetProfile`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L133), [`TestLedger`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L196).
- **Guarding Tests**:
  - [`backend/tests/test_plan_fits_budget.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_plan_fits_budget.py)
  - [`backend/tests/test_mission_report_redaction_and_timing_budget.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_mission_report_redaction_and_timing_budget.py)
  - [`backend/tests/test_f11_concurrent_isolation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_f11_concurrent_isolation.py)
- **Security Constraints**: Must enforce `PLAN_REPORT_RESERVE_SECONDS` (45s). Must never share memory across concurrent missions (`mission_id` scoping).
- **Blast Radius**: **CRITICAL**. Modifying the loop logic alters the entire autonomous agent behavior, budget enforcement, and mission termination guarantees.

---

### 2.2 `Planner`

- **Qualified Symbol**: [`backend/app/nexus/planner.py:Planner`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L1563-L4144)
- **Key Methods**:
  - `create_initial_plan(goal, target)`: Line 1595. Generates the initial sequence of `MissionStep` objects via LLM or deterministic rules.
  - `execute_step(step, state)`: Line 2100. Dispatches a single step through preflights, `ExecGate`, and observation.
  - `reflect(state)`: Line 3470. Evaluates evidence, detects deadlocks/plateaus, and dynamically appends next steps.
- **Direct Inward Callers**:
  - `backend/app/api/ai.py`
  - `backend/app/nexus/planner.py:run_mission`
- **Direct Outward Callees**:
  - [`exec_gate`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2204)
  - [`observe`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/observer.py#L60)
  - [`admit_candidate`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/capability_admission.py#L1235)
  - [`record_capability_cooldown`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/capability_admission.py#L1666)
- **Associated Routes**: `POST /api/v1/ai/chat`.
- **Associated DB Models**: Transitive access via `security_memory` and `mission_persistence`.
- **Guarding Tests**:
  - [`backend/tests/test_planner_preflight_enforcement.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_planner_preflight_enforcement.py)
  - [`backend/tests/test_planner_arch_fixes.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_planner_arch_fixes.py)
  - [`backend/tests/test_p3b_reflection.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p3b_reflection.py)
- **Security Constraints**: Must reject unapproved capabilities (`TOOL_CATEGORIES` preflight). Must respect strategy-failure memory (`failed_memory`).
- **Blast Radius**: **CRITICAL**. Regressions in `execute_step` or `reflect` lead to infinite loops, unhandled gate exceptions, or silent tool execution failures.

---

### 2.3 `validate_exec_request` & `exec_gate`

- **Qualified Symbols**:
  - [`backend/app/core/exec_gate.py:validate_exec_request`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1419-L1820)
  - [`backend/app/core/exec_gate.py:exec_gate`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2204-L2270)
- **Signatures**:
  ```python
  def validate_exec_request(req: ExecRequest) -> ValidatedExecRequest
  async def exec_gate(req: ExecRequest, *, callback: Optional[Callable] = None,
                      audit: bool = True, skip_hitl: bool = False) -> Dict[str, Any]
  ```
- **Architectural Purpose**: The primary, non-bypassable security boundary of the application. Enforces declarative validation on every command, categorizes actions by `RiskClass`, triggers Human-In-The-Loop approval when required, executes commands via sandboxed adapters, and logs forensic audit events.
- **Direct Inward Callers**:
  - [`Planner.execute_step`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L2368, #L2447)
  - Direct API endpoints in `backend/app/api/terminal.py`
  - Validation engine in `backend/app/nexus/validation.py`
- **Direct Outward Callees**:
  - [`_run_argv`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150)
  - `_request_hitl` / [`ApprovalStore.request_approval`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/enterprise/gate.py#L25)
  - [`audit_exec_event`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1823)
  - In-process HTTP client / Docker runner / Kali CLI.
- **Associated Routes**: `POST /api/v1/terminal/execute`, `POST /api/v1/ai/chat`.
- **Associated DB Models**: [`AuditLog`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L89).
- **Guarding Tests**:
  - [`backend/tests/test_p1_exec_gate_interpreters.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p1_exec_gate_interpreters.py)
  - [`backend/tests/test_security_bypass_audit.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_security_bypass_audit.py)
  - [`backend/tests/test_p0_service_process_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_service_process_gate.py)
- **Security Constraints**: Fail-closed architecture. Must throw `GateDenied` or `RiskClassError` on any unknown tool, illegal flag, path traversal, or out-of-scope network destination.
- **Blast Radius**: **SECURITY CRITICAL**. Any weakening or bug allows unauthorized command execution or breaks safe execution across the platform.

---

### 2.4 `resolve_target_pipeline` & `validate_canonical_target_agreement`

- **Qualified Symbols**:
  - [`backend/app/nexus/target_resolver.py:resolve_target_pipeline`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L359-L550)
  - [`backend/app/nexus/target_resolver.py:validate_canonical_target_agreement`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py#L553-L590)
- **Signatures**:
  ```python
  def resolve_target_pipeline(declared_target: Optional[str], goal: str = "") -> ResolvedTarget
  def validate_canonical_target_agreement(
      displayed_target: str, execution_target: str,
      canonical_host: str, scope: Optional[TargetScope]
  ) -> Tuple[bool, str]
  ```
- **Architectural Purpose**: Normalizes raw input strings, domain names, IP addresses, URLs, and SSH endpoints into structured assets. Enforces multi-way canonical target agreement so the displayed target, execution target, canonical host, and authorization scope remain synchronized.
- **Direct Inward Callers**:
  - [`backend/app/nexus/planner.py:run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4175, #L4226)
  - [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py#L193)
- **Guarding Tests**:
  - [`backend/tests/test_p18_target_resolution_architecture.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p18_target_resolution_architecture.py)
  - [`backend/tests/test_p1d_url_scope_unification.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p1d_url_scope_unification.py)
- **Blast Radius**: **HIGH**. Target resolution bugs cause missions to target incorrect loopbacks, trigger spurious `TARGET_UNRESOLVED` rejections, or violate CIDR scope restrictions.

---

### 2.5 `load_target_memory` & `sync_mission_to_persistent_memory`

- **Qualified Symbols**:
  - [`backend/app/services/security_memory.py:load_target_memory`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L417-L590)
  - [`backend/app/services/security_memory.py:sync_mission_to_persistent_memory`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L788-L860)
- **Signatures**:
  ```python
  def load_target_memory(target: str, db: Optional[Session] = None) -> Dict[str, Any]
  def sync_mission_to_persistent_memory(state: Any, db: Optional[Any] = None) -> Dict[str, Any]
  ```
- **Architectural Purpose**: Manages cross-mission persistent memory. Computes target fingerprints, loads previously confirmed findings and test ledgers, and synchronizes newly verified vulnerabilities and covered attack surfaces back into SQLite upon mission conclusion.
- **Direct Inward Callers**:
  - [`backend/app/nexus/planner.py:run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4245, #L4890)
- **Associated DB Models**:
  - [`TargetProfile`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L133)
  - [`FindingMemory`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L157)
  - [`TestLedger`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L196)
- **Guarding Tests**:
  - [`backend/tests/test_persistent_security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_persistent_security_memory.py)
  - [`backend/tests/test_p10_target_profile.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p10_target_profile.py)
- **Blast Radius**: **MEDIUM-HIGH**. Failure to load memory results in redundant testing. Database session leaks or synchronization bugs can cause mission finalization timeouts.

---

### 2.6 `sign_validator_record` & `register_validator_result`

- **Qualified Symbols**:
  - [`backend/app/nexus/validation.py:sign_validator_record`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L2881-L2950)
  - [`backend/app/nexus/validation.py:register_validator_result`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L3371-L3450)
- **Signatures**:
  ```python
  def sign_validator_record(record: dict, secret: str = "") -> dict
  def register_validator_result(
      state: MissionState, *, validator_id: str, target: str,
      fact: str, evidence_refs: List[str], result_class: str = "CONFIRMED",
      tool: str = "", metadata: Optional[dict] = None
  ) -> None
  ```
- **Architectural Purpose**: The cryptographic validation core. Generates tamper-proof HMAC-SHA256 signatures for validator facts. Serves as the single authoritative gateway to register verified findings into `MissionState.validation_results`.
- **Direct Inward Callers**:
  - Specialized oracle validators in `backend/app/nexus/validation.py` (e.g. `sqli_error_confirmation`, `idor_validator`, `lfi_validator`)
  - Planner helper [`append_sqli_confirmation`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4951)
- **Guarding Tests**:
  - [`backend/tests/test_validator_authenticity_and_signing_audit.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_validator_authenticity_and_signing_audit.py)
  - [`backend/tests/test_validator_record_forgery_audit.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_validator_record_forgery_audit.py)
- **Security Constraints**: RULE 3 / RULE 13: Raw LLM output cannot register a result. Records with forged or missing signatures are rejected.
- **Blast Radius**: **HIGH**. If broken, legitimate exploits are never promoted to `CONFIRMED`, breaking CTF solves and vulnerability reporting.

---

### 2.7 `synthesize_findings`

- **Qualified Symbol**: [`backend/app/nexus/synthesis.py:synthesize_findings`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L219-L350)
- **Signature**:
  ```python
  def synthesize_findings(state: MissionState, force: bool = False) -> List[Finding]
  ```
- **Architectural Purpose**: Rebuilds the mission's structured finding catalog from raw evidence items. Filters negative scan statements and soft-404 false positives. Enforces monotonic status transitions so verified findings are never demoted.
- **Direct Inward Callers**:
  - [`backend/app/nexus/planner.py:run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4605, #L4707)
  - [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py)
- **Guarding Tests**:
  - [`backend/tests/test_p5c_evidence_truth.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p5c_evidence_truth.py)
  - [`backend/tests/test_polarity_clause_isolation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_polarity_clause_isolation.py)
  - [`backend/tests/test_service_exposure_confirm_block.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_service_exposure_confirm_block.py)
- **Blast Radius**: **HIGH**. Regressions can cause false positives to be reported as severe vulnerabilities or cause confirmed findings to drop out of reports.

---

### 2.8 `persist_final_state`, `mark_running`, & `reconcile_stale_running`

- **Qualified Symbols**:
  - [`backend/app/services/mission_persistence.py:mark_running`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L35-L60)
  - [`backend/app/services/mission_persistence.py:persist_final_state`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L107-L170)
  - [`backend/app/services/mission_persistence.py:reconcile_stale_running`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L84-L105)
- **Architectural Purpose**: The durable audit ledger for all missions. Guarantees that every mission records an initial database row at launch, reconciles premature termination (crashes, supervisor kills), and serializes final execution results into SQLite.
- **Direct Inward Callers**:
  - [`backend/app/api/ai.py:mission_wrapper`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py#L308, #L344)
  - [`backend/app/nexus/planner.py:run_mission`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4475)
  - [`backend/app/main.py:lifespan`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py#L45) (calls `reconcile_stale_running` at startup)
- **Associated DB Models**: [`Mission`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L101).
- **Guarding Tests**:
  - [`backend/tests/test_p2_mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p2_mission_persistence.py)
- **Blast Radius**: **HIGH**. Failure to record missions leaves missing audit histories. Broken boot sweep leaves ghost `running` rows in the UI dashboard.

---

### 2.9 `ProviderRouter`

- **Qualified Symbol**: [`backend/app/services/provider_router.py:ProviderRouter`](file:///home/kam/Desktop/files%20(6)/backend/app/services/provider_router.py#L107-L225)
- **Key Methods**:
  - `select_model(task_type, complexity)`: Selects optimal LLM provider from healthy candidates.
  - `record_success(model_id)`: Resets failure counters.
  - `record_failure(model_id, error)`: Updates `ModelHealth`, applies exponential backoff cooldowns.
  - `classify_failure(error)`: Maps error strings to classes (`rate_limit`, `auth`, `context_length`, `server_error`, `timeout`).
- **Direct Inward Callers**:
  - `backend/app/api/ai.py`
  - `backend/app/nexus/planner.py`
- **Guarding Tests**:
  - [`backend/tests/test_p4d1_provider_router.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p4d1_provider_router.py)
  - [`backend/tests/test_provider_failure_recovery.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_provider_failure_recovery.py)
- **Blast Radius**: **HIGH**. Unhandled provider exceptions crash mission planning or exhaust API quotas without triggering fallback rules.

---

## 3. Database Schema Cross-Reference

AegisCore relies on 11 core SQLAlchemy models defined in [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py):

| Table Name | Model Class | Primary Key | Critical Foreign Keys / Indexes | Read By | Written By |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `users` | `User` | `id` (int) | `username` (unique) | Auth, API endpoints | Registration, seed |
| `missions` | `Mission` | `id` (str, uuid) | `username`, `status` | Mission history, UI HUD | `mark_running`, `persist_final_state`, `reconcile_stale_running` |
| `target_profiles` | `TargetProfile` | `id` (str) | `origin` (unique), `fingerprint` | `load_target_memory` | `sync_mission_to_persistent_memory` |
| `finding_memories`| `FindingMemory` | `id` (str) | `target_id` $\rightarrow$ `target_profiles.id` | `load_target_memory` | `save_confirmed_finding` |
| `test_ledgers` | `TestLedger` | `id` (str) | `target_id` $\rightarrow$ `target_profiles.id` | `load_target_memory` | `record_test_attempt` |
| `audit_logs` | `AuditLog` | `id` (int) | `user`, `action`, `timestamp` | Compliance audit API | `audit_event`, `audit_exec_event` |
| `scans` | `ScanResult` | `id` (int) | `target`, `scan_type` | Scanner viewers | Legacy scanner modules |
| `alerts` | `Alert` | `id` (int) | `severity`, `status` | SOC dashboard | Alerting engine |
| `incidents` | `Incident` | `id` (int) | `severity`, `status` | Incident management API| Incident manager |
| `loot` | `Loot` | `id` (int) | `target`, `loot_type` | Credentials view | Post-exploitation collectors |
| `automation_rules`| `AutomationRule`| `id` (int) | `trigger_type`, `enabled` | Event listener | Rule configuration API |
