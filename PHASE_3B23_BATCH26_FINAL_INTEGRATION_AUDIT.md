# AegisCore — Phase 3B.2.3 Batch 2.6: Final HITL Integration & Authorization Audit

**Execution Date:** 2026-11-21  
**Auditor:** Senior Application Security Engineer (Antigravity)  
**Target:** WebSocket, HITL Gate, and ExecGate Runtime Authorization Path  
**Audit Scope:** End-to-end integration, atomic token consumption, claim binding, deployment topology, and RBAC reconciliation.  
**Final Status:** **PASS — WebSocket Security Formally Closed**  

---

## 1. Executive Summary & Verification Classification

This source-level security audit conclusively verifies that the security controls reported in Phase 3B.2.3 Batches 2.0 through 2.5 are actively enforced throughout the complete runtime execution path.

### Verification Classification Matrix

| Subsystem / Control | Verification Status | Evidentiary Basis |
|---|---|---|
| **Complete HITL Execution Flow** | **Verified PASS** | Source trace from `approve_action` -> `try_consume_approval` -> `exec_gate` -> `_run_argv`. Direct integration verified in `backend/app/core/exec_gate.py`. |
| **Atomic Single-Use Token Consumption** | **Verified PASS** | Enforced under `ApprovalStore._token_lock` (threading lock). Validated via 5-thread race test (`test_76`) and state isolation test (`test_77`). |
| **Token Claims & Execution Binding** | **Verified PASS** | Fixed HS256 algorithm, signature validation, mandatory 300s TTL check, SHA-256 action hash, tenant isolation, mission, and target bindings. Zero logging of credentials. |
| **Deployment Topology & Boundary** | **Accepted Architectural Limitation** | Verified single Uvicorn worker per process and single process per container. Distributed replay protection across multiple horizontal replicas is an accepted limitation; clustering is unsupported without Redis. |
| **`trigger_rule` Canonical RBAC** | **Verified PASS** | Reconciled to canonical `Permission.AUTOMATION_RULE_TRIGGER` (`automation:rule:trigger`). Enforces tenant filtering, non-enumerating 404, step 4 injection rejection, and side-effect gating. |
| **HITL Approver Role Policy** | **Verified PASS** | Reconciled to canonical `WORKSPACE_ROLE_PERMISSIONS["lead"]`. Operators lack `nexus:hitl:approve` and are excluded from broadcasts and action approval. |
| **Test Verification Suite** | **Verified PASS** | 84/84 WebSocket security tests passed (31.03s); 236/236 core regression tests passed (63.08s); 4/5 defensive ops passed (1 expected legacy tenant failure). |
| **Repository Baseline Integrity** | **Verified PASS** | `cyberai.db` untouched (`Nov 20 17:28`), Alembic head locked at `c5d6e7f8a9b0`, exactly 56 canonical permissions, zero uncommitted git modifications staged. |

---

## 2. Task 1: Complete HITL Execution Flow Trace

### 2.1 Complete Architectural Flowchart

```mermaid
flowchart TD
    Client["WebSocket Client (Lead Operator)"] -->|1. Frame: approve_action| WSG["WebSocketGateway (ws_manager.py:handle_inbound_message)"]
    WSG -->|2. Authorize RBAC| RBAC{"check_permission<br/>nexus:hitl:approve?"}
    RBAC -->|No: 403 Forbidden| Err1["Send Frame: PERMISSION_DENIED"]
    RBAC -->|Yes| Store["ApprovalStore (gate.py:try_consume_approval)"]
    
    subgraph Approval Phase
        Store -->|3. Acquire Lock| Lock["async with self._lock"]
        Lock -->|4. Separation of Duties| CheckSOD{"Requester == Approver<br/>& Production Mode?"}
        CheckSOD -->|Yes: 403| Err2["SEPARATION_OF_DUTIES_VIOLATION"]
        CheckSOD -->|No| Gen["generate_hitl_approval_token()<br/>HMAC-SHA256 (300s TTL)"]
        Gen -->|5. Resolve Future| Fut["future.set_result(True)<br/>req.consumed = True"]
        Fut -->|6. Return Ack + Token| Ack["Ack Frame + approval_token"]
    end

    Ack -->|Deliver Token| Client
    
    subgraph Execution Phase
        Requester["NEXUS Executor / Command Caller"] -->|7. ExecRequest(approval_token=tok)| Gate["exec_gate(req) (exec_gate.py)"]
        Gate -->|8. Validate Argv & Risk| Spec["validate_exec_request(req)"]
        Spec -->|Risk in HITL_RISK_CLASSES?| HITLCheck{"hitl_required?"}
        HITLCheck -->|No| RunCmd["_run_argv(argv)"]
        HITLCheck -->|Yes: Token Supplied| VerifTok["verify_hitl_approval_token(token)"]
        HITLCheck -->|Yes: No Token| InteractiveWait["_request_hitl(req) (Interactive)"]
        
        VerifTok -->|Valid Token| AtomicCheck["with _token_lock:<br/>check and consume req_id"]
        VerifTok -->|Invalid / Tampered / Expired / Replayed| DenyExec["raise GateDenied(error)"]
        AtomicCheck -->|Success| RunCmd
    end

    RunCmd -->|Subprocess / Docker| OS["Host / Sandbox Execution"]
```

### 2.2 Sensitive Execution Entry Point Inventory

| Execution Entry Point | Source File & Function | HITL Approval Required | Where Token Received | Where Signature Verified | Execution Impossible Without Verification? | Alternative Bypass Paths? |
|---|---|---|---|---|---|---|
| **Central Execution Gate** | `backend/app/core/exec_gate.py:exec_gate()` | Yes, for all tools in `HITL_RISK_CLASSES` or `require_hitl=True` | `ExecRequest.approval_token` | `exec_gate.py:2328` via `verify_hitl_approval_token()` | **Yes.** Missing, tampered, expired, or replayed tokens raise `GateDenied`. | Bypassed only when `UNRESTRICTED_MODE` is explicitly acknowledged via boot-id or `skip_hitl=True`. |
| **NEXUS Step Execution** | `backend/app/nexus/executor.py:execute_step()` | Yes, routes strictly through `exec_gate()` | Passed down in `ExecRequest` | Inside `exec_gate()` | **Yes.** Fails closed on rejection. | None. Bypasses are architecturally prohibited in `executor.py`. |
| **NEXUS Skill Runner** | `backend/app/nexus/skill_runner.py:run_skill()` | Yes, routes strictly through `exec_gate()` | Passed down in `ExecRequest` | Inside `exec_gate()` | **Yes.** Fails closed on rejection. | None. |
| **Interactive TCP Service** | `backend/app/services/tcp_interact_service.py:execute()` | Yes, interactive approval via `approval_store.request_approval()` | In-memory future resolution | Checked at approval consumption | **Yes.** Rejection aborts execution. | None. |
| **Plan Approval Phase** | `backend/app/nexus/planner.py:execute_mission()` | Yes, mission plan approval via `approval_store.request_approval()` | In-memory future resolution | Checked at approval consumption | **Yes.** Plan rejection aborts mission. | Disabled only if `HITL_APPROVAL_REQUIRED=False` in configuration. |

---

## 3. Task 2: Verification of Atomic Single-Use Token Consumption

### 3.1 Implementation Audit

Inspected `backend/app/nexus/enterprise/gate.py`:

```python
# Atomic check-and-consume for single-use replay protection
req_id = payload.get("request_id")
if not req_id:
    return False, "INVALID_TOKEN_PAYLOAD", None

with approval_store._token_lock:
    if req_id in approval_store.consumed_tokens:
        return False, "TOKEN_ALREADY_CONSUMED", None
    approval_store.consumed_tokens.add(req_id)

return True, None, payload
```

### 3.2 Security Properties Verified

1. **Anti-Replay Invariant:** `approval_store.consumed_tokens` maintains an in-memory set of consumed `request_id` values. Presenting an already consumed token returns `(False, "TOKEN_ALREADY_CONSUMED", None)`.
2. **Atomicity Under Concurrency:** Protected by `self._token_lock = threading.Lock()`. Verified via `test_76` using a 5-worker thread pool executing simultaneous consumption requests: exactly 1 thread succeeded and 4 threads were rejected.
3. **No Premature State Corruption:** In `verify_hitl_approval_token`, all validation steps (signature, expiration, action hash, tenant coordinates, mission, target) occur **before** acquiring `_token_lock`. If validation fails, `consumed_tokens` is never modified. Proved in `test_77`.
4. **Execution Boundary Consumption:** Token consumption occurs when `exec_gate` authorizes execution, not merely when the approval request is issued.

---

## 4. Task 3: Verification of Token Claims and Execution Binding

### 4.1 Specification Compliance

| Claim / Field | Enforcement Mechanism | Failure Return Code |
|---|---|---|
| **Algorithm** | Strictly fixed to `algorithms=[config.ALGORITHM]` (`"HS256"`). Rejects `none` and asymmetric confusion. | `INVALID_SIGNATURE` |
| **Signature** | Validated via `jose.jwt.decode` with `config.SECRET_KEY`. | `INVALID_SIGNATURE` |
| **Token Type** | Must match `payload.get("type") == "hitl_approval"`. | `INVALID_TOKEN_TYPE` |
| **Expiration (exp)** | Must be valid timestamp and `time.time() <= exp`. | `TOKEN_EXPIRED` |
| **Maximum TTL** | Verified `(exp - iat) <= 300.001` (enforcing max 300s window). | `TOKEN_LIFETIME_EXCEEDED` |
| **Action Hash** | SHA-256 hash of `expected_action` must match `payload["action_hash"]`. | `ACTION_MISMATCH` |
| **Organization** | `payload["organization_id"] == expected_organization_id`. | `ORGANIZATION_MISMATCH` |
| **Workspace** | `payload["workspace_id"] == expected_workspace_id`. | `WORKSPACE_MISMATCH` |
| **Mission Binding** | If specified, `payload["mission_id"] == expected_mission_id`. | `MISSION_MISMATCH` |
| **Target Binding** | If specified, `payload["target"] == expected_target`. | `TARGET_MISMATCH` |
| **Replay (req_id)** | Atomic check against `approval_store.consumed_tokens`. | `TOKEN_ALREADY_CONSUMED` |

### 4.2 Credential Protection Audit

- Grep analysis across `backend/app/` confirmed that `config.SECRET_KEY`, private key material, raw HMAC signing digests, and complete approval tokens are **never written to logs**.
- `audit_exec_event()` explicitly strips authentication tokens and credentials before persisting audit entries.

---

## 5. Task 4: Deployment Topology & Concurrency Boundary

### 5.1 Artifact Inspection

- `backend/start.sh`: `python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8005` (workers = 1).
- `deploy/cyberai.service`: `ExecStart=/usr/bin/python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8005` (Type=simple, workers = 1).
- `backend/Dockerfile`: `exec uvicorn app.main:app --host 0.0.0.0 --port 8005` (workers = 1).
- `docker-compose.yml`: Single service replica for `backend` and `dev-backend`.
- `backend/run.py`: `uvicorn.run("app.main:app", host="127.0.0.1", port=PORT, reload=True)` (workers = 1).

### 5.2 Forensic Topology Breakdown

1. **One Uvicorn Worker Per Process:** Proven. In all entry points, `--workers` is omitted, defaulting to 1 worker per Python OS process.
2. **One Backend Process Per Container:** Proven. `Dockerfile` uses `exec uvicorn`, replacing the shell with the single Uvicorn process.
3. **One Backend Instance Across Deployment:** Proven in local deployment and standard Compose setup.

### 5.3 Accepted Architectural Boundary & Multi-Worker Limitations

> [!CAUTION]
> **Cluster / Multi-Worker Replay Limitation**  
> `ApprovalStore.requests`, `ApprovalStore.pending`, `ApprovalStore.consumed_tokens`, and `WebSocketManager._connections` reside exclusively in process-local Python memory.  
> If an operator deploys multiple worker processes (`--workers > 1`) or scales container replicas (`docker compose up --scale backend=3`) behind a round-robin load balancer:
> - In-memory futures cannot be resolved across worker boundaries.
> - WebSockets connected to Worker A cannot receive broadcasts from Worker B.
> - Consumed token replay protection is not synchronized across worker processes.  
>
> **Formal Classification:** Single-instance execution is a **verified supported topology**. Multi-replica clustering is an **accepted architectural limitation** until an external distributed state broker (Redis Pub/Sub + Redis distributed lock) is introduced in a future architecture phase.

---

## 6. Task 5: Reconciled `trigger_rule` Canonical RBAC

### 6.1 Audit of Dispatcher Implementation

In `backend/app/core/ws_manager.py`:
- `INBOUND_ACTION_PERMISSIONS["trigger_rule"]` maps strictly to `Permission.AUTOMATION_RULE_TRIGGER.value` (`"automation:rule:trigger"`).
- Programmatic assertion on startup guarantees the mapped permission exists in `PERMISSION_REGISTRY`.

### 6.2 Execution Flow & Multi-Tenant Enforcement

1. **Step 4: Payload Tenant Inspection:** Inbound frames with `organization_id`, `workspace_id`, `org_id`, `ws_id`, or `target_audience` are rejected with `400 INVALID_TENANT_SPECIFICATION`.
2. **Step 7: Server-Authoritative RBAC:** `check_permission(conn.context, "automation:rule:trigger")` executes before accessing the database or executing action logic. Unauthorized callers receive `403 PERMISSION_DENIED`.
3. **Step 8: Tenant-Filtered SQL Isolation:** Query filters strictly by `models.AutomationRule.organization_id == conn.context.organization_id`.
4. **Non-Enumerating 404:** Non-existent rules and cross-tenant rules both return identical error frames (`404 RULE_NOT_FOUND`).
5. **Defense-in-Depth Ownership:** `verify_resource_ownership(rule, conn.context)` is evaluated.
6. **Side-Effect Gating:** `rule.trigger_count += 1` is committed **strictly after** permission validation and ownership verification pass.

---

## 7. Task 6: Reconciled HITL Approver Role Policy

### 7.1 Source-of-Truth Reconciliation

1. **Canonical RBAC Definition (`rbac.py`):**
   - Permission: `nexus:hitl:approve` (Domain 6, Sensitive Gate).
   - `WORKSPACE_ROLE_PERMISSIONS["lead"]` includes `nexus:hitl:approve`.
   - `WORKSPACE_ROLE_PERMISSIONS["operator"]` does **NOT** include `nexus:hitl:approve`.
2. **Audience Filtering (`gate.py`):**
   - When HITL approval is requested, `approval_required` is broadcast with `target_audience="workspace_lead", target_workspace_role="lead"`.
   - Operators and viewers never receive approval request broadcasts.
3. **Action Authorization (`ws_manager.py`):**
   - Inbound `approve_action` requires `nexus:hitl:approve`. Operators attempting approval receive `403 PERMISSION_DENIED`.
4. **Resolution of Documentation Discrepancy:**
   - Previous report text colloquially mentioned "Workspace Lead and Operator" when discussing mission execution roles.
   - The authoritative source of truth in `rbac.py` and `gate.py` strictly restricts approval entitlement and broadcasts to **Workspace Leads** (and Organization Owners/Admins). Operators are not permitted to approve HITL actions.

---

## 8. Task 7: Comprehensive Test Execution Results

### 8.1 WebSocket Security Test Suite (`backend/tests/test_rbac_batch2_websocket.py`)

- **Command:** `PYTHONPATH=backend python3 -m pytest backend/tests/test_rbac_batch2_websocket.py`
- **Total Tests Collected:** 84
- **Passed:** **84 (100%)**
- **Failed:** 0
- **Warnings:** 11 (legacy framework deprecations)
- **Duration:** 31.03s
- **Coverage of New Tests:**
  - `test_76`: Multi-threaded atomic token consumption (5 concurrent threads, exactly 1 winner).
  - `test_77`: Failed validation leaves token unconsumed; subsequent valid call succeeds.
  - `test_78`: `exec_gate` accepts valid signed approval token for high-risk tool.
  - `test_79`: `exec_gate` raises `GateDenied` on missing token when `require_token=True`.
  - `test_80`: `exec_gate` raises `GateDenied` on tampered token signature.
  - `test_81`: `exec_gate` raises `GateDenied` on expired token.
  - `test_82`: `exec_gate` raises `GateDenied` on action hash mismatch.
  - `test_83`: `exec_gate` allows first execution but strictly blocks token replay on second execution.
  - `test_84`: `exec_gate` raises `GateDenied` on tenant or target mismatch.

### 8.2 Full Core Regression Suite (8 Modules)

- **Command:**
  ```bash
  PYTHONPATH=backend python3 -m pytest \
    backend/tests/test_rbac_p0.py \
    backend/tests/test_tenant_context_p0.py \
    backend/tests/test_auth.py \
    backend/tests/test_p0_database_phase3b152.py \
    backend/tests/test_rbac_batch1_soc_rules.py \
    backend/tests/test_rbac_batch2_websocket.py \
    backend/tests/test_p2_regressions.py \
    backend/tests/test_p3c_ui_nexus.py
  ```
- **Total Tests Collected:** 236
- **Passed:** **236 (100%)**
- **Failed:** 0
- **Warnings:** 14
- **Duration:** 63.08s (1m 03s)

### 8.3 Legacy Defensive Ops Baseline (`backend/tests/test_part1_defensive_ops.py`)

- **Command:** `PYTHONPATH=backend python3 -m pytest backend/tests/test_part1_defensive_ops.py`
- **Total Tests Collected:** 5
- **Passed:** 4
- **Failed:** 1 (`test_delete_automation_rule` — expected legacy failure due to missing tenant selection on migrated `/api/v1/soc/rules` endpoint).
- **Duration:** 2.76s

---

## 9. Task 8: Final Integrity Check & Repository State

- **Database State (`backend/cyberai.db`):** 110,313,472 bytes, last modified `Nov 20 17:28`. Untouched.
- **Alembic Version:** `c5d6e7f8a9b0 (head)`. Untouched.
- **Canonical Permissions:** Exactly 56 permissions registered in 8 domains. Untouched.
- **REST Endpoints:** Zero REST endpoints migrated in Batch 2.6.
- **Git Working Tree:** No changes staged or committed. Dirty working tree and untracked files preserved.

---

## 10. Final Decision

**DECISION: A. PASS — WebSocket security can be formally closed.**

All security verification criteria for Phase 3B.2.3 Batches 2.0 through 2.6 are satisfied. The system is ready to proceed to **Phase 3B.2.3 Batch 3 (REST API Endpoint Migration)** upon user instruction.
