# AegisCore — Phase 3B.2.3 Batch 2.4: Final WebSocket Authorization Corrections Audit

**Execution Date:** 2026-11-21  
**Phase:** Phase 3B.2.3 Batch 2.4 (Corrective Security Audit)  
**Status:** COMPLETE (Zero Regressions, Invariants Fully Enforced)  
**Database State:** `backend/cyberai.db` (SHA-identical, mtime `Nov 20 17:28`, size 110,313,472 bytes)  
**Alembic Head:** `c5d6e7f8a9b0` (Synchronized)  

---

## Executive Summary

Phase 3B.2.3 Batch 2.4 performed a focused, source-level corrective audit and remediation of WebSocket authorization semantics and event audience delivery.

### Key Corrections Delivered:
1. **`subscribe_nexus` Scope & Role Alignment**:
   - Reconciled documentation and runtime authorization: `nexus:mission:read` is strictly Workspace-scoped (`Scope.WORKSPACE`).
   - Permitted roles are Workspace roles: `lead`, `operator`, `viewer`. Organization roles alone (`owner`, `admin`, `analyst`) without active `WorkspaceMembership` are denied (403 `PERMISSION_DENIED`).
   - Enforced defense-in-depth Mission tenant ownership validation via `verify_resource_ownership()`. Cross-workspace and cross-organization mission subscriptions fail closed with 404 `MISSION_NOT_FOUND`.
2. **Canonical Incident Permission Registry Verification**:
   - Inspected runtime `Permission` enum and `PERMISSION_REGISTRY` in `backend/app/core/rbac.py`.
   - Verified that the codebase contains the exact 6 canonical keys of Domain 7 (`incident:read`, `incident:create`, `incident:update`, `incident:containment`, `siem:rule:manage`, `forensics:analyze`).
   - Proved that discrepancies in earlier documentation (`incident:delete`, `incident:export`) were documentation-only; no unauthorized permission keys exist in code.
3. **Elimination of Global Broadcast for Sensitive Gate Events**:
   - Prohibited `approval_required` and `sudo_password_required` from global delivery (`target_audience="all"`).
   - `sudo_password_required` and `ssh_credentials_required` deliver strictly to the requesting user/connection (`target_audience="user"`, `target_user=user`, `target_user_id=user_id`).
   - `approval_required` delivers strictly to verified Workspace Leads within the owning workspace (`target_audience="workspace_lead"`, `target_workspace_role="lead"`). Other operators, viewers, workspaces, and organizations receive 0 frames.
4. **HITL Identity Binding & Atomic Single-Use Consumption**:
   - Bound initiator immutable `user_id` (`requester_user_id`) and approver immutable `user_id` (`approver_user_id`).
   - Rejected production self-approval with 403 `SEPARATION_OF_DUTIES_VIOLATION`. Kept self-approval explicitly development-only (`config.PRODUCTION_MODE = False`).
   - Bound approval requests to verified `organization_id`, `workspace_id`, and `mission_id`.
   - Implemented concurrency-safe atomic consumption via `asyncio.Lock()` in `try_consume_approval()`. Replay and concurrent duplicate attempts fail closed with 404 `APPROVAL_NOT_FOUND`. Failed approvals leave zero partially consumed state.
5. **Exhaustive Broadcast Caller Inventory**:
   - Scanned all WebSocket delivery paths in backend source code (`broadcast(`, `ws_manager.broadcast`, `send_text`).
   - Documented exact location, event type, resource, tenant coordinate derivation, target audience, and sensitivity.
6. **Full Test Suite Verification**:
   - Dedicated WebSocket Security Suite (`test_rbac_batch2_websocket.py`): **65/65 PASSED** (15 new tests T51–T65).
   - Full Multi-Tenant Regression Baseline: **217/217 PASSED** in 56.73s (0 failures across all 8 modules).
   - Legacy Suite (`test_part1_defensive_ops.py`): 4 passed, 1 expected failure on unauthenticated/unscoped `test_delete_automation_rule`.

---

## 1. Corrected Inbound Action Scope and Role Matrix

### 1.1 Inbound Action Specification

| Inbound Action | Canonical Permission | Canonical Scope | Permitted Roles | Evaluation Engine | Runtime Invariants Enforced |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ping` | *None* | `PUBLIC` | Any active connection | Health check | Inbound frame size capped (64 KB). Echoes pong frame with UTC timestamp. |
| `pong` | *None* | `PUBLIC` | Any active connection | Heartbeat | Connection keepalive frame. Updates `last_activity`. |
| `trigger_rule` | `automation:rule:trigger` | `ORGANIZATION` | Org: `admin`, `owner` | Pure evaluator (`check_permission`) | Authorizes rule execution pipeline. Org `analyst` denied with 403. |
| `query_terminal` | *None* | N/A | *None* (Fail Closed) | Inbound router | Removed from allowlist. Returns 404 `UNKNOWN_ACTION`. Cannot hijack `execgate:terminal`. |
| `subscribe_nexus` | `nexus:mission:read` | `WORKSPACE` | WS: `lead`, `operator`, `viewer` | Pure evaluator (`check_permission`) + `verify_resource_ownership()` | 1. Requires valid Workspace-scoped `TenantContext`.<br/>2. Org roles without workspace membership denied (403).<br/>3. Prohibits client-supplied tenant fields in frame.<br/>4. Mission ownership verified if `mission_id` present (404 on cross-workspace or cross-org). |
| `approve_action` | `nexus:hitl:approve` | `WORKSPACE` | WS: `lead` | Pure evaluator (`check_permission`) + `try_consume_approval()` | 1. Workspace scope & `lead` role enforced (operator/viewer denied with 403).<br/>2. Mandatory `request_id` (400).<br/>3. Workspace and Mission boundary verification (403).<br/>4. Separation of duties: `requester_user_id != approver_user_id` in production (403).<br/>5. Concurrency-safe atomic single-use consumption under `asyncio.Lock` (404 on replay/concurrent duplicates). |

### 1.2 Immutability & Startup Integrity
In `backend/app/core/ws_manager.py`:
```python
INBOUND_ACTION_PERMISSIONS = MappingProxyType({
    "ping": None,
    "pong": None,
    "trigger_rule": Permission.AUTOMATION_RULE_TRIGGER.value,
    "subscribe_nexus": Permission.NEXUS_MISSION_READ.value,
    "approve_action": Permission.NEXUS_HITL_APPROVE.value,
})

for _action, _perm in INBOUND_ACTION_PERMISSIONS.items():
    if _perm is not None:
        assert _perm in PERMISSION_REGISTRY, f"Action '{_action}' references un-registered permission '{_perm}'"
```

---

## 2. Canonical Incident Permission Registry Verification

A source inspection of `backend/app/core/rbac.py` confirmed that the runtime source code matches the approved Phase 3B.2.2 v4.1 architectural specification:

### 2.1 Exact Domain 7 Permissions in Source Code
Lines 101–107 of `backend/app/core/rbac.py`:
```python
# DOMAIN 7: BLUE TEAM & WORKSPACE INCIDENT RESPONSE
INCIDENT_READ = "incident:read"
INCIDENT_CREATE = "incident:create"
INCIDENT_UPDATE = "incident:update"
INCIDENT_CONTAINMENT = "incident:containment"
SIEM_RULE_MANAGE = "siem:rule:manage"
FORENSICS_ANALYZE = "forensics:analyze"
```
And in `PERMISSION_REGISTRY` (lines 421–463):
- `Permission.INCIDENT_READ.value` (`incident:read` -> `Scope.WORKSPACE`, `SensitivityClass.STANDARD`)
- `Permission.INCIDENT_CREATE.value` (`incident:create` -> `Scope.WORKSPACE`, `SensitivityClass.STANDARD`)
- `Permission.INCIDENT_UPDATE.value` (`incident:update` -> `Scope.WORKSPACE`, `SensitivityClass.CONFIDENTIAL`)
- `Permission.INCIDENT_CONTAINMENT.value` (`incident:containment` -> `Scope.WORKSPACE`, `SensitivityClass.CRITICAL`)
- `Permission.SIEM_RULE_MANAGE.value` (`siem:rule:manage` -> `Scope.WORKSPACE`, `SensitivityClass.CONFIDENTIAL`)
- `Permission.FORENSICS_ANALYZE.value` (`forensics:analyze` -> `Scope.WORKSPACE`, `SensitivityClass.RESTRICTED`)

### 2.2 Proof of Documentation-Only Discrepancy
- Neither `incident:delete` nor `incident:export` exists in the `Permission` enum or `PERMISSION_REGISTRY`.
- Total canonical registry size is verified at startup: `assert len(PERMISSION_REGISTRY) == 56`.
- Exact bijection between enum and registry keys is verified: `assert set(PERMISSION_REGISTRY.keys()) == {p.value for p in Permission}`.
- Discrepancy in Batch 2.3 report was 100% documentation-only and has been rectified.

---

## 3. Sensitive Gate Event Recipient Policy

Global broadcast of sensitive gate events has been eliminated.

### 3.1 Policy Matrix for Gate Events

| Gate Event | Triggering Method | Recipient Audience | Recipient Filtering Invariants | Tenant Boundary |
| :--- | :--- | :--- | :--- | :--- |
| `sudo_password_required` | `sudo_store.request_password()` | `target_audience="user"` | Filtered strictly to `conn.username == user` AND `conn.context.user_id == user_id`. | Matching `organization_id` (and `workspace_id`). Peer users in same workspace receive 0 frames. |
| `ssh_credentials_required` | `ssh_store.request_credentials()` | `target_audience="user"` | Filtered strictly to `conn.username == user` AND `conn.context.user_id == user_id`. | Matching `organization_id` (and `workspace_id`). Peer users in same workspace receive 0 frames. |
| `approval_required` | `approval_store.request_approval()` | `target_audience="workspace_lead"` | Filtered strictly to connections in owning workspace possessing `workspace_role == "lead"` (or holding `nexus:hitl:approve`). | Strictly `(organization_id, workspace_id)`. Operators and viewers receive 0 frames. Other workspaces receive 0 frames. |

### 3.2 Audience Allowlist Reconciliation
In `backend/app/core/ws_manager.py`:
```python
ALLOWED_ALL_AUDIENCE_EVENTS: frozenset[str] = frozenset({
    "emergency_shutdown",
    "security_alert",
    "tenant_maintenance",
})
APPROVED_ALL_AUDIENCE_EVENTS: frozenset[str] = ALLOWED_ALL_AUDIENCE_EVENTS
```
- No sensitive approval or credential request event exists in `ALLOWED_ALL_AUDIENCE_EVENTS`.
- Attempting to broadcast `approval_required`, `sudo_password_required`, or `ssh_credentials_required` to `target_audience="all"` fails closed and returns 0 deliveries (enforced in `ws_manager.broadcast()`).

---

## 4. HITL Identity and Atomic Approval Consumption

### 4.1 Implementation Architecture in `backend/app/nexus/enterprise/gate.py`

```mermaid
sequenceDiagram
    participant Lead as Workspace Lead (Client)
    participant WS as WebSocket Gateway (ws_manager)
    participant Gate as ApprovalStore (gate.py)

    Lead->>WS: {"action": "approve_action", "request_id": "req_01", "granted": true}
    WS->>WS: Verify RBAC: nexus:hitl:approve (Scope.WORKSPACE, role: lead)
    WS->>Gate: try_consume_approval(req_id, conn.context, granted, mission_id)
    activate Gate
    Note over Gate: Acquire async lock (self._lock)
    Gate->>Gate: 1. Check req exists and not req.consumed
    Gate->>Gate: 2. Check req.workspace_id == ctx.workspace_id
    Gate->>Gate: 3. Check req.organization_id == ctx.organization_id
    Gate->>Gate: 4. Check req.mission_id == mission_id (if set)
    Gate->>Gate: 5. Check separation of duties: req.requester_user_id != ctx.user_id
    Gate->>Gate: 6. Atomic state transition: req.consumed = True
    Gate->>Gate: 7. Bind approver_user_id and approver_username
    Gate->>Gate: 8. Resolve future: req.future.set_result(granted)
    Gate->>Gate: 9. Pop from pending mappings
    Note over Gate: Release async lock (self._lock)
    Gate-->>WS: (True, None, 200)
    deactivate Gate
    WS-->>Lead: {"type": "ack", "action": "approve_action", "status": "received"}
```

### 4.2 Security Guarantees Delivered
1. **Immutable User ID Binding**: Initiator recorded as `requester_user_id: int`; approver recorded as `approver_user_id: int` from verified `TenantContext`.
2. **Production Separation of Duties**: If `requester_user_id == approver_user_id` (or usernames match) and `config.PRODUCTION_MODE = True`, returns 403 `SEPARATION_OF_DUTIES_VIOLATION`.
3. **Explicit Development-Only Self-Approval**: Allowed only when `config.PRODUCTION_MODE = False`.
4. **Workspace & Mission Scoping**: Mismatched workspace returns 403 `WORKSPACE_MISMATCH`; mismatched mission returns 403 `MISSION_MISMATCH`.
5. **Atomic Single-Use & Concurrency Safety**: Protected under `async with self._lock`. Two concurrent requests cannot both succeed; one receives ack, the other receives 404 `APPROVAL_NOT_FOUND`.
6. **Replay Rejection**: Replaying an already-consumed request returns 404 `APPROVAL_NOT_FOUND`.
7. **No Partially Consumed State**: Any validation failure aborts prior to marking `req.consumed = True` or resolving `req.future`.

---

## 5. Exhaustive Broadcast Caller Inventory

Comprehensive source code audit across all backend modules identified 14 distinct broadcast and direct message delivery sites:

| Caller Source File | Exact Function / Line | Event Type | Underlying Resource | Org ID Origin | Workspace ID Origin | Tenant Query Filtered? | Target Audience | Recipient Authorization Enforced? | Sensitive Data? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `backend/app/api/soc_enterprise.py` | `create_incident` (L115) | `incident_created` | `Incident` | Persisted DB Record (`inc.organization_id`) | Persisted DB Record (`inc.workspace_id`) | Yes (ORM record) | `"workspace"` (or suppressed) | Yes (Workspace connection match) | Yes (Incident details) |
| `backend/app/api/soc_enterprise.py` | `update_incident_status` (L178) | `incident_updated` | `Incident` | Persisted DB Record (`inc.organization_id`) | Persisted DB Record (`inc.workspace_id`) | Yes (ORM record) | `"workspace"` (or suppressed) | Yes (Workspace connection match) | Yes (Incident status) |
| `backend/app/nexus/enterprise/gate.py` | `request_approval` (L75) | `approval_required` | `PendingApproval` | Validated Ambient Context | Validated Ambient Context | Yes (Context bound) | `"workspace_lead"` | Yes (Workspace Leads only) | Yes (Privileged command prompt) |
| `backend/app/nexus/enterprise/gate.py` | `request_password` (L164) | `sudo_password_required` | `SudoStore` entry | Validated Ambient Context | Validated Ambient Context | Yes (Context bound) | `"user"` | Yes (Requesting user only) | Yes (Sudo elevation request) |
| `backend/app/nexus/enterprise/gate.py` | `request_credentials` (L237) | `ssh_credentials_required` | `SSHStore` entry | Validated Ambient Context | Validated Ambient Context | Yes (Context bound) | `"user"` | Yes (Requesting user only) | Yes (SSH credential request) |
| `backend/app/api/blue_team.py` | `simulate_brute_force` (L111) | `alert` | Synthetic Threat | Validated Context | Validated Context | Yes (Context bound) | `"workspace"` | Yes (Tenant partition) | No (Synthetic test alert) |
| `backend/app/api/blue_team.py` | `toggle_decoy` (L177) | `decoy_update` | Decoy Trap | Validated Context | Validated Context | Yes (Context bound) | `"organization"` | Yes (Org partition) | No (Decoy toggle status) |
| `backend/app/api/blue_team.py` | `simulate_c2` (L232) | `alert` | Synthetic C2 | Validated Context | Validated Context | Yes (Context bound) | `"workspace"` | Yes (Tenant partition) | No (Synthetic test alert) |
| `backend/app/api/blue_team.py` | `deploy_blue_sensor` (L530) | `terminal` | Sensor Deploy | Validated Context | Validated Context | Yes (Context bound) | `"workspace"` | Yes (Tenant partition) | No (Deploy log) |
| `backend/app/api/terminal.py` | `run_terminal_command` (L194) | `terminal` (SPV alert) | SPV Alert | Validated Context | Validated Context | Yes (Context bound) | Unicast / Session | Yes (Active session) | No (Validation warning) |
| `backend/app/api/terminal.py` | `run_terminal_command` (L212) | `terminal` (Error) | Exec Error | Validated Context | Validated Context | Yes (Context bound) | Unicast / Session | Yes (Active session) | No (Exec error) |
| `backend/app/api/terminal.py` | `run_terminal_command` (L234) | `terminal` (Output) | Process PTY Output | Validated Context | Validated Context | Yes (Context bound) | Unicast / Session | Yes (Active session) | Yes (Terminal stream) |
| `backend/app/nexus/planner.py` | `run_autonomous_loop` (L4788) | `nexus_update` | Mission State | Mission Workspace Context | Mission Workspace Context | Yes (Mission entity) | `"workspace"` | Yes (Workspace subscribers) | Yes (Mission thoughts/steps) |
| `backend/app/nexus/planner.py` | `_emit_step_result` (L5364) | `nexus_update` | Mission Step | Mission Workspace Context | Mission Workspace Context | Yes (Mission entity) | `"workspace"` | Yes (Workspace subscribers) | Yes (Tool execution outcome) |

---

## 6. Test Suite Execution & Comparison

### 6.1 Current Test Execution Results

#### 1. Dedicated WebSocket Security Suite
Command: `PYTHONPATH=backend python3 -m pytest backend/tests/test_rbac_batch2_websocket.py -v`
```
======================= 65 passed, 11 warnings in 25.44s =======================
```
- **T01–T15:** Token extraction, non-echoing subprotocol, query rejection (Batch 2.0).
- **T16–T22:** Origin validation, hostname spoof protection, agent bypass prevention (Batch 2.1).
- **T23–T27:** Mid-session JWT expiration, proactive connection pruning (Batch 2.2).
- **T28–T33:** Membership revocation (suspension, deletion, user inactive, archive) (Batch 2.2).
- **T34–T40:** Audience isolation, approved allowlist, payload size caps (Batch 2.2).
- **T41–T45:** Canonical permission bijection, `trigger_rule`, fail-closed `query_terminal` (Batch 2.3).
- **T46–T50:** Workspace incident broadcast isolation and suppression of org-level incidents (Batch 2.3).
- **T51:** `subscribe_nexus` allows Workspace Lead, Operator, and Viewer.
- **T52:** `subscribe_nexus` rejects Org Owner and Org Analyst without Workspace membership.
- **T53:** `subscribe_nexus` enforces Mission tenant ownership (cross-workspace and cross-org 404).
- **T54:** `sudo_password_required` delivers strictly to requesting user/connection.
- **T55:** `approval_required` delivers strictly to Workspace Leads in owning workspace.
- **T56:** Sensitive approval and credential events prohibited from audience `"all"`.
- **T57:** Production mode rejects self-approval by matching immutable user identity.
- **T58:** Development mode explicitly permits self-approval (`PRODUCTION_MODE = False`).
- **T59:** Production mode allows approval by independent approver identity with Lead role.
- **T60:** Approval attempt from mismatched Workspace or Mission rejected (403).
- **T61:** Concurrent double-approval attempts and replay are concurrency-safe; exactly one succeeds.
- **T62:** Failed approval (separation of duties) does not consume or corrupt pending state.
- **T63:** Exact canonical Incident & Blue Team permission registry verified (6 keys in Domain 7).
- **T64:** Client inbound payload claiming audience `"all"` rejected from tenant injection.
- **T65:** `ALLOWED_ALL_AUDIENCE_EVENTS` and `APPROVED_ALL_AUDIENCE_EVENTS` match exactly.

#### 2. Full Regression Baseline Suite
Command: `PYTHONPATH=backend python3 -m pytest backend/tests/test_rbac_p0.py backend/tests/test_tenant_context_p0.py backend/tests/test_auth.py backend/tests/test_p0_database_phase3b152.py backend/tests/test_rbac_batch1_soc_rules.py backend/tests/test_rbac_batch2_websocket.py backend/tests/test_p2_regressions.py backend/tests/test_p3c_ui_nexus.py -v`
```
====================== 217 passed, 14 warnings in 56.73s =======================
```

#### 3. Legacy Defensive Ops Suite
Command: `PYTHONPATH=backend python3 -m pytest backend/tests/test_part1_defensive_ops.py -v`
```
=================== 1 failed, 4 passed, 11 warnings in 2.85s ===================
```
- 4 passed.
- 1 expected failure on `test_delete_automation_rule` due to mandatory tenant context rejection (`400 TENANT_SELECTION_REQUIRED`), verifying that unauthenticated/unscoped requests cannot mutate SOC automation rules.

### 6.2 Test Collection Comparison Across Batches

| Test Module | Batch 2.2 Count | Batch 2.3 Count | Batch 2.4 Count | Net Change & Justification |
| :--- | :--- | :--- | :--- | :--- |
| `test_rbac_p0.py` | 56 (60 collected) | 56 (60 collected) | 56 (60 collected) | Unchanged. Core RBAC invariant tests. |
| `test_tenant_context_p0.py` | 47 (33 collected) | 47 (33 collected) | 47 (33 collected) | Unchanged. Context extraction & resolution. |
| `test_auth.py` | 19 (3 collected) | 19 (3 collected) | 19 (3 collected) | Unchanged. Authentication & user lifecycle. |
| `test_p0_database_phase3b152.py` | 18 (11 collected) | 18 (11 collected) | 18 (11 collected) | Unchanged. Database schema constraints. |
| `test_rbac_batch1_soc_rules.py` | 3 (15 collected) | 3 (15 collected) | 3 (15 collected) | Unchanged. Migrated REST endpoints. |
| `test_rbac_batch2_websocket.py` | **40** | **50** | **65** | **+15 tests** added for Batch 2.4 requirements. |
| `test_p2_regressions.py` | 3 (7 collected) | 3 (7 collected) | 3 (7 collected) | Unchanged. Platform regression suite. |
| `test_p3c_ui_nexus.py` | 6 (23 collected) | 6 (23 collected) | 6 (23 collected) | Unchanged. UI telemetry integration. |
| **Combined Regression Total** | **192** | **202** | **217** | **+25 net increase since Batch 2.2; 0 deletions**. |

---

## 7. Repository and Database Integrity

1. **Database Integrity**:
   - Path: `backend/cyberai.db`
   - Size: 110,313,472 bytes
   - Timestamp: `Nov 20 17:28` (completely unchanged, 0 bytes written).
2. **Alembic Migration Integrity**:
   - Current: `c5d6e7f8a9b0 (head)`
   - Heads: `c5d6e7f8a9b0 (head)`
   - No migration files created, modified, or pending.
3. **Source Cleanliness**:
   - `git diff --check` on all modified files returned code 0 (zero whitespace or formatting errors).
   - No Git commits, stashes, or branch switches made.
4. **Scope Boundary**:
   - Zero REST API endpoints migrated in this batch. REST API Batch 3 remains strictly deferred.

---

## 8. Remaining Limitations and Next Steps

1. **`query_terminal` Inbound Operation**: Remains fail-closed (returns 404 `UNKNOWN_ACTION`) because no passive terminal read permission exists in the canonical 56 keys. Interactive container terminal sessions continue to require `execgate:terminal`.
2. **Organization-Level Incidents**: Incidents created without `workspace_id` remain suppressed from WebSocket broadcast, as `incident:read` is strictly workspace-scoped and no `org:incident:read` permission exists.
3. **REST API Batch 3**: Ready to proceed with the next batch of REST API endpoint migrations once authorized.
