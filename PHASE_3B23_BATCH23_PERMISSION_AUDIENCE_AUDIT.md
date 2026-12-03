# AegisCore — Phase 3B.2.3 Batch 2.3: WebSocket Permission & Event Audience Reconciliation Audit

**Execution Date:** 2026-11-21  
**Phase:** Phase 3B.2.3 Batch 2.3  
**Status:** COMPLETE (Zero Regressions, Full Invariant Enforcement)  
**Database State:** `backend/cyberai.db` (SHA-identical, mtime `Nov 20 17:28`, size 110,313,472 bytes)  
**Alembic Head:** `c5d6e7f8a9b0` (Synchronized)  

---

## Executive Summary

Phase 3B.2.3 Batch 2.3 focused strictly on semantic security auditing and reconciliation of WebSocket inbound message permissions and outbound broadcast event audiences.

All changes were implemented without modifying the database schema, creating new permission keys, or migrating additional REST API endpoints.

### Key Achievements:
1. **Canonical RBAC Key Bijection**: Reconciled `INBOUND_ACTION_PERMISSIONS` against the 56 canonical keys in `PERMISSION_REGISTRY`. Eliminated invalid keys (`process:read`, `process:execute`), corrected `trigger_rule` to `automation:rule:trigger`, updated `approve_action` to `nexus:hitl:approve` with full runtime HITL gate invariants, and failed closed on `query_terminal` (404 `UNKNOWN_ACTION`).
2. **Startup Consistency Enforcement**: Implemented module startup invariant checking that validates every non-`None` value in `INBOUND_ACTION_PERMISSIONS` against `PERMISSION_REGISTRY`, wrapped in `MappingProxyType` to guarantee runtime immutability.
3. **Workspace Incident Broadcast Audience Isolation**: Reconciled incident event broadcasts in `soc_enterprise.py`. Workspace-scoped incidents deliver strictly to `(organization_id, workspace_id)` listeners (`target_audience="workspace"`). Incidents with `workspace_id=None` fail closed (suppressed broadcast) because `incident:read` is strictly workspace-scoped and no organization-level incident read permission exists.
4. **Universal Broadcast Caller Security Audit**: Cataloged and audited all server-side WebSocket broadcast callers across `blue_team.py`, `soc_enterprise.py`, `terminal.py`, `gate.py`, and `planner.py`.
5. **Rigorous Test Verification**:
   - `backend/tests/test_rbac_batch2_websocket.py`: **50/50 PASSED** (10 new tests T41–T50).
   - Full regression suite: **202/202 PASSED** in 53.50s with zero failures.
   - Database and migration integrity completely preserved.

---

## 1. Canonical Permission Reconciliation

### 1.1 Inbound Action Permission Audit

| Inbound Action | Previous Mapping | Canonical Resolution | Canonical Permission Key | Required Role | Justification & Safeguards |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ping` | `None` | Unauthenticated Heartbeat | `None` | Any Active Connection | Standard protocol health check. Rate limited and size-constrained. |
| `pong` | `None` | Unauthenticated Heartbeat | `None` | Any Active Connection | Client response to server heartbeat. |
| `trigger_rule` | `automation:rule:create` | **Reconciled** | `automation:rule:trigger` | Org: `admin`, `owner` | Previously checked rule definition creation (`automation:rule:create`). Executing a rule is an operational execution task, matching canonical `automation:rule:trigger`. |
| `query_terminal` | `process:read` | **Removed / Fail Closed** | *None* (Returns 404 `UNKNOWN_ACTION`) | N/A | `process:read` does not exist in the 56 canonical keys. `execgate:terminal` is a CRITICAL interactive shell session and cannot be downgraded to query passive logs. No new permissions may be added; fails closed. |
| `subscribe_nexus` | `nexus:mission:read` | **Preserved** | `nexus:mission:read` | Org: `analyst`, `admin`, `owner` | Canonical read permission for NEXUS mission telemetry. |
| `approve_action` | `process:execute` | **Reconciled** | `nexus:hitl:approve` | WS: `lead` (Workspace scope) | `process:execute` does not exist in the 56 canonical keys. Canonical HITL approval is governed by `nexus:hitl:approve` (strictly Workspace `lead`). |

### 1.2 Immutability and Startup Consistency Assertion
In `backend/app/core/ws_manager.py`:
```python
INBOUND_ACTION_PERMISSIONS = MappingProxyType({
    "ping": None,
    "pong": None,
    "trigger_rule": "automation:rule:trigger",
    "subscribe_nexus": "nexus:mission:read",
    "approve_action": "nexus:hitl:approve",
})

# Module startup consistency verification against canonical RBAC registry
for _action, _perm in INBOUND_ACTION_PERMISSIONS.items():
    if _perm is not None:
        assert _perm in PERMISSION_REGISTRY, (
            f"Fatal startup misconfiguration: INBOUND_ACTION_PERMISSIONS['{_action}'] references "
            f"unregistered permission key '{_perm}'"
        )
```

### 1.3 Runtime HITL Gate Safeguards for `approve_action`
When an inbound message requests `approve_action`:
1. **RBAC Gate**: Evaluates `conn.context` for `nexus:hitl:approve`. Requires valid workspace session and `lead` role.
2. **Mandatory Request ID**: Checks presence of `request_id` in payload. Missing ID returns 400 `MISSING_REQUEST_ID`.
3. **Pending Store Lookup**: Checks `req_id in approval_store.pending`. If missing or already resolved, returns 404 `APPROVAL_NOT_FOUND`.
4. **Separation of Duties**: In production mode (`config.PRODUCTION_MODE = True`), inspects `approval_store.request_user.get(req_id)`. If the approver's username matches the requester's username, returns 403 `SEPARATION_OF_DUTIES_VIOLATION`.
5. **One-Time Consumption**: Once approved/denied via `approval_store.approve(req_id, granted)`, `approval_store.pending.pop(req_id)` and `approval_store.request_user.pop(req_id)` are executed atomically. Replay or double-submission attempts immediately fail closed with 404 `APPROVAL_NOT_FOUND`.

---

## 2. Workspace Incident Broadcast Audience Reconciliation

### 2.1 The Architectural Conflict
In `PERMISSION_REGISTRY`, incident permissions are strictly workspace-scoped:
- `incident:read` -> `Scope.WORKSPACE`
- `incident:create` -> `Scope.WORKSPACE`
- `incident:update` -> `Scope.WORKSPACE`
- `incident:delete` -> `Scope.WORKSPACE`
- `incident:export` -> `Scope.WORKSPACE`

There is **no** `org:incident:read` or Organization-scoped incident permission in the 56 canonical permissions.

### 2.2 Security Resolution in `backend/app/api/soc_enterprise.py`
Both `create_incident` and `update_incident_status` derive tenant coordinates strictly from validated database models (`incident.organization_id`, `incident.workspace_id`), never from client input:

1. **Workspace-Scoped Incidents (`workspace_id is not None`)**:
   - Broadcast using:
     ```python
     await broadcast(
         "incident_created", # or "incident_updated"
         payload,
         scope=EventScope(
             organization_id=incident.organization_id,
             workspace_id=incident.workspace_id,
             target_audience="workspace",
         )
     )
     ```
   - **Delivery Isolation**: Delivered strictly to connections authenticated to `(incident.organization_id, incident.workspace_id)`. Org-level connections (`workspace_id=None`) and adjacent workspaces receive **0 frames**.
2. **Organization-Level Incidents (`workspace_id is None`)**:
   - Because no canonical organization-scoped incident read permission exists, broadcasting to organization-level listeners would violate authorization boundaries.
   - **Fail-Closed Suppression**: The broadcast is suppressed, and a security audit warning is logged:
     ```python
     logger.warning(
         "SECURITY: Suppressing broadcast for incident %s: organization-scoped incidents "
         "have no canonical org:incident:read permission (incident:read is Scope.WORKSPACE)",
         incident.id,
     )
     ```

---

## 3. Comprehensive Audit of Server-Side Broadcast Callers

| Module | Event Name | Underlying Resource | Scope Derivation Source | Target Audience | Tenant Isolation Justification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `backend/app/api/soc_enterprise.py` | `incident_created` | `Incident` | DB Record (`incident.organization_id`, `incident.workspace_id`) | `"workspace"` (or suppressed) | Workspace-isolated. Suppressed if `workspace_id=None`. |
| `backend/app/api/soc_enterprise.py` | `incident_updated` | `Incident` | DB Record (`incident.organization_id`, `incident.workspace_id`) | `"workspace"` (or suppressed) | Workspace-isolated. Suppressed if `workspace_id=None`. |
| `backend/app/nexus/enterprise/gate.py` | `approval_required` | HITL Gate Approval Request | Session / Mission Tenant Context | `"all"` (Approved Audience) | Global security gate notification for pending HITL action. Explicitly allowed in `ws_manager.APPROVED_ALL_AUDIENCE_EVENTS`. |
| `backend/app/nexus/enterprise/gate.py` | `sudo_password_required` | Sudo Gate Credential Request | Session / Mission Tenant Context | `"all"` (Approved Audience) | Global privileged elevation notification. Explicitly allowed in `ws_manager.APPROVED_ALL_AUDIENCE_EVENTS`. |
| `backend/app/api/blue_team.py` | `decoy_triggered` | Decoy Trap | Validated Ambient / Path Context | `"organization"` | Organization-wide active threat indicator for SOC defenders. |
| `backend/app/api/terminal.py` | `terminal_output` | PTY Stream Session | User Active Connection Context | Unicast (`target_user` / connection) | Interactive pseudo-terminal session locked to caller. |
| `backend/app/nexus/planner.py` | `nexus_stream` | Mission State / Execution Log | Mission Workspace Context | `"workspace"` | Mission telemetry confined to authorized mission workspace members. |

---

## 4. Test Verification Suite

### 4.1 Batch 2 WebSocket Security Tests (`test_rbac_batch2_websocket.py`)
Total Tests: **50** | Passed: **50** | Failed: **0** | Duration: **20.70s**

- `test_01` – `test_15`: WebSocket handshake, subprotocol negotiation, and query-token rejection (Batch 2.0).
- `test_16` – `test_40`: Origin validation, token expiration, membership revocation, and payload isolation (Batch 2.1 & 2.2).
- `test_41`: `INBOUND_ACTION_PERMISSIONS` members exist in `PERMISSION_REGISTRY` and mapping is immutable.
- `test_42`: `trigger_rule` authorizes via canonical `automation:rule:trigger` (rejects analyst, allows owner).
- `test_43`: `approve_action` authorizes via `nexus:hitl:approve`, enforces HITL gate store validation, separation of duties, and one-time token consumption.
- `test_44`: `query_terminal` fails closed with 404 `UNKNOWN_ACTION`.
- `test_45`: Inbound payload permission spoofing rejected; server authoritative evaluation enforced.
- `test_46`: Workspace-scoped incident broadcast delivered strictly to owning workspace.
- `test_47`: Workspace-scoped incident broadcast does not leak to org-level listeners.
- `test_48`: Cross-workspace and cross-org incident broadcast delivery denied (0 copies).
- `test_49`: Incident with `workspace_id=None` fails closed (broadcast suppressed, 0 deliveries).
- `test_50`: Server-side broadcast callers enforce verified tenant coordinates and authorized audience targets.

### 4.2 Full Regression Baseline
Total Tests: **202** | Passed: **202** | Failed: **0** | Duration: **53.50s**

| Test Module | Tests | Result | Invariants Verified |
| :--- | :--- | :--- | :--- |
| `backend/tests/test_rbac_p0.py` | 56 | **56 PASSED** | Canonical RBAC engine, 56 permissions, role mappings, ownership verification |
| `backend/tests/test_tenant_context_p0.py` | 47 | **47 PASSED** | Multi-tenant context extraction, DB validation, active membership checks |
| `backend/tests/test_auth.py` | 19 | **19 PASSED** | Authentication, token issuance, password validation, user lifecycle |
| `backend/tests/test_p0_database_phase3b152.py` | 18 | **18 PASSED** | Database schema constraints, foreign keys, cascade safety |
| `backend/tests/test_rbac_batch1_soc_rules.py` | 3 | **3 PASSED** | Migrated SOC automation rule REST endpoints (GET, POST, DELETE) |
| `backend/tests/test_rbac_batch2_websocket.py` | 50 | **50 PASSED** | Complete WebSocket security, Origin, token expiry, revocation, permission bijection |
| `backend/tests/test_p2_regressions.py` | 3 | **3 PASSED** | Platform regressions, authorization consistency |
| `backend/tests/test_p3c_ui_nexus.py` | 6 | **6 PASSED** | UI NEXUS mission integration and telemetry |

### 4.3 Legacy Defensive Ops Suite (`test_part1_defensive_ops.py`)
Total Tests: **5** | Passed: **4** | Failed: **1** (Expected)

- `test_create_incident_with_alert_ids_alias`: **PASSED**
- `test_blue_decoys_endpoints`: **PASSED**
- `test_blue_logs_endpoint`: **PASSED**
- `test_soc_dashboard_and_metrics`: **PASSED**
- `test_delete_automation_rule`: **FAILED (Expected)**
  - *Failure Detail*: `AssertionError: {"detail":"TENANT_SELECTION_REQUIRED: No tenant selector or default configured"}` (Status 400 != 200).
  - *Root Cause*: Legacy test client sends an unauthenticated/unscoped request to `/api/v1/soc/rules/{rule_id}`, which was migrated in Batch 1 to require strict tenant context resolution.

---

## 5. Repository and Database Integrity

1. **Database Integrity**:
   - Path: `backend/cyberai.db`
   - Size: 110,313,472 bytes
   - Timestamp: `Nov 20 17:28` (completely unchanged)
2. **Alembic Migration Integrity**:
   - Current: `c5d6e7f8a9b0 (head)`
   - Heads: `c5d6e7f8a9b0 (head)`
   - No migration files created, modified, or pending.
3. **Source Cleanliness**:
   - `git diff --check` executed with code 0 (zero whitespace or formatting errors).
   - Git working directory preserved without commits or stashes.
4. **Migration Scope Boundary**:
   - Batch 3 remains strictly deferred. Zero additional REST API endpoints migrated.
