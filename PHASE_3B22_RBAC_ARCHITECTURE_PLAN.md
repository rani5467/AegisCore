# AEGISCORE — PHASE 3B.2.2 ARCHITECTURE PLAN & SPECIFICATION (FINAL AUTHORITATIVE REVISION)
## Centralized Role-Based Access Control (RBAC) Permission Engine

**Document Reference:** `PHASE_3B22_RBAC_ARCHITECTURE_PLAN.md`  
**Milestone:** Phase 3B.2.2 — Centralized RBAC Permission Engine Architecture & Implementation Contract  
**Revision:** 4.1 (Authoritative Final Targeted Revision — AuditLog Authorization Policy Correction)  
**Author:** Senior Backend Security Architect, AegisCore  
**Status:** Authoritative Architectural Review & Implementation Specification (READ-ONLY Milestone)  
**Classification:** AegisCore Enterprise Security Standard  
**Repository Working Directory:** `/home/kam/Desktop/files (6)`  
**Alembic Database Head:** `c5d6e7f8a9b0` (`backend/migrations/versions/c5d6e7f8a9b0_add_workspace_organization_immutability_triggers.py`)  
**Live SQLite Database:** `backend/cyberai.db` (6,494 rows, 31 tables, 9 triggers, untouched)  
**Date:** November 21, 2026  

---

## 0. Correction Log & Targeted Revision History

This revision (v4.1) resolves all architectural feedback from the targeted reviews to deliver a 100% complete, unambiguous, and source-verified implementation contract:

| Item | Corrective Action Taken | Location in Document |
| :--- | :--- | :--- |
| **1. SQLAlchemy Model Class Resolution** | Replaced fragile string/`__tablename__` lookups with `MODEL_OWNERSHIP_REGISTRY`, an explicit immutable mapping keyed directly by actual SQLAlchemy ORM classes (`models.Organization`, `models.VaultCredential`, `models.Incident`, etc.). Unknown models fail closed with `HTTP 500`. | Section 7.4 |
| **2. AuditLog Authorization Policy & Model Verification** | Reconciled AuditLog authorization with the 56-permission registry: `org:audit:read` is strictly an Organization-scoped permission. In Phase 3B.2.2, AuditLog read access is enabled exclusively from Organization context (authorizing all records in the organization, including workspace-attributed records). Workspace-scoped audit reading is explicitly NOT enabled in Phase 3B.2.2 (no `ws:audit:read` exists in the 56-key registry, and workspace context cannot use `org:audit:read` or unrelated permissions). The `AUDIT_LOG_SCOPED` branch in `verify_resource_ownership()` fails closed (`HTTP 403 Forbidden`) when invoked from a Workspace context. Workspace-scoped audit reading and potential `ws:audit:read` permission are formally deferred to Phase 3B.2.3. Ownership verification is documented as strictly independent from and never a substitute for RBAC permission checks. | Section 7.4 & 6.2 |
| **3. `ws:create` Ownership Mismatch Resolution** | Defined a creation-specific authorization contract: `ws:create` is intrinsically Organization-scoped (`require_org_permission`), requiring valid Organization context and injecting `ctx.organization_id` directly into the new entity. `verify_resource_ownership()` applies to persisted Workspace entities, while `ws:create` validates the parent `Organization`. | Section 7.5 |
| **4. Role Assignment Policy Specifications** | Formally specified exact signatures and deterministic logic for `can_assign_org_role()`, `can_assign_ws_role()`, and `can_modify_member_role()`. Explicitly partitioned pure policy helpers (Phase 3B.2.2) from database transactional last-owner/last-lead protections and concurrency locking (Phase 3B.2.3). | Section 7.1 |
| **5. Independent Expected Test Manifest** | Defined an independent, hardcoded expected test manifest (`EXPECTED_ORG_ROLE_PERMISSIONS`, `EXPECTED_WS_ROLE_PERMISSIONS`) derived strictly from the Permission Matrix (Section 5.2). The 336 parameterized test evaluations compare against this independent manifest rather than the code mappings being tested. | Section 8.2 |
| **6. Normalized HTTP Error Contract** | Applied a deterministic contract across the entire system: `401` (unauthenticated/expired lifecycle), `403` (unauthorized/insufficient role/missing tenant context), `404` (tenant entity isolation/IDOR prevention), `500` (developer declaration/configuration error). | Section 4.3 |
| **7. Production HITL Ambiguity Elimination** | Formally restricted same-user approval to `config.ENVIRONMENT == "development"`. In production, distinct initiator and approver identities are mandatory, bound to short-lived, single-use signed tokens. | Section 7.2 |
| **8. Complete Least-Privilege Rationales** | Documented operational rationales and mandatory compensatory safeguards for `viewer:vuln:export`, `operator:red:loot:read`, `operator:forensics:analyze`, and `operator:execgate:tier3:run`. | Section 5.3 |
| **9. Reconciled Endpoint Inventory Arithmetic** | Reconciled the 296 endpoint census with exact arithmetic: 148 admin-guarded HTTP + 137 user-guarded HTTP = 285 authenticated HTTP; + 9 public HTTP + 2 WebSockets = 296 discrete application endpoints. | Section 2.2 |

---

## 1. Executive Summary

Phase 3B.2.1 established and verified the core `TenantContext` lifecycle and database membership verification engine in AegisCore. All 33 P0 TenantContext tests, 3 authentication tests, and 11 migration governance tests pass with 100% compliance (47/47 passing). The `ContextVar` trust boundary has been fully hardened: `set_tenant_context` was removed from production modules, direct access to the raw ContextVar was eliminated, and all security-sensitive execution frames validate active context lifecycle state via `get_validated_tenant_context()` or `ctx.validate()`.

With the tenant identity and membership foundation established, **Phase 3B.2.2** defines the architecture for the **Centralized RBAC Permission Engine**. Currently, AegisCore relies on legacy platform-level checks (`User.role` with values `"admin"` and `"analyst"`, enforced via `require_admin` or `require_role` in `backend/app/core/deps.py`). This flat model cannot partition authority across organizations or workspaces, conflates platform infrastructure administration with operational tenant data access, and scatters role checks across endpoints.

The objective of Phase 3B.2.2 is to replace flat role string checks with a **centralized, fail-closed, deny-by-default, tenant-aware Role-Based Access Control system**.

### 1.1 Explicit Reconciliation of Permission Counts & Domains
To eliminate any ambiguity between earlier discovery reports and this implementation plan:
- **Phase 3B.2.0 Discovery Baseline:** The Phase 3B.2.0 preliminary discovery report (`04_RBAC_PERMISSION_MATRIX.md`) outlined **42 high-level capability groups** across an unconstrained 12-role model.
- **Phase 3B.2.2 Authoritative Specification:** When reconciled against the empirical database schema and expanded to provide granular CRUD partitioning over memberships, target whitelists, vault secrets, automation rules, and AI workflows across the approved 6-role model, those 42 capability groups decompose into exactly **56 canonical atomic permission keys**.
- **Permission Domains:** These 56 permission keys are structured across exactly **eight (8) operational domains**:
  1. Organization Management (9 permissions)
  2. Workspace Management (8 permissions)
  3. Vault & Cryptographic Secrets Management (5 permissions)
  4. Automation Rules Management (5 permissions)
  5. Vulnerability & Scan Management (6 permissions)
  6. Red Team & Offensive Operations (6 permissions)
  7. Blue Team & Workspace Incident Response (6 permissions)
  8. NEXUS Autonomous AI Agent & ExecGate Privileged Tools (11 permissions: 7 NEXUS + 4 ExecGate)
- **Consistency Invariant:** The figure **56 canonical permission keys across 8 operational domains** is authoritative and maintained consistently across the Executive Summary, Permission Registry, Mapping Tables, Implementation Roadmap, Test Strategy, and Acceptance Criteria.

### 1.2 Core Architectural Invariants Preserved
This specification preserves all approved architectural constraints:
1. **Organization Roles:** Exactly three (3) roles: `owner`, `admin`, `analyst`.
2. **Workspace Roles:** Exactly three (3) roles: `lead`, `operator`, `viewer`.
3. **No Workspace Status Column:** `WorkspaceMembership` contains **NO** `status` or `is_active` column. Validity is derived transitively.
4. **NO Organization-Owner Workspace Bypass:** An `owner` of an organization does **not** automatically receive operational workspace access. A valid, verified `WorkspaceMembership` row is strictly required.
5. **NO Platform-Admin Automatic Tenant Access:** `User.role == "admin"` is a platform infrastructure role. It grants zero implicit tenant authority.
6. **Organization Resource Ownership:** `VaultCredential` and `AutomationRule` are strictly Organization-owned (`organization_id = Column(String(36))`). They contain no `workspace_id`.
7. **Scope of Phase 3B.2.2:** Strictly limited to the centralized RBAC engine (`backend/app/core/rbac.py`) and its P0 test suite (`backend/tests/test_rbac_p0.py`). Bulk migration of the 296 API endpoints belongs exclusively to Phase 3B.2.3.
8. **AuditLog Authorization Boundary:** In Phase 3B.2.2, `org:audit:read` is strictly an Organization-scoped permission. AuditLog read access is enabled exclusively from Organization context (authorizing access to all audit records belonging to the current organization, including workspace-attributed records). Workspace-scoped audit reading is explicitly NOT enabled in Phase 3B.2.2 (no `ws:audit:read` exists in the 56-key registry). Workspace context users cannot read AuditLog records through `org:audit:read` or unrelated permissions. Workspace audit reading is formally deferred to Phase 3B.2.3.

> [!IMPORTANT]
> This milestone is strictly **READ-ONLY**. Zero lines of application code, migrations, database records, or Git commits have been modified. Phase 3B.2.2 implementation will commence only after formal architectural review and acceptance of this contract.

---

## 2. Source Inspection Findings & Endpoint Inventory

A comprehensive inspection of the active codebase was performed across database models, migration histories, authentication routers, execution gates, existing dependencies, and Phase 3B.2.0/3B.2.1 reports.

### 2.1 Files Inspected & Empirical Evidence

| Component / File | Physical Line Ranges | Verified Empirical Evidence |
| :--- | :--- | :--- |
| `backend/app/db/models.py` | Lines 56–74 (`OrganizationMembership`) | `role = Column(String(32), default="analyst", nullable=False)`. `status = Column(String(32), default="active", nullable=False)`. Unique constraint: `(user_id, organization_id)`. |
| `backend/app/db/models.py` | Lines 76–94 (`WorkspaceMembership`) | `role = Column(String(32), default="operator", nullable=False)`. **NO** `status` or `is_active` column exists on `workspace_memberships`. Unique constraint: `(user_id, workspace_id)`. |
| `backend/app/db/models.py` | Lines 142–156 (`VaultCredential`) | `organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=False)`. **NO** `workspace_id` column exists. Vault credentials are strictly Organization-owned. |
| `backend/app/db/models.py` | Lines 158–172 (`AutomationRule`) | `organization_id = Column(String(36), ForeignKey("organizations.id"), nullable=False)`. **NO** `workspace_id` column exists. Automation rules are strictly Organization-owned. |
| `backend/app/db/models.py` | Lines 220–242 (`User`) | Columns: `id` (int), `username`, `hashed_password`, `role` (String(32)), `plan`, `email`, `is_active`, `default_org_id`, `default_ws_id`. |
| `backend/app/db/models.py` | Lines 195–218 (`Incident`) | `organization_id` (String(36), NOT NULL), `workspace_id` (String(36), NULLABLE). Explicitly dual-scoped model. |
| `backend/app/db/models.py` | Lines 174–193 (`TargetProfile`) | `workspace_id = Column(String(36), ForeignKey("workspaces.id"), nullable=False)`. Workspace-owned. |
| `backend/app/db/models.py` | Lines 105–140 (`Mission`) | `workspace_id = Column(String(36), ForeignKey("workspaces.id"), nullable=False)`. Workspace-owned. |
| `backend/app/core/tenant_context.py` | Lines 48–129 (`TenantContext`, `ContextLifecycle`) | Immutable frozen dataclass (`user_id`, `username`, `organization_id`, `workspace_id`, `organization_role`, `workspace_role`, `request_id`, `scope`, `lifecycle`). Lifecycle tracking prevents stale child-task execution. `get_current_tenant_context()`, `get_validated_tenant_context()`. |
| `backend/app/core/tenant_context.py` | Lines 168–515 (`resolve_tenant_context`) | Deterministic Cases A, B, C, D resolution. Database-verified membership required. Inactive users, archived entities, suspended org memberships, and missing workspace memberships fail closed (HTTP 403). Persisted defaults supported; legacy hardcoded UUID fallbacks prohibited. |
| `backend/app/core/deps.py` | Lines 1–48 | Public exports: `TenantContext`, `get_current_tenant_context`, `get_validated_tenant_context`, `get_tenant_context`, `require_organization`, `require_workspace`, `resolve_tenant_context`, `require_user`, `require_role`, `require_admin`. |
| `backend/app/api/auth.py` | Lines 18–44 | JWT payload contains only `{"sub": user.username, "role": user.role}`. Stateless JWT does NOT embed tenant IDs or tenant roles; tenant context is verified against live database per-request. |
| `backend/app/core/exec_gate.py` | Lines 1–45, 964–985 | `ExecRequest` contains `argv`, `user`, `target`, `vault_headers`, `target_scope`, `require_hitl`. |
| `backend/app/services/audit.py` | Lines 1–55 | `log_action` and `audit_event` populate `AuditLog(username, action, target, command, status)`. Omits `organization_id` and `workspace_id`. |
| `backend/migrations/versions/` | `e1a2b3c4d5e6_add_enterprise_multitenancy.py` | Created `organization_memberships` and `workspace_memberships`. Server defaults: `analyst` (org), `operator` (ws). Seed assigned `org_role = 'owner'` if `admin` else `'analyst'`; `ws_role = 'lead'` if `admin` else `'operator'`. |
| `backend/cyberai.db` | Live SQLite Database | Live distinct roles: `organization_memberships.role` = `{'owner'}`; `workspace_memberships.role` = `{'lead'}`; `users.role` = `{'admin'}`. |

### 2.2 Endpoint Inventory Arithmetic Reconciliation

The apparent discrepancy between earlier counts (296 total vs 148 admin + 137 user = 285) is fully reconciled by examining the complete routing table in `backend/app/main.py`:
- **148 Admin-Guarded HTTP Endpoints:** Protected by `require_admin` or `require_role("admin")`.
- **137 User-Guarded HTTP Endpoints:** Protected by `get_current_user` or `require_user`.
- **9 Public / Unauthenticated HTTP Endpoints:**
  1. `POST /auth/login` (Authentication handshake)
  2. `POST /auth/register` (User registration)
  3. `GET /health` (Liveness probe)
  4. `GET /docs` (Swagger UI)
  5. `GET /redoc` (ReDoc UI)
  6. `GET /openapi.json` (OpenAPI schema)
  7. `GET /cve/cache` (Public vulnerability cache)
  8. `GET /static/{path:path}` (Static asset mount)
  9. `GET /{path:path}` (SPA HTML catch-all)
- **2 Unauthenticated WebSocket Endpoints:**
  1. `WebSocket /ws/{client_id}` (Real-time events)
  2. `WebSocket /ws/nexus` (Autonomous mission streaming)

**Exact Mathematical Total:**  
$$148\text{ (Admin HTTP)} + 137\text{ (User HTTP)} + 9\text{ (Public HTTP)} + 2\text{ (WebSockets)} = 296\text{ Discrete Application Endpoints}$$

*(Note: Inspecting FastAPI runtime routes yields 302 internal route structures due to 6 internal Starlette lifecycle and mounting handlers, but the application census remains exactly 296 discrete endpoints. All endpoint migration is strictly deferred to Phase 3B.2.3).*

---

## 3. Verified Current Role & Membership Schema

### 3.1 Empirical Role Columns and Absence of Database Constraints

Direct inspection of SQLite `sqlite_master` and SQLAlchemy models confirms:
1. **Column Types:** `organization_memberships.role` and `workspace_memberships.role` are both `VARCHAR(32)` scalar columns.
2. **Database CHECK Constraints:** Neither SQLite `cyberai.db` nor the Alembic migrations define SQL `CHECK` constraints or database-level `ENUM` types for role values. Roles are string literals validated at the application layer.
3. **Absence of Workspace Status:** `workspace_memberships` has **NO** `status` or `is_active` column. A workspace membership is valid if and only if the row exists AND the user's `OrganizationMembership.status` is `'active'`.

### 3.2 Authoritative Role Reconciliation

Earlier reports contained discrepancies regarding role taxonomy:
* Report 04 (`04_RBAC_PERMISSION_MATRIX.md`) proposed 12 discrete roles across tiers (e.g. `org_auditor`, `org_member`, `red_operator`, `blue_operator`, `nexus_operator`, `execgate_privileged`, `vault_admin`, `workspace_viewer`).
* Addendum 10 (`10_ARCHITECTURE_ADJUDICATION_ADDENDUM.md`) reconciled these into 4 org roles (`owner`, `admin`, `auditor`, `member`) and 5 workspace roles (`lead`, `operator`, `analyst`, `defender`, `viewer`).
* **Authoritative Implementation Contract for Phase 3B.2.2:**
  The project requirements strictly mandate:
  * **Organization Roles:** Exactly three (3) roles:
    1. `owner` (`org_owner`)
    2. `admin` (`org_admin`)
    3. `analyst` (`org_analyst`)
    * *Prohibition:* Do **NOT** introduce roles such as `member` or `auditor`.
  * **Workspace Roles:** Exactly three (3) roles:
    1. `lead` (`workspace_lead`)
    2. `operator` (`workspace_operator`)
    3. `viewer` (`workspace_viewer`)
    * *Prohibition:* Do **NOT** introduce roles such as `defender` or `analyst` at the workspace tier.

### 3.3 Role Responsibilities and Blast Radius

```
+-----------------------------------------------------------------------------------+
|                                  PLATFORM TIER                                    |
| User.role == "admin"                                                              |
| System telemetry, node health, database migrations. Zero automatic tenant access. |
+-----------------------------------------+-----------------------------------------+
                                          |
                      +-------------------+-------------------+
                      |                                       |
                      v                                       v
+-------------------------------------------+ +-------------------------------------+
|             ORGANIZATION TIER             | |            WORKSPACE TIER           |
| (OrganizationMembership.role)             | | (WorkspaceMembership.role)          |
|                                           | |                                     |
|  - owner   : Full org control, billing,   | |  - lead    : Whitelist management,  |
|              org deletion, vault reveal   | |              member assignment,     |
|  - admin   : Member invite/removal, org   | |              HITL sign-offs, loot   |
|              settings, vault write/rotate | |  - operator: Scans, exploits,       |
|  - analyst : Read-only org metadata,      | |              containment, missions  |
|              member census                | |  - viewer  : Read-only dashboards   |
+-------------------------------------------+ +-------------------------------------+
```

---

## 4. Centralized RBAC Permission Engine Architecture

### 4.1 Intrinsic Permission Scope Architecture

In this architecture, **permission scope is intrinsic to the permission itself**, rather than independently supplied or trusted from route decorators.

1. **Authoritative Permission Definition (`PermissionMetadata`):**
   Every canonical permission key is defined exactly once in an immutable registry containing its intrinsic scope (`Scope.ORGANIZATION` or `Scope.WORKSPACE`), description, resource category, sensitivity classification, and HITL requirements.
2. **Intrinsic Scope Derivation:**
   The route authorization dependency `require_permission(permission)` looks up the permission in `PERMISSION_REGISTRY` and automatically derives its required scope. Route handlers do not supply arbitrary scopes.
3. **Mismatch Rejection:**
   If a caller supplies an explicit scope argument, the dependency factory validates `supplied_scope == metadata.scope`. Any mismatch triggers an immediate fail-closed error (`ScopeMismatchError` / HTTP 500 configuration error at startup).
4. **Context Dependency Chain:**
   Based on the intrinsic scope:
   - `Scope.WORKSPACE`: The dependency chains to `require_workspace`, ensuring a verified `workspace_id` and active `workspace_role`.
   - `Scope.ORGANIZATION`: The dependency chains to `require_organization`, ensuring a verified `organization_id` and active `organization_role`.

### 4.2 Truly Immutable Role-Permission Mapping Tables

To prevent any runtime tampering or state drift, role-to-permission mappings and the permission registry are constructed using Python's `types.MappingProxyType` wrapping `frozenset` and frozen dataclass objects. Any attempt by application code, plugins, or concurrent tasks to mutate mappings via `.add()`, `.remove()`, or item assignment raises `TypeError` or `AttributeError`.

### 4.3 Normalized HTTP Error Contract

A single, deterministic error contract is established across the entire RBAC system:

| Status Code | Deterministic Semantic Meaning | Exact Triggering Conditions |
| :---: | :--- | :--- |
| **HTTP 401** | `UNAUTHENTICATED_OR_EXPIRED` | 1. Request lacks valid `Authorization: Bearer <jwt>`.<br/>2. JWT signature invalid or expired.<br/>3. `TenantContext.is_valid == False` (ContextLifecycle expired or closed). |
| **HTTP 403** | `FORBIDDEN_OR_UNAUTHORIZED` | 1. User lacks active database membership in requested organization or workspace.<br/>2. Membership status is `suspended`.<br/>3. Active context lacks required scope (e.g. org-only context attempting workspace operation).<br/>4. Verified role lacks required permission key in `ROLE_PERMISSIONS_ORG` or `ROLE_PERMISSIONS_WS`.<br/>5. Entity lacks required ownership attributes during verification. |
| **HTTP 404** | `TENANT_RESOURCE_NOT_FOUND` | 1. Entity does not exist in the database.<br/>2. Entity belongs to another organization (`entity.org_id != ctx.org_id`).<br/>3. Entity belongs to another workspace (`entity.ws_id != ctx.ws_id`).<br/>4. Dual-scoped entity missing workspace attribution in workspace context.<br/>*(Strictly prevents cross-tenant enumeration and IDOR existence leaks).* |
| **HTTP 500** | `CONFIGURATION_ERROR` | 1. Route dependency references an unregistered permission key.<br/>2. Route dependency passes an explicit `scope` that mismatches `metadata.scope`.<br/>3. Unregistered resource model passed to `verify_resource_ownership()`. |

---

## 5. Complete Canonical Permission Matrix (56 Keys Across 8 Domains)

The following canonical matrix defines all **56 permissions** in AegisCore across **8 operational domains**. Every permission defines its intrinsic scope, applicable resource, allowed roles, resource ownership requirements, and HITL / approval constraints.

### 5.1 Canonical Roles
- **Organization Tier (`OrganizationMembership.role`):** `owner`, `admin`, `analyst`
- **Workspace Tier (`WorkspaceMembership.role`):** `lead`, `operator`, `viewer`

### 5.2 Canonical Permission Table

| # | Permission Key | Intrinsic Scope | Resource Category | Description | Allowed Roles | Resource Ownership Check | HITL / Approver Scope |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **DOMAIN 1: ORGANIZATION MANAGEMENT (9 Keys)** | | | | | | | |
| 1 | `org:read` | Org | `Organization` | View organization metadata, settings, tier, quotas | `owner`, `admin`, `analyst` | `org.id == ctx.organization_id` | None |
| 2 | `org:update` | Org | `Organization` | Modify organization name, configuration, quotas | `owner`, `admin` | `org.id == ctx.organization_id` | None |
| 3 | `org:delete` | Org | `Organization` | Soft-delete / archive entire organization | `owner` | `org.id == ctx.organization_id` | **Dual-Owner Confirmation** |
| 4 | `org:billing:manage` | Org | `Organization` | Manage Stripe subscription, invoices, billing tier | `owner` | `org.id == ctx.organization_id` | None |
| 5 | `org:members:read` | Org | `OrganizationMembership` | List organization members, roles, and statuses | `owner`, `admin`, `analyst` | `om.organization_id == ctx.organization_id` | None |
| 6 | `org:members:invite` | Org | `OrganizationMembership` | Invite / add new users to organization | `owner`, `admin` | `om.organization_id == ctx.organization_id` | Role Ceiling Check |
| 7 | `org:members:update` | Org | `OrganizationMembership` | Update member role or status (suspend/activate) | `owner`, `admin` | `om.organization_id == ctx.organization_id` | Role Ceiling + Last-Owner |
| 8 | `org:members:remove` | Org | `OrganizationMembership` | Remove user membership from organization | `owner`, `admin` | `om.organization_id == ctx.organization_id` | Last-Owner Protection |
| 9 | `org:audit:read` | Org | `AuditLog` | Query and inspect organization-wide security audit logs (including workspace-attributed entries) from Organization context. Workspace audit access is not enabled in Phase 3B.2.2. | `owner`, `admin`, `analyst` | `al.organization_id == ctx.organization_id` | **Standard Audit Read** |
| **DOMAIN 2: WORKSPACE MANAGEMENT (8 Keys)** | | | | | | | |
| 10 | `ws:create` | Org | `Workspace` | Provision a new workspace within organization | `owner`, `admin` | Parent org verified (`org.id == ctx.org_id`) | None |
| 11 | `ws:read` | Workspace | `Workspace` | Access workspace dashboard, metadata, environment | `lead`, `operator`, `viewer` | `ws.id == ctx.workspace_id` | None |
| 12 | `ws:update` | Workspace | `Workspace` | Update workspace settings, description | `lead` | `ws.id == ctx.workspace_id` | None |
| 13 | `ws:delete` | Workspace | `Workspace` | Soft-delete / archive workspace | `lead` | `ws.id == ctx.workspace_id` | **Org Admin / Lead Sign-Off** |
| 14 | `ws:members:read` | Workspace | `WorkspaceMembership` | List members assigned to workspace | `lead`, `operator`, `viewer` | `wm.workspace_id == ctx.workspace_id` | None |
| 15 | `ws:members:manage` | Workspace | `WorkspaceMembership` | Assign or remove members from workspace | `lead` | `wm.workspace_id == ctx.workspace_id` | Last-Lead Protection |
| 16 | `ws:whitelist:read` | Workspace | `Workspace` | View authorized target IP/CIDR whitelist | `lead`, `operator`, `viewer` | `ws.id == ctx.workspace_id` | None |
| 17 | `ws:whitelist:update` | Workspace | `Workspace` | Add/modify authorized targets in whitelist | `lead` | `ws.id == ctx.workspace_id` | **Four-Eyes Lead Sign-Off** |
| **DOMAIN 3: VAULT & SECRETS MANAGEMENT (Strictly Org-Scoped, 5 Keys)** | | | | | | | |
| 18 | `vault:metadata:read` | Org | `VaultCredential` | View configured providers, key version, masked preview | `owner`, `admin` | `vc.organization_id == ctx.organization_id` | None |
| 19 | `vault:secret:create` | Org | `VaultCredential` | Store or replace encrypted credential in vault | `owner`, `admin` | `vc.organization_id == ctx.organization_id` | None |
| 20 | `vault:secret:reveal` | Org | `VaultCredential` | Decrypt and reveal plaintext API secret | `owner` | `vc.organization_id == ctx.organization_id` | **Org Owner MFA / Prompt** |
| 21 | `vault:secret:rotate` | Org | `VaultCredential` | Rotate existing credential or re-encrypt secret | `owner`, `admin` | `vc.organization_id == ctx.organization_id` | None |
| 22 | `vault:secret:delete` | Org | `VaultCredential` | Permanently purge credential from vault | `owner` | `vc.organization_id == ctx.organization_id` | **Org Owner Secondary Confirmation** |
| **DOMAIN 4: AUTOMATION RULES MANAGEMENT (Strictly Org-Scoped, 5 Keys)** | | | | | | | |
| 23 | `automation:rule:read` | Org | `AutomationRule` | View automation workflows, conditions, schedules | `owner`, `admin`, `analyst` | `ar.organization_id == ctx.organization_id` | None |
| 24 | `automation:rule:create` | Org | `AutomationRule` | Author new automation rule or scheduled task | `owner`, `admin` | `ar.organization_id == ctx.organization_id` | None |
| 25 | `automation:rule:modify` | Org | `AutomationRule` | Update rule condition, action, or priority | `owner`, `admin` | `ar.organization_id == ctx.organization_id` | None |
| 26 | `automation:rule:delete` | Org | `AutomationRule` | Remove automation workflow or scheduled task | `owner`, `admin` | `ar.organization_id == ctx.organization_id` | None |
| 27 | `automation:rule:trigger` | Org | `AutomationRule` | Manually trigger automated workflow execution | `owner`, `admin` | `ar.organization_id == ctx.organization_id` | None |
| **DOMAIN 5: VULNERABILITY & SCAN MANAGEMENT (Workspace, 6 Keys)** | | | | | | | |
| 28 | `scan:read` | Workspace | `ScanResult` | View scan results, findings, and telemetry | `lead`, `operator`, `viewer` | `sr.workspace_id == ctx.workspace_id` | None |
| 29 | `scan:launch:passive` | Workspace | `ScanResult` | Launch passive discovery (whois, dns, ping) | `lead`, `operator` | `ws.id == ctx.workspace_id` | Target In Whitelist |
| 30 | `scan:launch:active` | Workspace | `ScanResult` | Launch active port/service scan (nmap, zap) | `lead`, `operator` | `ws.id == ctx.workspace_id` | **Target In Whitelist** |
| 31 | `scan:cancel` | Workspace | `ScanResult` | Abort running scan process or background task | `lead`, `operator` | `sr.workspace_id == ctx.workspace_id` | None |
| 32 | `vuln:triage` | Workspace | `FindingMemory` | Modify finding status, notes, or severity | `lead`, `operator` | `fm.workspace_id == ctx.workspace_id` | None |
| 33 | `vuln:export` | Workspace | `Report` | Export report (PDF, JSON, CSV) | `lead`, `operator`, `viewer` | `ws.id == ctx.workspace_id` | Non-Mutating Masked Export |
| **DOMAIN 6: RED TEAM & OFFENSIVE OPERATIONS (Workspace, 6 Keys)** | | | | | | | |
| 34 | `red:profile:manage` | Workspace | `TargetProfile` | Create / update target profiles and attack graphs | `lead`, `operator` | `tp.workspace_id == ctx.workspace_id` | Target In Whitelist |
| 35 | `red:payload:generate`| Workspace | `Payload` | Generate custom shellcode or exploit payload | `lead`, `operator` | `ws.id == ctx.workspace_id` | None |
| 36 | `red:exploit:execute` | Workspace | `TargetProfile` | Launch active exploit verification against target host | `lead`, `operator` | `tp.workspace_id == ctx.workspace_id` | **Runtime HITL Gate (Lead)** |
| 37 | `red:c2:control` | Workspace | `C2Session` | Send commands to active agent sessions | `lead`, `operator` | `c2.workspace_id == ctx.workspace_id` | **Runtime HITL Gate (Lead)** |
| 38 | `red:loot:read` | Workspace | `Loot` | Inspect captured hashes, tokens, credentials | `lead`, `operator` | `loot.workspace_id == ctx.workspace_id` | Workspace Scoped + Masked |
| 39 | `red:loot:export` | Workspace | `Loot` | Exfiltrate / download captured loot archive | `lead` | `loot.workspace_id == ctx.workspace_id` | **Four-Eyes Lead Sign-Off** |
| **DOMAIN 7: BLUE TEAM & WORKSPACE INCIDENT RESPONSE (Workspace, 6 Keys)** | | | | | | | |
| 40 | `incident:read` | Workspace | `Incident` | View workspace incident tickets, alerts, timelines | `lead`, `operator`, `viewer` | `inc.workspace_id == ctx.workspace_id` | None |
| 41 | `incident:create` | Workspace | `Incident` | Open new incident ticket from alert or scan | `lead`, `operator` | `inc.workspace_id == ctx.workspace_id` | None |
| 42 | `incident:update` | Workspace | `Incident` | Modify incident status, severity, or notes | `lead`, `operator` | `inc.workspace_id == ctx.workspace_id` | None |
| 43 | `incident:containment`| Workspace | `Incident` | Trigger host isolation, firewall block | `lead`, `operator` | `inc.workspace_id == ctx.workspace_id` | **Runtime HITL Gate (Lead)** |
| 44 | `siem:rule:manage` | Workspace | `SIEMRule` | Add, update, or remove SIEM detection rules | `lead`, `operator` | `ws.id == ctx.workspace_id` | None |
| 45 | `forensics:analyze` | Workspace | `ForensicArtifact`| Upload and inspect memory dumps, pcap logs | `lead`, `operator` | `fa.workspace_id == ctx.workspace_id` | Sandboxed Pipeline |
| **DOMAIN 8: NEXUS AI AGENT & EXECGATE PRIVILEGED TOOLS (Workspace, 11 Keys)** | | | | | | | |
| 46 | `nexus:mission:read` | Workspace | `Mission` | View active and historical NEXUS missions | `lead`, `operator`, `viewer` | `m.workspace_id == ctx.workspace_id` | None |
| 47 | `nexus:mission:plan` | Workspace | `Mission` | Prompt NEXUS to formulate tactical attack plan | `lead`, `operator` | `m.workspace_id == ctx.workspace_id` | None |
| 48 | `nexus:mission:start`| Workspace | `Mission` | Execute autonomous multi-step mission | `lead`, `operator` | `m.workspace_id == ctx.workspace_id` | Target In Whitelist |
| 49 | `nexus:mission:abort`| Workspace | `Mission` | Force-terminate running autonomous mission | `lead`, `operator` | `m.workspace_id == ctx.workspace_id` | None |
| 50 | `nexus:hitl:approve` | Workspace | `Mission` | Approve gated execution checkpoint in plan | `lead` | `m.workspace_id == ctx.workspace_id` | **Separation-of-Duties Lead** |
| 51 | `nexus:memory:read` | Workspace | `FindingMemory` | Inspect target episodic finding memory | `lead`, `operator`, `viewer` | `fm.workspace_id == ctx.workspace_id` | None |
| 52 | `nexus:memory:purge`| Workspace | `FindingMemory` | Clear episodic memory and test ledgers | `lead` | `fm.workspace_id == ctx.workspace_id` | None |
| 53 | `execgate:tier1:run` | Workspace | `ExecRequest` | Execute non-intrusive tools (whois, dig, ping) | `lead`, `operator` | Whitelist check | Target In Whitelist |
| 54 | `execgate:tier2:run` | Workspace | `ExecRequest` | Execute active scanners (nmap, zap, nikto, ffuf) | `lead`, `operator` | Whitelist check | **Target In Whitelist** |
| 55 | `execgate:tier3:run` | Workspace | `ExecRequest` | Execute intrusive tools (sqlmap, msf, hydra) | `lead`, `operator` | Whitelist check | **Runtime HITL Gate (Lead)** |
| 56 | `execgate:terminal` | Workspace | `TerminalSession`| Spawn interactive PTY terminal session | `lead` | `ws.id == ctx.workspace_id` | **Runtime HITL Gate (Lead)** |

### 5.3 Least-Privilege Rationales & Mandatory Safeguards

To prevent privilege creep, the following specific role assignments are accompanied by explicit operational justifications and mandatory compensatory safeguards:

1. **`viewer` -> `vuln:export`:**
   - *Operational Rationale:* Stakeholders, external auditors, and client compliance monitors assigned the `viewer` role must be able to export executive vulnerability summaries (PDF/CSV) without operational privileges.
   - *Compensatory Safeguards:* Export generation is strictly read-only and non-mutating; sensitive fields (raw proof-of-concept exploits, decrypted passwords) are scrubbed/masked; all export events produce structured audit entries in `AuditLog`.
2. **`operator` -> `red:loot:read`:**
   - *Operational Rationale:* Active red-team operators require visibility into captured hashes and service tokens during penetration testing engagements to evaluate attack pathways and formulate remediation guidance.
   - *Compensatory Safeguards:* Read access is strictly bounded to the active workspace; sensitive values are displayed with masked previews in UI/API; loot exfiltration/export (`red:loot:export`) is prohibited for operators and strictly reserved for `lead` subject to secondary sign-off; every view action is recorded in `AuditLog`.
3. **`operator` -> `forensics:analyze`:**
   - *Operational Rationale:* Defensive operators and triage engineers need to upload memory dumps, PCAP captures, and crash logs to analyze active incidents.
   - *Compensatory Safeguards:* File analysis executes inside isolated, unprivileged sandbox containers; uploaded artifacts undergo strict magic-byte validation; no host privilege escalation paths exist.
4. **`operator` -> `execgate:tier3:run`:**
   - *Operational Rationale:* Penetration testers must execute intrusive tools (e.g. `sqlmap`, `metasploit`, `hydra`) to confirm exploitative risk.
   - *Compensatory Safeguards:* Tool invocation is unconditionally rejected unless target host is verified in `workspace.target_whitelist`; execution requires a verified **Runtime HITL Gate** token signed by an authorized `lead`; ExecGate enforces typed argument validation preventing command chaining (`;&\|`); full sanitized execution telemetry is recorded in `AuditLog`.

---

## 6. Security Threat & Scenario Analysis

This section analyzes the mandatory security scenarios, specifying deterministic decision logic and exact HTTP responses.

### 6.1 The Fifteen Mandatory Security Scenarios

1. **Unauthenticated Session:** Request lacks token or has expired token. Caught by `get_current_user`. Returns `HTTP 401 Unauthorized`.
2. **Missing Organization Membership:** Authenticated user requests an organization where they have no membership row. `resolve_tenant_context` finds no row. Returns `HTTP 403 Forbidden`.
3. **Suspended Organization Membership:** User membership has `status == 'suspended'`. Evaluator checks `org_mem.status == 'active'`. Returns `HTTP 403 Forbidden`.
4. **Missing Workspace Membership:** User belongs to Organization A, but requests Workspace 2 where no `WorkspaceMembership` row exists. Returns `HTTP 403 Forbidden`.
5. **Organization Owner Workspace Access without Membership:** User has `OrganizationMembership.role == 'owner'`, but lacks a row in `workspace_memberships`. Strictly denied (`test_16_org_owner_without_workspace_membership_denied`). Returns `HTTP 403 Forbidden`.
6. **Workspace Viewer Mutating State:** User with `workspace_role == 'viewer'` attempts `scan:launch:active` or `incident:containment`. Intrinsic scope evaluates role set `{'lead', 'operator'}`. Returns `HTTP 403 Forbidden`.
7. **Workspace Operator Performing Lead Administration:** Operator attempts `ws:whitelist:update`, `red:loot:export`, or `execgate:terminal`. Evaluator checks `{'lead'}`. Returns `HTTP 403 Forbidden`.
8. **Tenant Administrator Accessing Vault Secrets:** Admin attempts `vault:secret:reveal` or `vault:secret:delete`. Evaluator checks `{'owner'}`. Returns `HTTP 403 Forbidden`.
9. **Platform Administrator Automatic Inheritance:** User has `User.role == 'admin'`, but no tenant memberships. Returns `HTTP 403 Forbidden` (`test_17_legacy_platform_admin_without_membership_denied`).
10. **Cross-Organization Resource Access:** Authenticated member of Org 1 attempts access with `X-Organization-ID: <org2>`. Membership check fails. Returns `HTTP 403 Forbidden`.
11. **Cross-Workspace Entity Manipulation (IDOR):** User in Workspace 1 queries `/missions/{id}` where mission belongs to Workspace 2. Database query filtered by `workspace_id == ctx.workspace_id` returns None. Returns `HTTP 404 Not Found` (preventing entity existence leakage).
12. **Scope Mismatch:** An endpoint with intrinsic scope `WORKSPACE` receives an organization-only `TenantContext`. The engine rejects before role checking. Returns `HTTP 403 Forbidden`.
13. **Unknown / Malformed Permission Key:** A route supplies an unregistered key or empty string. If declared in a route dependency, raises `HTTP 500 Internal Server Error` (configuration error). If evaluated dynamically via `check_permission`, fails closed and returns `False`.
14. **Resource Identifier Bypass:** Request supplies `X-Workspace-ID: <ws1>` in header, but `workspace_id: <ws2>` in payload. Route handler asserts `payload.workspace_id == ctx.workspace_id`. Returns `HTTP 403 Forbidden`.
15. **Workspace Context Attempting AuditLog Access:** A caller in a workspace-scoped context attempts to access `AuditLog` records. In Phase 3B.2.2, workspace audit access is NOT enabled; exactly 56 canonical permissions exist, including `org:audit:read` (Organization-scoped), but no `ws:audit:read` exists. Any attempt to use `org:audit:read` from workspace context fails closed with `HTTP 403 Forbidden` (`TENANT_SCOPE_REQUIRED`), and `verify_resource_ownership()` on an `AuditLog` instance fails closed with `HTTP 403 Forbidden` if invoked with `ctx.is_workspace_scoped`. No implicit workspace audit permission is granted.

### 6.2 Dual-Scoped Incident and AuditLog Authorization Policies

#### 1. Incident Semantics (`models.Incident`)
- **Workspace-Associated Incidents (`workspace_id IS NOT NULL`):**
  - Authorized via workspace-scoped permissions (`incident:read`, `incident:create`, `incident:update`, `incident:containment`).
  - Evaluated against `ctx.workspace_id`. Primary SQL query must enforce:
    `WHERE incidents.id == incident_id AND incidents.workspace_id == ctx.workspace_id AND incidents.organization_id == ctx.organization_id`.
- **Organization-Level Incidents (`workspace_id IS NULL`):**
  - Represent organization-wide security incidents (e.g. global API credential compromise, compliance audit alerts).
  - **Strict Invariant:** Workspace permissions (`incident:*`) **CANNOT** authorize access to organization-level incidents. Any workspace-scoped query or verification attempting to evaluate an incident where `workspace_id IS NULL` fails closed (`HTTP 404 Not Found`).
  - **Phase 3B.2.2 Policy:** In this milestone, organization-level incidents are **intentionally inaccessible through operational workspace endpoints**. Organization owners and admins monitor global security through `org:read` and `org:audit:read`. Dedicated organization-level incident management endpoints and distinct permissions are intentionally deferred to Phase 3B.2.3.

#### 2. AuditLog Semantics (`models.AuditLog`)
- Every `AuditLog` entry belongs to an Organization (`organization_id` must match `ctx.organization_id`). Entries may optionally include a `workspace_id` indicating workspace attribution.
- **Organization Context (`ctx.is_organization_scoped` with `org:audit:read`):**
  - An Organization context holding `org:audit:read` is authorized to read **all audit records belonging to the current organization**, including records attributed to its workspaces (`workspace_id IS NOT NULL`) as well as unattributed organization records (`workspace_id IS NULL`).
  - An Organization context **cannot** read audit records from another organization (`al.organization_id != ctx.organization_id` returns `HTTP 404 Not Found`).
- **Workspace Context (`ctx.is_workspace_scoped`):**
  - **Workspace-scoped AuditLog reading is NOT enabled in Phase 3B.2.2.** The canonical Permission enum and registry define exactly 56 permissions and include `org:audit:read`, but do NOT include a workspace audit permission (such as `ws:audit:read`).
  - Workspace context users **cannot** read AuditLog records through `org:audit:read` (which has intrinsic `ORGANIZATION` scope and fails closed with `HTTP 403 Forbidden`), nor through unrelated permissions such as `ws:read`.
  - Any invocation of `verify_resource_ownership()` on an `AuditLog` resource from a workspace-scoped context fails closed with `HTTP 403 Forbidden`.
  - Workspace-scoped audit access and a possible `ws:audit:read` permission may be formally evaluated and designed in Phase 3B.2.3.
- **Independence of Ownership Verification and RBAC Checks:**
  - `verify_resource_ownership()` verifies tenant isolation only and is **never** a substitute for RBAC permission checks. The caller must separately pass `require_org_permission(Permission.ORG_AUDIT_READ)`.

---

## 7. Implementation Design & Structure

### 7.1 Role Assignment Enforcement Scope Across Phases

To prevent architectural drift and race conditions, role assignment enforcement is strictly partitioned between Phase 3B.2.2 (pure policy) and Phase 3B.2.3 (database transactions):

| Layer / Mechanism | Phase 3B.2.2 Responsibility (Core Engine) | Phase 3B.2.3 Responsibility (API & Services) |
| :--- | :--- | :--- |
| **Static RBAC Entitlement** | Verify caller holds `org:members:update` or `ws:members:manage`. | Wire dependency to member update route handlers. |
| **Allowed Target-Role Policy** | Pure policy helper `can_assign_org_role(caller_role, target_role) -> bool`. Enforces that Admin cannot assign Owner. | Call policy helper before accepting incoming update payload. |
| **Self-Modification Rules** | Pure policy helper `can_modify_member_role(caller_user_id, target_user_id) -> bool`. Rejects self-promotion/demotion. | Enforce self-modification check in endpoint handler. |
| **Database Last-Owner Protection** | Define the specification and invariant rule. | Execute atomic `SELECT COUNT(*) ... WHERE role='owner' AND status='active'` within active database transaction before applying demotion/removal. |
| **Concurrency & Race Condition Control** | Document the required locking pattern. | Enforce `SELECT ... FOR UPDATE` (PostgreSQL) or atomic transaction locking with serializable isolation (SQLite) to prevent simultaneous owner demotions. |

#### Deterministic Signatures & Implementation for Role Assignment Policy Helpers
```python
VALID_ORG_ROLES: frozenset[str] = frozenset({"owner", "admin", "analyst"})
VALID_WS_ROLES: frozenset[str] = frozenset({"lead", "operator", "viewer"})

ALLOWED_ASSIGNABLE_ORG_ROLES: Mapping[str, frozenset[str]] = MappingProxyType({
    "owner": frozenset({"owner", "admin", "analyst"}),
    "admin": frozenset({"admin", "analyst"}),
    "analyst": frozenset(),
})

ALLOWED_ASSIGNABLE_WS_ROLES: Mapping[str, frozenset[str]] = MappingProxyType({
    "lead": frozenset({"lead", "operator", "viewer"}),
    "operator": frozenset(),
    "viewer": frozenset(),
})

def can_assign_org_role(caller_role: Optional[str], target_role: Optional[str]) -> bool:
    """
    Pure policy helper determining if caller_role is permitted to assign target_role.
    - Owner can assign owner, admin, analyst.
    - Admin can assign admin, analyst (cannot assign owner).
    - Analyst cannot assign any roles.
    - Unknown or None caller or target role returns False.
    """
    if not caller_role or not target_role:
        return False
    if caller_role not in VALID_ORG_ROLES or target_role not in VALID_ORG_ROLES:
        return False
    allowed = ALLOWED_ASSIGNABLE_ORG_ROLES.get(caller_role, frozenset())
    return target_role in allowed

def can_assign_ws_role(caller_role: Optional[str], target_role: Optional[str]) -> bool:
    """
    Pure policy helper determining if caller_role is permitted to assign target_role in a workspace.
    - Lead can assign lead, operator, viewer.
    - Operator and viewer cannot assign any roles.
    - Unknown or None caller or target role returns False.
    """
    if not caller_role or not target_role:
        return False
    if caller_role not in VALID_WS_ROLES or target_role not in VALID_WS_ROLES:
        return False
    allowed = ALLOWED_ASSIGNABLE_WS_ROLES.get(caller_role, frozenset())
    return target_role in allowed

def can_modify_member_role(caller_user_id: int, target_user_id: int) -> bool:
    """
    Pure policy helper enforcing self-modification restriction.
    A user CANNOT modify their own role. Returns False if caller_user_id == target_user_id.
    """
    if not isinstance(caller_user_id, int) or not isinstance(target_user_id, int):
        return False
    if caller_user_id <= 0 or target_user_id <= 0:
        return False
    return caller_user_id != target_user_id
```

### 7.2 Production HITL Scope, Approval Semantics & Token Binding

1. **Scope Alignment:**
   - `vault:secret:delete` is strictly Organization-scoped. Its secondary confirmation requires an **Organization Owner Confirmation**, NEVER a workspace lead.
2. **Strict Production Environment Isolation:**
   - Same-user approval is permitted **ONLY** when `config.ENVIRONMENT == "development"`.
   - If `config.ENVIRONMENT` is empty, unset, unknown, or set to `"production"`, the development exception is unconditionally disabled.
   - Production **always** enforces distinct initiator and approver user identities (Separation of Duties / Four-Eyes Principle).
3. **Approval Token Security Binding (Downstream Integration Requirements):**
   - Approval tokens must be cryptographically signed (HMAC-SHA256) and bound to:
     1. `initiator_user_id` (User who requested execution)
     2. `approver_user_id` (Lead/Owner who approved execution)
     3. `action` / `permission_key`
     4. `target_resource`
     5. `organization_id` & `workspace_id`
     6. `expires_at` (Short-lived, max 15 minutes)
     7. `nonce` (Single-use consumption tracker)
4. **RBAC Static Entitlement vs. Runtime Verification:**
   - Static RBAC permission is a necessary precondition, but **NEVER** replaces or bypasses runtime token verification in ExecGate or NEXUS.

### 7.3 Detailed Module Specification (`backend/app/core/rbac.py`)

#### 1. Intrinsic Permission Enums & Authoritative Metadata Definition
```python
from __future__ import annotations
import json
import logging
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Mapping, Optional, Set, Tuple
from fastapi import Depends, HTTPException, status
from app.core.tenant_context import (
    TenantContext,
    get_tenant_context,
    require_organization,
    require_workspace,
    get_validated_tenant_context,
)
from app.db import models
from app.db.session import SessionLocal

_logger = logging.getLogger(__name__)

class Scope(str, Enum):
    ORGANIZATION = "organization"
    WORKSPACE = "workspace"

class SensitivityClass(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class OwnershipModel(str, Enum):
    ORGANIZATION_ONLY = "organization_only"
    WORKSPACE_ONLY = "workspace_only"
    INCIDENT_DUAL_SCOPED = "incident_dual_scoped"
    AUDIT_LOG_SCOPED = "audit_log_scoped"

@dataclass(frozen=True)
class PermissionMetadata:
    key: str
    scope: Scope
    description: str
    resource_category: str
    sensitivity: SensitivityClass
    hitl_required: bool = False
    approver_scope: Optional[Scope] = None

class Permission(str, Enum):
    # Domain 1: Org Management (9)
    ORG_READ = "org:read"
    ORG_UPDATE = "org:update"
    ORG_DELETE = "org:delete"
    ORG_BILLING_MANAGE = "org:billing:manage"
    ORG_MEMBERS_READ = "org:members:read"
    ORG_MEMBERS_INVITE = "org:members:invite"
    ORG_MEMBERS_UPDATE = "org:members:update"
    ORG_MEMBERS_REMOVE = "org:members:remove"
    ORG_AUDIT_READ = "org:audit:read"

    # Domain 2: Workspace Management (8)
    WS_CREATE = "ws:create"
    WS_READ = "ws:read"
    WS_UPDATE = "ws:update"
    WS_DELETE = "ws:delete"
    WS_MEMBERS_READ = "ws:members:read"
    WS_MEMBERS_MANAGE = "ws:members:manage"
    WS_WHITELIST_READ = "ws:whitelist:read"
    WS_WHITELIST_UPDATE = "ws:whitelist:update"

    # Domain 3: Vault & Secrets (5)
    VAULT_METADATA_READ = "vault:metadata:read"
    VAULT_SECRET_CREATE = "vault:secret:create"
    VAULT_SECRET_REVEAL = "vault:secret:reveal"
    VAULT_SECRET_ROTATE = "vault:secret:rotate"
    VAULT_SECRET_DELETE = "vault:secret:delete"

    # Domain 4: Automation Rules (5)
    AUTOMATION_RULE_READ = "automation:rule:read"
    AUTOMATION_RULE_CREATE = "automation:rule:create"
    AUTOMATION_RULE_MODIFY = "automation:rule:modify"
    AUTOMATION_RULE_DELETE = "automation:rule:delete"
    AUTOMATION_RULE_TRIGGER = "automation:rule:trigger"

    # Domain 5: Vulnerability & Scans (6)
    SCAN_READ = "scan:read"
    SCAN_LAUNCH_PASSIVE = "scan:launch:passive"
    SCAN_LAUNCH_ACTIVE = "scan:launch:active"
    SCAN_CANCEL = "scan:cancel"
    VULN_TRIAGE = "vuln:triage"
    VULN_EXPORT = "vuln:export"

    # Domain 6: Red Team (6)
    RED_PROFILE_MANAGE = "red:profile:manage"
    RED_PAYLOAD_GENERATE = "red:payload:generate"
    RED_EXPLOIT_EXECUTE = "red:exploit:execute"
    RED_C2_CONTROL = "red:c2:control"
    RED_LOOT_READ = "red:loot:read"
    RED_LOOT_EXPORT = "red:loot:export"

    # Domain 7: Blue Team & Incidents (6)
    INCIDENT_READ = "incident:read"
    INCIDENT_CREATE = "incident:create"
    INCIDENT_UPDATE = "incident:update"
    INCIDENT_CONTAINMENT = "incident:containment"
    SIEM_RULE_MANAGE = "siem:rule:manage"
    FORENSICS_ANALYZE = "forensics:analyze"

    # Domain 8: NEXUS & ExecGate (11)
    NEXUS_MISSION_READ = "nexus:mission:read"
    NEXUS_MISSION_PLAN = "nexus:mission:plan"
    NEXUS_MISSION_START = "nexus:mission:start"
    NEXUS_MISSION_ABORT = "nexus:mission:abort"
    NEXUS_HITL_APPROVE = "nexus:hitl:approve"
    NEXUS_MEMORY_READ = "nexus:memory:read"
    NEXUS_MEMORY_PURGE = "nexus:memory:purge"
    EXECGATE_TIER1_RUN = "execgate:tier1:run"
    EXECGATE_TIER2_RUN = "execgate:tier2:run"
    EXECGATE_TIER3_RUN = "execgate:tier3:run"
    EXECGATE_TERMINAL = "execgate:terminal"
```

#### 2. Complete, Immutable Permission Registry (All 56 Permissions Explicitly Defined)
```python
PERMISSION_REGISTRY: Mapping[str, PermissionMetadata] = MappingProxyType({
    # ── Domain 1: Organization Management (9) ──────────────────────────────────
    Permission.ORG_READ.value: PermissionMetadata(
        key="org:read",
        scope=Scope.ORGANIZATION,
        description="View organization metadata, settings, tier, and quotas",
        resource_category="Organization",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_UPDATE.value: PermissionMetadata(
        key="org:update",
        scope=Scope.ORGANIZATION,
        description="Modify organization name, configuration, features, and quotas",
        resource_category="Organization",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_DELETE.value: PermissionMetadata(
        key="org:delete",
        scope=Scope.ORGANIZATION,
        description="Soft-delete or archive entire organization",
        resource_category="Organization",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.ORGANIZATION,
    ),
    Permission.ORG_BILLING_MANAGE.value: PermissionMetadata(
        key="org:billing:manage",
        scope=Scope.ORGANIZATION,
        description="Manage Stripe subscription, invoices, and billing tier",
        resource_category="Organization",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_MEMBERS_READ.value: PermissionMetadata(
        key="org:members:read",
        scope=Scope.ORGANIZATION,
        description="List organization members, assigned roles, and statuses",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_MEMBERS_INVITE.value: PermissionMetadata(
        key="org:members:invite",
        scope=Scope.ORGANIZATION,
        description="Invite or provision new user memberships within organization",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_MEMBERS_UPDATE.value: PermissionMetadata(
        key="org:members:update",
        scope=Scope.ORGANIZATION,
        description="Update member role ceiling or status (suspend/activate)",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_MEMBERS_REMOVE.value: PermissionMetadata(
        key="org:members:remove",
        scope=Scope.ORGANIZATION,
        description="Remove or revoke user membership from organization",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.ORG_AUDIT_READ.value: PermissionMetadata(
        key="org:audit:read",
        scope=Scope.ORGANIZATION,
        description="Query and inspect organization-wide security audit logs",
        resource_category="AuditLog",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),

    # ── Domain 2: Workspace Management (8) ─────────────────────────────────────
    Permission.WS_CREATE.value: PermissionMetadata(
        key="ws:create",
        scope=Scope.ORGANIZATION,
        description="Provision a new workspace within organization",
        resource_category="Workspace",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.WS_READ.value: PermissionMetadata(
        key="ws:read",
        scope=Scope.WORKSPACE,
        description="Access workspace dashboard, metadata, and operational status",
        resource_category="Workspace",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.WS_UPDATE.value: PermissionMetadata(
        key="ws:update",
        scope=Scope.WORKSPACE,
        description="Update workspace settings, description, and environment",
        resource_category="Workspace",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.WS_DELETE.value: PermissionMetadata(
        key="ws:delete",
        scope=Scope.WORKSPACE,
        description="Soft-delete or archive workspace",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.WS_MEMBERS_READ.value: PermissionMetadata(
        key="ws:members:read",
        scope=Scope.WORKSPACE,
        description="List members assigned to workspace and their workspace roles",
        resource_category="WorkspaceMembership",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.WS_MEMBERS_MANAGE.value: PermissionMetadata(
        key="ws:members:manage",
        scope=Scope.WORKSPACE,
        description="Assign, update, or remove workspace members",
        resource_category="WorkspaceMembership",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.WS_WHITELIST_READ.value: PermissionMetadata(
        key="ws:whitelist:read",
        scope=Scope.WORKSPACE,
        description="View authorized target IP and CIDR domain whitelist",
        resource_category="Workspace",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.WS_WHITELIST_UPDATE.value: PermissionMetadata(
        key="ws:whitelist:update",
        scope=Scope.WORKSPACE,
        description="Add or modify authorized targets in workspace whitelist",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),

    # ── Domain 3: Vault & Secrets Management (Strictly Org-Scoped, 5) ──────────
    Permission.VAULT_METADATA_READ.value: PermissionMetadata(
        key="vault:metadata:read",
        scope=Scope.ORGANIZATION,
        description="View configured provider statuses, key versions, and masked previews",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.VAULT_SECRET_CREATE.value: PermissionMetadata(
        key="vault:secret:create",
        scope=Scope.ORGANIZATION,
        description="Store or replace encrypted provider credentials in vault",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.VAULT_SECRET_REVEAL.value: PermissionMetadata(
        key="vault:secret:reveal",
        scope=Scope.ORGANIZATION,
        description="Decrypt and reveal plaintext API secrets",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.ORGANIZATION,
    ),
    Permission.VAULT_SECRET_ROTATE.value: PermissionMetadata(
        key="vault:secret:rotate",
        scope=Scope.ORGANIZATION,
        description="Rotate existing provider credentials or re-encrypt secret keys",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.VAULT_SECRET_DELETE.value: PermissionMetadata(
        key="vault:secret:delete",
        scope=Scope.ORGANIZATION,
        description="Permanently purge credentials from vault",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.ORGANIZATION,
    ),

    # ── Domain 4: Automation Rules Management (Strictly Org-Scoped, 5) ─────────
    Permission.AUTOMATION_RULE_READ.value: PermissionMetadata(
        key="automation:rule:read",
        scope=Scope.ORGANIZATION,
        description="View automation workflows, trigger conditions, and schedules",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.AUTOMATION_RULE_CREATE.value: PermissionMetadata(
        key="automation:rule:create",
        scope=Scope.ORGANIZATION,
        description="Author new automation rules and scheduled workflows",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.AUTOMATION_RULE_MODIFY.value: PermissionMetadata(
        key="automation:rule:modify",
        scope=Scope.ORGANIZATION,
        description="Update rule conditions, actions, or execution priority",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.AUTOMATION_RULE_DELETE.value: PermissionMetadata(
        key="automation:rule:delete",
        scope=Scope.ORGANIZATION,
        description="Remove automation workflows and scheduled tasks",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.AUTOMATION_RULE_TRIGGER.value: PermissionMetadata(
        key="automation:rule:trigger",
        scope=Scope.ORGANIZATION,
        description="Manually trigger immediate automated workflow execution",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),

    # ── Domain 5: Vulnerability & Scan Management (Workspace, 6) ───────────────
    Permission.SCAN_READ.value: PermissionMetadata(
        key="scan:read",
        scope=Scope.WORKSPACE,
        description="View scan results, finding summaries, and telemetry",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.SCAN_LAUNCH_PASSIVE.value: PermissionMetadata(
        key="scan:launch:passive",
        scope=Scope.WORKSPACE,
        description="Launch non-intrusive network discovery (whois, dns, ping)",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.SCAN_LAUNCH_ACTIVE.value: PermissionMetadata(
        key="scan:launch:active",
        scope=Scope.WORKSPACE,
        description="Launch active vulnerability port and service scans (nmap, zap)",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.SCAN_CANCEL.value: PermissionMetadata(
        key="scan:cancel",
        scope=Scope.WORKSPACE,
        description="Abort running scan process or background scanning task",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.VULN_TRIAGE.value: PermissionMetadata(
        key="vuln:triage",
        scope=Scope.WORKSPACE,
        description="Modify finding severity, remediation notes, or triage status",
        resource_category="FindingMemory",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.VULN_EXPORT.value: PermissionMetadata(
        key="vuln:export",
        scope=Scope.WORKSPACE,
        description="Export vulnerability assessments as PDF, JSON, or CSV",
        resource_category="Report",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),

    # ── Domain 6: Red Team & Offensive Operations (Workspace, 6) ───────────────
    Permission.RED_PROFILE_MANAGE.value: PermissionMetadata(
        key="red:profile:manage",
        scope=Scope.WORKSPACE,
        description="Create and update target profiles, asset graphs, and fingerprints",
        resource_category="TargetProfile",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.RED_PAYLOAD_GENERATE.value: PermissionMetadata(
        key="red:payload:generate",
        scope=Scope.WORKSPACE,
        description="Generate custom shellcode or exploit payload definitions",
        resource_category="Payload",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.RED_EXPLOIT_EXECUTE.value: PermissionMetadata(
        key="red:exploit:execute",
        scope=Scope.WORKSPACE,
        description="Launch active exploit verification against target host",
        resource_category="TargetProfile",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.RED_C2_CONTROL.value: PermissionMetadata(
        key="red:c2:control",
        scope=Scope.WORKSPACE,
        description="Issue interactive commands to active agent sessions",
        resource_category="C2Session",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.RED_LOOT_READ.value: PermissionMetadata(
        key="red:loot:read",
        scope=Scope.WORKSPACE,
        description="Inspect captured hashes, session tokens, and loot records",
        resource_category="Loot",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.RED_LOOT_EXPORT.value: PermissionMetadata(
        key="red:loot:export",
        scope=Scope.WORKSPACE,
        description="Exfiltrate or download captured loot archives",
        resource_category="Loot",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),

    # ── Domain 7: Blue Team & Workspace Incident Response (Workspace, 6) ───────
    Permission.INCIDENT_READ.value: PermissionMetadata(
        key="incident:read",
        scope=Scope.WORKSPACE,
        description="View workspace incident tickets, alerts, and response timelines",
        resource_category="Incident",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.INCIDENT_CREATE.value: PermissionMetadata(
        key="incident:create",
        scope=Scope.WORKSPACE,
        description="Open new incident ticket from alert or scan finding",
        resource_category="Incident",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.INCIDENT_UPDATE.value: PermissionMetadata(
        key="incident:update",
        scope=Scope.WORKSPACE,
        description="Modify incident status, severity, assignees, or triage notes",
        resource_category="Incident",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.INCIDENT_CONTAINMENT.value: PermissionMetadata(
        key="incident:containment",
        scope=Scope.WORKSPACE,
        description="Trigger active host isolation or firewall block containment",
        resource_category="Incident",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.SIEM_RULE_MANAGE.value: PermissionMetadata(
        key="siem:rule:manage",
        scope=Scope.WORKSPACE,
        description="Add, update, or remove SIEM detection and alerting rules",
        resource_category="SIEMRule",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.FORENSICS_ANALYZE.value: PermissionMetadata(
        key="forensics:analyze",
        scope=Scope.WORKSPACE,
        description="Upload and analyze memory dumps, pcap logs, and artifacts",
        resource_category="ForensicArtifact",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),

    # ── Domain 8: NEXUS AI Agent & ExecGate Privileged Tools (Workspace, 11) ───
    Permission.NEXUS_MISSION_READ.value: PermissionMetadata(
        key="nexus:mission:read",
        scope=Scope.WORKSPACE,
        description="View active and historical NEXUS missions and state",
        resource_category="Mission",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.NEXUS_MISSION_PLAN.value: PermissionMetadata(
        key="nexus:mission:plan",
        scope=Scope.WORKSPACE,
        description="Prompt NEXUS to formulate tactical autonomous plan",
        resource_category="Mission",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.NEXUS_MISSION_START.value: PermissionMetadata(
        key="nexus:mission:start",
        scope=Scope.WORKSPACE,
        description="Execute autonomous multi-step reasoning mission",
        resource_category="Mission",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.NEXUS_MISSION_ABORT.value: PermissionMetadata(
        key="nexus:mission:abort",
        scope=Scope.WORKSPACE,
        description="Force-terminate running autonomous mission",
        resource_category="Mission",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.NEXUS_HITL_APPROVE.value: PermissionMetadata(
        key="nexus:hitl:approve",
        scope=Scope.WORKSPACE,
        description="Approve gated execution checkpoint in autonomous mission",
        resource_category="Mission",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.NEXUS_MEMORY_READ.value: PermissionMetadata(
        key="nexus:memory:read",
        scope=Scope.WORKSPACE,
        description="Inspect target episodic finding memory and test ledgers",
        resource_category="FindingMemory",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.NEXUS_MEMORY_PURGE.value: PermissionMetadata(
        key="nexus:memory:purge",
        scope=Scope.WORKSPACE,
        description="Clear episodic memory and test ledgers for workspace",
        resource_category="FindingMemory",
        sensitivity=SensitivityClass.HIGH,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.EXECGATE_TIER1_RUN.value: PermissionMetadata(
        key="execgate:tier1:run",
        scope=Scope.WORKSPACE,
        description="Execute non-intrusive tools (whois, dig, ping, host)",
        resource_category="ExecRequest",
        sensitivity=SensitivityClass.LOW,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.EXECGATE_TIER2_RUN.value: PermissionMetadata(
        key="execgate:tier2:run",
        scope=Scope.WORKSPACE,
        description="Execute active scanners (nmap, zap, nikto, ffuf)",
        resource_category="ExecRequest",
        sensitivity=SensitivityClass.MEDIUM,
        hitl_required=False,
        approver_scope=None,
    ),
    Permission.EXECGATE_TIER3_RUN.value: PermissionMetadata(
        key="execgate:tier3:run",
        scope=Scope.WORKSPACE,
        description="Execute intrusive tools (sqlmap, msf, hydra)",
        resource_category="ExecRequest",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.EXECGATE_TERMINAL.value: PermissionMetadata(
        key="execgate:terminal",
        scope=Scope.WORKSPACE,
        description="Spawn interactive PTY terminal session",
        resource_category="TerminalSession",
        sensitivity=SensitivityClass.CRITICAL,
        hitl_required=True,
        approver_scope=Scope.WORKSPACE,
    ),
})

# ── Programmatic Consistency Invariants Asserted at Module Initialization ─────
assert len(PERMISSION_REGISTRY) == 56, (
    f"Registry size invariant violation: expected 56 entries, got {len(PERMISSION_REGISTRY)}"
)
assert set(PERMISSION_REGISTRY.keys()) == {p.value for p in Permission}, (
    "Registry bijection violation: keys do not exactly match Permission enum values"
)
for _k, _meta in PERMISSION_REGISTRY.items():
    assert _k == _meta.key, f"Key mismatch invariant violation: dict key {_k} != metadata.key {_meta.key}"
    assert isinstance(_meta, PermissionMetadata), f"Metadata type violation for {_k}"
    assert isinstance(_meta.scope, Scope), f"Scope type violation for {_k}"
    assert isinstance(_meta.sensitivity, SensitivityClass), f"Sensitivity type violation for {_k}"
```

#### 3. Immutable Role-to-Permission Mappings
```python
ROLE_PERMISSIONS_ORG: Mapping[str, frozenset[str]] = MappingProxyType({
    "owner": frozenset({
        Permission.ORG_READ.value,
        Permission.ORG_UPDATE.value,
        Permission.ORG_DELETE.value,
        Permission.ORG_BILLING_MANAGE.value,
        Permission.ORG_MEMBERS_READ.value,
        Permission.ORG_MEMBERS_INVITE.value,
        Permission.ORG_MEMBERS_UPDATE.value,
        Permission.ORG_MEMBERS_REMOVE.value,
        Permission.ORG_AUDIT_READ.value,
        Permission.WS_CREATE.value,
        Permission.VAULT_METADATA_READ.value,
        Permission.VAULT_SECRET_CREATE.value,
        Permission.VAULT_SECRET_REVEAL.value,
        Permission.VAULT_SECRET_ROTATE.value,
        Permission.VAULT_SECRET_DELETE.value,
        Permission.AUTOMATION_RULE_READ.value,
        Permission.AUTOMATION_RULE_CREATE.value,
        Permission.AUTOMATION_RULE_MODIFY.value,
        Permission.AUTOMATION_RULE_DELETE.value,
        Permission.AUTOMATION_RULE_TRIGGER.value,
    }),
    "admin": frozenset({
        Permission.ORG_READ.value,
        Permission.ORG_UPDATE.value,
        Permission.ORG_MEMBERS_READ.value,
        Permission.ORG_MEMBERS_INVITE.value,
        Permission.ORG_MEMBERS_UPDATE.value,
        Permission.ORG_MEMBERS_REMOVE.value,
        Permission.ORG_AUDIT_READ.value,
        Permission.WS_CREATE.value,
        Permission.VAULT_METADATA_READ.value,
        Permission.VAULT_SECRET_CREATE.value,
        Permission.VAULT_SECRET_ROTATE.value,
        Permission.AUTOMATION_RULE_READ.value,
        Permission.AUTOMATION_RULE_CREATE.value,
        Permission.AUTOMATION_RULE_MODIFY.value,
        Permission.AUTOMATION_RULE_DELETE.value,
        Permission.AUTOMATION_RULE_TRIGGER.value,
    }),
    "analyst": frozenset({
        Permission.ORG_READ.value,
        Permission.ORG_MEMBERS_READ.value,
        Permission.ORG_AUDIT_READ.value,
        Permission.AUTOMATION_RULE_READ.value,
    }),
})

ROLE_PERMISSIONS_WS: Mapping[str, frozenset[str]] = MappingProxyType({
    "lead": frozenset({
        Permission.WS_READ.value,
        Permission.WS_UPDATE.value,
        Permission.WS_DELETE.value,
        Permission.WS_MEMBERS_READ.value,
        Permission.WS_MEMBERS_MANAGE.value,
        Permission.WS_WHITELIST_READ.value,
        Permission.WS_WHITELIST_UPDATE.value,
        Permission.SCAN_READ.value,
        Permission.SCAN_LAUNCH_PASSIVE.value,
        Permission.SCAN_LAUNCH_ACTIVE.value,
        Permission.SCAN_CANCEL.value,
        Permission.VULN_TRIAGE.value,
        Permission.VULN_EXPORT.value,
        Permission.RED_PROFILE_MANAGE.value,
        Permission.RED_PAYLOAD_GENERATE.value,
        Permission.RED_EXPLOIT_EXECUTE.value,
        Permission.RED_C2_CONTROL.value,
        Permission.RED_LOOT_READ.value,
        Permission.RED_LOOT_EXPORT.value,
        Permission.INCIDENT_READ.value,
        Permission.INCIDENT_CREATE.value,
        Permission.INCIDENT_UPDATE.value,
        Permission.INCIDENT_CONTAINMENT.value,
        Permission.SIEM_RULE_MANAGE.value,
        Permission.FORENSICS_ANALYZE.value,
        Permission.NEXUS_MISSION_READ.value,
        Permission.NEXUS_MISSION_PLAN.value,
        Permission.NEXUS_MISSION_START.value,
        Permission.NEXUS_MISSION_ABORT.value,
        Permission.NEXUS_HITL_APPROVE.value,
        Permission.NEXUS_MEMORY_READ.value,
        Permission.NEXUS_MEMORY_PURGE.value,
        Permission.EXECGATE_TIER1_RUN.value,
        Permission.EXECGATE_TIER2_RUN.value,
        Permission.EXECGATE_TIER3_RUN.value,
        Permission.EXECGATE_TERMINAL.value,
    }),
    "operator": frozenset({
        Permission.WS_READ.value,
        Permission.WS_MEMBERS_READ.value,
        Permission.WS_WHITELIST_READ.value,
        Permission.SCAN_READ.value,
        Permission.SCAN_LAUNCH_PASSIVE.value,
        Permission.SCAN_LAUNCH_ACTIVE.value,
        Permission.SCAN_CANCEL.value,
        Permission.VULN_TRIAGE.value,
        Permission.VULN_EXPORT.value,
        Permission.RED_PROFILE_MANAGE.value,
        Permission.RED_PAYLOAD_GENERATE.value,
        Permission.RED_EXPLOIT_EXECUTE.value,
        Permission.RED_C2_CONTROL.value,
        Permission.RED_LOOT_READ.value,
        Permission.INCIDENT_READ.value,
        Permission.INCIDENT_CREATE.value,
        Permission.INCIDENT_UPDATE.value,
        Permission.INCIDENT_CONTAINMENT.value,
        Permission.SIEM_RULE_MANAGE.value,
        Permission.FORENSICS_ANALYZE.value,
        Permission.NEXUS_MISSION_READ.value,
        Permission.NEXUS_MISSION_PLAN.value,
        Permission.NEXUS_MISSION_START.value,
        Permission.NEXUS_MISSION_ABORT.value,
        Permission.NEXUS_MEMORY_READ.value,
        Permission.EXECGATE_TIER1_RUN.value,
        Permission.EXECGATE_TIER2_RUN.value,
        Permission.EXECGATE_TIER3_RUN.value,
    }),
    "viewer": frozenset({
        Permission.WS_READ.value,
        Permission.WS_MEMBERS_READ.value,
        Permission.WS_WHITELIST_READ.value,
        Permission.SCAN_READ.value,
        Permission.VULN_EXPORT.value,
        Permission.INCIDENT_READ.value,
        Permission.NEXUS_MISSION_READ.value,
        Permission.NEXUS_MEMORY_READ.value,
    }),
})

ALL_PERMISSIONS: frozenset[str] = frozenset(p.value for p in Permission)

# ── Programmatic Role-Mapping Consistency Invariants ───────────────────────────
for _role, _perms in ROLE_PERMISSIONS_ORG.items():
    for _p in _perms:
        assert _p in PERMISSION_REGISTRY, f"Unregistered permission {_p} in ROLE_PERMISSIONS_ORG[{_role}]"
        assert PERMISSION_REGISTRY[_p].scope == Scope.ORGANIZATION, (
            f"Scope mismatch: permission {_p} in org role {_role} is not organization-scoped"
        )

for _role, _perms in ROLE_PERMISSIONS_WS.items():
    for _p in _perms:
        assert _p in PERMISSION_REGISTRY, f"Unregistered permission {_p} in ROLE_PERMISSIONS_WS[{_role}]"
        assert PERMISSION_REGISTRY[_p].scope == Scope.WORKSPACE, (
            f"Scope mismatch: permission {_p} in workspace role {_role} is not workspace-scoped"
        )
```

#### 4. Pure Evaluation Engine (`check_permission`)
```python
def check_permission(
    ctx: Optional[TenantContext],
    permission: str,
) -> bool:
    """
    Pure evaluation of a permission against a validated TenantContext.
    Derives scope intrinsically from PERMISSION_REGISTRY.
    Enforces fail-closed, deny-by-default semantics without side-effects.
    """
    if ctx is None or not ctx.is_valid:
        return False

    meta = PERMISSION_REGISTRY.get(permission)
    if meta is None:
        return False

    if meta.scope == Scope.ORGANIZATION:
        if not ctx.is_organization_scoped or not ctx.organization_role:
            return False
        allowed = ROLE_PERMISSIONS_ORG.get(ctx.organization_role, frozenset())
        return permission in allowed

    elif meta.scope == Scope.WORKSPACE:
        if not ctx.is_workspace_scoped or not ctx.workspace_role:
            return False
        allowed = ROLE_PERMISSIONS_WS.get(ctx.workspace_role, frozenset())
        return permission in allowed

    return False
```

#### 5. FastAPI Dependency Factory (`require_permission`)
```python
def require_permission(
    permission: Permission | str,
    scope: Optional[Scope] = None,
) -> Callable:
    """
    FastAPI dependency factory enforcing granular RBAC.
    Scope is derived intrinsically from the permission registry.
    If an explicit scope argument is provided, any mismatch is rejected with HTTP 500.
    """
    perm_key = permission.value if isinstance(permission, Permission) else permission
    meta = PERMISSION_REGISTRY.get(perm_key)
    if meta is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"CONFIGURATION_ERROR: Unregistered permission '{perm_key}'",
        )

    intrinsic_scope = meta.scope
    if scope is not None and scope != intrinsic_scope:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"SCOPE_MISMATCH: Permission '{perm_key}' is {intrinsic_scope.value}-scoped, but {scope.value} was requested",
        )

    parent_dep = require_workspace if intrinsic_scope == Scope.WORKSPACE else require_organization

    async def _dependency(
        ctx: TenantContext = Depends(parent_dep),
    ) -> TenantContext:
        ctx.validate()

        if not check_permission(ctx, perm_key):
            log_rbac_denial(
                ctx=ctx,
                permission=perm_key,
                reason="Insufficient role permissions",
            )
            role_desc = ctx.workspace_role if intrinsic_scope == Scope.WORKSPACE else ctx.organization_role
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"PERMISSION_DENIED: Role '{role_desc}' lacks permission '{perm_key}' in {intrinsic_scope.value} scope",
            )
        return ctx

    return _dependency

def require_org_permission(permission: Permission | str) -> Callable:
    """Convenience dependency for Organization-scoped permissions."""
    return require_permission(permission, scope=Scope.ORGANIZATION)

def require_ws_permission(permission: Permission | str) -> Callable:
    """Convenience dependency for Workspace-scoped permissions."""
    return require_permission(permission, scope=Scope.WORKSPACE)
```

### 7.4 Explicit SQLAlchemy Model Ownership Registry & Verification

```python
# ── Canonical ORM Class Mapping to Ownership Models ───────────────────────────
MODEL_OWNERSHIP_REGISTRY: Mapping[type, OwnershipModel] = MappingProxyType({
    # Organization-Only Models
    models.Organization: OwnershipModel.ORGANIZATION_ONLY,
    models.OrganizationMembership: OwnershipModel.ORGANIZATION_ONLY,
    models.VaultCredential: OwnershipModel.ORGANIZATION_ONLY,
    models.AutomationRule: OwnershipModel.ORGANIZATION_ONLY,

    # Workspace-Only Models
    models.Workspace: OwnershipModel.WORKSPACE_ONLY,
    models.WorkspaceMembership: OwnershipModel.WORKSPACE_ONLY,
    models.ScanResult: OwnershipModel.WORKSPACE_ONLY,
    models.TargetProfile: OwnershipModel.WORKSPACE_ONLY,
    models.FindingMemory: OwnershipModel.WORKSPACE_ONLY,
    models.TestLedger: OwnershipModel.WORKSPACE_ONLY,
    models.Mission: OwnershipModel.WORKSPACE_ONLY,

    # Dual-Scoped Models (Strict Incident Isolation)
    models.Incident: OwnershipModel.INCIDENT_DUAL_SCOPED,

    # Organization-Parented with Optional Workspace Attribution (Audit Visibility)
    models.AuditLog: OwnershipModel.AUDIT_LOG_SCOPED,
})

def verify_resource_ownership(
    resource: Any,
    ctx: TenantContext,
) -> None:
    """
    Defense-in-depth resource ownership verification.
    Primary isolation MUST be enforced via tenant-filtered SQL queries.
    Validates that the ORM entity belongs to the verified TenantContext.
    Fails closed (HTTP 401, 403, 404, or 500) upon any discrepancy.

    IMPORTANT: This helper validates tenant entity ownership only and is NEVER
    a substitute for RBAC permission authorization. The endpoint caller must
    separately pass the appropriate permission dependency (e.g. require_org_permission(Permission.ORG_AUDIT_READ)).
    """
    ctx.validate()  # 401 Unauthorized if expired

    if resource is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    res_class = type(resource)
    policy = MODEL_OWNERSHIP_REGISTRY.get(res_class)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"CONFIGURATION_ERROR: Unregistered resource model '{res_class.__name__}' in ownership policy",
        )

    # ── Policy: Organization-Only ──────────────────────────────────────────────
    if policy == OwnershipModel.ORGANIZATION_ONLY:
        if not ctx.is_organization_scoped or not ctx.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Active organization context required",
            )
        # Normalization: handle models.Organization.id vs child entity.organization_id
        res_org_id = (
            getattr(resource, "id", None)
            if res_class is models.Organization
            else getattr(resource, "organization_id", None)
        )
        if not res_org_id or not isinstance(res_org_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing or invalid organization identifier",
            )
        if res_org_id != ctx.organization_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    # ── Policy: Workspace-Only ─────────────────────────────────────────────────
    elif policy == OwnershipModel.WORKSPACE_ONLY:
        if not ctx.is_workspace_scoped or not ctx.workspace_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Active workspace context required",
            )
        # Normalization: handle models.Workspace.id vs child entity.workspace_id
        res_ws_id = (
            getattr(resource, "id", None)
            if res_class is models.Workspace
            else getattr(resource, "workspace_id", None)
        )
        if not res_ws_id or not isinstance(res_ws_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing or invalid workspace identifier",
            )
        if res_ws_id != ctx.workspace_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    # ── Policy: Incident Dual-Scoped ───────────────────────────────────────────
    elif policy == OwnershipModel.INCIDENT_DUAL_SCOPED:
        res_org_id = getattr(resource, "organization_id", None)
        res_ws_id = getattr(resource, "workspace_id", None)

        if not res_org_id or not isinstance(res_org_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing organization identifier on dual-scoped resource",
            )

        if ctx.is_workspace_scoped:
            # Operational workspace context: MUST have valid workspace_id matching context
            if res_ws_id is None:
                # Organization-level incident requested via workspace endpoint: hide existence
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
            if res_ws_id != ctx.workspace_id or res_org_id != ctx.organization_id:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
        else:
            # Organization-only context: CANNOT access workspace-scoped incidents
            if res_ws_id is not None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="TENANT_SCOPE_REQUIRED: Workspace context required for workspace incident",
                )
            if res_org_id != ctx.organization_id:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    # ── Policy: AuditLog Scoped (Org-Parented Audit Log; Org Context Only in Phase 3B.2.2) ──
    elif policy == OwnershipModel.AUDIT_LOG_SCOPED:
        # Phase 3B.2.2 Policy: Workspace-scoped audit access is NOT enabled.
        # Exactly 56 permissions exist; org:audit:read is Organization-scoped, and no
        # ws:audit:read exists. Fail closed with HTTP 403 if invoked from workspace context.
        if ctx.is_workspace_scoped:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Workspace-scoped audit access is not supported in Phase 3B.2.2; active organization-only context required",
            )

        if not ctx.is_organization_scoped or not ctx.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Active organization context required",
            )

        res_org_id = getattr(resource, "organization_id", None)
        if not res_org_id or not isinstance(res_org_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing organization identifier on audit log",
            )

        # Organization context with org:audit:read can read all audit logs in its organization,
        # including unattributed records (workspace_id IS NULL) and workspace-attributed records
        # (workspace_id IS NOT NULL). Cross-organization records fail closed with HTTP 404.
        if res_org_id != ctx.organization_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="CONFIGURATION_ERROR: Unhandled ownership policy",
        )
```

### 7.5 Workspace Creation (`ws:create`) Authorization Contract

A dedicated creation-specific authorization contract resolves the scope-to-category distinction:

1. **Authorization Pre-Conditions:**
   - Evaluated via `require_org_permission(Permission.WS_CREATE)`.
   - Requires verified Organization context (`ctx.is_organization_scoped == True`, `ctx.organization_id is not None`).
   - Requires `ctx.organization_role in {"owner", "admin"}`.
   - Does **NOT** require `workspace_id` (a prospective workspace does not yet exist).
2. **Entity Generation Invariants:**
   - The route handler MUST inject `organization_id = ctx.organization_id` directly from `TenantContext`.
   - Any client-supplied `organization_id` in request payloads is strictly validated against `ctx.organization_id`; if mismatched, raises `HTTP 403 Forbidden`.
   - Verifies the parent `Organization` exists, is active, not archived, and within `max_workspaces` limits.
3. **Application of `verify_resource_ownership()`:**
   - During `ws:create`, `verify_resource_ownership` is invoked on the **parent `Organization` entity** (`verify_resource_ownership(parent_org, ctx)`).
   - Once a Workspace is persisted and operational, subsequent access (`ws:read`, `ws:update`, `ws:delete`) invokes `verify_resource_ownership(workspace, ctx)` under `OwnershipModel.WORKSPACE_ONLY`.

#### 7.6 Structured Audit Denial Logging (`log_rbac_denial`)
```python
def log_rbac_denial(
    ctx: TenantContext,
    permission: str,
    reason: str,
    target: Optional[str] = None,
) -> None:
    """
    Record a structured RBAC denial event to models.AuditLog.
    Populates organization_id and workspace_id directly from verified TenantContext.
    Best-effort execution ensures audit database errors NEVER mask authorization decisions.
    """
    try:
        db = SessionLocal()
        try:
            entry = models.AuditLog(
                organization_id=ctx.organization_id,
                workspace_id=ctx.workspace_id,
                username=ctx.username,
                action=f"RBAC_DENIED:{permission}",
                target=target or f"org={ctx.organization_id}:ws={ctx.workspace_id}",
                command=json.dumps({
                    "permission": permission,
                    "org_role": ctx.organization_role,
                    "ws_role": ctx.workspace_role,
                    "reason": reason,
                }, default=str)[:4000],
                status="denied",
            )
            db.add(entry)
            db.commit()
        finally:
            db.close()
    except Exception as _e:
        _logger.error(
            "RBAC audit denial logging failed for user=%s perm=%s: %s",
            ctx.username, permission, _e
        )
```

---

## 8. Testing Strategy & Expected Outcomes

### 8.1 Test Plan Overview
The RBAC test suite (`backend/tests/test_rbac_p0.py`) will execute against an isolated SQLite test database with deterministic seeding and rollback, covering all 56 permissions and 6 roles.

> [!NOTE]
> All tests listed below are **planned test specifications** for Phase 3B.2.2. In compliance with the READ-ONLY mandate, zero tests have been executed during this architectural planning milestone.

### 8.2 Independent Expected Test Data Manifest
To prevent circular validation errors (where a bug in `ROLE_PERMISSIONS_*` reproduces its own error in test expectations), the 336 parameterized permission evaluations compare against the following **independent, explicit expected test manifest** derived strictly from Section 5.2:

```python
# ── Independent Test Manifest (Hardcoded from Section 5.2 Permission Matrix) ──
EXPECTED_ORG_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "owner": frozenset({
        "org:read", "org:update", "org:delete", "org:billing:manage",
        "org:members:read", "org:members:invite", "org:members:update", "org:members:remove",
        "org:audit:read", "ws:create",
        "vault:metadata:read", "vault:secret:create", "vault:secret:reveal", "vault:secret:rotate", "vault:secret:delete",
        "automation:rule:read", "automation:rule:create", "automation:rule:modify", "automation:rule:delete", "automation:rule:trigger",
    }),
    "admin": frozenset({
        "org:read", "org:update",
        "org:members:read", "org:members:invite", "org:members:update", "org:members:remove",
        "org:audit:read", "ws:create",
        "vault:metadata:read", "vault:secret:create", "vault:secret:rotate",
        "automation:rule:read", "automation:rule:create", "automation:rule:modify", "automation:rule:delete", "automation:rule:trigger",
    }),
    "analyst": frozenset({
        "org:read", "org:members:read", "org:audit:read", "automation:rule:read",
    }),
})

EXPECTED_WS_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "lead": frozenset({
        "ws:read", "ws:update", "ws:delete", "ws:members:read", "ws:members:manage", "ws:whitelist:read", "ws:whitelist:update",
        "scan:read", "scan:launch:passive", "scan:launch:active", "scan:cancel", "vuln:triage", "vuln:export",
        "red:profile:manage", "red:payload:generate", "red:exploit:execute", "red:c2:control", "red:loot:read", "red:loot:export",
        "incident:read", "incident:create", "incident:update", "incident:containment", "siem:rule:manage", "forensics:analyze",
        "nexus:mission:read", "nexus:mission:plan", "nexus:mission:start", "nexus:mission:abort", "nexus:hitl:approve",
        "nexus:memory:read", "nexus:memory:purge",
        "execgate:tier1:run", "execgate:tier2:run", "execgate:tier3:run", "execgate:terminal",
    }),
    "operator": frozenset({
        "ws:read", "ws:members:read", "ws:whitelist:read",
        "scan:read", "scan:launch:passive", "scan:launch:active", "scan:cancel", "vuln:triage", "vuln:export",
        "red:profile:manage", "red:payload:generate", "red:exploit:execute", "red:c2:control", "red:loot:read",
        "incident:read", "incident:create", "incident:update", "incident:containment", "siem:rule:manage", "forensics:analyze",
        "nexus:mission:read", "nexus:mission:plan", "nexus:mission:start", "nexus:mission:abort",
        "nexus:memory:read",
        "execgate:tier1:run", "execgate:tier2:run", "execgate:tier3:run",
    }),
    "viewer": frozenset({
        "ws:read", "ws:members:read", "ws:whitelist:read",
        "scan:read", "vuln:export",
        "incident:read",
        "nexus:mission:read", "nexus:memory:read",
    }),
})
```

### 8.3 Comprehensive Test Matrix (`backend/tests/test_rbac_p0.py`)

| Test ID | Test Function Name | Focus Area & Description | Expected Deterministic Outcome |
| :--- | :--- | :--- | :--- |
| **T01** | `test_rbac_registry_enum_bijection` | Assert bijection: exactly 56 keys, keys match enum, key==meta.key | Programmatic assertions pass |
| **T02** | `test_rbac_registry_immutability` | Mutate `PERMISSION_REGISTRY` (`[key]=val`, `.pop()`) | Raises `TypeError` |
| **T03** | `test_rbac_role_mappings_immutability` | Mutate `ROLE_PERMISSIONS_ORG` / `ROLE_PERMISSIONS_WS` | Raises `TypeError` / `AttributeError` |
| **T04** | `test_rbac_role_mappings_referential_integrity`| Every mapped permission exists in registry with matching scope | Assertions pass |
| **T05** | `test_rbac_matrix_org_roles_parameterized` | Parameterized test: all 56 permissions against `owner`, `admin`, `analyst` using independent `EXPECTED_ORG_ROLE_PERMISSIONS` (168 evaluations) | Exact allow/deny matches manifest |
| **T06** | `test_rbac_matrix_ws_roles_parameterized` | Parameterized test: all 56 permissions against `lead`, `operator`, `viewer` using independent `EXPECTED_WS_ROLE_PERMISSIONS` (168 evaluations) | Exact allow/deny matches manifest |
| **T07** | `test_rbac_pure_evaluator_unknown_permission`| Pass `"invalid:perm:key"` to `check_permission` | Returns `False` |
| **T08** | `test_rbac_pure_evaluator_none_or_empty` | Pass `None` or `""` to `check_permission` | Returns `False` |
| **T09** | `test_rbac_pure_evaluator_none_context` | Pass `ctx=None` to `check_permission` | Returns `False` |
| **T10** | `test_rbac_pure_evaluator_expired_lifecycle` | Pass `ctx` with `lifecycle.is_active=False` | Returns `False` |
| **T11** | `test_rbac_dep_startup_unregistered_permission`| Declare `require_permission("unregistered:perm")` | Raises `HTTP 500 Internal Server Error` |
| **T12** | `test_rbac_dep_startup_scope_mismatch` | Declare `require_permission("org:read", scope=Scope.WORKSPACE)` | Raises `HTTP 500 Internal Server Error` |
| **T13** | `test_rbac_dep_unauthenticated_raises_401` | Request without valid user session | Returns `HTTP 401 Unauthorized` |
| **T14** | `test_rbac_dep_expired_lifecycle_raises_401` | Active user with expired `ContextLifecycle` | Returns `HTTP 401 Unauthorized` |
| **T15** | `test_rbac_dep_org_admin_cannot_delete_org` | Admin attempting `org:delete` | Returns `HTTP 403 Forbidden` |
| **T16** | `test_rbac_dep_org_admin_cannot_manage_billing`| Admin attempting `org:billing:manage` | Returns `HTTP 403 Forbidden` |
| **T17** | `test_rbac_dep_org_admin_cannot_reveal_secrets`| Admin attempting `vault:secret:reveal` | Returns `HTTP 403 Forbidden` |
| **T18** | `test_rbac_dep_org_analyst_denied_mutating` | Analyst attempting `org:update` | Returns `HTTP 403 Forbidden` |
| **T19** | `test_rbac_dep_ws_operator_denied_lead_whitelist`| Operator attempting `ws:whitelist:update` | Returns `HTTP 403 Forbidden` |
| **T20** | `test_rbac_dep_ws_operator_denied_lead_loot_export`| Operator attempting `red:loot:export` | Returns `HTTP 403 Forbidden` |
| **T21** | `test_rbac_dep_ws_operator_denied_terminal` | Operator attempting `execgate:terminal` | Returns `HTTP 403 Forbidden` |
| **T22** | `test_rbac_dep_ws_viewer_denied_scan_launch` | Viewer attempting `scan:launch:active` | Returns `HTTP 403 Forbidden` |
| **T23** | `test_rbac_dep_ws_viewer_denied_containment` | Viewer attempting `incident:containment` | Returns `HTTP 403 Forbidden` |
| **T24** | `test_rbac_dep_ws_viewer_allowed_read_and_export`| Viewer attempting `scan:read`, `vuln:export` | Request Allowed (200 OK) |
| **T25** | `test_rbac_dep_org_role_cannot_exercise_ws_perm`| Org Owner without workspace context attempting `scan:read` | Returns `HTTP 403 Forbidden` |
| **T26** | `test_rbac_dep_ws_role_cannot_exercise_org_perm`| Workspace Lead attempting `vault:secret:create` | Returns `HTTP 403 Forbidden` |
| **T27** | `test_rbac_dep_org_owner_without_ws_row_denied` | Org Owner with no `WorkspaceMembership` row | Returns `HTTP 403 Forbidden` |
| **T28** | `test_rbac_dep_platform_admin_denied_tenant_access`| Platform admin (`role=admin`) with no memberships | Returns `HTTP 403 Forbidden` |
| **T29** | `test_rbac_ownership_null_resource_raises_404` | Pass `resource=None` to `verify_resource_ownership` | Raises `HTTP 404 Not Found` |
| **T30** | `test_rbac_ownership_expired_context_raises_401`| Pass expired context to `verify_resource_ownership` | Raises `HTTP 401 Unauthorized` |
| **T31** | `test_rbac_ownership_unknown_model_raises_500` | Pass unregistered model instance (`class DummyORM`) | Raises `HTTP 500 Internal Server Error` |
| **T32** | `test_rbac_ownership_missing_org_scope_raises_403`| Org entity checked with `ctx.organization_id=None` | Raises `HTTP 403 Forbidden` |
| **T33** | `test_rbac_ownership_missing_ws_scope_raises_403` | WS entity checked with `ctx.workspace_id=None` | Raises `HTTP 403 Forbidden` |
| **T34** | `test_rbac_ownership_org_id_normalization` | Model `models.Organization(id="...")` properly checked | Returns None (Success) |
| **T35** | `test_rbac_ownership_ws_id_normalization` | Model `models.Workspace(id="...")` properly checked | Returns None (Success) |
| **T36** | `test_rbac_ownership_cross_org_mismatch_raises_404`| Resource `organization_id` != `ctx.organization_id` | Raises `HTTP 404 Not Found` |
| **T37** | `test_rbac_ownership_cross_ws_mismatch_raises_404` | Resource `workspace_id` != `ctx.workspace_id` | Raises `HTTP 404 Not Found` |
| **T38** | `test_rbac_ownership_dual_scoped_incident_ws_match`| Incident with matching `ws_id` and `org_id` | Returns None (Success) |
| **T39** | `test_rbac_ownership_dual_scoped_incident_null_ws` | Incident with `workspace_id=None` checked in WS ctx | Raises `HTTP 404 Not Found` |
| **T40** | `test_rbac_ownership_dual_scoped_incident_missing_org`| Incident with missing `organization_id` | Raises `HTTP 403 Forbidden` |
| **T41** | `test_rbac_ownership_audit_log_org_reads_unattributed`| Org context with `org:audit:read` reads organization audit log (`workspace_id=None`) in own org | Returns None (Allowed) |
| **T42** | `test_rbac_ownership_audit_log_org_reads_ws_attributed`| Org context with `org:audit:read` reads workspace-attributed audit log in own org | Returns None (Allowed) |
| **T43** | `test_rbac_ownership_audit_log_cross_org_mismatch`| Org context reads audit log from another org (`res_org_id != ctx.organization_id`) | Raises `HTTP 404 Not Found` |
| **T44** | `test_rbac_ownership_audit_log_ws_context_fails_closed`| WS context invokes `verify_resource_ownership` on `AuditLog` | Raises `HTTP 403 Forbidden` |
| **T45** | `test_rbac_dep_ws_context_cannot_use_org_audit_read`| WS context attempts to use `org:audit:read` via route dependency | Raises `HTTP 403 Forbidden` (scope mismatch) |
| **T46** | `test_rbac_no_implicit_ws_audit_permission_granted`| Assert no `ws:audit:read` or implicit workspace audit permission exists in 56-key registry or roles | Registry & mapping assertions pass |
| **T47** | `test_rbac_audit_ownership_not_substitute_for_permission`| Ownership verification succeeds on Org AuditLog, but caller lacking `org:audit:read` is denied | Raises `HTTP 403 Forbidden` |
| **T48** | `test_rbac_workspace_creation_org_context_only` | Invoke `ws:create` with valid org context and no ws_id | Request Allowed (200 OK) |
| **T49** | `test_rbac_policy_admin_cannot_assign_owner` | `can_assign_org_role("admin", "owner")` | Returns `False` |
| **T50** | `test_rbac_policy_owner_can_assign_all_roles` | `can_assign_org_role("owner", r)` for all valid roles | Returns `True` |
| **T51** | `test_rbac_policy_analyst_cannot_assign_any_role`| `can_assign_org_role("analyst", r)` for all valid roles | Returns `False` |
| **T52** | `test_rbac_policy_self_role_modification_denied` | `can_modify_member_role(uid, uid)` | Returns `False` |
| **T53** | `test_rbac_audit_denial_logged_with_tenant_fields`| Failed permission check logs to `AuditLog` | Entry contains verified org_id & ws_id |
| **T54** | `test_rbac_audit_db_failure_preserves_403_denial` | Mock database error during `log_rbac_denial` | Authorization still raises `HTTP 403` |

---

## 9. Incremental Implementation Roadmap

The implementation of Phase 3B.2.2 will proceed through seven (7) sequential, independently testable increments:

1. **Increment 1: Canonical Permission Enums & Authoritative Scope Registry (56 Keys)**
   - Author `backend/app/core/rbac.py` defining `Scope`, `SensitivityClass`, `OwnershipModel`, `Permission`, `PermissionMetadata`, and `PERMISSION_REGISTRY`.
2. **Increment 2: Truly Immutable Role Mappings**
   - Implement `ROLE_PERMISSIONS_ORG` and `ROLE_PERMISSIONS_WS` using `MappingProxyType` and `frozenset`.
3. **Increment 3: Pure Evaluation Engine & Intrinsic Scope Dispatch**
   - Implement `check_permission(ctx, permission)`.
4. **Increment 4: FastAPI Declarative Authorization Dependencies**
   - Implement `require_permission()`, `require_org_permission()`, and `require_ws_permission()`. Export via `backend/app/core/deps.py`.
5. **Increment 5: ORM Model Ownership Verification, Policy Helpers & Audit Denial Logger**
   - Implement `MODEL_OWNERSHIP_REGISTRY`, `verify_resource_ownership()`, `can_assign_org_role()`, `can_assign_ws_role()`, `can_modify_member_role()`, and `log_rbac_denial()`.
6. **Increment 6: Comprehensive P0 Test Suite (`test_rbac_p0.py`)**
   - Author and execute the 54 test cases outlined in Section 8 against the independent expected manifest. Run regression tests against `test_tenant_context_p0.py` (33 tests), `test_auth.py` (3 tests), and `test_p0_database_phase3b152.py` (11 tests).
7. **Increment 7: Implementation Report & Formal Phase Closure**
   - Author completion report and request authorization for Phase 3B.2.3.

---

## 10. Open Architectural Decisions & Consensus

1. **Missing / Cross-Tenant Resource Response:** Standardized on `HTTP 404 Not Found` for entity queries to eliminate tenant enumeration vectors.
2. **HITL Runtime Decoupling:** Static RBAC checks Static Role Entitlement. Runtime HITL approval tokens are verified and consumed by downstream engines (`exec_gate.py` / `nexus`).
3. **Dual-Scoped Incidents:** In Phase 3B.2.2, organization-level incidents (`workspace_id IS NULL`) are intentionally inaccessible via workspace endpoints. Dedicated organization incident routes belong to Phase 3B.2.3.
4. **Phased API Migration:** Phase 3B.2.2 delivers the central engine and P0 verification suite. Bulk migration of the 296 active endpoints belongs exclusively to Phase 3B.2.3.

---

## 11. Explicit Acceptance Criteria for Phase 3B.2.2

Phase 3B.2.2 will be accepted if and only if all of the following criteria are met:

1. **Complete Module:** `backend/app/core/rbac.py` is implemented with exactly 56 canonical permission keys across 8 operational domains.
2. **Authoritative Registry:** `PERMISSION_REGISTRY` is fully defined as an immutable `MappingProxyType` containing all 56 entries with valid metadata matching the `Permission` enum.
3. **Intrinsic Scope:** Permission scope is derived intrinsically from the registry. Supplied scope mismatches fail closed with `HTTP 500`.
4. **Immutability:** Role mapping tables are wrapped in `MappingProxyType[str, frozenset[str]]` and cannot be modified at runtime.
5. **Pure Policy Helpers:** `can_assign_org_role()`, `can_assign_ws_role()`, and `can_modify_member_role()` are implemented and verified purely in memory; database-backed transactional enforcement is confirmed as Phase 3B.2.3 scope.
6. **Ownership Model Resolution:** `verify_resource_ownership()` resolves actual SQLAlchemy ORM classes via `MODEL_OWNERSHIP_REGISTRY`, correctly partitions `Incident` and `AuditLog` semantics, ensures `AuditLog` access fails closed from workspace context in Phase 3B.2.2, normalizes `models.Organization.id`, and fails closed with `HTTP 500` on unknown models. Ownership verification is strictly independent from and never a substitute for RBAC permission checks.
7. **Structured Audit:** `log_rbac_denial()` records `organization_id` and `workspace_id` to `models.AuditLog`, and audit failures never mask authorization denials.
8. **Test Pass Rate:** 100% of the 54 tests in `backend/tests/test_rbac_p0.py` pass against the independent expected manifest.
9. **Zero Regression:** All 47 existing tests continue to pass without failure.
10. **Preservation:** `backend/cyberai.db` and Alembic head `c5d6e7f8a9b0` remain unaltered.

---

## 12. Risks and Items That Must NOT Be Changed

1. **DO NOT Modify Existing Database Schema or Migrations:** Scalar `VARCHAR(32)` role columns and absence of a status column on `workspace_memberships` are immutable constraints.
2. **DO NOT Modify `cyberai.db`:** The live SQLite database must remain untouched.
3. **DO NOT Modify Frontend Code:** The React 19 frontend is out of scope.
4. **DO NOT Discard Uncommitted Work:** Preserve all working tree files.
5. **DO NOT Reintroduce `set_tenant_context` or ContextVar Leaks:** Preserve the Phase 3B.2.1 trust boundary.
6. **DO NOT Bypass Workspace Membership for Organization Owners:** Operational workspace access strictly requires an active `WorkspaceMembership` row.
7. **DO NOT Perform Bulk Endpoint Migration in Phase 3B.2.2:** Keep Phase 3B.2.2 strictly focused on the core engine and its P0 verification.

---

## 13. Recommendation & Formal Sign-Off

### Formal Architectural Recommendation:
**`APPROVED FOR IMPLEMENTATION (PHASE 3B.2.2 CORE ENGINE & P0 TESTS ONLY)`**

All targeted review requirements have been fully satisfied. The design is internally consistent, fail-closed, mathematically reconciled, and verified against empirical repository source code.

In accordance with the READ-ONLY mandate:
* **No application source code has been altered.**
* **No migrations have been created or executed.**
* **The live database remains untouched.**
* **No Git changes have been staged, committed, or discarded.**
* **Execution has stopped.** Phase 3B.2.2 implementation awaits formal user authorization.
