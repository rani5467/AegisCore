# AegisCore — Phase 3B.2.3 Batch 3.1
# REST API Endpoint Inventory & Workspace Read Architecture Audit Blocker Report

**Date:** 2026-11-21  
**Role:** Senior Backend Security Engineer  
**Status:** TASK 1 COMPLETE / TASK 2 BLOCKER IDENTIFIED & EXECUTION STOPPED  
**Classification:** REST API RBAC Migration Governance

---

## 1. Executive Summary

Phase 3B.2.3 Batch 3.1 was initiated with the objective of migrating a low-risk group of existing **Workspace READ** HTTP REST endpoints to AegisCore's canonical `TenantContext` and centralized RBAC engine (`require_ws_permission` / `require_permission`).

In accordance with the prompt's explicit directives:
- **Task 1 (Fresh REST API Inventory):** An exhaustive, empirical source census was performed on all registered routes in the application. Exactly **294 Application HTTP REST endpoints** across **42 modules** and **2 WebSocket endpoints** were identified and audited.
- **Task 2 (Selection & Blocker Trigger):** The selection constraints mandated that:
  1. *The endpoints must already exist.*
  2. *If no suitable endpoint exists, or the required canonical permission cannot be established, stop after the inventory and report the blocker.*
  3. *Do not silently select a different API domain.*
  4. *No write operations may be included.*
  5. *No unrelated endpoints may be migrated.*

**Empirical Finding & Blocker:**
There are currently **zero (0)** registered Workspace-related REST endpoints in the AegisCore codebase. The application defines the `Workspace` and `WorkspaceMembership` models in `backend/app/db/models.py`, and enforces workspace tenancy checks internally via request headers (`X-Organization-ID`, `X-Workspace-ID`) in `backend/app/core/tenant_context.py` and WebSocket query parameters. However, no REST endpoints exist for listing workspaces, retrieving workspace details, or reading workspace metadata.

Pursuant to the strict mandate in Task 2 (*"If no suitable endpoint exists... stop after the inventory and report the blocker. Do not silently select a different API domain"*), code modifications for Task 3 were **not executed**. This report documents the complete inventory, details the architectural blocker, and provides clear options for product/security authorization.

---

## 2. Task 1: Fresh REST API Inventory Census

### 2.1 Route Object Reconciliation

An empirical inspection of `app.routes` on the live FastAPI monolith yielded:

| Route Object Category | Count | Description |
|---|---|---|
| **Total `app.routes` Objects** | **302** | All route definitions registered on the FastAPI instance. |
| **Starlette Mount Objects** | **2** | `/assets` (Frontend SPA static files), `/mcp` (Model Context Protocol sidecar). |
| **WebSocket Routes** | **2** | `/ws/{client_id}` (`app.api.ws`), `/ws/nexus` (`app.api.nexus_ws`). Hardened in Batches 2.0–2.8. |
| **OpenAPI / Documentation HTTP Routes** | **4** | `/openapi.json`, `/api/docs`, `/api/redoc`, `/docs/oauth2-redirect`. |
| **Application HTTP REST Endpoints** | **294** | Active HTTP business logic routes across 42 application modules. |
| **Total Application Endpoints (HTTP + WS)** | **296** | Total scope under RBAC migration governance. |

---

### 2.2 Census by Application Module (42 Modules, 294 Routes)

| Module Path | Route Count | Primary Functional Domain |
|---|---|---|
| `app.api.ad_security_api` | 4 | AD Security & Lateral Movement (Domain 6) |
| `app.api.ai` | 6 | AI Agent & Mission Telemetry (Domain 8) |
| `app.api.api_security_api` | 4 | API Fuzzing & Discovery (Domain 5/6) |
| `app.api.attack_graph` | 4 | Attack Graphs & SARIF (Domain 6) |
| `app.api.auth` | 12 | Authentication & User Management (Platform/Public) |
| `app.api.automation_api` | 6 | Automated Workflow Orchestration (Domain 4) |
| `app.api.benchmark_api` | 4 | Benchmark Evaluation (Platform) |
| `app.api.blue_team` | 15 | Blue Team Defense & Firewalls (Domain 7) |
| `app.api.bug_bounty_api` | 4 | Bug Bounty Automation (Domain 6) |
| `app.api.cloud_security_api` | 4 | Cloud Security Auditing (Domain 5) |
| `app.api.collaboration_api` | 6 | Finding Collaboration & Notes (Workspace Shared) |
| `app.api.config_router` | 6 | Platform Configuration & Vault Credentials (Domain 3) |
| `app.api.container_security_api` | 5 | Container Defense & Escape Detection (Domain 6/7) |
| `app.api.ctf_workflow_api` | 7 | CTF Challenges & Progression (Training) |
| `app.api.dashboard` | 4 | System Metrics & PDF Reporting (Platform/Tenant) |
| `app.api.decision_api` | 14 | Attack Decision Engine (Domain 6/8) |
| `app.api.enterprise` | 4 | Legacy Admin Approval Routes (Superseded by HITL WS) |
| `app.api.file_upload_api` | 4 | File Upload Exploitation & Shells (Domain 6) |
| `app.api.ghidra` | 22 | Headless Ghidra Decompilation & Reverse Engineering |
| `app.api.integrations_api` | 3 | Enterprise SIEM/Webhook Integrations (Domain 7) |
| `app.api.linux_pe_api` | 4 | Linux Privilege Escalation Checks (Domain 6) |
| `app.api.mission_api` | 3 | Mission Lifecycle & Tasking (Domain 8) |
| `app.api.network_api` | 3 | Network Daemon Monitoring & Devices (Domain 7) |
| `app.api.notes` | 5 | Operational Notes (Shared) |
| `app.api.orchestrator_api` | 5 | Multi-agent Task Orchestration (Domain 8) |
| `app.api.osint_api` | 10 | OSINT Reconnaissance (Domain 5) |
| `app.api.payload_extras_api` | 4 | Shellcode Encoders & Generators (Domain 6) |
| `app.api.pivoting_api` | 3 | SOCKS & Network Pivoting (Domain 6) |
| `app.api.process_api` | 21 | Process Management & Execution Pools (Platform/ExecGate) |
| `app.api.red_team` | 21 | Red Team Tool Execution & Loot (Domain 6) |
| `app.api.report_gen_api` | 4 | Report Generation & Evidence Exports (Domain 5/7) |
| `app.api.soc` | 9 | SOC Alerts, Rules, and Evidence (Domain 4 / Domain 7) |
| `app.api.soc_enterprise` | 10 | Enterprise Incidents & Metrics (Domain 7) |
| `app.api.strix_api` | 21 | Strix Proxy, Python Sandbox & TODOs |
| `app.api.terminal` | 8 | Web Terminal & Command Execution (Domain 8) |
| `app.api.threat` | 2 | Threat Intel & CVE Feeds (Domain 5 / Public) |
| `app.api.upload_api` | 3 | File Staging & Uploads (Platform) |
| `app.api.vuln_aggregator_api` | 3 | Vulnerability Ingestion & Normalization (Domain 5) |
| `app.api.vuln_intel` | 4 | Vulnerability Intelligence & CVE Details (Domain 5) |
| `app.api.windows_pe_api` | 4 | Windows Privilege Escalation (Domain 6) |
| `app.api.wireless_iot_api` | 5 | Wireless & IoT Auditing (Domain 6) |
| `app.main` | 4 | Root SPA, Health Checks, Legacy Health (Public) |
| **Total** | **294** | |

---

### 2.3 Status of Already Migrated Endpoints

A source-level inspection confirms that exactly three (3) HTTP REST endpoints currently enforce canonical `TenantContext` resolution and centralized RBAC (`require_org_permission`):

1. **`POST /api/v1/soc/rules`** (`backend/app/api/soc.py:add_rule`):
   - Scope: `Scope.ORGANIZATION`
   - Required Permission: `automation:rule:create`
   - Authentication / Context: `ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_RULE_CREATE.value))`
   - Ownership: `rule.organization_id = ctx.organization_id`, `rule.created_by = ctx.username or f"user:{ctx.user_id}"`
   - Database Filtering: Yes.

2. **`GET /api/v1/soc/rules`** (`backend/app/api/soc.py:get_rules`):
   - Scope: `Scope.ORGANIZATION`
   - Required Permission: `automation:rule:read`
   - Authentication / Context: `ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_RULE_READ.value))`
   - Database Filtering: `db.query(models.AutomationRule).filter(models.AutomationRule.organization_id == ctx.organization_id).all()`

3. **`DELETE /api/v1/soc/rules/{rule_id}`** (`backend/app/api/soc.py:delete_rule`):
   - Scope: `Scope.ORGANIZATION`
   - Required Permission: `automation:rule:delete`
   - Authentication / Context: `ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_RULE_DELETE.value))`
   - Ownership: Verified via `verify_resource_ownership(rule, ctx, OwnershipModel.ORGANIZATION_ONLY)`
   - Database Filtering: Scoped by ID and organization.

---

## 3. Task 2: Workspace READ Evaluation & Blocker Analysis

### 3.1 Selection Constraints Review
Task 2 established the following criteria for selecting endpoints for Batch 3.1:
1. *The endpoints must already exist.*
2. *Their intended API contracts must be understood.*
3. *Their resource ownership must be clear.*
4. *Their authorization must be expressible using existing canonical permissions.*
5. *No new Permission may be introduced.*
6. *No write operations may be included.*
7. *No unrelated endpoints may be migrated.*
8. *If no suitable endpoint exists, or the required canonical permission cannot be established, stop after the inventory and report the blocker.*
9. *Do not silently select a different API domain.*

### 3.2 Detailed Empirical Findings
1. **Zero Workspace Management REST Endpoints Exist:**
   - In `backend/app/db/models.py`, `Workspace` (table `workspaces`) and `WorkspaceMembership` (table `workspace_memberships`) are defined.
   - In `backend/app/core/rbac.py`, canonical permissions for Domain 2 (Workspace Management) are declared:
     - `ws:create` (Scope: Org)
     - `ws:read` (Scope: Workspace)
     - `ws:update` (Scope: Workspace)
     - `ws:delete` (Scope: Workspace)
     - `ws:members:read` (Scope: Workspace)
     - `ws:members:manage` (Scope: Workspace)
     - `ws:whitelist:read` (Scope: Workspace)
     - `ws:whitelist:update` (Scope: Workspace)
   - However, **no router in `backend/app/api/` defines any endpoints for Workspace operations**.
   - An AST and regex inspection of the source code across all 294 HTTP route handlers revealed:
     - Zero endpoints querying `models.Workspace`.
     - Zero endpoints querying `models.WorkspaceMembership`.
     - Zero endpoints with `/workspaces` in the route path.
     - Only two endpoints in the entire backend mention the word "workspace" in their source code:
       - `POST /api/v1/soc/incidents` (write operation in Domain 7)
       - `PUT /api/v1/soc/incidents/{incident_id}/status` (write operation in Domain 7)
   - This exact finding is consistent with `PHASE_3B23_API_RBAC_MIGRATION_INVENTORY.md` Section 3.4:
     > *"Category 4: Workspace Management (0 Endpoints) — No explicit application endpoints currently registered in this category. (Tenancy operations are handled via headers and context resolution)."*

2. **Rejection of Alternative Unrelated Domains:**
   - Other candidate READ endpoints exist in the system (e.g. `GET /api/v1/soc/incidents` [Domain 7], `GET /api/v1/missions` [Domain 8], `GET /api/v1/red/loot` [Domain 6], or `GET /api/v1/soc/audit` [Domain 1]).
   - However, migrating any of these endpoints would directly violate:
     - Selection Constraint 7: *"No unrelated endpoints may be migrated."*
     - Task 2 Directive: *"Do not silently select a different API domain."*

---

## 4. Architectural Resolution Options

Because no suitable Workspace READ endpoints currently exist, Task 3 (Migration) was stopped as mandated. The following two paths forward are submitted for authorization:

### Option A: Authorize Creation of Canonical Workspace Read Endpoints
If the product requirement is to expose workspace management endpoints over REST:
- Create `backend/app/api/workspace_api.py` registering:
  1. `GET /api/v1/workspaces`: Lists all workspaces belonging to the authenticated user's organization (`ws:read` or `org:read`).
  2. `GET /api/v1/workspaces/{workspace_id}`: Retrieves details of a specific workspace, enforcing active `WorkspaceMembership` and `ws:read`.
- This would establish the first concrete Workspace REST endpoints in AegisCore, directly leveraging the canonical 56-permission registry and `TenantContext` dependency chain.

### Option B: Re-Target Batch 3.1 to an Existing Low-Risk Operational Domain
If new endpoint creation is prohibited under strict preservation rules:
- Re-target Batch 3.1 to a small, low-risk group of **existing** GET endpoints in another domain, such as:
  1. **Domain 3 (Vault Status):** `GET /api/v1/config/vault/status` (read-only credential status, `vault:metadata:read`).
  2. **Domain 1 (Organization Audit):** `GET /api/v1/soc/audit` (read-only audit trail, `org:audit:read`).
  3. **Domain 7 (Incident Listing):** `GET /api/v1/soc/incidents` (workspace incident retrieval, `incident:read`).

---

## 5. Preservation & Integrity Verification

Throughout this audit:
- Database: `backend/cyberai.db` remains 100% untouched (`110,313,472` bytes, Nov 20 17:28).
- Alembic Head: Locked at `c5d6e7f8a9b0 (head)`. Zero migrations created or applied.
- Canonical RBAC Registry: Exactly 56 permissions preserved.
- Git Working Tree: Zero files staged; zero commits created; all existing modified and untracked files preserved.
- WebSocket & HITL Security: Zero changes made to WebSocket or unrestricted mode code.
