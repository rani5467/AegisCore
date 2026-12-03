# AegisCore — Phase 3B.2.3 Batch 3.1R: REST API Endpoint Inventory Update

**Date:** 2026-11-21  
**Author:** Senior Backend Security Engineer  
**Classification:** Authoritative REST API Migration Inventory  
**Target Group:** Batch 3.1R (Vault Metadata Read)

---

## 1. Inventory Summary & Metrics

Following the completion of Batch 3.1R, the global application authorization inventory stands as follows:

| Metric Category | Count | Percentage |
|---|---|---|
| **Total Registered `app.routes`** | **302** | 100% |
| **Infrastructure Routes** (Mounts + OpenAPI/Docs) | **6** | — |
| **Total Application Endpoints** (HTTP REST + WS) | **296** | 100% |
| **WebSocket Endpoints Migrated & Hardened** (Batches 2.0–2.8) | **2** of **2** | **100%** |
| **Application HTTP REST Endpoints** | **294** | 100% |
| **Migrated HTTP REST Endpoints** (Batches 1 & 3.1R) | **4** | **1.36%** |
| **Remaining Unmigrated HTTP REST Endpoints** | **290** | **98.64%** |

---

## 2. Exhaustive Roster of Migrated Application Endpoints (6 Endpoints)

An endpoint is classified as **MIGRATED** only when:
1. `TenantContext` lifecycle is resolved and bound via canonical dependency chain (`get_tenant_context` / `require_org_permission` / `require_ws_permission`).
2. Centralized RBAC permission checks (`check_permission`) against the canonical 56-permission registry are enforced.
3. Defense-in-depth resource ownership (`verify_resource_ownership`) is applied to ORM entities.
4. Database queries are primary-scoped to `organization_id` or `workspace_id`.
5. Platform administrator bypasses (`User.role == "admin"`) are completely eliminated.

| # | HTTP Method / Protocol | Route Path | Handler Function | Intrinsic Scope | Canonical Permission | Resource Model | Ownership Policy | Migration Batch |
|---|---|---|---|---|---|---|---|---|
| 1 | `POST` | `/api/v1/soc/rules` | `app.api.soc.add_rule` | `ORGANIZATION` | `automation:rule:create` | `AutomationRule` | `ORGANIZATION_ONLY` | Batch 1 |
| 2 | `GET` | `/api/v1/soc/rules` | `app.api.soc.get_rules` | `ORGANIZATION` | `automation:rule:read` | `AutomationRule` | `ORGANIZATION_ONLY` | Batch 1 |
| 3 | `DELETE` | `/api/v1/soc/rules/{rule_id}` | `app.api.soc.delete_rule` | `ORGANIZATION` | `automation:rule:delete` | `AutomationRule` | `ORGANIZATION_ONLY` | Batch 1 |
| 4 | `GET` | `/api/v1/config/vault/status` | `app.api.config_router.get_vault_status` | `ORGANIZATION` | `vault:metadata:read` | `VaultCredential` | `ORGANIZATION_ONLY` | Batch 3.1R |
| 5 | `WebSocket` | `/ws/{client_id}` | `app.api.ws.websocket_endpoint` | `DUAL` (Org/WS) | Role Entitlement & Audience Isolation | Connection Scope | `TENANT_BOUND` | Batch 2.0–2.8 |
| 6 | `WebSocket` | `/ws/nexus` | `app.api.nexus_ws.nexus_websocket` | `DUAL` (Org/WS) | Role Entitlement & Audience Isolation | Connection Scope | `TENANT_BOUND` | Batch 2.0–2.8 |

---

## 3. Remaining Unmigrated HTTP REST Categories (290 Endpoints)

| Category ID | Functional Category | Endpoint Count | Target Scope | Target Permissions | Priority / Next Batch Candidates |
|:---:|:---|:---:|:---|:---|:---|
| **1** | Public Endpoints | 9 | Public | None (Public) | Preserve Public Access |
| **2** | Platform Infrastructure Administration | 44 | Platform | Platform Admin Guarded | Maintain Platform Protection |
| **3** | Organization Management | 1 | Organization | `org:audit:read` | Candidate for Batch 3.2 (`GET /api/v1/soc/audit`) |
| **4** | Workspace Management | 0 | Workspace | `ws:*` | No REST routes exist (headers only) |
| **5** | Vault & Cryptographic Secrets | 5 | Organization | `vault:secret:*` | Candidate for Batch 3.3 (`config_router.py`) |
| **6** | Automation Rules (Remaining) | 6 | Organization | `automation:*` | Candidate for Batch 3.4 (`automation_api.py`) |
| **7** | Vulnerability & Scanning | 29 | Workspace | `scan:*`, `vuln:*` | Deferred to Subsequent Batches |
| **8** | Red Team Operations | 108 | Workspace | `red:*` | Deferred to Subsequent Batches |
| **9** | Blue Team & Incident Response | 41 | Workspace / Org | `incident:*`, `siem:*`, `forensics:*` | Candidate for Incident Batch (`soc_enterprise.py`) |
| **10** | NEXUS AI Agent & ExecGate | 47 | Workspace | `nexus:*`, `execgate:*` | Candidate for Missions Batch (`mission_api.py`) |
| **Total** | **All Remaining Categories** | **290** | — | — | — |

---

## 4. Discovered Security & Architectural Considerations

1. **Category 4 (Workspace Management) REST Gap Confirmed:**
   - As documented in Batch 3.1, zero REST routes exist for Workspace CRUD/metadata operations.
   - Tenancy headers (`X-Organization-ID`, `X-Workspace-ID`) are resolved dynamically in `backend/app/core/tenant_context.py`.
   - If Workspace listing or detail retrieval endpoints are required over REST, they must be formally specified and authorized in a future batch.

2. **Legacy Test Header Compatibility:**
   - In legacy test suites (e.g. `test_p0_security_phase3a.py`), tests constructed before tenant enforcement may send credentials without `X-Organization-ID`.
   - With tenant isolation strictly enforced, requests without tenant context correctly receive `400 Bad Request: TENANT_SELECTION_REQUIRED`.
   - Dedicated migration test suites explicitly validate this security behavior.
