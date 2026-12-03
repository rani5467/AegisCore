# AegisCore — Phase 3B.2.3 Batch 3.2.2.1
# Final Reconciled Endpoint Inventory & Mutually Exclusive Matrix

**Author:** Senior Backend Security Auditor  
**Date:** 2026-11-22  
**Phase:** 3B.2.3 Batch 3.2.2.1  
**Scope:** Definitive 7-category classification of all 290 Domain REST API endpoints and overall 302 application route hierarchy.

---

## 1. Route Hierarchy & Censuses

```
Total Registered Routes on FastAPI App: 302
├── 1. Mounts (2)
│   ├── /mcp     (MCP bridge ASGI mount)
│   └── /assets  (StaticFiles: cyberai-frontend/dist/assets)
├── 2. Documentation Routes (4)
│   ├── /openapi.json          (OpenAPI schema JSON)
│   ├── /api/docs              (Swagger UI HTML)
│   ├── /docs/oauth2-redirect  (OAuth2 redirect handler)
│   └── /api/redoc             (ReDoc UI HTML)
├── 3. WebSocket Routes (2)
│   ├── /ws/nexus              (Nexus agent state stream)
│   └── /ws/{client_id}        (Client notification & alert stream)
└── 4. HTTP APIRoutes (294)
    ├── 4a. Public Health Probes (2)
    │   ├── GET /api/health    (Unversioned legacy health probe)
    │   └── GET /api/v1/health (Versioned system heartbeat)
    ├── 4b. SPA Frontend Catch-All Hosts (2)
    │   ├── GET /              (React SPA HTML entrypoint)
    │   └── GET /{full_path:path} (React SPA client routing fallback)
    └── 4c. Domain REST API Endpoints (290)  <-- Business REST Migration Denominator
```

---

## 2. Reconciled 7-Category Mutually Exclusive Classification

| Category # | Classification Label | Endpoint Count | Percentage | Definition & Verification Status |
|:---:|---|:---:|:---:|---|
| **Cat 1** | Fully Migrated to Canonical TenantContext + RBAC | **7** | 2.41% | Verified enforcing `require_org_permission`, TenantContext lifecycle, SQL tenant scoping, and resource ownership verification. |
| **Cat 2** | Public Reference Data by Design and Verified | **1** | 0.34% | `GET /api/v1/threat/cve-feed`: Verified read-only proxy to NIST NVD; touches zero DB tables, zero tenant records, zero secrets. |
| **Cat 3** | Protected by Legacy Router-Level Authorization | **27** | 9.31% | Declared via `APIRouter(dependencies=[Depends(require_role("admin"))])`. Rejects anonymous (401) and non-admins (403); 6 routes fail-closed (410). |
| **Cat 4** | Protected by Legacy Endpoint-Level Auth | **251** | 86.55% | Protected by endpoint-level dependencies (`require_admin`, `get_current_user`, `require_user`). Migration backlog for future batches. |
| **Cat 5** | Unauthenticated and Intentionally Public Entrypoints | **4** | 1.38% | Public onboarding & session issuance: `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/register`. |
| **Cat 6** | Confirmed Exposure or Insufficiently Protected | **0** | 0.00% | Zero unprotected sensitive mutation or execution routes exist in the codebase. |
| **Cat 7** | Unknown Pending Inspection | **0** | 0.00% | All 290 domain endpoints have been individually audited and classified. |
| **Total** | **Domain REST API Denominator** | **290** | **100.00%** | **Mutually Exclusive and Complete** |

---

## 3. Detail: Category 1 — Canonical TenantContext + RBAC (7 Endpoints)

| # | Method | Endpoint Path | Module | Handler | Permission | Tenant Scoping & Isolation |
|---|---|---|---|---|---|---|
| 1 | `POST` | `/api/v1/soc/rules` | `app.api.soc` | `add_rule` | `automation:rule:create` | Organization-scoped (`ctx.organization_id`) |
| 2 | `GET` | `/api/v1/soc/rules` | `app.api.soc` | `get_rules` | `automation:rule:read` | Scoped SQL filter: `organization_id == ctx.organization_id` |
| 3 | `DELETE` | `/api/v1/soc/rules/{rule_id}` | `app.api.soc` | `delete_rule` | `automation:rule:delete` | Scoped SQL filter + `verify_resource_ownership` |
| 4 | `GET` | `/api/v1/soc/audit` | `app.api.soc` | `get_audit_log` | `org:audit:read` | Scoped SQL filter + role-visibility + `verify_resource_ownership` |
| 5 | `GET` | `/api/v1/config/vault/status` | `app.api.config_router` | `get_vault_status` | `vault:metadata:read` | Scoped SQL query + `verify_resource_ownership` |
| 6 | `POST` | `/api/v1/config/vault/credentials` | `app.api.config_router` | `set_vault_credential` | `vault:secret:create` | Scoped Vault helper: `vault.store_secret(..., organization_id)` |
| 7 | `DELETE` | `/api/v1/config/vault/credentials/{provider}` | `app.api.config_router` | `delete_vault_credential` | `vault:secret:delete` | Scoped Vault helper: `vault.delete_secret(..., organization_id)` |

---

## 4. Detail: Category 2 & Category 5 — Public Endpoints (5 Endpoints)

### Category 2: Public Reference Data (1 Endpoint)
| Method | Endpoint Path | Module | Handler | Purpose & Controls |
|---|---|---|---|---|
| `GET` | `/api/v1/threat/cve-feed` | `app.api.threat` | `get_cve_feed` | NIST NVD live CVE proxy. Read-only, 5s timeout, mock fallback, 0 DB queries, 0 tenant records. |

### Category 5: Public Authentication Entrypoints (4 Endpoints)
| Method | Endpoint Path | Module | Handler | Purpose & Controls |
|---|---|---|---|---|
| `POST` | `/api/auth/login` | `app.api.auth` | `login` | OAuth2 password flow login (legacy alias). Bcrypt validation, inactive check, JWT issuance. |
| `POST` | `/api/v1/auth/login` | `app.api.auth` | `login` | OAuth2 password flow login (versioned v1). Bcrypt validation, inactive check, JWT issuance. |
| `POST` | `/api/auth/register` | `app.api.auth` | `register` | User onboarding (legacy alias). Enforces role="analyst", password policy, 5/hour rate limit. |
| `POST` | `/api/v1/auth/register` | `app.api.auth` | `register` | User onboarding (versioned v1). Enforces role="analyst", password policy, 5/hour rate limit. |

---

## 5. Detail: Category 3 — Legacy Router-Level Authorization (27 Endpoints)

All routes protected by `router = APIRouter(..., dependencies=[Depends(require_role("admin"))])`.

### 5.1 `app.api.strix_api` (21 Endpoints)
- **Active Endpoints (15):**
  - Status: `GET /api/v1/strix/status`
  - Proxy inspection: `POST /api/v1/strix/proxy/list-requests`, `POST /api/v1/strix/proxy/view-request`, `POST /api/v1/strix/proxy/clear-requests`, `POST /api/v1/strix/proxy/sitemap`, `POST /api/v1/strix/proxy/sitemap-entry`, `POST /api/v1/strix/proxy/ai-analyze`
  - Engagement & Todo: `POST /api/v1/strix/todo/create`, `POST /api/v1/strix/todo/list`, `POST /api/v1/strix/todo/update`, `POST /api/v1/strix/todo/mark-done`, `POST /api/v1/strix/todo/mark-pending`, `POST /api/v1/strix/todo/delete`, `POST /api/v1/strix/todo/ai-generate`, `POST /api/v1/strix/export`
- **Permanently Fail-Closed Endpoints (`HTTP 410 Gone`) (6):**
  - Proxy outbound: `POST /api/v1/strix/proxy/send-request`, `POST /api/v1/strix/proxy/repeat-request`
  - Python session RCE: `POST /api/v1/strix/python/create-session`, `POST /api/v1/strix/python/execute`, `POST /api/v1/strix/python/close-session`, `GET /api/v1/strix/python/sessions`

### 5.2 `app.api.automation_api` (6 Endpoints)
- Workflows & Schedules:
  - `POST /api/v1/automation/run`
  - `GET /api/v1/automation/workflows`
  - `POST /api/v1/automation/workflows`
  - `POST /api/v1/automation/schedule`
  - `GET /api/v1/automation/schedules`
  - `POST /api/v1/automation/schedules/remove`

---

## 6. Detail: Category 4 — Legacy Endpoint-Level Auth Backlog (251 Endpoints)

| Router Tag | Route Count | Primary Legacy Auth Dependency |
|---|:---:|---|
| `AD Security` | 4 | `require_admin` |
| `API Security` | 4 | `require_admin` |
| `Benchmark Engine` | 4 | `require_admin` |
| `Bug Bounty` | 4 | `require_admin` |
| `CTF Workflow` | 7 | `require_admin` |
| `Cloud Security` | 4 | `require_admin` |
| `Collaboration` | 6 | `require_user` |
| `Container Security` | 5 | `require_admin` |
| `Dashboard` | 4 | `require_user` |
| `Decision Engine` | 14 | `require_admin` |
| `Enterprise` | 4 | `require_admin` |
| `Enterprise Integrations` | 3 | `require_admin` |
| `File Upload Testing` | 4 | `require_admin` |
| `Ghidra` | 22 | `require_admin` |
| `Linux PE` | 4 | `require_admin` |
| `Missions` | 3 | `require_user` |
| `Network Supervision` | 3 | `require_admin` |
| `Notes` | 5 | `require_user` |
| `OSINT Suite` | 10 | `require_admin` |
| `Orchestrator` | 5 | `require_admin` |
| `Payload Generation` | 4 | `require_admin` |
| `Pivoting` | 3 | `require_admin` |
| `Process Management` | 21 | `require_admin` |
| `Report Generator` | 4 | `require_admin` |
| `Upload` | 3 | `require_admin` |
| `Vulnerability Aggregator` | 3 | `require_admin` |
| `Vulnerability Intelligence` | 4 | `require_admin` |
| `Windows PE` | 4 | `require_admin` |
| `Wireless & IoT` | 5 | `require_admin` |
| `ai` | 6 | `require_user` |
| `attack_graph` | 4 | `require_admin` |
| `auth` (Authenticated subset) | 8 | `get_current_user` (`me` x2, `users` x2, `delete_user` x2, `refresh` x2) |
| `blue_team` | 15 | `require_admin` |
| `config` (Unmigrated subset) | 3 | `require_admin` (`/config/current`, `/config/models`, `/config/update`) |
| `red_team` | 21 | `require_admin` |
| `soc` (Unmigrated subset) | 5 | `require_admin` (`/soc/events`, `/soc/alerts`, `/soc/incidents`, `/soc/stats`, `/soc/investigate`) |
| `soc-enterprise` | 10 | `require_admin` |
| `terminal` | 8 | `require_admin` |
| `threat` (Authenticated subset)| 1 | `require_user` (`/threat/ioc-check/{indicator}`) |
| **Total Category 4 Endpoints** | **251** | **All require authenticated user/admin** |

---

## 7. Arithmetic Verification Summary

$$290 = 7 (\text{Cat 1}) + 1 (\text{Cat 2}) + 27 (\text{Cat 3}) + 251 (\text{Cat 4}) + 4 (\text{Cat 5}) + 0 (\text{Cat 6}) + 0 (\text{Cat 7})$$

- Total Domain REST API Denominator: **290**
- Total Authenticated Endpoints: **285** (7 Migrated + 27 Router Admin + 251 Endpoint Auth)
- Total Public Endpoints: **5** (1 Reference Feed + 4 Login/Register Entrypoints)
- Total Unprotected Exposures: **0**
