# AegisCore — Phase 3B.2.3 Batch 3.2.2
# Corrected Endpoint Inventory & Multi-Tenant RBAC Census

**Author:** Senior Backend Security Architect and Repository Auditor  
**Date:** 2026-11-22  
**Phase:** 3B.2.3 Batch 3.2.2  
**Scope:** Definitive census of all 302 registered application routes and exact classification of the 290 Domain REST API endpoints.

---

## 1. Application-Wide Route Census & Separate Denominators

Every route registered on the FastAPI application instance (`app` in `backend/app/main.py`) falls into one of seven mutually exclusive architectural classifications:

```
FastAPI Application Route Hierarchy (Total: 302 Routes)
├── 1. Mounts (Count: 2)
│   ├── /mcp     (MCP bridge ASGI mount)
│   └── /assets  (StaticFiles: cyberai-frontend/dist/assets)
├── 2. Documentation Routes (Count: 4)
│   ├── /openapi.json          (OpenAPI schema JSON)
│   ├── /api/docs              (Swagger UI HTML)
│   ├── /docs/oauth2-redirect  (OAuth2 redirect handler)
│   └── /api/redoc             (ReDoc UI HTML)
├── 3. WebSocket Routes (Count: 2)
│   ├── /ws/nexus              (Nexus agent state stream)
│   └── /ws/{client_id}        (Client notification & alert stream)
└── 4. HTTP APIRoutes (Count: 294)
    ├── 4a. Public Health Probes (Count: 2)
    │   ├── GET /api/health    (Unversioned legacy health probe)
    │   └── GET /api/v1/health (Versioned system heartbeat)
    ├── 4b. SPA Frontend Hosts (Count: 2)
    │   ├── GET /              (React SPA HTML entrypoint)
    │   └── GET /{full_path:path} (React SPA client routing fallback)
    └── 4c. Domain REST API Endpoints (Count: 290)  <-- Business REST Migration Denominator
```

### Route Denominator Summary:
- **Total Registered Routes:** 302
- **HTTP Application Routes:** 294
- **Domain REST API Routes:** **290** (The Canonical Business Migration Denominator)
- **Public Infrastructure & SPA Routes:** 4
- **WebSocket Routes:** 2
- **Mounts:** 2
- **Documentation Routes:** 4

---

## 2. Reconciled Domain REST API Classification (290 Endpoints)

Every one of the 290 Domain REST API endpoints belongs to exactly one mutually exclusive category:

| Category | Description | Endpoint Count | Percentage |
|:---:|---|:---:|:---:|
| **Category 1** | Fully migrated to canonical TenantContext + RBAC | **7** | 2.41% |
| **Category 2** | Public by design and verified (`GET /api/v1/threat/cve-feed`) | **1** | 0.34% |
| **Category 3** | Protected by legacy router-level authorization (`strix_api` [21], `automation_api` [6]) | **27** | 9.31% |
| **Category 4** | Protected by legacy endpoint-level authentication or authorization | **255** | 87.93% |
| **Category 5** | Unauthenticated and intentionally public (domain REST routes) | **0** | 0.00% |
| **Category 6** | Confirmed exposure or insufficiently protected | **0** | 0.00% |
| **Category 7** | Unknown pending inspection | **0** | 0.00% |
| **Total** | **Canonical Domain REST API Denominator** | **290** | **100.00%** |

---

## 3. Granular Specification: Category 1 — Canonical TenantContext + RBAC Endpoints (7 Endpoints)

The following table provides the comprehensive security contract for each of the 7 fully migrated endpoints:

| # | HTTP Method | Endpoint Path | Source Module | Source Handler | Canonical Permission | Effective FastAPI Dependency | TenantContext Scope & Validation | SQL Tenant Filter | Resource Ownership Verification |
|---|---|---|---|---|---|---|---|---|---|
| **1** | `POST` | `/api/v1/soc/rules` | `app.api.soc` | `add_rule` | `automation:rule:create` | `Depends(require_org_permission(Permission.AUTOMATION_RULE_CREATE))` | Org-scoped (`ctx.organization_id`); validated by dependency | Writes `organization_id=ctx.organization_id`, `created_by=ctx.username` | Explicitly bound to caller tenant & identity |
| **2** | `GET` | `/api/v1/soc/rules` | `app.api.soc` | `get_rules` | `automation:rule:read` | `Depends(require_org_permission(Permission.AUTOMATION_RULE_READ))` | Org-scoped; validated by dependency | `models.AutomationRule.organization_id == ctx.organization_id` | Database scoped query |
| **3** | `DELETE` | `/api/v1/soc/rules/{rule_id}` | `app.api.soc` | `delete_rule` | `automation:rule:delete` | `Depends(require_org_permission(Permission.AUTOMATION_RULE_DELETE))` | Org-scoped; validated by dependency | `models.AutomationRule.id == rule_id`, `models.AutomationRule.organization_id == ctx.organization_id` | `verify_resource_ownership(rule, ctx)` |
| **4** | `GET` | `/api/v1/soc/audit` | `app.api.soc` | `get_audit_log` | `org:audit:read` | `Depends(require_org_permission(Permission.ORG_AUDIT_READ))` | Org-only; explicitly rejects workspace context (`ctx.is_workspace_scoped`); `ctx.validate()` | `models.AuditLog.organization_id == ctx.organization_id` (analysts additionally filtered to `username == ctx.username`) | `verify_resource_ownership(a, ctx)` on every returned log |
| **5** | `GET` | `/api/v1/config/vault/status` | `app.api.config_router` | `get_vault_status` | `vault:metadata:read` | `Depends(require_org_permission(Permission.VAULT_METADATA_READ.value))` | Org-scoped; validated by dependency | `models.VaultCredential.organization_id == ctx.organization_id` | `verify_resource_ownership(cred, ctx)` on every credential |
| **6** | `POST` | `/api/v1/config/vault/credentials` | `app.api.config_router` | `set_vault_credential` | `vault:secret:create` | `Depends(require_org_permission(Permission.VAULT_SECRET_CREATE.value))` | Org-scoped; validated by dependency | Vault helper `vault.store_secret(..., organization_id=ctx.organization_id, user=f"user:{ctx.user_id}")` | Scoped insertion & fail-closed tenant validation |
| **7** | `DELETE` | `/api/v1/config/vault/credentials/{provider}` | `app.api.config_router` | `delete_vault_credential` | `vault:secret:delete` | `Depends(require_org_permission(Permission.VAULT_SECRET_DELETE.value))` | Org-scoped; validated by dependency | Vault helper `vault.delete_secret(..., organization_id=ctx.organization_id, user=f"user:{ctx.user_id}")` | Scoped deletion & fail-closed tenant validation |

---

## 4. Granular Specification: Category 2 — Public Reference Data by Design (1 Endpoint)

| Method | Endpoint Path | Source Module | Source Handler | Purpose & Security Profile |
|---|---|---|---|---|
| `GET` | `/api/v1/threat/cve-feed` | `app.api.threat` | `get_cve_feed` | Public CVE vulnerability feed proxied from NIST NVD API (`https://services.nvd.nist.gov/rest/json/cves/2.0`). Enforces 5-second timeout with fallback to static mock data. Accesses zero database tables, zero tenant records, and zero credentials. |

---

## 5. Granular Specification: Category 3 — Legacy Router-Level Authorization (27 Endpoints)

All 27 endpoints are secured at the `APIRouter` declaration level via `dependencies=[Depends(require_role("admin"))]`. Anonymous callers are rejected with `HTTP 401`, and non-admin authenticated users are rejected with `HTTP 403`.

### 5.1 `app.api.strix_api` (21 Endpoints)
- **Status Endpoint:** `GET /api/v1/strix/status` (Active, Admin-only)
- **Proxy Endpoints (Active):**
  - `POST /api/v1/strix/proxy/list-requests`
  - `POST /api/v1/strix/proxy/view-request`
  - `POST /api/v1/strix/proxy/clear-requests`
  - `POST /api/v1/strix/proxy/sitemap`
  - `POST /api/v1/strix/proxy/sitemap-entry`
  - `POST /api/v1/strix/proxy/ai-analyze`
- **Proxy & Execution Endpoints (Permanently Fail-Closed with `HTTP 410 Gone`):**
  - `POST /api/v1/strix/proxy/send-request` (SSRF Protection)
  - `POST /api/v1/strix/proxy/repeat-request` (SSRF Protection)
  - `POST /api/v1/strix/python/create-session` (RCE Protection)
  - `POST /api/v1/strix/python/execute` (RCE Protection)
  - `POST /api/v1/strix/python/close-session` (RCE Protection)
  - `GET /api/v1/strix/python/sessions` (RCE Protection)
- **Todo & Engagement Endpoints (Active):**
  - `POST /api/v1/strix/todo/create`
  - `POST /api/v1/strix/todo/list`
  - `POST /api/v1/strix/todo/update`
  - `POST /api/v1/strix/todo/mark-done`
  - `POST /api/v1/strix/todo/mark-pending`
  - `POST /api/v1/strix/todo/delete`
  - `POST /api/v1/strix/todo/ai-generate`
  - `POST /api/v1/strix/export`

### 5.2 `app.api.automation_api` (6 Endpoints)
- `POST /api/v1/automation/run` (Active, Admin-only)
- `GET /api/v1/automation/workflows` (Active, Admin-only)
- `POST /api/v1/automation/workflows` (Active, Admin-only)
- `POST /api/v1/automation/schedule` (Active, Admin-only)
- `GET /api/v1/automation/schedules` (Active, Admin-only)
- `POST /api/v1/automation/schedules/remove` (Active, Admin-only)

---

## 6. Granular Specification: Category 4 — Legacy Endpoint-Level Auth (255 Endpoints)

The remaining 255 domain REST API endpoints are protected by endpoint-level dependencies (`require_admin`, `get_current_user`, or `require_user`). They are scheduled for systematic multi-tenant migration in future Phase 3B.2.3 batches.

### Breakdown by Router Tag:
1. `AD Security`: 4
2. `API Security`: 4
3. `Benchmark Engine`: 4
4. `Bug Bounty`: 4
5. `CTF Workflow`: 7
6. `Cloud Security`: 4
7. `Collaboration`: 6
8. `Container Security`: 5
9. `Dashboard`: 4
10. `Decision Engine`: 14
11. `Enterprise`: 4
12. `Enterprise Integrations`: 3
13. `File Upload Testing`: 4
14. `Ghidra`: 22
15. `Linux PE`: 4
16. `Missions`: 3
17. `Network Supervision`: 3
18. `Notes`: 5
19. `OSINT Suite`: 10
20. `Orchestrator`: 5
21. `Payload Generation`: 4
22. `Pivoting`: 3
23. `Process Management`: 21
24. `Report Generator`: 4
25. `Upload`: 3
26. `Vulnerability Aggregator`: 3
27. `Vulnerability Intelligence`: 4
28. `Windows PE`: 4
29. `Wireless & IoT`: 5
30. `ai`: 6
31. `attack_graph`: 4
32. `auth`: 12
33. `blue_team`: 15
34. `config`: 3 (`/config/current`, `/config/models`, `/config/update`)
35. `red_team`: 21
36. `soc`: 5 (`/soc/events`, `/soc/alerts`, `/soc/incidents`, `/soc/stats`, `/soc/investigate`)
37. `soc-enterprise`: 10
38. `terminal`: 8
39. `threat`: 1 (`/threat/ioc-check/{indicator}`)

**Sum of Category 4:** **255 Endpoints**.

---

## 7. Arithmetic Reconciliation Proof

$$\text{Domain REST Denominator} = \text{Cat 1} + \text{Cat 2} + \text{Cat 3} + \text{Cat 4} + \text{Cat 5} + \text{Cat 6} + \text{Cat 7}$$
$$290 = 7 + 1 + 27 + 255 + 0 + 0 + 0$$

All 290 Domain REST API endpoints are accounted for with 100% mathematical consistency and mutual exclusivity.
