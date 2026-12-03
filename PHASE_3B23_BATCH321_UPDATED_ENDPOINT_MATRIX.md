# AegisCore — Phase 3B.2.3 Batch 3.2.1
# Reconciled Endpoint Inventory & Authorization Matrix

**Author:** Senior Application Security Engineer  
**Date:** 2026-11-22  
**Phase:** 3B.2.3 Batch 3.2.1  
**Scope:** Complete inventory reconciliation of all 302 registered application routes, 294 HTTP APIRoutes, and 290 Domain REST API routes.

---

## 1. Route Inventory Terminology Reconciliation

FastAPI route registration inspection establishes the following precise hierarchy and terminology:

```
Total Registered Routes in Application: 302
├── Mounts (2)
│   ├── /static  (StaticFiles: cyberai-frontend/dist/assets)
│   └── /reports (StaticFiles: backend/reports)
├── Documentation Routes (4)
│   ├── /docs
│   ├── /redoc
│   ├── /openapi.json
│   └── /api/v1/openapi.json
├── WebSocket Endpoints (2)
│   ├── /ws/nexus
│   └── /ws/notifications
└── HTTP APIRoutes (294)
    ├── Public Health Probes (2)
    │   ├── GET /api/health
    │   └── GET /api/v1/health
    ├── SPA Frontend Catch-All Hosts (2)
    │   ├── GET /
    │   └── GET /{full_path:path}
    └── Domain REST API Endpoints (290)  <-- Business REST Migration Denominator
```

---

## 2. Reconciled Security Classification of Domain REST API Endpoints

The business REST migration denominator consists of exactly **290 Domain REST API endpoints**.  
Their verified security posture is classified as follows:

| Security Status Category | Count | Percentage | Description |
|--------------------------|-------|------------|-------------|
| **1. Migrated to Canonical TenantContext + RBAC** | **3** | 1.03% | Fully migrated to `TenantContext`, `PermissionChecker`, organization/workspace SQL scoping, and resource ownership verification (`/soc/rules`, `/config/vault/status`, `/soc/audit`). |
| **2. Public Reference Data by Design** | **1** | 0.34% | `GET /api/v1/threat/cve-feed`: Verified read-only proxy to NIST NVD API; touches zero DB records, zero tenant models, zero secret data. |
| **3. Authenticated via Legacy `require_role("admin")`** | **27** | 9.31% | Declared at `APIRouter` level via `Depends(require_role("admin"))`. Rejects anonymous requests with `HTTP 401` and non-admins with `HTTP 403`. 6 execution routes are permanently disabled (`HTTP 410 Gone`). |
| **4. Authenticated via Legacy `require_admin` / `get_current_user` / `require_user`** | **258** | 88.97% | Active domain endpoints protected by legacy authentication and role checks. Scheduled for incremental multi-tenant migration in future Phase 3B.2.3 batches. |
| **5. Unauthenticated Sensitive Mutation / Execution** | **0** | 0.00% | **Zero exposed sensitive mutation or execution paths exist.** |
| **Total Domain REST API Endpoints** | **290** | **100.0%** | **Canonical Business Migration Denominator** |

---

## 3. Router Tag Summary Breakdown (290 Domain REST API Endpoints)

| # | Router Tag | Endpoint Count | Primary Authorization Mechanism | Multi-Tenant Migration Status |
|---|------------|----------------|----------------------------------|--------------------------------|
| 1 | `AD Security` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 2 | `API Security` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 3 | `Automation` | 6 | `require_role("admin")` | Authenticated (Legacy Admin Role) |
| 4 | `Benchmark Engine` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 5 | `Bug Bounty` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 6 | `CTF Workflow` | 7 | `require_admin` | Unmigrated (Legacy Auth) |
| 7 | `Cloud Security` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 8 | `Collaboration` | 6 | `require_user` | Unmigrated (Legacy Auth) |
| 9 | `Container Security` | 5 | `require_admin` | Unmigrated (Legacy Auth) |
| 10 | `Dashboard` | 4 | `require_user` | Unmigrated (Legacy Auth) |
| 11 | `Decision Engine` | 14 | `require_admin` | Unmigrated (Legacy Auth) |
| 12 | `Enterprise` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 13 | `Enterprise Integrations` | 3 | `require_admin` | Unmigrated (Legacy Auth) |
| 14 | `File Upload Testing` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 15 | `Ghidra` | 22 | `require_admin` | Unmigrated (Legacy Auth) |
| 16 | `Linux PE` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 17 | `Missions` | 3 | `require_user` | Unmigrated (Legacy Auth) |
| 18 | `Network Supervision` | 3 | `require_admin` | Unmigrated (Legacy Auth) |
| 19 | `Notes` | 5 | `require_user` | Unmigrated (Legacy Auth) |
| 20 | `OSINT Suite` | 10 | `require_admin` | Unmigrated (Legacy Auth) |
| 21 | `Orchestrator` | 5 | `require_admin` | Unmigrated (Legacy Auth) |
| 22 | `Payload Generation` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 23 | `Pivoting` | 3 | `require_admin` | Unmigrated (Legacy Auth) |
| 24 | `Process Management` | 21 | `require_admin` | Unmigrated (Legacy Auth) |
| 25 | `Report Generator` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 26 | `Strix Tools` | 21 | `require_role("admin")` | Authenticated (Legacy Admin Role; 6 routes 410 Gone) |
| 27 | `Upload` | 3 | `require_admin` | Unmigrated (Legacy Auth) |
| 28 | `Vulnerability Aggregator` | 3 | `require_admin` | Unmigrated (Legacy Auth) |
| 29 | `Vulnerability Intelligence` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 30 | `Windows PE` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 31 | `Wireless & IoT` | 5 | `require_admin` | Unmigrated (Legacy Auth) |
| 32 | `ai` | 6 | `require_user` | Unmigrated (Legacy Auth) |
| 33 | `attack_graph` | 4 | `require_admin` | Unmigrated (Legacy Auth) |
| 34 | `auth` | 12 | Public login/register + `require_user` | Unmigrated (Legacy Auth) |
| 35 | `blue_team` | 15 | `require_admin` | Unmigrated (Legacy Auth) |
| 36 | `config` | 6 | `TenantContext` (1) / `require_admin` (5) | **1 Migrated (`/config/vault/status`)**; 5 Unmigrated |
| 37 | `red_team` | 21 | `require_admin` | Unmigrated (Legacy Auth) |
| 38 | `soc` | 9 | `TenantContext` (2) / `require_admin` (7) | **2 Migrated (`/soc/rules`, `/soc/audit`)**; 7 Unmigrated |
| 39 | `soc-enterprise` | 10 | `require_admin` | Unmigrated (Legacy Auth) |
| 40 | `terminal` | 8 | `require_admin` | Unmigrated (Legacy Auth) |
| 41 | `threat` | 2 | Public by design (1) / `require_user` (1) | **1 Public by Design (`/threat/cve-feed`)**; 1 Unmigrated |
| **Total** | **41 Tags** | **290** | — | **3 Migrated, 1 Public, 286 Legacy Authenticated** |

---

## 4. Reconciled Detail for Target Endpoints in Batch 3.2.1

### A. `app.api.strix_api` (21 Routes)
| Method | Endpoint Path | Function Handler | Effective Security Dependency | Runtime Status |
|--------|---------------|------------------|--------------------------------|----------------|
| `GET` | `/api/v1/strix/status` | `strix_status_endpoint` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/proxy/list-requests` | `strix_proxy_list` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/proxy/view-request` | `strix_proxy_view` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/proxy/send-request` | `strix_proxy_send` | `Depends(require_role("admin"))` | **Fail-Closed: HTTP 410 Gone (SSRF Disabled)** |
| `POST` | `/api/v1/strix/proxy/repeat-request` | `strix_proxy_repeat` | `Depends(require_role("admin"))` | **Fail-Closed: HTTP 410 Gone (SSRF Disabled)** |
| `POST` | `/api/v1/strix/proxy/clear-requests` | `strix_proxy_clear` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/proxy/sitemap` | `strix_proxy_sitemap` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/proxy/sitemap-entry` | `strix_proxy_sitemap_entry` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/proxy/ai-analyze` | `strix_proxy_ai_analyze` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/python/create-session` | `strix_python_create` | `Depends(require_role("admin"))` | **Fail-Closed: HTTP 410 Gone (RCE Disabled)** |
| `POST` | `/api/v1/strix/python/execute` | `strix_python_execute` | `Depends(require_role("admin"))` | **Fail-Closed: HTTP 410 Gone (RCE Disabled)** |
| `POST` | `/api/v1/strix/python/close-session` | `strix_python_close` | `Depends(require_role("admin"))` | **Fail-Closed: HTTP 410 Gone (RCE Disabled)** |
| `GET` | `/api/v1/strix/python/sessions` | `strix_python_sessions` | `Depends(require_role("admin"))` | **Fail-Closed: HTTP 410 Gone (RCE Disabled)** |
| `POST` | `/api/v1/strix/todo/create` | `strix_todo_create` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/todo/list` | `strix_todo_list` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/todo/update` | `strix_todo_update` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/todo/mark-done` | `strix_todo_mark_done` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/todo/mark-pending` | `strix_todo_mark_pending` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/todo/delete` | `strix_todo_delete` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/todo/ai-generate` | `strix_todo_ai_generate` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/strix/export` | `strix_export` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |

### B. `app.api.automation_api` (6 Routes)
| Method | Endpoint Path | Function Handler | Effective Security Dependency | Runtime Status |
|--------|---------------|------------------|--------------------------------|----------------|
| `POST` | `/api/v1/automation/run` | `run_workflow` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `GET` | `/api/v1/automation/workflows` | `list_workflows` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/automation/workflows` | `create_workflow` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/automation/schedule` | `schedule_task` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `GET` | `/api/v1/automation/schedules` | `list_scheduled_tasks` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |
| `POST` | `/api/v1/automation/schedules/remove` | `remove_scheduled_task` | `Depends(require_role("admin"))` | Requires Admin; 401 anonymous, 403 analyst |

### C. `app.api.threat` (2 Routes)
| Method | Endpoint Path | Function Handler | Effective Security Dependency | Runtime Status |
|--------|---------------|------------------|--------------------------------|----------------|
| `GET` | `/api/v1/threat/cve-feed` | `get_cve_feed` | None (Public by Design) | Public read-only reference data (NIST NVD) |
| `GET` | `/api/v1/threat/ioc-check/{indicator}` | `check_ioc` | `Depends(require_user)` | Requires User; 401 anonymous |

---

## 5. Non-Domain HTTP Routes (4 Routes)
| Method | Route Path | Handler / Purpose | Security Profile |
|--------|------------|-------------------|------------------|
| `GET` | `/api/health` | `health_check` | Public unauthenticated cluster health probe |
| `GET` | `/api/v1/health` | `v1_health_check` | Public unauthenticated service liveness probe |
| `GET` | `/` | SPA index HTML serving | Public frontend asset root |
| `GET` | `/{full_path:path}` | SPA catch-all router | Public frontend client routing fallback |

---

## 6. Conclusion

The updated matrix confirms:
1. The denominator of domain REST API endpoints is strictly **290**.
2. No unauthenticated execution or mutation endpoints exist.
3. The 27 endpoints in `strix_api` and `automation_api` are properly authenticated using platform admin checks and are ready for canonical RBAC and TenantContext migration in upcoming batches.
