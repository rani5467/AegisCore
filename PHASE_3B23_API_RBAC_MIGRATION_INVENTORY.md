# AegisCore — Phase 3B.2.3: API Endpoint RBAC Migration Inventory

**Milestone:** Phase 3B.2.3 — API Endpoint RBAC Migration  
**Classification:** Authoritative Security Migration & Endpoint Authorization Inventory  
**Total Registered Application Endpoints:** 296 (294 HTTP + 2 WebSocket)  
**Target Batch 1:** SOC Automation Rules (`backend/app/api/soc.py`)  
**Date:** 2026-11-21  

---

## 1. Executive Summary & Inventory Reconciliation

This document provides the exhaustive, source-verified authorization inventory of every registered application endpoint in the AegisCore platform as of Phase 3B.2.3.

### Route Count Reconciliation:
- **FastAPI Internal Route Objects (`app.routes`):** 302 routes.
- **Infrastructure / Non-Application Routes:** 6 routes:
  - `/openapi.json` (OpenAPI schema)
  - `/api/docs` (Swagger UI HTML)
  - `/docs/oauth2-redirect` (OAuth2 redirection handler)
  - `/api/redoc` (ReDoc HTML)
  - `/mcp` (`starlette.routing.Mount` for Model Context Protocol sidecar)
  - `/assets` (`starlette.routing.Mount` for frontend static assets)
- **Total Application Endpoints Under Audit:** Exactly **296** (294 HTTP routes across 43 API modules + 2 WebSocket endpoints).

### Authorization Baseline:
Prior to Phase 3B.2.3, the application relied exclusively on coarse-grained platform checks (`require_admin`, `require_role('admin')`, `require_user`, `get_current_user`). These legacy dependencies validated authentication and global `User.role`, but lacked tenant-context enforcement, leaving data isolation dependent on disparate application queries.

Phase 3B.2.3 systematically migrates these endpoints to the centralized RBAC engine established in Phase 3B.2.2 (`require_org_permission`, `require_ws_permission`) with strict database-level query scoping.

---

## 2. Category Summary Table

| Category ID | Category Name | Endpoint Count | Target Scope | Target Permission Domain | Migration Strategy |
|:---:|:---|:---:|:---|:---|:---|
| 1 | 1. Public Endpoints | 9 | Various | Various | Preserve Public Access |
| 2 | 2. Platform Infrastructure Administration | 44 | Various | Various | Preserve Platform Admin Protection |
| 3 | 3. Organization Management | 1 | Various | Various | Deferred to Subsequent Batches |
| 4 | 4. Workspace Management | 0 | Various | Various | Deferred to Subsequent Batches |
| 5 | 5. Vault and Cryptographic Secrets | 6 | Various | Various | Deferred to Subsequent Batches |
| 6 | 6. Automation Rules | 9 | Various | Various | **Migrate Batch 1 (SOC Rules)** / Defer Automation API |
| 7 | 7. Vulnerability and Scanning | 29 | Various | Various | Deferred to Subsequent Batches |
| 8 | 8. Red Team Operations | 108 | Various | Various | Deferred to Subsequent Batches |
| 9 | 9. Blue Team and Incident Response | 41 | Various | Various | Deferred to Subsequent Batches |
| 10 | 10. NEXUS AI Agent and ExecGate | 47 | Various | Various | Deferred to Subsequent Batches |
| 11 | 11. WebSocket Endpoints | 2 | Various | Various | Dedicated WebSocket Design (Deferred) |
| **Total** | **All Categories** | **296** | — | — | — |

---

## 3. Comprehensive Endpoint Inventory

### 1. Public Endpoints (9 Endpoints)

*Endpoints accessible without authentication for login, registration, root SPA serving, and basic health checks.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| GET | `/` | `app.main.serve_root` | None | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| POST | `/api/auth/login` | `auth.login` | `OAuth2PasswordRequestForm, get_db` | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| POST | `/api/auth/register` | `auth.register` | `get_db` | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| GET | `/api/health` | `app.main.legacy_health` | None | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| POST | `/api/v1/auth/login` | `auth.login` | `OAuth2PasswordRequestForm, get_db` | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| POST | `/api/v1/auth/register` | `auth.register` | `get_db` | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| GET | `/api/v1/health` | `app.main.health_check` | None | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| GET | `/api/v1/threat/cve-feed` | `threat.get_cve_feed` | None | Public | No | None | `None (Public)` | No | Public Preserved | Low |
| GET | `/{full_path:path}` | `app.main.serve_spa` | None | Public | No | None | `None (Public)` | No | Public Preserved | Low |


### 2. Platform Infrastructure Administration (44 Endpoints)

*Endpoints protecting host-level infrastructure, global process supervision, developer diagnostics, and platform User identity.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| GET | `/api/auth/me` | `auth.me` | `get_current_user` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/auth/refresh` | `auth.refresh_token` | `get_current_user` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/auth/users` | `auth.list_users` | `get_current_user, get_db` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| DELETE | `/api/auth/users/{username}` | `auth.delete_user` | `get_current_user, get_db` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/terminal/commands` | `terminal.get_allowed_commands` | `get_current_user` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| POST | `/api/terminal/exec` | `terminal.terminal_exec` | `require_admin` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| GET | `/api/terminal/history` | `terminal.get_terminal_history` | `get_current_user` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| GET | `/api/terminal/suggestions` | `terminal.get_suggestions` | `get_current_user` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| GET | `/api/v1/auth/me` | `auth.me` | `get_current_user` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/auth/refresh` | `auth.refresh_token` | `get_current_user` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/auth/users` | `auth.list_users` | `get_current_user, get_db` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| DELETE | `/api/v1/auth/users/{username}` | `auth.delete_user` | `get_current_user, get_db` | Platform | No | User | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/benchmark/compare` | `benchmark_api.compare_runs_endpoint` | `require_user, require_user, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Low |
| GET | `/api/v1/benchmark/history` | `benchmark_api.list_benchmark_history` | `require_user, require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Low |
| POST | `/api/v1/benchmark/import` | `benchmark_api.import_and_evaluate_observations` | `require_user, require_user, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Low |
| GET | `/api/v1/benchmark/manifest` | `benchmark_api.get_benchmark_manifest` | `require_user, require_user, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Low |
| GET | `/api/v1/integrations/status` | `integrations_api.get_integrations_status` | `get_current_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Medium |
| POST | `/api/v1/integrations/wazoh/test` | `integrations_api.test_wazoh_connection` | `get_current_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Medium |
| POST | `/api/v1/integrations/zabbix/test` | `integrations_api.test_zabbix_connection` | `get_current_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | Medium |
| POST | `/api/v1/process/auto-scaling` | `process_api.auto_scaling` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/process/cache-stats` | `process_api.cache_stats` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/process/clear-cache` | `process_api.clear_cache` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/process/execute-async` | `process_api.execute_async` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/process/get-task-result/{task_id}` | `process_api.get_task_result` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/process/health-check` | `process_api.process_health` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/process/performance-dashboard` | `process_api.performance_dashboard` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/process/pool-stats` | `process_api.pool_stats` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/process/resource-usage` | `process_api.resource_usage` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/process/scale-pool` | `process_api.scale_pool` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/process/terminate-gracefully/{pid}` | `process_api.terminate_gracefully` | `require_admin, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/processes/ai-query` | `process_api.process_ai_query` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/processes/ai-scan` | `process_api.process_ai_scan` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/processes/ai-triage` | `process_api.process_ai_triage` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/processes/dashboard` | `process_api.process_dashboard` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/processes/export` | `process_api.process_export` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/processes/list` | `process_api.list_processes` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/processes/pause/{pid}` | `process_api.pause_process` | `require_admin, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/processes/resume/{pid}` | `process_api.resume_process` | `require_admin, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/processes/status/{pid}` | `process_api.process_status` | `require_user, require_user` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| POST | `/api/v1/processes/terminate/{pid}` | `process_api.terminate_process` | `require_admin, require_admin` | Platform | No | None | `Platform Admin` | No | Platform Preserved | High |
| GET | `/api/v1/terminal/commands` | `terminal.get_allowed_commands` | `get_current_user` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| POST | `/api/v1/terminal/exec` | `terminal.terminal_exec` | `require_admin` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| GET | `/api/v1/terminal/history` | `terminal.get_terminal_history` | `get_current_user` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |
| GET | `/api/v1/terminal/suggestions` | `terminal.get_suggestions` | `get_current_user` | Workspace | No | None | `red:terminal:execute` | No | Deferred | Critical |


### 3. Organization Management (1 Endpoints)

*Endpoints managing tenant organization-level administrative concerns, membership, and organization audit logging.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| GET | `/api/v1/soc/audit` | `soc.get_audit_log` | `get_current_user, get_db` | Organization | Yes | AuditLog | `org:audit:read` | No | Deferred | Medium |


### 4. Workspace Management (0 Endpoints)

*Workspace-scoped administration, project collaboration boundaries, and workspace membership.*

_No explicit application endpoints currently registered in this category. (Tenancy operations are handled via headers and context resolution)._

### 5. Vault and Cryptographic Secrets (6 Endpoints)

*Strictly Organization-owned secrets storage, encryption at rest (AES-256-GCM), and provider key management.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| GET | `/api/v1/config/current` | `config_router.get_current_config` | `require_user, require_user, require_user, get_db` | Organization | No | None | `org:update` | No | Deferred | Medium |
| GET | `/api/v1/config/models` | `config_router.list_models` | `require_user, require_user` | Organization | No | None | `org:update` | No | Deferred | Medium |
| POST | `/api/v1/config/update` | `config_router.update_config` | `require_user, require_user, require_admin, get_db` | Organization | No | None | `org:update` | No | Deferred | Medium |
| POST | `/api/v1/config/vault/credentials` | `config_router.set_vault_credential` | `require_user, require_user, require_admin, get_db` | Organization | Yes | VaultCredential | `vault:secret:create` | No | Deferred | High |
| DELETE | `/api/v1/config/vault/credentials/{provider}` | `config_router.delete_vault_credential` | `require_user, require_user, require_admin, get_db` | Organization | Yes | VaultCredential | `vault:secret:delete` | No | Deferred | High |
| GET | `/api/v1/config/vault/status` | `config_router.get_vault_status` | `require_user, require_user, require_admin, get_db` | Organization | Yes | VaultCredential | `vault:status:read` | No | Deferred | Medium |


### 6. Automation Rules (9 Endpoints)

*Organization-owned automated response policies, condition-action triggers, and task scheduling.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| POST | `/api/v1/automation/run` | `automation_api.run_workflow` | `checker, checker` | Organization | No | None (In-memory/JSON) | `automation:trigger` | No | Deferred | Medium |
| POST | `/api/v1/automation/schedule` | `automation_api.schedule_task` | `checker, checker` | Organization | No | None (In-memory/JSON) | `automation:create` | No | Deferred | Medium |
| GET | `/api/v1/automation/schedules` | `automation_api.list_scheduled_tasks` | `checker, checker` | Organization | No | None (In-memory/JSON) | `automation:read` | No | Deferred | Low |
| POST | `/api/v1/automation/schedules/remove` | `automation_api.remove_scheduled_task` | `checker, checker` | Organization | No | None (In-memory/JSON) | `automation:delete` | No | Deferred | Medium |
| GET | `/api/v1/automation/workflows` | `automation_api.list_workflows` | `checker, checker` | Organization | No | None (In-memory/JSON) | `automation:read` | No | Deferred | Low |
| POST | `/api/v1/automation/workflows` | `automation_api.create_workflow` | `checker, checker` | Organization | No | None (In-memory/JSON) | `automation:create` | No | Deferred | Medium |
| GET | `/api/v1/soc/rules` | `soc.get_rules` | `get_current_user, get_db` | Organization | Yes | AutomationRule | `automation:read` | No (Target) | Target (Batch 1) | Low |
| POST | `/api/v1/soc/rules` | `soc.add_rule` | `get_current_user, get_db` | Organization | Yes | AutomationRule | `automation:create` | No (Target) | Target (Batch 1) | Medium |
| DELETE | `/api/v1/soc/rules/{rule_id}` | `soc.delete_rule` | `get_current_user, get_db` | Organization | Yes | AutomationRule | `automation:delete` | No (Target) | Target (Batch 1) | Medium |


### 7. Vulnerability and Scanning (29 Endpoints)

*Workspace-scoped reconnaissance, OSINT gathering, vulnerability aggregation, and scanning.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| POST | `/api/v1/bugbounty/export` | `bug_bounty_api.export_bug_bounty_report` | `require_user, require_user, get_current_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| GET | `/api/v1/bugbounty/phases` | `bug_bounty_api.list_bug_bounty_phases` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| POST | `/api/v1/bugbounty/scan` | `bug_bounty_api.start_bug_bounty_scan` | `require_user, require_user, get_current_user` | Workspace | Yes | ScanResult / TargetProfile | `scan:launch:active` | No | Deferred | Medium |
| GET | `/api/v1/bugbounty/status` | `bug_bounty_api.get_bug_bounty_status` | `require_user, require_user, get_current_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| GET | `/api/v1/file-upload/bypasses` | `file_upload_api.list_upload_bypasses` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| POST | `/api/v1/file-upload/prepare` | `file_upload_api.prepare_upload_payloads` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| GET | `/api/v1/file-upload/shells` | `file_upload_api.list_web_shells` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| POST | `/api/v1/file-upload/test` | `file_upload_api.run_upload_test` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/browse` | `osint_api.browse_target_site` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/check-source` | `osint_api.check_osint_source` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/crtsh` | `osint_api.osint_crtsh` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/full` | `osint_api.osint_full` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/identities` | `osint_api.hunt_identities` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/lookup` | `osint_api.osint_lookup` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/mission` | `osint_api.execute_osint_mission` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| GET | `/api/v1/osint/sources` | `osint_api.list_osint_sources` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| POST | `/api/v1/osint/subdomains` | `osint_api.enumerate_subdomains` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/osint/waf` | `osint_api.detect_waf` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| GET | `/api/v1/threat/ioc-check/{indicator}` | `threat.check_ioc` | `get_current_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| GET | `/api/v1/upload/download/{filename}` | `upload_api.download_uploaded_file` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| POST | `/api/v1/upload/file` | `upload_api.upload_file` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| GET | `/api/v1/upload/list` | `upload_api.list_uploaded_files` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| POST | `/api/v1/vuln-aggregator/aggregate` | `vuln_aggregator_api.aggregate_findings` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/vuln-aggregator/normalize` | `vuln_aggregator_api.normalize_output` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| POST | `/api/v1/vuln-aggregator/summary` | `vuln_aggregator_api.get_summary` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:remediate` | No | Deferred | Medium |
| GET | `/api/v1/vuln-intel/cves` | `vuln_intel.get_cves` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| GET | `/api/v1/vuln-intel/cves/{cve_id}/analyze` | `vuln_intel.analyze_cve` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| GET | `/api/v1/vuln-intel/cves/{cve_id}/exploits` | `vuln_intel.search_exploits` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |
| GET | `/api/v1/vuln-intel/cves/{cve_id}/full` | `vuln_intel.full_cve_intel` | `require_user, require_user` | Workspace | Yes | ScanResult / TargetProfile | `vuln:read` | No | Deferred | Medium |


### 8. Red Team Operations (108 Endpoints)

*Offensive tool execution (Ghidra, msfvenom, nmap, nikto, sqlmap, exploit search, loot storage).*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| POST | `/api/v1/ad/attack` | `ad_security_api.ad_attack` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ad/bloodhound` | `ad_security_api.ad_bloodhound` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ad/enum` | `ad_security_api.ad_enum` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/ad/vectors` | `ad_security_api.ad_vectors` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/api-security/auth-test` | `api_security_api.api_auth_test` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/api-security/discover` | `api_security_api.api_discover` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/api-security/fuzz` | `api_security_api.api_fuzz` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/api-security/graphql-scan` | `api_security_api.api_graphql_scan` | `require_user, require_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| POST | `/api/v1/cloud/audit` | `cloud_security_api.run_cloud_audit` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/cloud/check-tool` | `cloud_security_api.check_cloud_tool` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/cloud/detect-provider` | `cloud_security_api.detect_cloud_provider` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/cloud/tools` | `cloud_security_api.list_cloud_tools` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/container/enum` | `container_security_api.container_enum` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/container/escape-check` | `container_security_api.container_escape_check` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/container/escape-techniques` | `container_security_api.container_escape_techniques` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/container/k8s-audit` | `container_security_api.container_k8s_audit` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/container/tools` | `container_security_api.container_tools` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/ctf-workflow/categories` | `ctf_workflow_api.list_ctf_categories` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/ctf-workflow/category/{category}` | `ctf_workflow_api.get_ctf_category` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ctf-workflow/detect` | `ctf_workflow_api.detect_ctf_category_endpoint` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ctf-workflow/export` | `ctf_workflow_api.export_ctf_playbook` | `require_user, require_user, get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/ctf-workflow/hint/{category}` | `ctf_workflow_api.get_ctf_hint` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ctf-workflow/run` | `ctf_workflow_api.run_ctf_workflow` | `require_user, require_user, get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/ctf-workflow/status` | `ctf_workflow_api.get_ctf_workflow_status` | `require_user, require_user, get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/analyze` | `ghidra.analyze_binary` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/decompile` | `ghidra.decompile_function` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/decompile-by-address` | `ghidra.decompile_by_address` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/disassemble` | `ghidra.disassemble_function` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/function-by-address` | `ghidra.function_by_address` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-classes` | `ghidra.list_classes` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-data` | `ghidra.list_data_items` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-exports` | `ghidra.list_exports` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-functions` | `ghidra.list_functions` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-imports` | `ghidra.list_imports` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-segments` | `ghidra.list_segments` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-strings` | `ghidra.list_strings` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/list-strings-filtered` | `ghidra.list_strings_filtered` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/rename-data` | `ghidra.rename_data` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/rename-function` | `ghidra.rename_function` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/rename-variable` | `ghidra.rename_variable` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/search-functions` | `ghidra.search_functions` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/set-comment` | `ghidra.set_comment` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/set-prototype` | `ghidra.set_prototype` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/set-variable-type` | `ghidra.set_variable_type` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/ghidra/status` | `ghidra.get_ghidra_status` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/ghidra/xrefs` | `ghidra.get_xrefs` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/linux-pe/cron` | `linux_pe_api.linux_pe_cron` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/linux-pe/full` | `linux_pe_api.linux_pe_full` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/linux-pe/kernel` | `linux_pe_api.linux_pe_kernel` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/linux-pe/suid` | `linux_pe_api.linux_pe_suid` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/payload/encoders` | `payload_extras_api.list_encoders` | `require_user, require_user` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| POST | `/api/v1/payload/reverse-shell` | `payload_extras_api.gen_reverse_shell` | `require_user, require_user` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| GET | `/api/v1/payload/types` | `payload_extras_api.list_payload_types` | `require_user, require_user` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| POST | `/api/v1/payload/web-shell` | `payload_extras_api.gen_web_shell` | `require_user, require_user` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| POST | `/api/v1/pivoting/setup` | `pivoting_api.setup_pivot` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/pivoting/strategy` | `pivoting_api.pivot_strategy` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/pivoting/tools` | `pivoting_api.list_pivot_tools` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/red/airecon` | `red_team.trigger_airecon` | `require_admin` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/red/capture` | `red_team.submit_flag` | `get_current_user, get_db` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/red/exploit/status` | `red_team.get_exploit_status` | `get_current_user` | Workspace | Yes | None | `execgate:tool:exploitdb` | No | Deferred | High |
| POST | `/api/v1/red/ffuf` | `red_team.ffuf_fuzz` | `get_current_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| POST | `/api/v1/red/gobuster` | `red_team.gobuster_scan` | `get_current_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| GET | `/api/v1/red/loot` | `red_team.get_mission_loot` | `get_current_user, get_db` | Workspace | Yes | Loot | `red:loot:read` | No | Deferred | High |
| GET | `/api/v1/red/loot/export` | `red_team.export_loot` | `get_current_user, get_db` | Workspace | Yes | Loot | `red:loot:export` | No | Deferred | High |
| GET | `/api/v1/red/loot/stats` | `red_team.get_loot_stats` | `get_current_user, get_db` | Workspace | Yes | Loot | `red:loot:read` | No | Deferred | High |
| POST | `/api/v1/red/loot/verify` | `red_team.verify_loot_proof` | `get_current_user, get_db` | Workspace | Yes | Loot | `red:loot:export` | No | Deferred | High |
| DELETE | `/api/v1/red/loot/{loot_id}` | `red_team.delete_loot_item` | `get_current_user, get_db` | Workspace | Yes | Loot | `red:loot:export` | No | Deferred | High |
| POST | `/api/v1/red/msfvenom` | `red_team.generate_payload` | `require_admin` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| GET | `/api/v1/red/msfvenom/status` | `red_team.get_payload_status` | `get_current_user` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| POST | `/api/v1/red/nikto` | `red_team.nikto_scan` | `get_current_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| POST | `/api/v1/red/nmap` | `red_team.nmap_scan` | `get_current_user, get_db` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| GET | `/api/v1/red/payload/status` | `red_team.get_payload_status` | `get_current_user` | Workspace | Yes | None | `red:payload:generate` | No | Deferred | High |
| POST | `/api/v1/red/searchsploit` | `red_team.search_exploits` | `get_current_user` | Workspace | Yes | None | `execgate:tool:exploitdb` | No | Deferred | High |
| POST | `/api/v1/red/sqlmap` | `red_team.sqlmap_scan` | `get_current_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| GET | `/api/v1/red/status` | `red_team.get_pipeline_status` | `require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/red/tools/check` | `red_team.check_single_tool` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/red/tools/status` | `red_team.get_tools_status` | `get_current_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/red/whatweb` | `red_team.whatweb_scan` | `get_current_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| POST | `/api/v1/strix/export` | `strix_api.strix_export` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/ai-analyze` | `strix_api.strix_proxy_ai_analyze` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/clear-requests` | `strix_api.strix_proxy_clear` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/list-requests` | `strix_api.strix_proxy_list` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/repeat-request` | `strix_api.strix_proxy_repeat` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/send-request` | `strix_api.strix_proxy_send` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/sitemap` | `strix_api.strix_proxy_sitemap` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/sitemap-entry` | `strix_api.strix_proxy_sitemap_entry` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/proxy/view-request` | `strix_api.strix_proxy_view` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/python/close-session` | `strix_api.strix_python_close` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/python/create-session` | `strix_api.strix_python_create` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/python/execute` | `strix_api.strix_python_execute` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/strix/python/sessions` | `strix_api.strix_python_sessions` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/strix/status` | `strix_api.strix_status_endpoint` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/ai-generate` | `strix_api.strix_todo_ai_generate` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/create` | `strix_api.strix_todo_create` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/delete` | `strix_api.strix_todo_delete` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/list` | `strix_api.strix_todo_list` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/mark-done` | `strix_api.strix_todo_mark_done` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/mark-pending` | `strix_api.strix_todo_mark_pending` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/strix/todo/update` | `strix_api.strix_todo_update` | `checker, checker` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/windows-pe/checklist` | `windows_pe_api.windows_pe_checklist` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/windows-pe/registry` | `windows_pe_api.windows_pe_registry` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/windows-pe/services` | `windows_pe_api.windows_pe_services` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/windows-pe/tokens` | `windows_pe_api.windows_pe_tokens` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/wireless/bt-scan` | `wireless_iot_api.wireless_bt_scan` | `require_user, require_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |
| POST | `/api/v1/wireless/firmware-analysis` | `wireless_iot_api.wireless_firmware_analysis` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/wireless/firmware-tools` | `wireless_iot_api.wireless_firmware_tools` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| GET | `/api/v1/wireless/tools` | `wireless_iot_api.wireless_tools` | `require_user, require_user` | Workspace | Yes | None | `red:exploit:execute` | No | Deferred | High |
| POST | `/api/v1/wireless/wifi-scan` | `wireless_iot_api.wireless_wifi_scan` | `require_user, require_user` | Workspace | Yes | ScanResult | `scan:launch:active` | No | Deferred | High |


### 9. Blue Team and Incident Response (41 Endpoints)

*Defensive network supervision, threat telemetry, SIEM alerts, and dual-scoped Incident management.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| POST | `/api/v1/blue/analyze-log` | `blue_team.analyze_log` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/blue/assets` | `blue_team.get_assets` | `get_current_user, get_db` | Workspace | Yes | ScanResult | `scan:read` | No | Deferred | Medium |
| GET | `/api/v1/blue/blacklist` | `blue_team.get_blacklist` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/blue/decoys` | `blue_team.get_decoys` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/decoys/toggle` | `blue_team.toggle_decoy` | `require_admin, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/discover` | `blue_team.force_discover` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/emergency-lockdown` | `blue_team.emergency_lockdown` | `require_admin, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/blue/firewall` | `blue_team.get_firewall_rules` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/firewall/block` | `blue_team.block_ip` | `require_admin, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| DELETE | `/api/v1/blue/firewall/unblock/{ip}` | `blue_team.unblock_ip` | `require_admin` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/forensic/metadata` | `blue_team.analyze_metadata` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/blue/logs` | `blue_team.incident_logs` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/monitor` | `blue_team.monitor_and_quarantine` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/network-scan` | `blue_team.network_ping_sweep` | `require_admin` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/blue/suricata-rule` | `blue_team.generate_suricata_rule` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/dashboard/dashboard/report/generate` | `dashboard.generate_report` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/dashboard/report/generate` | `dashboard.generate_report` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/dashboard/report/generate-pdf` | `dashboard.generate_report` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/dashboard/stats` | `dashboard.dashboard_stats` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/graph/attack` | `attack_graph.get_attack_graph` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/graph/chains` | `attack_graph.get_mission_chains` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/graph/sarif` | `attack_graph.export_sarif` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/graph/tools` | `attack_graph.list_tools` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/network/devices` | `network_api.get_network_devices` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/network/scan-now` | `network_api.trigger_network_scan` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/network/status` | `network_api.get_network_daemon_status` | `get_current_user` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/soc/alerts` | `soc.get_alerts` | `get_current_user, get_db` | Workspace | Yes | Alert | `siem:alerts:read` | No | Deferred | Medium |
| POST | `/api/v1/soc/alerts/bulk` | `soc.bulk_update_alerts` | `get_current_user, get_db` | Workspace | Yes | Alert | `incident:update` | No | Deferred | Medium |
| PUT | `/api/v1/soc/alerts/{alert_id}/assign` | `soc.assign_alert` | `get_current_user, get_db` | Workspace | Yes | Alert | `incident:update` | No | Deferred | Medium |
| PUT | `/api/v1/soc/alerts/{alert_id}/status` | `soc.update_alert_status` | `get_current_user, get_db` | Workspace | Yes | Alert | `incident:update` | No | Deferred | Medium |
| GET | `/api/v1/soc/dashboard` | `soc_enterprise.get_soc_dashboard` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/soc/evidence` | `soc.get_evidence` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/soc/incidents` | `soc_enterprise.list_incidents` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:read` | No | Deferred | Medium |
| POST | `/api/v1/soc/incidents` | `soc_enterprise.create_incident` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:update` | No | Deferred | Medium |
| GET | `/api/v1/soc/incidents/{incident_id}` | `soc_enterprise.get_incident` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:read` | No | Deferred | Medium |
| PUT | `/api/v1/soc/incidents/{incident_id}/assign` | `soc_enterprise.assign_incident` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:update` | No | Deferred | Medium |
| POST | `/api/v1/soc/incidents/{incident_id}/link-alerts` | `soc_enterprise.link_alerts_to_incident` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:update` | No | Deferred | Medium |
| POST | `/api/v1/soc/incidents/{incident_id}/notes` | `soc_enterprise.add_incident_note` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:update` | No | Deferred | Medium |
| PUT | `/api/v1/soc/incidents/{incident_id}/status` | `soc_enterprise.update_incident_status` | `get_current_user, get_db` | Workspace | Yes | Incident | `incident:update` | No | Deferred | Medium |
| GET | `/api/v1/soc/metrics` | `soc_enterprise.get_soc_metrics` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |
| GET | `/api/v1/soc/telemetry/risk-history` | `soc_enterprise.get_risk_history` | `get_current_user, get_db` | Workspace | Yes | None | `siem:alerts:read` | No | Deferred | Medium |


### 10. NEXUS AI Agent and ExecGate (47 Endpoints)

*Autonomous reasoning missions, strategy dispatch, and Human-In-The-Loop (HITL) approval gates.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| POST | `/api/v1/ai/chat` | `ai.ai_chat` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:create` | No | Deferred | High |
| GET | `/api/v1/ai/learning-log` | `ai.get_learning_log` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/ai/mission/status` | `ai.mission_status` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/ai/session-report` | `ai.get_session_report` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/ai/stop` | `ai.stop_mission` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:abort` | No | Deferred | High |
| GET | `/api/v1/ai/tokens` | `ai.get_token_metrics` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/collaboration/findings` | `collaboration_api.get_shared_findings` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/collaboration/findings/delete` | `collaboration_api.delete_shared_finding` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/collaboration/findings/update` | `collaboration_api.update_shared_finding` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/collaboration/findings/{finding_id}` | `collaboration_api.get_shared_finding` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/collaboration/share` | `collaboration_api.share_finding` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/collaboration/stats` | `collaboration_api.get_collaboration_stats` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/decision/available-types` | `decision_api.decision_available_types` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/build-chain` | `decision_api.decision_build_chain` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| GET | `/api/v1/decision/chains` | `decision_api.decision_chains` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/complexity` | `decision_api.get_complexity` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/detect-tech` | `decision_api.decision_detect_tech` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/evaluate` | `decision_api.decision_evaluate` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/export` | `decision_api.decision_export` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/optimize-params` | `decision_api.decision_optimize_params` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| GET | `/api/v1/decision/param-presets` | `decision_api.decision_param_presets` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/profile` | `decision_api.profile_target_endpoint` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/profile-from-scan` | `decision_api.decision_profile_from_scan` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/decision/recommendations` | `decision_api.get_recommendations` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| GET | `/api/v1/decision/status` | `decision_api.decision_status` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/decision/tech-signatures` | `decision_api.decision_tech_signatures` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| POST | `/api/v1/enterprise/approve` | `enterprise.approve_command` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `execgate:hitl:review` | No | Deferred | High |
| POST | `/api/v1/enterprise/reject` | `enterprise.reject_command` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `execgate:hitl:review` | No | Deferred | High |
| POST | `/api/v1/enterprise/ssh_credentials` | `enterprise.submit_ssh_credentials` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `execgate:hitl:review` | No | Deferred | High |
| POST | `/api/v1/enterprise/sudo_password` | `enterprise.submit_sudo_password` | `get_current_user` | Workspace | Yes | Mission / FindingMemory | `execgate:hitl:review` | No | Deferred | High |
| GET | `/api/v1/missions` | `mission_api.list_missions` | `require_user, require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/missions/all` | `mission_api.list_all_missions` | `require_user, require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/missions/{mission_id}` | `mission_api.get_mission` | `require_user, require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/notes/` | `notes.api_list_notes` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/notes/` | `notes.api_create_note` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| DELETE | `/api/v1/notes/{note_id}` | `notes.api_delete_note` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/notes/{note_id}` | `notes.api_get_note` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| PATCH | `/api/v1/notes/{note_id}` | `notes.api_update_note` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/orchestrator/assessment` | `orchestrator_api.orchestrator_assessment` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/orchestrator/phases` | `orchestrator_api.orchestrator_phases` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/orchestrator/phases/{phase_id}` | `orchestrator_api.orchestrator_phase_detail` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/orchestrator/plan` | `orchestrator_api.orchestrator_plan` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:plan:approve` | No | Deferred | High |
| GET | `/api/v1/orchestrator/roles` | `orchestrator_api.orchestrator_roles` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/report/download/{filename}` | `report_gen_api.download_report` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/report/evidence` | `report_gen_api.generate_evidence_report` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| POST | `/api/v1/report/generate` | `report_gen_api.generate_report` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |
| GET | `/api/v1/report/list` | `report_gen_api.list_reports` | `require_user, require_user` | Workspace | Yes | Mission / FindingMemory | `nexus:mission:read` | No | Deferred | High |


### 11. WebSocket Endpoints (2 Endpoints)

*Real-time communication channels for terminal updates, telemetry, and NEXUS planner event streaming.*

| Method | Route Path | Module & Handler | Current Auth | Scope | Tenant Res? | Model | Required Permission | DB Filter? | Status | Risk |
|:---|:---|:---|:---|:---|:---:|:---|:---|:---:|:---|:---:|
| WEBSOCKET | `/ws/nexus` | `nexus_ws.nexus_websocket` | None | Workspace | No | None | None | No | Deferred (Phase 3B.2.3 WS Batch) | High |
| WEBSOCKET | `/ws/{client_id}` | `ws.websocket_endpoint` | None | Workspace | No | None | None | No | Deferred (Phase 3B.2.3 WS Batch) | High |


---

## 4. WebSocket Security Assessment (Section 6 Requirements)

A dedicated security inspection was conducted on both registered WebSocket endpoints:

1. **`/ws/{client_id}` (`app.api.ws.websocket_endpoint`):**
   - **Authentication:** Validates JWT token via `validate_token(_token)` provided in query string or `Sec-WebSocket-Protocol` header. Closes connection with code `4001` if invalid.
   - **Tenant Context Establishment:** None. Connection does not extract `organization_id` or `workspace_id`.
   - **Membership Verification:** None. Does not verify active `OrganizationMembership` or `WorkspaceMembership`.
   - **Client ID Influence:** `client_id` is passed as a URL path parameter and is entirely client-controlled without server-side validation against authenticated user identity.
   - **Broadcast Leakage Risk:** `broadcast()` sends messages across a single global in-memory connection pool (`CONNECTED_WS`). Telemetry and terminal messages risk crossing tenant boundaries if multiple tenants connect simultaneously.
   - **Revocation / Expiration:** No periodic context revalidation once the connection is established.

2. **`/ws/nexus` (`app.api.nexus_ws.nexus_websocket`):**
   - **Authentication:** Validates JWT via `validate_token(_token)` from query string or `Sec-WebSocket-Protocol`. Rejects unauthorized connections with code `4001`.
   - **Tenant Context Establishment:** None. Planner events are broadcast globally to all connections in `manager.active_connections`.
   - **Cross-Tenant Threat:** Real-time NEXUS autonomous agent events (step executions, tool outputs, findings) could leak across tenants without tenant-partitioned connection management.

**WebSocket Migration Architecture Decision:**
WebSockets MUST NOT be blindly refactored using HTTP `Depends(require_ws_permission)`. In a dedicated migration batch, WebSockets must implement a tenant-partitioned connection registry (`Dict[Tuple[str, str], List[WebSocket]]` keyed by `(org_id, ws_id)`) with continuous token lifecycle tracking.

---

## 5. Unresolved Authorization Design Cases & Missing Permissions

The 56 canonical permissions established in Phase 3B.2.2 provide comprehensive coverage for operational and administrative flows. However, the inventory identified specific architectural boundaries that require explicit policy decisions:

1. **Workspace-Scoped Audit Log Access (`ws:audit:read`):**
   - Preserving Invariant 10: `AuditLog` remains strictly Organization-parented. The current permission registry includes `org:audit:read` but explicitly excludes `ws:audit:read`. `GET /api/v1/soc/audit` is classified as strictly Organization-scoped. Workspace-only users attempting access must receive HTTP 403.
2. **Platform Infrastructure Endpoints (Process Supervisor & Benchmarks):**
   - Endpoints in `process_api.py` and `benchmark_api.py` operate on host system processes (`/bin/kill`, CPU/memory diagnostics). These MUST NOT be scoped to tenant organizations or workspaces, as they control host-level process isolation. They must retain platform `require_admin`.
3. **Public Threat Feed (`/api/v1/threat/cve-feed`):**
   - This endpoint serves public CVE vulnerability data and should remain unauthenticated for public consumption, while `/api/v1/threat/indicators` requires user authentication.
4. **In-Memory Automation Engine (`app.api.automation_api`):**
   - Unlike `app.api.soc` which uses the SQLAlchemy `models.AutomationRule` table, `automation_api.py` operates on a JSON file (`schedules.json`) and in-memory workflows. It is deferred to a future batch until tenant-partitioned persistence is defined for task schedules.

---

## 6. Selection and Specification of Migration Batch 1

### 6.1 Selected Endpoint Group: SOC Automation Rules (`backend/app/api/soc.py`)

The first migration batch targets the complete lifecycle of **SOC Automation Rules** in `backend/app/api/soc.py`:

1. `POST /api/v1/soc/rules` — Create automated defense rule (`automation:create`)
2. `GET /api/v1/soc/rules` — List organization automation rules (`automation:read`)
3. `DELETE /api/v1/soc/rules/{rule_id}` — Delete automated defense rule (`automation:delete`)

### 6.2 Selection Rationale (Satisfying Section 4 Criteria):
- **Clear Resource Ownership:** `models.AutomationRule` is mapped in `models.py` with an `organization_id` foreign key (`ForeignKey('organizations.id')`) and registered as `OwnershipModel.ORGANIZATION_ONLY` in `MODEL_OWNERSHIP_REGISTRY`.
- **Isolated Domain:** Strictly covers Domain 4 (Automation Rules Management). Does not touch dual-scoped incidents, unmapped models, or complex external services.
- **Low Operational Risk:** Automation rules do not trigger irreversible system deletions or destructive disk wipes.
- **Existing Test Compatibility:** An existing test (`test_part1_defensive_ops.py::test_delete_automation_rule`) exercises `DELETE /api/v1/soc/rules/{rule_id}` and passes under default organization seeding.
- **Complete Functional Lifecycle:** Includes full Create, Read, and Delete operations rather than isolated endpoints.
- **Enforces Strict Tenant Isolation:** Eliminates legacy `if user.role != 'admin'` bypasses and stamps `organization_id` directly from validated `TenantContext`.

### 6.3 Technical Migration Contract for Batch 1:
- **Authorization Dependency:**
  - `POST /api/v1/soc/rules`: `ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_CREATE))`
  - `GET /api/v1/soc/rules`: `ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_READ))`
  - `DELETE /api/v1/soc/rules/{rule_id}`: `ctx: TenantContext = Depends(require_org_permission(Permission.AUTOMATION_DELETE))`
- **Database-Level Query Scoping:**
  - `POST`: `rule = models.AutomationRule(id=rule_id, organization_id=ctx.organization_id, condition=req.condition, action=req.action, priority=req.priority, created_by=ctx.username)`
  - `GET`: `query = db.query(models.AutomationRule).filter(models.AutomationRule.organization_id == ctx.organization_id)`
  - `DELETE`: `rule = db.query(models.AutomationRule).filter(models.AutomationRule.id == rule_id, models.AutomationRule.organization_id == ctx.organization_id).first()` followed by `verify_resource_ownership(rule, ctx)` for defense in depth. Non-existent or cross-tenant rules raise `HTTP 404`.
- **Role Behavior:**
  - `owner`: full create, read, delete access.
  - `admin`: full create, read, delete access.
  - `analyst`: read access permitted (`automation:read`); create and delete rejected with `HTTP 403`.
  - Workspace roles (`lead`, `operator`, `viewer`): strictly rejected with `HTTP 403` (workspace context cannot exercise organization-scoped permissions).
  - Platform admin without membership: rejected with `HTTP 403`.