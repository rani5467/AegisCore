# AegisCore — Phase 3B.2.3 Batch 3.2
## REST API Route Census & Inventory Report

**Date:** 2026-11-22  
**Role:** Senior Backend Security Architect  
**Phase:** 3B.2.3 Batch 3.2  
**Status:** Complete  

---
### 1. Empirical Route Census Summary

| Category | Count | Details / Paths |
|---|---|---|
| Total `app.routes` | 302 | All registered routes in FastAPI application instance |
| WebSocket routes | 2 | `/ws/nexus`, `/ws/{client_id}` |
| Static / MCP Mounts | 2 | `/mcp`, `/assets` |
| Documentation routes | 4 | `/openapi.json`, `/api/docs`, `/docs/oauth2-redirect`, `/api/redoc` |
| HTTP Application Routes (Denominator) | 294 | Excludes documentation and mounts (302 - 4 - 2 - 2 = 294) |
| &nbsp;&nbsp;↳ Domain REST API Routes | 290 | Business domain application endpoints |
| &nbsp;&nbsp;↳ Public Health Check Routes | 2 | `/api/health`, `/api/v1/health` |
| &nbsp;&nbsp;↳ Static SPA Host Routes | 2 | `/`, `/{full_path:path}` |
| Router Modules | 42 | Active Python router modules contributing APIRoutes |
| Unique Endpoint Handlers | 281 | Unique endpoint handler callables across all APIRoutes |

---
### 2. Multi-Tenant RBAC Protection Status Breakdown

| Status Category | Count | Endpoints / Description |
|---|---|---|
| **Existing and Verified** | 6 | `POST /api/v1/soc/rules`, `GET /api/v1/soc/rules`, `DELETE /api/v1/soc/rules/{rule_id}`, `GET /api/v1/config/vault/status`, `POST /api/v1/config/vault/credentials`, `DELETE /api/v1/config/vault/credentials/{provider}` |
| **Partially Secured** | 1 | `POST /api/v1/config/update` (internal fail-closed TenantContext and secret verification, endpoint uses legacy `require_admin`) |
| **Newly Migrated (Batch 3.2)** | 1 | `GET /api/v1/soc/audit` (`Permission.ORG_AUDIT_READ`, strict SQL filter, `verify_resource_ownership`) |
| **Blocked Pending Decisions** | 4 | `GET /api/v1/soc/alerts`, `PUT /api/v1/soc/alerts/{id}/status`, `PUT /api/v1/soc/alerts/{id}/assign`, `POST /api/v1/soc/alerts/bulk` (no Alert permissions in canonical 56 registry) |
| **Exempt Probes / Hosts** | 4 | `/api/health`, `/api/v1/health`, `/`, `/{full_path:path}` |
| **Still Unmigrated** | 278 | Remaining legacy domain endpoints across 40 router modules |
| **Total HTTP Routes (Denominator)** | **294** | Exactly matches non-doc, non-mount HTTP routes |

---
### 3. Detailed Router Module Inventory

#### `app.api.ad_security_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/ad/enum` | `ad_enum` | Unmigrated |
| `POST` | `/api/v1/ad/attack` | `ad_attack` | Unmigrated |
| `GET` | `/api/v1/ad/vectors` | `ad_vectors` | Unmigrated |
| `POST` | `/api/v1/ad/bloodhound` | `ad_bloodhound` | Unmigrated |

#### `app.api.ai` (6 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/ai/chat` | `ai_chat` | Unmigrated |
| `POST` | `/api/v1/ai/stop` | `stop_mission` | Unmigrated |
| `GET` | `/api/v1/ai/mission/status` | `mission_status` | Unmigrated |
| `GET` | `/api/v1/ai/learning-log` | `get_learning_log` | Unmigrated |
| `GET` | `/api/v1/ai/tokens` | `get_token_metrics` | Unmigrated |
| `GET` | `/api/v1/ai/session-report` | `get_session_report` | Unmigrated |

#### `app.api.api_security_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/api-security/discover` | `api_discover` | Unmigrated |
| `POST` | `/api/v1/api-security/auth-test` | `api_auth_test` | Unmigrated |
| `POST` | `/api/v1/api-security/fuzz` | `api_fuzz` | Unmigrated |
| `POST` | `/api/v1/api-security/graphql-scan` | `api_graphql_scan` | Unmigrated |

#### `app.api.attack_graph` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/graph/chains` | `get_mission_chains` | Unmigrated |
| `GET` | `/api/v1/graph/attack` | `get_attack_graph` | Unmigrated |
| `GET` | `/api/v1/graph/sarif` | `export_sarif` | Unmigrated |
| `GET` | `/api/v1/graph/tools` | `list_tools` | Unmigrated |

#### `app.api.auth` (12 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/auth/login` | `login` | Unmigrated |
| `GET` | `/api/auth/me` | `me` | Unmigrated |
| `POST` | `/api/auth/register` | `register` | Unmigrated |
| `GET` | `/api/auth/users` | `list_users` | Unmigrated |
| `DELETE` | `/api/auth/users/{username}` | `delete_user` | Unmigrated |
| `POST` | `/api/auth/refresh` | `refresh_token` | Unmigrated |
| `POST` | `/api/v1/auth/login` | `login` | Unmigrated |
| `GET` | `/api/v1/auth/me` | `me` | Unmigrated |
| `POST` | `/api/v1/auth/register` | `register` | Unmigrated |
| `GET` | `/api/v1/auth/users` | `list_users` | Unmigrated |
| `DELETE` | `/api/v1/auth/users/{username}` | `delete_user` | Unmigrated |
| `POST` | `/api/v1/auth/refresh` | `refresh_token` | Unmigrated |

#### `app.api.automation_api` (6 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/automation/run` | `run_workflow` | Unmigrated |
| `GET` | `/api/v1/automation/workflows` | `list_workflows` | Unmigrated |
| `POST` | `/api/v1/automation/workflows` | `create_workflow` | Unmigrated |
| `POST` | `/api/v1/automation/schedule` | `schedule_task` | Unmigrated |
| `GET` | `/api/v1/automation/schedules` | `list_scheduled_tasks` | Unmigrated |
| `POST` | `/api/v1/automation/schedules/remove` | `remove_scheduled_task` | Unmigrated |

#### `app.api.benchmark_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/benchmark/manifest` | `get_benchmark_manifest` | Unmigrated |
| `POST` | `/api/v1/benchmark/import` | `import_and_evaluate_observations` | Unmigrated |
| `POST` | `/api/v1/benchmark/compare` | `compare_runs_endpoint` | Unmigrated |
| `GET` | `/api/v1/benchmark/history` | `list_benchmark_history` | Unmigrated |

#### `app.api.blue_team` (15 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/blue/analyze-log` | `analyze_log` | Unmigrated |
| `POST` | `/api/v1/blue/suricata-rule` | `generate_suricata_rule` | Unmigrated |
| `GET` | `/api/v1/blue/firewall` | `get_firewall_rules` | Unmigrated |
| `POST` | `/api/v1/blue/firewall/block` | `block_ip` | Unmigrated |
| `POST` | `/api/v1/blue/forensic/metadata` | `analyze_metadata` | Unmigrated |
| `GET` | `/api/v1/blue/decoys` | `get_decoys` | Unmigrated |
| `POST` | `/api/v1/blue/decoys/toggle` | `toggle_decoy` | Unmigrated |
| `GET` | `/api/v1/blue/logs` | `incident_logs` | Unmigrated |
| `POST` | `/api/v1/blue/network-scan` | `network_ping_sweep` | Unmigrated |
| `POST` | `/api/v1/blue/emergency-lockdown` | `emergency_lockdown` | Unmigrated |
| `GET` | `/api/v1/blue/blacklist` | `get_blacklist` | Unmigrated |
| `DELETE` | `/api/v1/blue/firewall/unblock/{ip}` | `unblock_ip` | Unmigrated |
| `GET` | `/api/v1/blue/assets` | `get_assets` | Unmigrated |
| `POST` | `/api/v1/blue/discover` | `force_discover` | Unmigrated |
| `POST` | `/api/v1/blue/monitor` | `monitor_and_quarantine` | Unmigrated |

#### `app.api.bug_bounty_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/bugbounty/status` | `get_bug_bounty_status` | Unmigrated |
| `GET` | `/api/v1/bugbounty/phases` | `list_bug_bounty_phases` | Unmigrated |
| `POST` | `/api/v1/bugbounty/scan` | `start_bug_bounty_scan` | Unmigrated |
| `POST` | `/api/v1/bugbounty/export` | `export_bug_bounty_report` | Unmigrated |

#### `app.api.cloud_security_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/cloud/audit` | `run_cloud_audit` | Unmigrated |
| `GET` | `/api/v1/cloud/tools` | `list_cloud_tools` | Unmigrated |
| `POST` | `/api/v1/cloud/check-tool` | `check_cloud_tool` | Unmigrated |
| `POST` | `/api/v1/cloud/detect-provider` | `detect_cloud_provider` | Unmigrated |

#### `app.api.collaboration_api` (6 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/collaboration/share` | `share_finding` | Unmigrated |
| `GET` | `/api/v1/collaboration/findings` | `get_shared_findings` | Unmigrated |
| `GET` | `/api/v1/collaboration/findings/{finding_id}` | `get_shared_finding` | Unmigrated |
| `POST` | `/api/v1/collaboration/findings/update` | `update_shared_finding` | Unmigrated |
| `POST` | `/api/v1/collaboration/findings/delete` | `delete_shared_finding` | Unmigrated |
| `GET` | `/api/v1/collaboration/stats` | `get_collaboration_stats` | Unmigrated |

#### `app.api.config_router` (6 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/config/current` | `get_current_config` | Unmigrated |
| `GET` | `/api/v1/config/vault/status` | `get_vault_status` | Verified (Batch 3.1R) |
| `POST` | `/api/v1/config/vault/credentials` | `set_vault_credential` | Verified (Batch 3.1R.2) |
| `DELETE` | `/api/v1/config/vault/credentials/{provider}` | `delete_vault_credential` | Verified (Batch 3.1R.2) |
| `GET` | `/api/v1/config/models` | `list_models` | Unmigrated |
| `POST` | `/api/v1/config/update` | `update_config` | Partially Secured |

#### `app.api.container_security_api` (5 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/container/enum` | `container_enum` | Unmigrated |
| `POST` | `/api/v1/container/escape-check` | `container_escape_check` | Unmigrated |
| `POST` | `/api/v1/container/k8s-audit` | `container_k8s_audit` | Unmigrated |
| `GET` | `/api/v1/container/escape-techniques` | `container_escape_techniques` | Unmigrated |
| `GET` | `/api/v1/container/tools` | `container_tools` | Unmigrated |

#### `app.api.ctf_workflow_api` (7 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/ctf-workflow/status` | `get_ctf_workflow_status` | Unmigrated |
| `POST` | `/api/v1/ctf-workflow/run` | `run_ctf_workflow` | Unmigrated |
| `GET` | `/api/v1/ctf-workflow/categories` | `list_ctf_categories` | Unmigrated |
| `GET` | `/api/v1/ctf-workflow/category/{category}` | `get_ctf_category` | Unmigrated |
| `GET` | `/api/v1/ctf-workflow/hint/{category}` | `get_ctf_hint` | Unmigrated |
| `POST` | `/api/v1/ctf-workflow/detect` | `detect_ctf_category_endpoint` | Unmigrated |
| `POST` | `/api/v1/ctf-workflow/export` | `export_ctf_playbook` | Unmigrated |

#### `app.api.dashboard` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/dashboard/stats` | `dashboard_stats` | Unmigrated |
| `POST` | `/api/v1/dashboard/report/generate` | `generate_report` | Unmigrated |
| `POST` | `/api/v1/dashboard/report/generate-pdf` | `generate_report` | Unmigrated |
| `POST` | `/api/v1/dashboard/dashboard/report/generate` | `generate_report` | Unmigrated |

#### `app.api.decision_api` (14 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/decision/status` | `decision_status` | Unmigrated |
| `POST` | `/api/v1/decision/profile` | `profile_target_endpoint` | Unmigrated |
| `POST` | `/api/v1/decision/recommendations` | `get_recommendations` | Unmigrated |
| `POST` | `/api/v1/decision/complexity` | `get_complexity` | Unmigrated |
| `POST` | `/api/v1/decision/evaluate` | `decision_evaluate` | Unmigrated |
| `POST` | `/api/v1/decision/export` | `decision_export` | Unmigrated |
| `POST` | `/api/v1/decision/detect-tech` | `decision_detect_tech` | Unmigrated |
| `GET` | `/api/v1/decision/tech-signatures` | `decision_tech_signatures` | Unmigrated |
| `POST` | `/api/v1/decision/optimize-params` | `decision_optimize_params` | Unmigrated |
| `GET` | `/api/v1/decision/param-presets` | `decision_param_presets` | Unmigrated |
| `POST` | `/api/v1/decision/build-chain` | `decision_build_chain` | Unmigrated |
| `GET` | `/api/v1/decision/chains` | `decision_chains` | Unmigrated |
| `POST` | `/api/v1/decision/profile-from-scan` | `decision_profile_from_scan` | Unmigrated |
| `GET` | `/api/v1/decision/available-types` | `decision_available_types` | Unmigrated |

#### `app.api.enterprise` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/enterprise/approve` | `approve_command` | Unmigrated |
| `POST` | `/api/v1/enterprise/reject` | `reject_command` | Unmigrated |
| `POST` | `/api/v1/enterprise/sudo_password` | `submit_sudo_password` | Unmigrated |
| `POST` | `/api/v1/enterprise/ssh_credentials` | `submit_ssh_credentials` | Unmigrated |

#### `app.api.file_upload_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/file-upload/test` | `run_upload_test` | Unmigrated |
| `POST` | `/api/v1/file-upload/prepare` | `prepare_upload_payloads` | Unmigrated |
| `GET` | `/api/v1/file-upload/bypasses` | `list_upload_bypasses` | Unmigrated |
| `GET` | `/api/v1/file-upload/shells` | `list_web_shells` | Unmigrated |

#### `app.api.ghidra` (22 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/ghidra/status` | `get_ghidra_status` | Unmigrated |
| `POST` | `/api/v1/ghidra/analyze` | `analyze_binary` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-functions` | `list_functions` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-strings` | `list_strings` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-segments` | `list_segments` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-imports` | `list_imports` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-exports` | `list_exports` | Unmigrated |
| `POST` | `/api/v1/ghidra/decompile` | `decompile_function` | Unmigrated |
| `POST` | `/api/v1/ghidra/xrefs` | `get_xrefs` | Unmigrated |
| `POST` | `/api/v1/ghidra/rename-function` | `rename_function` | Unmigrated |
| `POST` | `/api/v1/ghidra/set-comment` | `set_comment` | Unmigrated |
| `POST` | `/api/v1/ghidra/rename-variable` | `rename_variable` | Unmigrated |
| `POST` | `/api/v1/ghidra/set-variable-type` | `set_variable_type` | Unmigrated |
| `POST` | `/api/v1/ghidra/set-prototype` | `set_prototype` | Unmigrated |
| `POST` | `/api/v1/ghidra/search-functions` | `search_functions` | Unmigrated |
| `POST` | `/api/v1/ghidra/disassemble` | `disassemble_function` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-classes` | `list_classes` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-data` | `list_data_items` | Unmigrated |
| `POST` | `/api/v1/ghidra/rename-data` | `rename_data` | Unmigrated |
| `POST` | `/api/v1/ghidra/decompile-by-address` | `decompile_by_address` | Unmigrated |
| `POST` | `/api/v1/ghidra/function-by-address` | `function_by_address` | Unmigrated |
| `POST` | `/api/v1/ghidra/list-strings-filtered` | `list_strings_filtered` | Unmigrated |

#### `app.api.integrations_api` (3 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/integrations/status` | `get_integrations_status` | Unmigrated |
| `POST` | `/api/v1/integrations/wazoh/test` | `test_wazoh_connection` | Unmigrated |
| `POST` | `/api/v1/integrations/zabbix/test` | `test_zabbix_connection` | Unmigrated |

#### `app.api.linux_pe_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/linux-pe/suid` | `linux_pe_suid` | Unmigrated |
| `POST` | `/api/v1/linux-pe/kernel` | `linux_pe_kernel` | Unmigrated |
| `POST` | `/api/v1/linux-pe/cron` | `linux_pe_cron` | Unmigrated |
| `POST` | `/api/v1/linux-pe/full` | `linux_pe_full` | Unmigrated |

#### `app.api.mission_api` (3 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/missions` | `list_missions` | Unmigrated |
| `GET` | `/api/v1/missions/all` | `list_all_missions` | Unmigrated |
| `GET` | `/api/v1/missions/{mission_id}` | `get_mission` | Unmigrated |

#### `app.api.network_api` (3 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/network/devices` | `get_network_devices` | Unmigrated |
| `POST` | `/api/v1/network/scan-now` | `trigger_network_scan` | Unmigrated |
| `GET` | `/api/v1/network/status` | `get_network_daemon_status` | Unmigrated |

#### `app.api.notes` (5 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/notes/` | `api_create_note` | Unmigrated |
| `GET` | `/api/v1/notes/{note_id}` | `api_get_note` | Unmigrated |
| `GET` | `/api/v1/notes/` | `api_list_notes` | Unmigrated |
| `PATCH` | `/api/v1/notes/{note_id}` | `api_update_note` | Unmigrated |
| `DELETE` | `/api/v1/notes/{note_id}` | `api_delete_note` | Unmigrated |

#### `app.api.orchestrator_api` (5 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/orchestrator/assessment` | `orchestrator_assessment` | Unmigrated |
| `GET` | `/api/v1/orchestrator/phases` | `orchestrator_phases` | Unmigrated |
| `GET` | `/api/v1/orchestrator/phases/{phase_id}` | `orchestrator_phase_detail` | Unmigrated |
| `POST` | `/api/v1/orchestrator/plan` | `orchestrator_plan` | Unmigrated |
| `GET` | `/api/v1/orchestrator/roles` | `orchestrator_roles` | Unmigrated |

#### `app.api.osint_api` (10 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/osint/lookup` | `osint_lookup` | Unmigrated |
| `POST` | `/api/v1/osint/full` | `osint_full` | Unmigrated |
| `GET` | `/api/v1/osint/sources` | `list_osint_sources` | Unmigrated |
| `POST` | `/api/v1/osint/check-source` | `check_osint_source` | Unmigrated |
| `POST` | `/api/v1/osint/mission` | `execute_osint_mission` | Unmigrated |
| `POST` | `/api/v1/osint/browse` | `browse_target_site` | Unmigrated |
| `POST` | `/api/v1/osint/subdomains` | `enumerate_subdomains` | Unmigrated |
| `POST` | `/api/v1/osint/identities` | `hunt_identities` | Unmigrated |
| `POST` | `/api/v1/osint/waf` | `detect_waf` | Unmigrated |
| `POST` | `/api/v1/osint/crtsh` | `osint_crtsh` | Unmigrated |

#### `app.api.payload_extras_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/payload/reverse-shell` | `gen_reverse_shell` | Unmigrated |
| `POST` | `/api/v1/payload/web-shell` | `gen_web_shell` | Unmigrated |
| `GET` | `/api/v1/payload/types` | `list_payload_types` | Unmigrated |
| `GET` | `/api/v1/payload/encoders` | `list_encoders` | Unmigrated |

#### `app.api.pivoting_api` (3 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/pivoting/tools` | `list_pivot_tools` | Unmigrated |
| `POST` | `/api/v1/pivoting/setup` | `setup_pivot` | Unmigrated |
| `POST` | `/api/v1/pivoting/strategy` | `pivot_strategy` | Unmigrated |

#### `app.api.process_api` (21 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/processes/ai-triage` | `process_ai_triage` | Unmigrated |
| `GET` | `/api/v1/processes/ai-scan` | `process_ai_scan` | Unmigrated |
| `POST` | `/api/v1/processes/ai-query` | `process_ai_query` | Unmigrated |
| `POST` | `/api/v1/processes/export` | `process_export` | Unmigrated |
| `GET` | `/api/v1/processes/list` | `list_processes` | Unmigrated |
| `GET` | `/api/v1/processes/status/{pid}` | `process_status` | Unmigrated |
| `GET` | `/api/v1/processes/dashboard` | `process_dashboard` | Unmigrated |
| `POST` | `/api/v1/process/execute-async` | `execute_async` | Unmigrated |
| `GET` | `/api/v1/process/get-task-result/{task_id}` | `get_task_result` | Unmigrated |
| `GET` | `/api/v1/process/pool-stats` | `pool_stats` | Unmigrated |
| `GET` | `/api/v1/process/cache-stats` | `cache_stats` | Unmigrated |
| `POST` | `/api/v1/process/clear-cache` | `clear_cache` | Unmigrated |
| `GET` | `/api/v1/process/resource-usage` | `resource_usage` | Unmigrated |
| `GET` | `/api/v1/process/performance-dashboard` | `performance_dashboard` | Unmigrated |
| `POST` | `/api/v1/process/auto-scaling` | `auto_scaling` | Unmigrated |
| `POST` | `/api/v1/process/scale-pool` | `scale_pool` | Unmigrated |
| `GET` | `/api/v1/process/health-check` | `process_health` | Unmigrated |
| `POST` | `/api/v1/processes/terminate/{pid}` | `terminate_process` | Unmigrated |
| `POST` | `/api/v1/processes/pause/{pid}` | `pause_process` | Unmigrated |
| `POST` | `/api/v1/processes/resume/{pid}` | `resume_process` | Unmigrated |
| `POST` | `/api/v1/process/terminate-gracefully/{pid}` | `terminate_gracefully` | Unmigrated |

#### `app.api.red_team` (21 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/red/status` | `get_pipeline_status` | Unmigrated |
| `GET` | `/api/v1/red/loot` | `get_mission_loot` | Unmigrated |
| `GET` | `/api/v1/red/loot/stats` | `get_loot_stats` | Unmigrated |
| `POST` | `/api/v1/red/loot/verify` | `verify_loot_proof` | Unmigrated |
| `DELETE` | `/api/v1/red/loot/{loot_id}` | `delete_loot_item` | Unmigrated |
| `GET` | `/api/v1/red/loot/export` | `export_loot` | Unmigrated |
| `GET` | `/api/v1/red/tools/status` | `get_tools_status` | Unmigrated |
| `POST` | `/api/v1/red/tools/check` | `check_single_tool` | Unmigrated |
| `POST` | `/api/v1/red/airecon` | `trigger_airecon` | Unmigrated |
| `POST` | `/api/v1/red/nmap` | `nmap_scan` | Unmigrated |
| `POST` | `/api/v1/red/nikto` | `nikto_scan` | Unmigrated |
| `POST` | `/api/v1/red/sqlmap` | `sqlmap_scan` | Unmigrated |
| `POST` | `/api/v1/red/gobuster` | `gobuster_scan` | Unmigrated |
| `POST` | `/api/v1/red/whatweb` | `whatweb_scan` | Unmigrated |
| `GET` | `/api/v1/red/exploit/status` | `get_exploit_status` | Unmigrated |
| `POST` | `/api/v1/red/searchsploit` | `search_exploits` | Unmigrated |
| `POST` | `/api/v1/red/ffuf` | `ffuf_fuzz` | Unmigrated |
| `POST` | `/api/v1/red/capture` | `submit_flag` | Unmigrated |
| `GET` | `/api/v1/red/msfvenom/status` | `get_payload_status` | Unmigrated |
| `GET` | `/api/v1/red/payload/status` | `get_payload_status` | Unmigrated |
| `POST` | `/api/v1/red/msfvenom` | `generate_payload` | Unmigrated |

#### `app.api.report_gen_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/report/generate` | `generate_report` | Unmigrated |
| `POST` | `/api/v1/report/evidence` | `generate_evidence_report` | Unmigrated |
| `GET` | `/api/v1/report/list` | `list_reports` | Unmigrated |
| `GET` | `/api/v1/report/download/{filename}` | `download_report` | Unmigrated |

#### `app.api.soc` (9 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/soc/alerts` | `get_alerts` | Blocked (No Permissions) |
| `PUT` | `/api/v1/soc/alerts/{alert_id}/status` | `update_alert_status` | Blocked (No Permissions) |
| `PUT` | `/api/v1/soc/alerts/{alert_id}/assign` | `assign_alert` | Blocked (No Permissions) |
| `POST` | `/api/v1/soc/alerts/bulk` | `bulk_update_alerts` | Blocked (No Permissions) |
| `POST` | `/api/v1/soc/rules` | `add_rule` | Verified (Batch 1) |
| `GET` | `/api/v1/soc/rules` | `get_rules` | Verified (Batch 1) |
| `DELETE` | `/api/v1/soc/rules/{rule_id}` | `delete_rule` | Verified (Batch 1) |
| `GET` | `/api/v1/soc/audit` | `get_audit_log` | Newly Migrated (Batch 3.2) |
| `GET` | `/api/v1/soc/evidence` | `get_evidence` | Unmigrated |

#### `app.api.soc_enterprise` (10 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/soc/incidents` | `list_incidents` | Unmigrated |
| `POST` | `/api/v1/soc/incidents` | `create_incident` | Unmigrated |
| `GET` | `/api/v1/soc/incidents/{incident_id}` | `get_incident` | Unmigrated |
| `PUT` | `/api/v1/soc/incidents/{incident_id}/status` | `update_incident_status` | Unmigrated |
| `PUT` | `/api/v1/soc/incidents/{incident_id}/assign` | `assign_incident` | Unmigrated |
| `POST` | `/api/v1/soc/incidents/{incident_id}/notes` | `add_incident_note` | Unmigrated |
| `POST` | `/api/v1/soc/incidents/{incident_id}/link-alerts` | `link_alerts_to_incident` | Unmigrated |
| `GET` | `/api/v1/soc/dashboard` | `get_soc_dashboard` | Unmigrated |
| `GET` | `/api/v1/soc/metrics` | `get_soc_metrics` | Unmigrated |
| `GET` | `/api/v1/soc/telemetry/risk-history` | `get_risk_history` | Unmigrated |

#### `app.api.strix_api` (21 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/strix/status` | `strix_status_endpoint` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/list-requests` | `strix_proxy_list` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/view-request` | `strix_proxy_view` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/send-request` | `strix_proxy_send` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/repeat-request` | `strix_proxy_repeat` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/clear-requests` | `strix_proxy_clear` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/sitemap` | `strix_proxy_sitemap` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/sitemap-entry` | `strix_proxy_sitemap_entry` | Unmigrated |
| `POST` | `/api/v1/strix/proxy/ai-analyze` | `strix_proxy_ai_analyze` | Unmigrated |
| `POST` | `/api/v1/strix/python/create-session` | `strix_python_create` | Unmigrated |
| `POST` | `/api/v1/strix/python/execute` | `strix_python_execute` | Unmigrated |
| `POST` | `/api/v1/strix/python/close-session` | `strix_python_close` | Unmigrated |
| `GET` | `/api/v1/strix/python/sessions` | `strix_python_sessions` | Unmigrated |
| `POST` | `/api/v1/strix/todo/create` | `strix_todo_create` | Unmigrated |
| `POST` | `/api/v1/strix/todo/list` | `strix_todo_list` | Unmigrated |
| `POST` | `/api/v1/strix/todo/update` | `strix_todo_update` | Unmigrated |
| `POST` | `/api/v1/strix/todo/mark-done` | `strix_todo_mark_done` | Unmigrated |
| `POST` | `/api/v1/strix/todo/mark-pending` | `strix_todo_mark_pending` | Unmigrated |
| `POST` | `/api/v1/strix/todo/delete` | `strix_todo_delete` | Unmigrated |
| `POST` | `/api/v1/strix/todo/ai-generate` | `strix_todo_ai_generate` | Unmigrated |
| `POST` | `/api/v1/strix/export` | `strix_export` | Unmigrated |

#### `app.api.terminal` (8 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/terminal/commands` | `get_allowed_commands` | Unmigrated |
| `GET` | `/api/terminal/history` | `get_terminal_history` | Unmigrated |
| `POST` | `/api/terminal/exec` | `terminal_exec` | Unmigrated |
| `GET` | `/api/terminal/suggestions` | `get_suggestions` | Unmigrated |
| `GET` | `/api/v1/terminal/commands` | `get_allowed_commands` | Unmigrated |
| `GET` | `/api/v1/terminal/history` | `get_terminal_history` | Unmigrated |
| `POST` | `/api/v1/terminal/exec` | `terminal_exec` | Unmigrated |
| `GET` | `/api/v1/terminal/suggestions` | `get_suggestions` | Unmigrated |

#### `app.api.threat` (2 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/threat/cve-feed` | `get_cve_feed` | Unmigrated |
| `GET` | `/api/v1/threat/ioc-check/{indicator}` | `check_ioc` | Unmigrated |

#### `app.api.upload_api` (3 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/upload/file` | `upload_file` | Unmigrated |
| `GET` | `/api/v1/upload/list` | `list_uploaded_files` | Unmigrated |
| `GET` | `/api/v1/upload/download/{filename}` | `download_uploaded_file` | Unmigrated |

#### `app.api.vuln_aggregator_api` (3 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/vuln-aggregator/aggregate` | `aggregate_findings` | Unmigrated |
| `POST` | `/api/v1/vuln-aggregator/normalize` | `normalize_output` | Unmigrated |
| `POST` | `/api/v1/vuln-aggregator/summary` | `get_summary` | Unmigrated |

#### `app.api.vuln_intel` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/v1/vuln-intel/cves` | `get_cves` | Unmigrated |
| `GET` | `/api/v1/vuln-intel/cves/{cve_id}/analyze` | `analyze_cve` | Unmigrated |
| `GET` | `/api/v1/vuln-intel/cves/{cve_id}/exploits` | `search_exploits` | Unmigrated |
| `GET` | `/api/v1/vuln-intel/cves/{cve_id}/full` | `full_cve_intel` | Unmigrated |

#### `app.api.windows_pe_api` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/windows-pe/services` | `windows_pe_services` | Unmigrated |
| `POST` | `/api/v1/windows-pe/registry` | `windows_pe_registry` | Unmigrated |
| `POST` | `/api/v1/windows-pe/tokens` | `windows_pe_tokens` | Unmigrated |
| `GET` | `/api/v1/windows-pe/checklist` | `windows_pe_checklist` | Unmigrated |

#### `app.api.wireless_iot_api` (5 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `POST` | `/api/v1/wireless/wifi-scan` | `wireless_wifi_scan` | Unmigrated |
| `POST` | `/api/v1/wireless/bt-scan` | `wireless_bt_scan` | Unmigrated |
| `POST` | `/api/v1/wireless/firmware-analysis` | `wireless_firmware_analysis` | Unmigrated |
| `GET` | `/api/v1/wireless/tools` | `wireless_tools` | Unmigrated |
| `GET` | `/api/v1/wireless/firmware-tools` | `wireless_firmware_tools` | Unmigrated |

#### `app.main` (4 routes)

| HTTP Method | Path | Handler Name | Protection Status |
|---|---|---|---|
| `GET` | `/api/health` | `legacy_health` | Exempt |
| `GET` | `/api/v1/health` | `health_check` | Exempt |
| `GET` | `/` | `serve_root` | Exempt |
| `GET` | `/{full_path:path}` | `serve_spa` | Exempt |
