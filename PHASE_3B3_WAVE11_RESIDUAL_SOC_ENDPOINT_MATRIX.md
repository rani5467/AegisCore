# AegisCore — Phase 3B.3 Wave 1.1
## Residual SOC Endpoint Inventory & Security Audit Matrix

**Phase:** 3B.3 Wave 1.1  
**Role:** Senior Backend Security Engineer  
**Priority:** CRITICAL  
**Mode:** Targeted Backend Security Audit + Implementation + Regression Testing  
**Date:** 2026-11-23  

---

## 1. Complete Registered SOC Route Inventory

The application registers two routers handling the `/api/v1/soc` prefix:
- `backend/app/api/soc.py` (mounted at `/api/v1/soc`)
- `backend/app/api/soc_enterprise.py` (mounted at `/api/v1/soc`)

Additionally, `backend/app/api/dashboard.py` (mounted at `/api/v1/dashboard`) exposes system statistics and report generation.

Below is the comprehensive census of all 19 registered SOC routes across both modules.

| # | HTTP Method | Complete Path | Router Module | Handler Function | Wave Baseline Status | Target Wave 1.1 Action |
|---|---|---|---|---|---|---|
| 1 | `GET` | `/api/v1/soc/alerts` | `soc.py` | `get_alerts` | Category 4 (Unmigrated) | **Migrate to TenantContext + RBAC** |
| 2 | `PUT` | `/api/v1/soc/alerts/{alert_id}/status` | `soc.py` | `update_alert_status` | Category 4 (Unmigrated) | **Migrate to TenantContext + RBAC** |
| 3 | `PUT` | `/api/v1/soc/alerts/{alert_id}/assign` | `soc.py` | `assign_alert` | Category 4 (Unmigrated) | **Migrate to TenantContext + RBAC** |
| 4 | `POST` | `/api/v1/soc/alerts/bulk` | `soc.py` | `bulk_update_alerts` | Category 4 (Unmigrated) | **Migrate to TenantContext + RBAC** |
| 5 | `POST` | `/api/v1/soc/rules` | `soc.py` | `add_rule` | Migrated (Batch 1) | Preserved (`AUTOMATION_RULE_CREATE`) |
| 6 | `GET` | `/api/v1/soc/rules` | `soc.py` | `get_rules` | Migrated (Batch 1) | Preserved (`AUTOMATION_RULE_READ`) |
| 7 | `DELETE` | `/api/v1/soc/rules/{rule_id}` | `soc.py` | `delete_rule` | Migrated (Batch 1) | Preserved (`AUTOMATION_RULE_DELETE`) |
| 8 | `GET` | `/api/v1/soc/audit` | `soc.py` | `get_audit_log` | Migrated (Batch 3.2) | Preserved (`ORG_AUDIT_READ`) |
| 9 | `GET` | `/api/v1/soc/evidence` | `soc.py` | `get_evidence` | Category 4 (Unmigrated) | **Migrate to TenantContext + RBAC** |
| 10 | `GET` | `/api/v1/soc/incidents` | `soc_enterprise.py` | `list_incidents` | Migrated (Wave 1) | Preserved (`INCIDENT_READ` / `ORG_READ`) |
| 11 | `POST` | `/api/v1/soc/incidents` | `soc_enterprise.py` | `create_incident` | Migrated (Wave 1) | Preserved (`INCIDENT_CREATE` / `ORG_UPDATE`) |
| 12 | `GET` | `/api/v1/soc/incidents/{incident_id}` | `soc_enterprise.py` | `get_incident` | Migrated (Wave 1) | Preserved (`INCIDENT_READ` / `ORG_READ`) |
| 13 | `PUT` | `/api/v1/soc/incidents/{incident_id}/status` | `soc_enterprise.py` | `update_incident_status` | Migrated (Wave 1) | Preserved (`INCIDENT_UPDATE` / `ORG_UPDATE`) |
| 14 | `PUT` | `/api/v1/soc/incidents/{incident_id}/assign` | `soc_enterprise.py` | `assign_incident` | Migrated (Wave 1) | Preserved (`INCIDENT_UPDATE` / `ORG_UPDATE`) |
| 15 | `POST` | `/api/v1/soc/incidents/{incident_id}/notes` | `soc_enterprise.py` | `add_incident_note` | Migrated (Wave 1) | Preserved (`INCIDENT_UPDATE` / `ORG_UPDATE`) |
| 16 | `POST` | `/api/v1/soc/incidents/{incident_id}/link-alerts` | `soc_enterprise.py` | `link_alerts_to_incident` | Migrated (Wave 1) | Preserved (`INCIDENT_UPDATE` / `ORG_UPDATE`) |
| 17 | `GET` | `/api/v1/soc/dashboard` | `soc_enterprise.py` | `get_soc_dashboard` | Migrated (Wave 1) | Preserved (`INCIDENT_READ` / `ORG_READ`) |
| 18 | `GET` | `/api/v1/soc/metrics` | `soc_enterprise.py` | `get_soc_metrics` | Migrated (Wave 1) | Preserved (`INCIDENT_READ` / `ORG_READ`) |
| 19 | `GET` | `/api/v1/soc/telemetry/risk-history` | `soc_enterprise.py` | `get_risk_history` | Category 4 (Unmigrated) | **Migrate to TenantContext + RBAC** |

---

## 2. In-Depth Security Audit of Residual Routes

Each unmigrated residual route is audited below across the 10 mandatory criteria:

### Route 1: `GET /api/v1/soc/alerts`
1. **HTTP Method & Path:** `GET /api/v1/soc/alerts`
2. **Router & Handler:** `backend/app/api/soc.py:get_alerts`
3. **Existing Auth Dependency:** `user: models.User = Depends(get_current_user)`
4. **Effective Platform Role:** Any authenticated user (analyst, admin).
5. **TenantContext Resolved:** No.
6. **OrganizationMembership Enforced:** No. An unassigned user can invoke it.
7. **WorkspaceMembership Enforced:** No.
8. **SQL Filtering & Ownership Checks:** None. `db.query(models.Alert).all()` queries all alerts globally across all tenants.
9. **Resource Ownership Model:** `models.Alert` is `OwnershipModel.WORKSPACE_ONLY` (`workspace_id` foreign key).
10. **Operation Type & Risk:** Reads tenant-owned data. **CONFIRMED VULNERABILITY**: Global cross-tenant alert disclosure.

### Route 2: `PUT /api/v1/soc/alerts/{alert_id}/status`
1. **HTTP Method & Path:** `PUT /api/v1/soc/alerts/{alert_id}/status`
2. **Router & Handler:** `backend/app/api/soc.py:update_alert_status`
3. **Existing Auth Dependency:** `user: models.User = Depends(get_current_user)`
4. **Effective Platform Role:** Any authenticated user.
5. **TenantContext Resolved:** No.
6. **OrganizationMembership Enforced:** No.
7. **WorkspaceMembership Enforced:** No.
8. **SQL Filtering & Ownership Checks:** `db.query(models.Alert).filter(models.Alert.id == alert_id).first()`. Zero tenant checks.
9. **Resource Ownership Model:** `models.Alert` is `OwnershipModel.WORKSPACE_ONLY`.
10. **Operation Type & Risk:** Modifies tenant-owned data. **CONFIRMED VULNERABILITY**: Cross-tenant status manipulation and tampering.

### Route 3: `PUT /api/v1/soc/alerts/{alert_id}/assign`
1. **HTTP Method & Path:** `PUT /api/v1/soc/alerts/{alert_id}/assign`
2. **Router & Handler:** `backend/app/api/soc.py:assign_alert`
3. **Existing Auth Dependency:** `user: models.User = Depends(get_current_user)`
4. **Effective Platform Role:** Any authenticated user.
5. **TenantContext Resolved:** No.
6. **OrganizationMembership Enforced:** No.
7. **WorkspaceMembership Enforced:** No.
8. **SQL Filtering & Ownership Checks:** Zero tenant filtering. Also does not validate if `assignee` is a valid member of the alert's workspace.
9. **Resource Ownership Model:** `models.Alert` is `OwnershipModel.WORKSPACE_ONLY`.
10. **Operation Type & Risk:** Modifies tenant-owned data. **CONFIRMED VULNERABILITY**: Cross-tenant assignment and spoofing of assignees.

### Route 4: `POST /api/v1/soc/alerts/bulk`
1. **HTTP Method & Path:** `POST /api/v1/soc/alerts/bulk`
2. **Router & Handler:** `backend/app/api/soc.py:bulk_update_alerts`
3. **Existing Auth Dependency:** `user: models.User = Depends(get_current_user)`
4. **Effective Platform Role:** Any authenticated user.
5. **TenantContext Resolved:** No.
6. **OrganizationMembership Enforced:** No.
7. **WorkspaceMembership Enforced:** No.
8. **SQL Filtering & Ownership Checks:** `db.query(models.Alert).filter(models.Alert.id.in_(req.ids)).update(...)`. Updates any alert regardless of tenant boundary.
9. **Resource Ownership Model:** `models.Alert` is `OwnershipModel.WORKSPACE_ONLY`.
10. **Operation Type & Risk:** Modifies tenant-owned data. **CONFIRMED VULNERABILITY**: Arbitrary batch status manipulation across multiple organizations.

### Route 5: `GET /api/v1/soc/evidence`
1. **HTTP Method & Path:** `GET /api/v1/soc/evidence`
2. **Router & Handler:** `backend/app/api/soc.py:get_evidence`
3. **Existing Auth Dependency:** `user: models.User = Depends(get_current_user)`
4. **Effective Platform Role:** Any authenticated user.
5. **TenantContext Resolved:** No.
6. **OrganizationMembership Enforced:** No.
7. **WorkspaceMembership Enforced:** No.
8. **SQL Filtering & Ownership Checks:** Reads root file `evidence_log.md` with zero tenant filtering.
9. **Resource Ownership Model:** Global flat file lacking tenant attribution.
10. **Operation Type & Risk:** Reads operational findings. **CONFIRMED VULNERABILITY**: Shared un-partitioned filesystem read leaking technical reconnaissance evidence across tenants.

### Route 6: `GET /api/v1/soc/telemetry/risk-history`
1. **HTTP Method & Path:** `GET /api/v1/soc/telemetry/risk-history`
2. **Router & Handler:** `backend/app/api/soc_enterprise.py:get_risk_history`
3. **Existing Auth Dependency:** `user: models.User = Depends(get_current_user)`
4. **Effective Platform Role:** Any authenticated user.
5. **TenantContext Resolved:** No.
6. **OrganizationMembership Enforced:** No.
7. **WorkspaceMembership Enforced:** No.
8. **SQL Filtering & Ownership Checks:** `db.query(models.Alert)...` and `db.query(models.ScanResult)...` execute un-scoped global counts.
9. **Resource Ownership Model:** Aggregates workspace-owned alerts and scan results.
10. **Operation Type & Risk:** Reads aggregate security telemetry. **CONFIRMED VULNERABILITY**: Cross-tenant telemetry bleed exposing operational threat levels of other tenants.

---

## 3. Migration Plan & Control Specifications

| Endpoint | Target Scope | Required Permission | SQL Filter / Boundary Policy | Error Behavior |
|---|---|---|---|---|
| `GET /alerts` | WS / Org Dual | WS: `incident:read`<br>Org: `org:read` | WS: `workspace_id == ctx.workspace_id`<br>Org: join on `Workspace.organization_id == ctx.organization_id` | 400 (no tenant), 403 (unauthorized org/ws or role) |
| `PUT /alerts/{id}/status` | WS / Org | WS: `incident:update`<br>Org: `org:update` | Verifies alert belongs to `ctx.workspace_id` (WS) or `ctx.organization_id` (Org) | 404 on cross-tenant ID, 403 if viewer (`PERMISSION_DENIED`) |
| `PUT /alerts/{id}/assign` | WS / Org | WS: `incident:update`<br>Org: `org:update` | Verifies alert ownership + validates assignee holds `WorkspaceMembership` in target workspace | 404 on cross-tenant alert/assignee, 400 on non-member assignee |
| `POST /alerts/bulk` | WS / Org | WS: `incident:update`<br>Org: `org:update` | Validates ALL alert IDs belong to caller tenant; rejects entire batch if ANY ID is cross-tenant | 404 (atomic fail-closed), 403 if viewer |
| `GET /evidence` | WS / Org | WS: `incident:read`<br>Org: `org:read` | Queries tenant-scoped `ScanResult` / `FindingMemory` from DB; rejects un-scoped flat file | 400 (no tenant), 403 (unauthorized) |
| `GET /telemetry/risk-history` | WS / Org | WS: `incident:read`<br>Org: `org:read` | Scopes alert and scan counts strictly to `ctx.workspace_id` (WS) or `ctx.organization_id` (Org) | 400 (no tenant), 403 (unauthorized) |
