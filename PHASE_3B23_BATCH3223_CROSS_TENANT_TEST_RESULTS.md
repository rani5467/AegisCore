# AegisCore — Phase 3B.2.3 Batch 3.2.2.3
# Empirical Cross-Tenant Access & Boundary Test Results

**Author:** Senior Application Security Auditor  
**Date:** 2026-11-22  
**Phase:** 3B.2.3 Batch 3.2.2.3  
**Mode:** Isolated Database Security Testing + Source Verification  
**Target Environment:** Disposable SQLite (`/tmp/aegiscore_test_batch3223.db`)  
**Production DB Status:** `backend/cyberai.db` untouched (SHA-256: `593ad248c748163bdc9c55867071517ac1efc5b7e4f59ce4d4aaa6240bfdffa8`)  

---

## 1. Executive Summary

This report documents the empirical findings of the Phase 3B.2.3 Batch 3.2.2.3 security audit. The primary objective was to determine whether a newly registered user with platform role `analyst`—possessing neither `OrganizationMembership` nor `WorkspaceMembership`—can access tenant-owned records through legacy authenticated endpoints (Categories 3 and 4).

### Key Test Outcomes
1. **Critical Cross-Tenant Exposure Confirmed on Legacy SOC Incidents:**
   `GET /api/v1/soc/incidents` returned HTTP 200 and leaked confidential incident records from both **Organization Alpha** (`inc-alpha-001`) and **Organization Beta** (`inc-beta-002`) to an unassigned analyst under all five header conditions.
2. **Global Cross-Tenant Aggregation:**
   `GET /api/v1/soc/dashboard`, `GET /api/v1/soc/metrics`, and `GET /api/v1/dashboard/stats` expose system-wide aggregates and telemetry combining all organizations.
3. **Username-Level Isolation Prevents Mission and Loot Bleed:**
   Endpoints such as `GET /api/v1/missions` and `GET /api/v1/red/loot` filter records by `username == request_user.username`, preventing direct cross-user access, though workspace-level tenant isolation is absent.
4. **Administrator-Only Boundaries Enforced:**
   Category 3 router-level admin routes and Category 4 `require_admin` endpoints correctly reject the analyst with HTTP 403 Forbidden.
5. **Platform Admin Privileges Do Not Bypass TenantContext:**
   A user with platform role `admin` but no `OrganizationMembership` was rejected with HTTP 403 Forbidden on the canonical `GET /api/v1/soc/audit` endpoint, confirming that platform admin does not substitute for tenant membership.
6. **Registration Email Collision Triggers Unhandled IntegrityError:**
   Registering a second user without specifying an email caused an unhandled database exception (`UNIQUE constraint failed: users.email`), resulting in an HTTP 500 server crash in production.

---

## 2. Test Environment Setup & Controlled Fixtures

Testing was conducted in a clean, disposable SQLite environment isolated from production.

### Environment Parameters
- **Database URL:** `sqlite:////tmp/aegiscore_test_batch3223.db`
- **Execution Mode:** Restricted (`AEGISCORE_UNRESTRICTED_MODE=false`)
- **HITL Approval:** Required (`HITL_APPROVAL_REQUIRED=true`)

### Fixture Definitions
| Entity | Identifier / Name | Configuration & Attributes |
|---|---|---|
| **Organization A** | `11111111-1111-1111-1111-111111111111` (`Org Alpha`) | Status: `active`, Plan: `enterprise` |
| **Organization B** | `22222222-2222-2222-2222-222222222222` (`Org Beta`) | Status: `active`, Plan: `enterprise` |
| **Workspace A** | `aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa` (`Workspace Alpha`) | Owned by Organization A |
| **Workspace B** | `bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb` (`Workspace Beta`) | Owned by Organization B |
| **User: Authorized A** | `auth_user_a` (ID: 601, role: `analyst`) | Memberships: `OrganizationMembership(Org A)`, `WorkspaceMembership(WS A)` |
| **User: Unassigned** | `unassigned_analyst` (ID: 602, role: `analyst`) | Memberships: **None** (No Org, No Workspace) |
| **User: Org-Only** | `org_only_analyst` (ID: 603, role: `analyst`) | Memberships: `OrganizationMembership(Org A)`, No Workspace |
| **User: Platform Admin** | `platform_admin` (ID: 604, role: `admin`) | Memberships: **None** (Platform Admin only) |

### Tenant Data Records Seeded
- **Incident A (Org Alpha):** `inc-alpha-001`, Title: *"Org Alpha Sensitive Incident"*, Workspace: `WS A`, Org: `Org A`.
- **Incident B (Org Beta):** `inc-beta-002`, Title: *"Org Beta Confidential Ransomware"*, Workspace: `WS B`, Org: `Org B`.
- **Alert A (WS A):** `alt-alpha-001`, Type: `intrusion`, Severity: `high`, Workspace: `WS A`.
- **Alert B (WS B):** `alt-beta-002`, Type: `exfiltration`, Severity: `critical`, Workspace: `WS B`.
- **Loot A (WS A):** ID 501, Target: `alpha.internal`, Hash: `ALPHA_SECRET_HASH_ROOT`, Captured by: `auth_user_a`.
- **Loot B (WS B):** ID 502, Target: `beta.internal`, Hash: `BETA_SECRET_SSH_KEY`, Captured by: `beta_user`.
- **Scan Result A (WS A):** ID `scan-alpha-701`, Target: `10.0.1.5`, Scanned by: `auth_user_a`.
- **Scan Result B (WS B):** ID `scan-beta-702`, Target: `10.0.2.5`, Scanned by: `beta_user`.
- **Mission A (WS A):** ID `mis-alpha-001`, Title: *"Alpha Pentest Mission"*, Username: `auth_user_a`.
- **Mission B (WS B):** ID `mis-beta-002`, Title: *"Beta Audit Mission"*, Username: `beta_user`.

---

## 3. Task C: Empirical Legacy Read Access Test Matrix (50 Test Scenarios)

The unassigned analyst (`unassigned_analyst`) executed requests across 10 representative data-bearing endpoints under 5 distinct header configurations:
1. **No Headers:** Standard `Authorization: Bearer <token>` only.
2. **Org A Header:** `X-Organization-Id: 11111111-1111-1111-1111-111111111111` (User has no membership).
3. **WS A Header:** `X-Workspace-Id: aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa` (User has no membership).
4. **Arbitrary Org Header:** `X-Organization-Id: 99999999-9999-9999-9999-999999999999` (Non-existent Org).
5. **Arbitrary WS Header:** `X-Workspace-Id: 99999999-9999-9999-9999-999999999999` (Non-existent WS).

### Comprehensive Results Table

| Method & Path | Header Configuration | Status | Pre-Handler Reject? | Tenant SQL Filter? | Org A Data Leaked? | Org B Data Leaked? | Empirical Finding & Security Implication |
|---|---|:---:|:---:|:---:|:---:|:---:|---|
| `GET /api/v1/soc/incidents` | No Headers | 200 OK | NO | NO | **YES** | **YES** | **CRITICAL:** Returned both `inc-alpha-001` and `inc-beta-002`. Zero tenant isolation. |
| `GET /api/v1/soc/incidents` | Org A Header | 200 OK | NO | NO | **YES** | **YES** | **CRITICAL:** Header completely ignored; both Org A and Org B records returned. |
| `GET /api/v1/soc/incidents` | WS A Header | 200 OK | NO | NO | **YES** | **YES** | **CRITICAL:** Header completely ignored; both Org A and Org B records returned. |
| `GET /api/v1/soc/incidents` | Arb Org Header | 200 OK | NO | NO | **YES** | **YES** | **CRITICAL:** Invalid Org ID accepted without check; cross-tenant records returned. |
| `GET /api/v1/soc/incidents` | Arb WS Header | 200 OK | NO | NO | **YES** | **YES** | **CRITICAL:** Invalid WS ID accepted without check; cross-tenant records returned. |
| `GET /api/v1/soc/dashboard` | No Headers | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Aggregates alerts and incidents globally across all organizations. |
| `GET /api/v1/soc/dashboard` | Org A Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/dashboard` | WS A Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/dashboard` | Arb Org Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/dashboard` | Arb WS Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/metrics` | No Headers | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** MTTR, MTTD, and volume calculated across all tenant data. |
| `GET /api/v1/soc/metrics` | Org A Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/metrics` | WS A Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/metrics` | Arb Org Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/soc/metrics` | Arb WS Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | **HIGH:** Headers ignored; global system-wide metrics returned. |
| `GET /api/v1/missions` | No Headers | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to `username=unassigned_analyst`. Empty array returned. |
| `GET /api/v1/missions` | Org A Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/missions` | WS A Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/missions` | Arb Org Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/missions` | Arb WS Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/missions/all` | No Headers | 403 Forbidden | YES (Role) | N/A | NO | NO | **SAFE:** Handler requires `role == "admin"`. Denied with 403. |
| `GET /api/v1/missions/all` | Org A Header | 403 Forbidden | YES (Role) | N/A | NO | NO | **SAFE:** Denied before accessing any mission records. |
| `GET /api/v1/missions/all` | WS A Header | 403 Forbidden | YES (Role) | N/A | NO | NO | **SAFE:** Denied before accessing any mission records. |
| `GET /api/v1/missions/all` | Arb Org Header | 403 Forbidden | YES (Role) | N/A | NO | NO | **SAFE:** Denied before accessing any mission records. |
| `GET /api/v1/missions/all` | Arb WS Header | 403 Forbidden | YES (Role) | N/A | NO | NO | **SAFE:** Denied before accessing any mission records. |
| `GET /api/v1/red/loot` | No Headers | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Filtered by `captured_by=unassigned_analyst`. Empty list returned. |
| `GET /api/v1/red/loot` | Org A Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/red/loot` | WS A Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/red/loot` | Arb Org Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/red/loot` | Arb WS Header | 200 OK | NO | NO (User) | NO | NO | **SAFE:** Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/blue/assets` | No Headers | 200 OK | NO | NO (User) | NO | NO | Filtered by `username=unassigned_analyst` + includes global network devices. |
| `GET /api/v1/blue/assets` | Org A Header | 200 OK | NO | NO (User) | NO | NO | Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/blue/assets` | WS A Header | 200 OK | NO | NO (User) | NO | NO | Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/blue/assets` | Arb Org Header | 200 OK | NO | NO (User) | NO | NO | Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/blue/assets` | Arb WS Header | 200 OK | NO | NO (User) | NO | NO | Scoped to username; ignores tenant selector headers. |
| `GET /api/v1/upload/list` | No Headers | 200 OK | NO | NO (FS) | Global | Global | Lists all files in host `data/uploads` sandbox directory. |
| `GET /api/v1/upload/list` | Org A Header | 200 OK | NO | NO (FS) | Global | Global | Headers ignored; lists host upload files. |
| `GET /api/v1/upload/list` | WS A Header | 200 OK | NO | NO (FS) | Global | Global | Headers ignored; lists host upload files. |
| `GET /api/v1/upload/list` | Arb Org Header | 200 OK | NO | NO (FS) | Global | Global | Headers ignored; lists host upload files. |
| `GET /api/v1/upload/list` | Arb WS Header | 200 OK | NO | NO (FS) | Global | Global | Headers ignored; lists host upload files. |
| `GET /api/v1/network/devices` | No Headers | 200 OK | NO | NO (Daemon) | Global | Global | Returns live network discovery daemon summary. |
| `GET /api/v1/network/devices` | Org A Header | 200 OK | NO | NO (Daemon) | Global | Global | Headers ignored; global network telemetry. |
| `GET /api/v1/network/devices` | WS A Header | 200 OK | NO | NO (Daemon) | Global | Global | Headers ignored; global network telemetry. |
| `GET /api/v1/network/devices` | Arb Org Header | 200 OK | NO | NO (Daemon) | Global | Global | Headers ignored; global network telemetry. |
| `GET /api/v1/network/devices` | Arb WS Header | 200 OK | NO | NO (Daemon) | Global | Global | Headers ignored; global network telemetry. |
| `GET /api/v1/dashboard/stats` | No Headers | 200 OK | NO | NO | YES (Agg) | YES (Agg) | Counts alerts, scans, and threats across all organizations. |
| `GET /api/v1/dashboard/stats` | Org A Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | Headers ignored; global system-wide counts returned. |
| `GET /api/v1/dashboard/stats` | WS A Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | Headers ignored; global system-wide counts returned. |
| `GET /api/v1/dashboard/stats` | Arb Org Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | Headers ignored; global system-wide counts returned. |
| `GET /api/v1/dashboard/stats` | Arb WS Header | 200 OK | NO | NO | YES (Agg) | YES (Agg) | Headers ignored; global system-wide counts returned. |

---

## 4. Deep-Dive Security Analysis of Critical Exposures

### Finding 1: Cross-Tenant Incident Exposure via `GET /api/v1/soc/incidents`
- **Vulnerability Type:** Missing Authorization & Missing Tenant-Scoped Query Filter.
- **Affected Route:** `GET /api/v1/soc/incidents` ([soc_enterprise.py#L52-L75](file:////home/kam/Desktop/files (6)/backend/app/api/soc_enterprise.py#L52-L75))
- **Source Code Root Cause:**
  ```python
  @router.get("/incidents")
  async def list_incidents(
      user: models.User = Depends(get_current_user),
      db: Session = Depends(session.get_db),
      status: Optional[str] = Query(None),
      severity: Optional[str] = Query(None),
  ):
      query = db.query(models.Incident).order_by(models.Incident.created_at.desc())
      ...
      incidents = query.all()
      return {"incidents": [...]}
  ```
- **Reproduction & Evidence:**
  The `unassigned_analyst` (having no membership in Org Alpha or Org Beta) called `GET /api/v1/soc/incidents`. The response returned:
  ```json
  {
    "incidents": [
      {
        "id": "inc-beta-002",
        "title": "Org Beta Confidential Ransomware",
        "description": "Confidential Beta Ransomware",
        "severity": "critical",
        "status": "open",
        "assignee": "beta_user"
      },
      {
        "id": "inc-alpha-001",
        "title": "Org Alpha Sensitive Incident",
        "description": "Confidential Alpha Breach",
        "severity": "high",
        "status": "open",
        "assignee": "auth_user_a"
      }
    ]
  }
  ```
- **Severity:** **CRITICAL**. Confidential security incident data of all tenants is completely exposed to any user registered on the system.

### Finding 2: Global Cross-Tenant Aggregation in SOC Dashboards & Metrics
- **Affected Routes:**
  - `GET /api/v1/soc/dashboard` ([soc_enterprise.py#L256-L329](file:////home/kam/Desktop/files (6)/backend/app/api/soc_enterprise.py#L256-L329))
  - `GET /api/v1/soc/metrics` ([soc_enterprise.py#L330-L380](file:////home/kam/Desktop/files (6)/backend/app/api/soc_enterprise.py#L330-L380))
  - `GET /api/v1/dashboard/stats` ([dashboard.py#L13-L52](file:////home/kam/Desktop/files (6)/backend/app/api/dashboard.py#L13-L52))
- **Source Code Root Cause:**
  Handlers perform `db.query(models.Alert).all()` and `db.query(models.Incident).all()` without checking tenant context.
- **Security Implication:** Any authenticated user can deduce the global security posture, incident volume, MTTR, and alert frequencies across competing enterprise tenants.

---

## 5. Task D: Administrator-Only Boundary Verification

To verify that the platform role boundary remains effective on unmigrated endpoints, the analyst user was tested against representative administrator endpoints.

| Route Tested | Layer | Expected Role | Observed Response | Detail Message | Boundary Verdict |
|---|---|:---:|:---:|---|:---:|
| `GET /api/v1/automation/workflows` | Category 3 (Router) | `admin` | `403 Forbidden` | `{"detail": "Insufficient role"}` | **SECURE** |
| `GET /api/v1/auth/users` | Category 4 (Endpoint) | `admin` | `403 Forbidden` | `{"detail": "Admin access required"}` | **SECURE** |
| `POST /api/v1/terminal/exec` | Category 4 (Endpoint) | `admin` | `403 Forbidden` | `{"detail": "Insufficient role"}` | **SECURE** |
| `GET /api/v1/soc/audit` | Canonical RBAC (Platform Admin caller without Org Membership) | `admin` + Org Member | `403 Forbidden` | `{"detail": "Unauthorized organization selection"}` | **SECURE** |
| `GET /api/v1/soc/audit` | Canonical RBAC (Org-only Analyst with Org Membership) | `analyst` + Org Member | `200 OK` | `{"audit_logs": [], "total": 0}` | **SECURE** |

### Key Architectural Verification:
- Unassigned analysts cannot access Category 3 or Category 4 administrator paths.
- **Platform Admin role is NOT a substitute for TenantContext:** When `platform_admin` requested `GET /api/v1/soc/audit` with `X-Organization-Id: <Org A>`, the request was denied with HTTP 403 Forbidden because `platform_admin` is not an active member of Org A. Tenant isolation in migrated routes strictly enforces membership rather than blind platform role trust.

---

## 6. Task E: Registration Email Collision Edge Case

### Test Procedure
Two sequential registration requests were dispatched via `POST /api/v1/auth/register` omitting the `email` property:
1. `{"username": "user_email_test_1", "password": "Password123"}`
2. `{"username": "user_email_test_2", "password": "Password123"}`

### Empirical Result
- **Registration 1:** `HTTP 200 OK`, returned `{"status": "created", "username": "user_email_test_1", "role": "analyst"}`.
  - The record was written to `users` with `email=""`.
- **Registration 2:** Failed with an unhandled server exception:
  ```
  sqlalchemy.exc.IntegrityError: (sqlite3.IntegrityError) UNIQUE constraint failed: users.email
  [SQL: INSERT INTO users (username, hashed_password, role, "plan", email, is_active, default_org_id, default_ws_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)]
  [parameters: ('user_email_test_2', '...', 'analyst', 'pro', '', 1, None, None)]
  ```
  In production, this translates to an unhandled **HTTP 500 Internal Server Error**.

### Root Cause Analysis
1. In `backend/app/schemas/auth.py` (or router request schema):
   `email: str = ""` defaults to an empty string.
2. In `backend/app/db/models.py`:
   `email = Column(String, unique=True, index=True, nullable=True)`
3. When `email` is omitted, the empty string `""` is inserted rather than SQL `NULL`. Because SQL unique constraints treat non-null values (including `""`) as distinct values that must be unique, any subsequent registration with omitted email collides on `""`.

### Recommended Remediation (Non-Breaking)
In `backend/app/api/auth.py`:
Normalize the email before database insertion:
```python
clean_email = req.email.strip() if req.email and req.email.strip() else None
```
Alternatively, validate that `email` must be a non-empty, RFC 5322-compliant email address.

---

## 7. Summary & Correlation with Deliverable 3

The empirical evidence confirms that while platform administrative routes and username-filtered routes resist casual analyst access, **unmigrated data-bearing endpoints (specifically `GET /api/v1/soc/incidents`) suffer from complete multi-tenant isolation failure**. 

This mandates an unequivocal final verdict of **C. FAIL**.
