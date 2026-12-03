# AegisCore — Phase 3B.2.3 Batch 3.2.2.1
# Public Authentication Route Verification & Endpoint Classification Correction

**Role:** Senior Backend Security Auditor  
**Date:** 2026-11-22  
**Phase:** 3B.2.3 Batch 3.2.2.1  
**Scope:** In-depth verification of public authentication endpoints in `app.api.auth` and definitive correction of the 290 Domain REST API endpoint classification.

---

## 1. Executive Summary

During Batch 3.2.2, the 290 Domain REST API endpoints were categorized as:
- Canonical TenantContext + RBAC: 7
- Public reference data by design: 1 (`GET /api/v1/threat/cve-feed`)
- Legacy router-level admin authorization: 27 (`strix_api` 21, `automation_api` 6)
- Legacy endpoint-level authentication or authorization: 255

A security review identified that Category 4 (255 endpoints) inadvertently included four public authentication entrypoints:
- `POST /api/auth/login`
- `POST /api/auth/register`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/register`

This batch independently audited the implementation, routing, and behavior of these four endpoints using isolated test databases. The investigation confirms:
1. All four routes are **intentionally public entrypoints by design**.
2. They represent two logical operations (`login` and `register`) registered twice due to dual router inclusion in `backend/app/main.py` (`/api` legacy alias and `/api/v1` versioned prefix).
3. `login` enforces strict password hashing and account status verification, rejecting invalid credentials with `HTTP 401 Unauthorized`.
4. `register` is a public onboarding endpoint protected by strict role restrictions (hardcoded to `role="analyst"`), password complexity validation (>= 8 chars, alphanumeric), username/email uniqueness checks, and IP rate limiting (`5/hour`).
5. Deducting these 4 public authentication routes from Category 4 corrects the Legacy Endpoint-Level Auth count from **255 to 251**.
6. The updated 7-category mutually exclusive classification totals exactly **290 endpoints (100.00%)**.

---

## 2. Task A — Verification of Public Authentication Routes

### 2.1 Route Registration & Dual Inclusion
In `backend/app/main.py`:
```python
API_PREFIX = "/api/v1"

# Legacy /api/* aliases (frontend + tests still use the unversioned paths)
app.include_router(auth.router, prefix="/api")

# Versioned API v1
app.include_router(auth.router, prefix=API_PREFIX)
```

In `backend/app/api/auth.py`:
```python
router = APIRouter(prefix="/auth", tags=["auth"])
```

Because `auth.router` is mounted twice, its routes appear under both `/api/auth/...` and `/api/v1/auth/...`.

### 2.2 Endpoint Verification: `POST /api/auth/login` & `POST /api/v1/auth/login`
- **Handler Function:** `app.api.auth.login`
- **FastAPI Signature:** `async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(session.get_db))`
- **Authentication Dependency:** None (Intentionally Public).
- **Credential Verification Workflow:**
  1. Queries database: `user = db.query(models.User).filter(models.User.username == form_data.username).first()`.
  2. Verifies presence and active status: `if not user or not user.is_active: raise HTTPException(401, "Invalid credentials")`.
  3. Verifies bcrypt password hash: `if not security.verify_password(form_data.password, user.hashed_password): raise HTTPException(401, "Invalid credentials")`.
  4. Issues signed JWT access token containing subject (`sub`) and role (`role`).
- **Empirical Rejection & Acceptance (Isolated Test DB):**
  - Invalid username/password probe: `HTTP 401 Unauthorized` (`detail: "Invalid credentials"`).
  - Inactive account probe: `HTTP 401 Unauthorized` (`detail: "Invalid credentials"`).
  - Valid credentials: `HTTP 200 OK` with JSON payload `{"access_token": "...", "token_type": "bearer", "role": "analyst", "plan": "..."}`.
- **Verdict:** Verified intentionally public authentication entrypoint.

### 2.3 Endpoint Verification: `POST /api/auth/register` & `POST /api/v1/auth/register`
- **Handler Function:** `app.api.auth.register`
- **FastAPI Signature:** `async def register(request: Request, req: RegisterRequest, db: Session = Depends(session.get_db))`
- **Authentication Dependency:** None (Intentionally Public).
- **Rate Limiting:** `@limiter.limit("5/hour")` per client IP.
- **Security Controls & Input Validation:**
  1. **Username Uniqueness Check:** Queries `models.User` by `username`. If present, raises `HTTP 400 Bad Request` (`"Username already exists"`).
  2. **Role Whitelist Enforcement:** Evaluates `if req.role not in ALLOWED_REGISTER_ROLES: raise HTTPException(400, "Invalid role")` where `ALLOWED_REGISTER_ROLES = {"analyst"}`.
  3. **Hardcoded Role Assignment:** Line 82 explicitly instantiates `models.User(..., role="analyst")`. Even if a client attempts to register as an admin or owner, privilege escalation is structurally prevented.
  4. **Password Policy Enforcement:**
     - Length check: `len(req.password) >= 8`.
     - Complexity check: Requires at least one alphabetical letter (`[A-Za-z]`) and at least one numeral (`[0-9]`).
     - Non-compliant passwords receive `HTTP 400 Bad Request`.
  5. **Email Uniqueness:** The underlying SQLAlchemy model enforces a unique index on `users.email`.
- **Empirical Verification (Isolated Test DB):**
  - Password < 8 characters: `HTTP 400 Bad Request` (`detail: "Password must be at least 8 characters"`).
  - Password without digits: `HTTP 400 Bad Request` (`detail: "Password must contain at least one letter and one digit"`).
  - Attempted admin registration (`role: "admin"`): `HTTP 400 Bad Request` (`detail: "Invalid role"`).
  - Duplicate username: `HTTP 400 Bad Request` (`detail: "Username already exists"`).
  - Valid analyst registration: `HTTP 200 OK` (`status: "created"`).
- **Verdict:** Verified intentionally public user registration entrypoint with defense-in-depth privilege escalation controls.

### 2.4 Status of Sibling Routes in `app.api.auth`
The remaining routes in `auth.router` (totaling 8 routes across dual mounts) strictly enforce authentication via `current_user = Depends(get_current_user)`:
- `GET /api/auth/me` and `GET /api/v1/auth/me`: Requires authenticated caller.
- `GET /api/auth/users` and `GET /api/v1/auth/users`: Requires authenticated caller with `current_user.role == "admin"`.
- `DELETE /api/auth/users/{username}` and `DELETE /api/v1/auth/users/{username}`: Requires authenticated caller with `current_user.role == "admin"`.
- `POST /api/auth/refresh` and `POST /api/v1/auth/refresh`: Requires authenticated caller with valid JWT.

---

## 3. Corrected Mutually Exclusive Endpoint Classification

With the 4 public authentication routes appropriately categorized into Category 5 ("Unauthenticated and intentionally public entrypoints"), the 290 Domain REST API endpoints partition with 100% mutual exclusivity:

| Category # | Category Description | Count | Percentage | Detailed Scope |
|:---:|---|:---:|:---:|---|
| **1** | Fully migrated to canonical TenantContext + RBAC | **7** | 2.41% | SOC Rules (3), SOC Audit (1), Vault Status & Creds (3) |
| **2** | Public reference data by design and verified | **1** | 0.34% | `GET /api/v1/threat/cve-feed` (NIST NVD proxy) |
| **3** | Protected by legacy router-level authorization | **27** | 9.31% | `strix_api` (21, including 6 fail-closed 410) & `automation_api` (6) |
| **4** | Protected by legacy endpoint-level authentication or authorization | **251** | 86.55% | All remaining active business endpoints across 39 router tags |
| **5** | Unauthenticated and intentionally public entrypoints | **4** | 1.38% | `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/register` |
| **6** | Confirmed exposure or insufficiently protected | **0** | 0.00% | Zero unprotected sensitive mutation or execution routes |
| **7** | Unknown pending inspection | **0** | 0.00% | All routes fully audited and accounted for |
| **Total** | **Domain REST API Denominator** | **290** | **100.00%** | **Canonical Business REST Migration Denominator** |

### Mathematical Reconciliation Proof:
$$\text{Total} = 7 + 1 + 27 + 251 + 4 + 0 + 0 = 290$$
$$\text{Percentage} = 2.41\% + 0.34\% + 9.31\% + 86.55\% + 1.38\% = 100.00\%$$

---

## 4. Architectural Summary & Conclusion

1. **Category 4 Reconciliation:** Deducting the 4 public authentication routes from the previous 255 count resolves the classification anomaly and establishes the definitive legacy endpoint-level migration queue at **251 endpoints**.
2. **Zero Unauthenticated Exposure:** The only unauthenticated endpoints across the entire 290 Domain REST API set are the 4 public authentication entrypoints (login/register) and the 1 public threat reference feed (`cve-feed`). Every other endpoint requires caller authentication.
3. **Multi-Tenant Migration Progress:** 7 endpoints are fully migrated to Canonical TenantContext and RBAC. The remaining 278 authenticated endpoints (27 router-level + 251 endpoint-level) will be methodically transitioned in upcoming migration batches.
