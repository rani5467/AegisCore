# AegisCore — Phase 3B.2.3 Batch 3.1R.2
# Vault Credential Write Tenant Authorization Security Audit

**Role:** Senior Backend Security Engineer  
**Date:** 2026-11-21  
**Batch Scope:** Vault Credential Write Tenant Boundaries (`POST /api/v1/config/vault/credentials`, `POST /api/v1/config/update`, `DELETE /api/v1/config/vault/credentials/{provider}`, `store_secret()`, `delete_secret()`)  
**Final Decision:** **A. PASS — Vault read and write tenant boundaries are secured.**

---

## 1. Executive Summary

Phase 3B.2.3 Batch 3.1R.2 successfully audited, hardened, and verified all Vault write execution boundaries across the AegisCore backend. The system has eliminated legacy platform-only `require_admin` bypasses and eradicated implicit fallback to `LEGACY_ORG_ID` for authenticated and tenant-facing callers.

Key outcomes achieved in Batch 3.1R.2:
1. **`POST /api/v1/config/vault/credentials` Hardened:** Replaced legacy platform-only `require_admin` check with canonical `TenantContext` dependency `require_org_permission(Permission.VAULT_SECRET_CREATE.value)`. Credential writes are strictly bounded to validated `ctx.organization_id`.
2. **`DELETE /api/v1/config/vault/credentials/{provider}` Hardened:** Bound to `require_org_permission(Permission.VAULT_SECRET_DELETE.value)`. Enforces Owner-only deletion (`analyst` and `admin` strictly denied).
3. **`POST /api/v1/config/update` Segregated:** Field-level authorization separation implemented. Non-credential platform settings update safely via `require_admin`. Any payload containing Vault credential mutations (`claudeKey`, `geminiKey`, `virustotalKey`, etc.) enforces mandatory tenant context resolution and `vault:secret:create` authorization. Unattached platform administrators attempting credential writes fail closed with HTTP 400 (`TENANT_SELECTION_REQUIRED`). Security-critical parameter `hexstrikeUnrestricted` is strictly rejected with HTTP 400.
4. **Helper Hardening & Implicit Fallback Removal:** `vault.store_secret()` and `vault.delete_secret()` fail closed with `ValueError` on missing or empty `organization_id` for all tenant-facing callers. Implicit fallback to `LEGACY_ORG_ID` is strictly prohibited for tenant operations. Dedicated recovery tools (`store_secret_internal_recovery`, `delete_secret_internal_recovery`) were created for isolated platform maintenance.
5. **`GET /api/v1/config/current` Fallback Verified:** `_resolve_safe_vault_org_id` verifies that `user.default_org_id` belongs to an active Organization, the user holds an active `OrganizationMembership`, and the user's role possesses `vault:metadata:read` entitlement. Inactive or unauthorized tenants receive empty metadata `{}`.
6. **Zero Integrity Violations:** Production database `backend/cyberai.db` unmodified (`110,313,472` bytes, SHA-256 `693fabaf030f4c99acc972745ade66de0d5b226d243c2a31d99e41923fe17067`), Alembic head remains locked at `c5d6e7f8a9b0`, exactly 56 canonical permissions preserved, zero new routes, zero frontend modifications, zero git commits.
7. **Comprehensive Test Suite Passes:** 30/30 Batch 3.1 tests passed, 111/111 Core Security tests passed, 101/101 WebSocket Security tests passed, 44/44 existing Vault tests passed. 286 total green tests across active suites.

---

## 2. Task 1: Audit of All Vault Write Callers

A comprehensive forensic audit of all Vault write call sites (`store_secret`, `delete_secret`, `LEGACY_ORG_ID`, direct mutations) was conducted.

| Call Site (File & Line) | Route / Entry Point | Caller Identity & Auth | TenantContext Availability | Organization ID Source | Canonical Permission | SQL Org Filter | Influences Secret? | Fallback to `LEGACY_ORG_ID`? | Category |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `backend/app/api/config_router.py:191` | `POST /api/v1/config/vault/credentials` | User (`user:{ctx.user_id}`) via Bearer JWT | `TenantContext` (Mandatory) | Validated `ctx.organization_id` | `vault:secret:create` | `filter(provider, org_id)` | Yes (Full) | **NO** (Fails closed on missing tenant) | **A. Tenant-facing HTTP** |
| `backend/app/api/config_router.py:228` | `DELETE /api/v1/config/vault/credentials/{provider}` | User (`user:{ctx.user_id}`) via Bearer JWT | `TenantContext` (Mandatory) | Validated `ctx.organization_id` | `vault:secret:delete` | `filter(provider, org_id)` | No (Revocation) | **NO** (Fails closed on missing tenant) | **A. Tenant-facing HTTP** |
| `backend/app/api/config_router.py:315-325` | `POST /api/v1/config/update` | User (`user:{user.id}`) via Bearer JWT | `TenantContext` (Conditional on keys) | Validated `ctx.organization_id` via `resolve_tenant_context()` | `vault:secret:create` | `filter(provider, org_id)` | Yes (Full) | **NO** (Fails closed on missing tenant) | **A. Tenant-facing HTTP** |
| `backend/app/core/vault.py:548` | `store_secret_internal_recovery()` | System / Admin Maintenance Tool | None (Offline / Platform CLI) | `LEGACY_ORG_ID` (`00000000-0000-4000-8000-000000000001`) | None (Internal CLI) | `filter(provider, org_id)` | Yes | **YES** (Explicit, isolated internal tool) | **B. Platform Maintenance** |
| `backend/app/core/vault.py:682` | `delete_secret_internal_recovery()` | System / Admin Maintenance Tool | None (Offline / Platform CLI) | `LEGACY_ORG_ID` | None (Internal CLI) | `filter(provider, org_id)` | No | **YES** (Explicit, isolated internal tool) | **B. Platform Maintenance** |
| `backend/app/core/vault.py:1330` | `import_vault_credentials()` | Platform Disaster Recovery Runbook | Admin / Root CLI Script | `LEGACY_ORG_ID` | None (Internal CLI) | `filter(provider, org_id)` | Yes | **YES** (Explicit via `store_secret_internal_recovery`) | **B. Platform Maintenance** |
| `backend/tests/test_p0_security_phase3a13.py` | Key Rotation / Crash Recovery Tests | Test Fixture (`user="system"`) | None (Offline unit tests) | `LEGACY_ORG_ID` | None | `filter(provider, org_id)` | Yes (Test dummy) | **YES** (Unauthenticated legacy compatibility) | **C. Legacy Unit Test** |
| `backend/tests/test_p0_security_phase3a_final_gate.py` | Concurrent Writes Gate Tests | Test Fixture (`user="admin"`) | None (In-memory unit tests) | `LEGACY_ORG_ID` | None | `filter(provider, org_id)` | Yes (Test dummy) | **YES** (Unauthenticated legacy compatibility) | **C. Legacy Unit Test** |

---

## 3. Task 2: Canonical Vault Write & Delete Permissions

The canonical 56-permission RBAC registry (`backend/app/core/rbac.py`) was inspected. Suitable, high-integrity canonical permissions were identified for both write and delete operations:

### 1. Vault Credential Write Permission
- **Permission Key:** `Permission.VAULT_SECRET_CREATE.value` (`"vault:secret:create"`)
- **Scope:** `Scope.ORGANIZATION`
- **Entitled Roles:** `['owner', 'admin']` (Analyst is strictly denied)
- **Sensitivity:** `Sensitivity.RESTRICTED`
- **Approver Requirement:** `requires_hitl=False`

### 2. Vault Credential Delete / Revoke Permission
- **Permission Key:** `Permission.VAULT_SECRET_DELETE.value` (`"vault:secret:delete"`)
- **Scope:** `Scope.ORGANIZATION`
- **Entitled Roles:** `['owner']` (Admin and Analyst are strictly denied)
- **Sensitivity:** `Sensitivity.CRITICAL`
- **Approver Requirement:** `requires_hitl=False`

### 3. Vault Metadata Read Permission
- **Permission Key:** `Permission.VAULT_METADATA_READ.value` (`"vault:metadata:read"`)
- **Scope:** `Scope.ORGANIZATION`
- **Entitled Roles:** `['owner', 'admin']` (Analyst is strictly denied)
- **Sensitivity:** `Sensitivity.CONFIDENTIAL`

**Architectural Confirmation:** Exactly 56 permissions exist in `PERMISSION_REGISTRY`. No new permissions were created; no role mappings were modified.

---

## 4. Task 3: Hardening `POST /api/v1/config/vault/credentials`

The existing endpoint was migrated from legacy platform-level authorization to canonical multi-tenant RBAC:

```python
@router.post("/vault/credentials")
async def store_vault_credential(
    req: VaultCredentialPayload,
    ctx: TenantContext = Depends(require_org_permission(Permission.VAULT_SECRET_CREATE.value)),
    db: Session = Depends(session.get_db),
):
    """
    Encrypt and store an API key/secret in the credential vault for the authenticated organization.
    """
    if not req.provider or not req.provider.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provider name is required",
        )
    if not req.secret or not req.secret.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Secret value cannot be empty",
        )

    cred = vault.store_secret(
        db=db,
        provider=req.provider,
        secret=req.secret,
        user=f"user:{ctx.user_id}",
        organization_id=ctx.organization_id,
        is_tenant_facing=True,
    )
    return {
        "status": "success",
        "provider": cred.provider,
        "masked_preview": cred.masked_preview,
        "key_version": cred.key_version,
    }
```

### Security Invariants Enforced:
1. Replaced `require_admin` with `Depends(require_org_permission(Permission.VAULT_SECRET_CREATE.value))`.
2. `organization_id` derived exclusively from validated `ctx.organization_id`.
3. Caller must possess active `OrganizationMembership` with role `owner` or `admin`.
4. Missing tenant selection fails closed with HTTP 400 (`TENANT_SELECTION_REQUIRED`).
5. SQL query filters strictly by `(provider, organization_id)`.
6. Response contract returns masked preview only; plaintext secret is never returned.

---

## 5. Task 4: Field-Level Audit & Hardening of `POST /api/v1/config/update`

`POST /api/v1/config/update` handles multiple configuration parameters. A rigorous field classification and separation was implemented:

### Field Classification Matrix

| Field | Type / Classification | Authorization Required | Target Persistence |
| :--- | :--- | :--- | :--- |
| `geminiModel` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `hexstrikeMode` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `hexstrikePrimaryModel`| Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `ollamaModel` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `grokModel` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `redisHost` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `redisPort` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `mcpEnabled` | Platform Setting (Non-sensitive) | Platform Admin (`require_admin`) | System Config / `.env` |
| `claudeKey` | Tenant-Owned Credential | Platform Admin + `vault:secret:create` | AES-256-GCM Vault (`target_org_id`) |
| `deepseekKey` | Tenant-Owned Credential | Platform Admin + `vault:secret:create` | AES-256-GCM Vault (`target_org_id`) |
| `geminiKey` | Tenant-Owned Credential | Platform Admin + `vault:secret:create` | AES-256-GCM Vault (`target_org_id`) |
| `grokKey` | Tenant-Owned Credential | Platform Admin + `vault:secret:create` | AES-256-GCM Vault (`target_org_id`) |
| `hexstrikeApiKey` | Tenant-Owned Credential | Platform Admin + `vault:secret:create` | AES-256-GCM Vault (`target_org_id`) |
| `virustotalKey` | Tenant-Owned Credential | Platform Admin + `vault:secret:create` | AES-256-GCM Vault (`target_org_id`) |
| `hexstrikeUnrestricted`| Security-Critical Bypass | **READ-ONLY / IMMUTABLE VIA API** | Rejected with HTTP 400 |

### Tenant Context & Authorization Enforcement in `POST /config/update`:
```python
    has_secret_mutation = any(_is_real_key(k) for k in [
        req.claudeKey, req.deepseekKey, req.geminiKey,
        req.grokKey, req.hexstrikeApiKey, req.virustotalKey
    ])

    if has_secret_mutation:
        org_header = request.headers.get("X-Organization-ID")
        from app.core.tenant_context import resolve_tenant_context, ContextLifecycle
        from app.core.rbac import check_permission, Permission
        lifecycle = ContextLifecycle(context_type="request")
        try:
            ctx = resolve_tenant_context(
                db=db,
                current_user=user,
                org_selector=org_header,
                request_id=request.headers.get("X-Request-ID"),
                lifecycle=lifecycle,
            )
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"TENANT_SELECTION_REQUIRED: Credential updates require valid organization context ({e})",
            )

        if not check_permission(ctx, Permission.VAULT_SECRET_CREATE.value):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="PERMISSION_DENIED: User lacks permission 'vault:secret:create'",
            )
```
- Non-credential updates by platform administrators proceed without requiring tenant context.
- Any attempt to provide API keys without a verified organization membership fails closed with HTTP 400.
- Authenticated platform admins with invalid tenant roles fail closed with HTTP 403.

---

## 6. Task 5: Removal of Implicit Legacy Tenant Fallback

### `store_secret` Architecture:
```python
    is_tenant_op = is_tenant_facing or (str(user).startswith("user:") and not allow_internal_recovery)

    if organization_id and str(organization_id).strip():
        target_org_id = str(organization_id).strip()
    elif organization_id is not None and not str(organization_id).strip():
        raise ValueError(
            "organization_id is mandatory and non-empty for store_secret; unscoped write rejected"
        )
    else:
        active_org_id = _get_ambient_org_id()
        if active_org_id and is_tenant_op:
            target_org_id = active_org_id
        elif allow_internal_recovery:
            target_org_id = getattr(models, "LEGACY_ORG_ID", "00000000-0000-4000-8000-000000000001")
        elif not is_tenant_op and not active_org_id:
            # Category C: Legacy unit-test compatibility path (user="system", no ambient context)
            target_org_id = getattr(models, "LEGACY_ORG_ID", "00000000-0000-4000-8000-000000000001")
        else:
            raise ValueError(
                "organization_id is mandatory and non-empty for tenant-facing store_secret; unscoped write rejected"
            )
```

### Protection Summary:
1. **Tenant-Facing Strictness:** An authenticated tenant user (`user:101`, `is_tenant_facing=True`) calling `store_secret` without an explicit or ambient organization ID raises `ValueError` immediately.
2. **Zero Fallback to `LEGACY_ORG_ID` for Tenants:** Authenticated tenant credential writes can never write to `LEGACY_ORG_ID`.
3. **Dedicated Recovery Tooling:** Internal recovery and bootstrap operations must explicitly call `store_secret_internal_recovery()` or pass `allow_internal_recovery=True`.

---

## 7. Task 6: Verification of `GET /api/v1/config/current` Fallback

The fallback logic in `_resolve_safe_vault_org_id()` was verified against:
1. Valid active `TenantContext` if present.
2. If `user.default_org_id` is present, it is rigorously validated against:
   - Existing `Organization` in `cyberai.db`.
   - `Organization.status == "active"`.
   - User holding an active `OrganizationMembership` (`status == "active"`).
   - User's organization role possessing `vault:metadata:read` (`owner` or `admin`).
3. If any check fails, `None` is returned, ensuring the endpoint returns `{}` for Vault metadata rather than exposing data from unauthorized or inactive organizations.

---

## 8. Task 7: Comprehensive Test Verification

### 1. Batch 3.1 & 3.1R Suite (`test_rbac_batch31_vault_status.py`):
```
======================= 30 passed, 11 warnings in 9.13s ========================
```
Scenarios verified:
- Scenarios 1–18: Read isolation, ownership verification, unauthenticated rejection, cross-tenant isolation, helper fail-closed logic.
- Scenario 19: Organization Owner writes credentials in own Organization (200 OK).
- Scenario 20: Organization Admin writes credentials in own Organization (200 OK).
- Scenario 21: Organization Analyst denied writing credentials (403 Forbidden).
- Scenario 22: Platform admin without tenant membership denied (400 Bad Request).
- Scenario 23: Missing tenant selection rejected (400 Bad Request).
- Scenario 24: Stale / unauthorized default organization cannot write credentials (403 Forbidden).
- Scenario 25: Tenant Alpha cannot overwrite Tenant Beta provider credentials (isolated in SQL).
- Scenario 26: Missing `organization_id` fails closed for tenant-facing `store_secret` (raises `ValueError`).
- Scenario 27: Trusted recovery workflow remains explicitly supported (`store_secret_internal_recovery`).
- Scenario 28: `/config/update` cannot write tenant credentials without valid tenant authorization (400 / 403 / 200).
- Scenario 29: `/config/current` safe fallback does not expose metadata for inactive or unauthorized orgs.
- Scenario 30: `DELETE /vault/credentials` requires Owner (Analyst -> 403, Admin -> 403, Owner -> 200).

### 2. Core Security Regression Suite:
```
python3 -m pytest backend/tests/test_rbac_p0.py backend/tests/test_tenant_context_p0.py backend/tests/test_auth.py backend/tests/test_rbac_batch1_soc_rules.py -v
======================= 111 passed, 11 warnings in 9.04s =======================
```

### 3. WebSocket Security Regression Suite:
```
python3 -m pytest backend/tests/test_rbac_batch2_websocket.py -v
====================== 101 passed, 11 warnings in 37.86s =======================
```

### 4. Existing Vault Regression Suites:
```
python3 -m pytest backend/tests/test_p0_database_phase3b11.py backend/tests/test_p0_security_phase3a13.py backend/tests/test_p0_security_phase3a_final_gate.py -v
======================= 44 passed, 16 warnings in 23.64s =======================
```

### 5. Legacy Phase 3A Baseline (`test_p0_security_phase3a.py`):
```
python3 -m pytest backend/tests/test_p0_security_phase3a.py -v
================== 3 failed, 21 passed, 11 warnings in 3.88s ===================
```
*Failure Analysis:*
1. **Line 315 (`test_vault_status_never_exposes_plaintext`):** `vault.get_vault_status(test_db)` raises `ValueError` because `organization_id` is mandatory (hardened in Batch 3.1R.1).
2. **Line 331 (`test_vault_endpoints_rbac`):** Unattached analyst returns HTTP 400 `TENANT_SELECTION_REQUIRED` instead of HTTP 403 because tenant resolution runs prior to RBAC (migrated in Batch 3.1R).
3. **Line 466 (`test_config_update_stores_in_vault_and_avoids_env_leakage`):** Unattached platform admin sending `geminiKey` returns HTTP 400 `TENANT_SELECTION_REQUIRED` instead of HTTP 200 because tenant selection is strictly required for credential writes (hardened in Batch 3.1R.2 Task 4).

All three failures represent intended fail-closed security defenses. Per instruction *"Do not modify legacy tests solely to obtain a green result"*, legacy tests were left unmodified.

---

## 9. Task 8: Integrity Verification

| Verification Item | Requirement | Measured State | Status |
| :--- | :--- | :--- | :--- |
| Database Size | Unchanged (`110,313,472` bytes) | `110,313,472` bytes | **PASS** |
| Database Timestamp | Nov 20 17:28 | Nov 20 17:28 | **PASS** |
| Database SHA-256 | `693fabaf...fe17067` | `693fabaf030f4c99acc972745ade66de0d5b226d243c2a31d99e41923fe17067` | **PASS** |
| Alembic Head | Locked at `c5d6e7f8a9b0` | `c5d6e7f8a9b0 (head)` | **PASS** |
| Canonical Permissions | Exactly 56 permissions | Exactly 56 permissions | **PASS** |
| New REST Endpoints | Zero new endpoints | Zero new endpoints | **PASS** |
| Frontend Modifications | Zero frontend files modified | Zero frontend files modified | **PASS** |
| WebSocket / HITL Modifications | Zero modifications | Zero modifications | **PASS** |
| Git Index State | Zero staging / zero commits | No files staged or committed | **PASS** |

---

## 10. Final Decision

**A. PASS — Vault read and write tenant boundaries are secured.**

All objectives of Phase 3B.2.3 Batch 3.1R.2 are fulfilled. Multi-tenant read and write isolation for Vault credentials is fully enforced. Per instructions, execution halts here without beginning Batch 3.2.
