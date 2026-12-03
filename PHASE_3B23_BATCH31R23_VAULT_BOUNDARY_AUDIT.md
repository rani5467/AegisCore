# AegisCore — Phase 3B.2.3 Batch 3.1R.2.3
# Vault Security Boundary Audit & Deep Verification

**Date:** November 21, 2026  
**Auditor:** Senior Backend Security Engineer  
**Status:** COMPLETE — ALL BOUNDARIES FAIL-CLOSED VERIFIED

---

## 1. Executive Summary

Phase 3B.2.3 Batch 3.1R.2.3 conducted an exhaustive verification and targeted remediation of the Vault security boundaries, resolving three critical questions identified following Batch 3.1R.2.2:
1. **Task A (Caller Identity Verification with `user_id=None`):** Remediated a bypass where an authenticated caller (`user="user:<id>"`) would skip ambient identity verification if the ambient `TenantContext.user_id` was `None`.
2. **Task B (Context-Free System Mutations):** Proved via an exhaustive codebase call-site audit that zero production callers require or execute context-free Vault mutations. Eliminated the unscoped write/delete bypass by requiring an active, validated `TenantContext` for all public helper calls.
3. **Task C (Test Suite Count Reconciled):** Reconciled the off-by-one discrepancy in Batch 3.1R.2.2 (reported 300 vs collected 299) as a documentation typographical error. Added 2 new comprehensive boundary tests, bringing the verified active multi-tenant test suite to **301 tests (100% passing)**.

---

## 2. Detailed Technical Audit & Findings

### Task A: Caller Identity Check when `user_id=None`

#### Defect Analysis
In Batch 3.1R.2.2, the caller identity check in `_store_secret_core()` and `_delete_secret_core()` was implemented as:
```python
if str(user).startswith("user:"):
    caller_user_id = str(user).split(":", 1)[1].strip()
    if active_ctx.user_id is not None and str(active_ctx.user_id) != caller_user_id:
        raise ValueError(
            f"Tenant identity mismatch: ambient context user ({active_ctx.user_id}) does not match caller user ({caller_user_id})"
        )
```
If an ambient `TenantContext` was initialized without an explicit user ID (`active_ctx.user_id is None`, such as in certain daemon or background contexts), the guard condition `if active_ctx.user_id is not None` evaluated to `False`. Consequently, a caller specifying an authenticated identity (e.g. `user="user:101"`) bypassed identity attribution verification, proceeding to mutate secrets under the ambient organization without validating that the authenticated user was bound to that context.

#### Remediation
The check was hardened in both `_store_secret_core()` and `_delete_secret_core()` to strictly reject any authenticated user call where `active_ctx.user_id` is `None` or does not match `caller_user_id`:
```python
if str(user).startswith("user:"):
    caller_user_id = str(user).split(":", 1)[1].strip()
    if active_ctx.user_id is None or str(active_ctx.user_id) != caller_user_id:
        raise ValueError(
            f"Tenant identity mismatch: ambient context user ({active_ctx.user_id}) does not match caller user ({caller_user_id})"
        )
```
This guarantees that whenever a caller claims an authenticated user identity (`user:101`), the active ambient `TenantContext` MUST have an explicit `user_id` matching that exact identity.

---

### Task B: Context-Free System Mutation Audit

#### Call-Site Audit across Production Codebase
A comprehensive audit of all invocations of `store_secret` and `delete_secret` across `backend/app/` revealed the following call sites:

| Call Site | Location | Context Mode | Caller Identity | Target Org |
|---|---|---|---|---|
| `POST /api/v1/config/vault/credentials` | `config_router.py:191` | Ambient `TenantContext` via `Depends(require_permission(...))` | `user=f"user:{user.id}"` | `ctx.organization_id` |
| `DELETE /api/v1/config/vault/credentials/{provider}` | `config_router.py:213` | Ambient `TenantContext` via `Depends(require_permission(...))` | `user=f"user:{user.id}"` | `ctx.organization_id` |
| `POST /api/v1/config/update` | `config_router.py:317` | Bound `TenantContext` via `current_tenant_ctx.set(ctx)` | `user=f"user:{user.id}"` | `target_org_id` |
| `import_vault_credentials` | `vault.py:1413` | Disaster recovery CLI tool | `user=user` | `models.LEGACY_ORG_ID` (via `store_secret_internal_recovery`) |

**Audit Conclusion:**
- **Zero** production HTTP endpoints operate without an active `TenantContext`.
- **Zero** background workers or services call `store_secret` or `delete_secret` context-free.
- The previous `else:` branch allowing `user="system"` with an explicit `organization_id` without an ambient `TenantContext` was an unnecessary escape hatch that could permit unauthenticated or spoofed tenant credential tampering.

#### Remediation
In both `_store_secret_core()` and `_delete_secret_core()`, the fallback branch was removed. Any invocation of the public helpers without an active, validated `TenantContext` strictly fails closed:
```python
else:
    # No ambient context and not internal recovery: strictly fail closed
    raise ValueError(
        "Active, validated TenantContext is required for store_secret; unscoped write rejected"
    )
```
And in `_delete_secret_core()`:
```python
else:
    # No ambient context and not internal recovery: strictly fail closed
    raise ValueError(
        "Active, validated TenantContext is required for delete_secret; unscoped deletion rejected"
    )
```
Legitimate disaster recovery and bootstrap workflows continue to be safely serviced through the isolated internal recovery entrypoints `store_secret_internal_recovery()` and `delete_secret_internal_recovery()`, which are explicitly pinned to `models.LEGACY_ORG_ID`.

---

### Task C: Test Suite Count Reconciled

#### Reconciliation
In the Batch 3.1R.2.2 report, the active multi-tenant test subtotal was documented as 300. However, the sum of the itemized test suites reported was:
$$\text{Itemized Sum} = 43 + 60 + 33 + 3 + 15 + 101 + 11 + 17 + 16 = 299$$

Direct verification using `python3 -m pytest --collect-only -q` confirmed that exactly 299 tests existed in those 9 suites prior to Batch 3.1R.2.3. The "300" in the Batch 3.1R.2.2 report was an off-by-one typographical error in the summary table.

#### New Test Coverage Added in Batch 3.1R.2.3
Two new comprehensive regression test scenarios were added to `backend/tests/test_rbac_batch31_vault_status.py`:
1. `test_44_context_with_none_user_id_fails_closed()`:
   - Sets ambient `TenantContext` with `user_id=None` (system daemon context).
   - Verifies `store_secret(..., user="user:101", ...)` raises `ValueError("Tenant identity mismatch: ambient context user (None) does not match caller user (101)")`.
   - Verifies `delete_secret(..., user="user:101", ...)` raises `ValueError("Tenant identity mismatch: ambient context user (None) does not match caller user (101)")`.
2. `test_45_context_free_system_call_with_explicit_org_rejected()`:
   - Verifies ambient `TenantContext` is `None`.
   - Verifies context-free `store_secret(..., user="system", organization_id="org-victim")` raises `ValueError("Active, validated TenantContext is required for store_secret; unscoped write rejected")`.
   - Verifies context-free `delete_secret(..., user="system", organization_id="org-victim")` raises `ValueError("Active, validated TenantContext is required for delete_secret; unscoped deletion rejected")`.

#### Current Itemized Test Accounting
| Test Suite | File | Tests Collected | Tests Passed | Status |
|---|---|---|---|---|
| Vault Status & Mutation RBAC | `test_rbac_batch31_vault_status.py` | 45 | 45 | PASS |
| Canonical RBAC P0 Engine | `test_rbac_p0.py` | 60 | 60 | PASS |
| TenantContext Lifecycle P0 | `test_tenant_context_p0.py` | 33 | 33 | PASS |
| Authentication & Token Lifecycle | `test_auth.py` | 3 | 3 | PASS |
| SOC Rules Multi-Tenant RBAC | `test_rbac_batch1_soc_rules.py` | 15 | 15 | PASS |
| WebSocket & HITL Multi-Tenant RBAC | `test_rbac_batch2_websocket.py` | 101 | 101 | PASS |
| Database Composite Integrity & Migrations | `test_p0_database_phase3b11.py` | 11 | 11 | PASS |
| Vault Key Rotation Multi-Tenant Safety | `test_p0_security_phase3a13.py` | 17 | 17 | PASS |
| Vault Final Gate Security Assurance | `test_p0_security_phase3a_final_gate.py` | 16 | 16 | PASS |
| **Active Multi-Tenant Subtotal** | **9 Suites** | **301** | **301** | **100% PASS** |
| Historical Pre-Multitenancy Baseline | `test_p0_security_phase3a.py` | 24 | 21 passed / 3 failed | BASELINE PRESERVED |

---

## 3. Strict Invariant Verification

- **Database Preservation:** `backend/cyberai.db` verified unchanged:
  - Byte count: `110,313,472` bytes
  - SHA-256: `693fabaf030f4c99acc972745ade66de0d5b226d243c2a31d99e41923fe17067`
- **Alembic Schema Head:** Verified current at `c5d6e7f8a9b0 (head)`. Zero new migrations created or applied.
- **Canonical RBAC Permissions:** Exactly 56 permissions registered in `app.core.rbac.Permission`.
- **Git State:** Zero changes staged or committed. All existing untracked and dirty files preserved.

---

## 4. Final Conclusion & Recommendation

The public Vault helpers `store_secret()` and `delete_secret()` are strictly fail-closed, context-bound, and immune to ambient user spoofing or unscoped cross-tenant execution.

**Recommendation:** Proceed with `A. PASS`. Stop and do not begin Batch 3.2.
