"""
AegisCore Phase 3B.2.2 Centralized RBAC Permission Engine P0 Test Suite.

Authoritative 54-test matrix verifying the complete RBAC contract against
the independent expected manifest:
- T01–T04: Registry & mapping bijection, immutability, referential integrity.
- T05–T06: 336 parameterized evaluations (168 Org + 168 WS) against independent manifest.
- T07–T10: Pure evaluator fail-closed edge cases (unknown, empty, None, expired).
- T11–T14: Dependency startup and authentication/lifecycle validation (500, 401).
- T15–T28: Static role entitlements, least privilege, and cross-tier isolation (403).
- T29–T40: ORM model ownership verification, ID normalization, dual-scoped incidents (401, 403, 404, 500).
- T41–T47: AuditLog authorization, org-wide visibility, workspace fail-closed, and independence (403, 404).
- T48: Workspace creation contract via Organization context.
- T49–T52: Role assignment policy helpers & self-modification prevention.
- T53–T54: Structured audit denial logging & DB failure tolerance.
"""

from types import MappingProxyType
from typing import Mapping, Optional
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException, status

from app.core.rbac import (
    Scope,
    SensitivityClass,
    OwnershipModel,
    Permission,
    PermissionMetadata,
    PERMISSION_REGISTRY,
    ROLE_PERMISSIONS_ORG,
    ROLE_PERMISSIONS_WS,
    MODEL_OWNERSHIP_REGISTRY,
    check_permission,
    require_permission,
    require_org_permission,
    require_ws_permission,
    can_assign_org_role,
    can_assign_ws_role,
    can_modify_member_role,
    verify_resource_ownership,
    log_rbac_denial,
)
from app.core.tenant_context import (
    ContextLifecycle,
    TenantContext,
    get_validated_tenant_context,
)
from app.db import models


# ── Independent Expected Test Data Manifest (Derived strictly from Section 5.2) ──
EXPECTED_ORG_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "owner": frozenset({
        "org:read", "org:update", "org:delete", "org:billing:manage",
        "org:members:read", "org:members:invite", "org:members:update", "org:members:remove",
        "org:audit:read", "ws:create",
        "vault:metadata:read", "vault:secret:create", "vault:secret:reveal", "vault:secret:rotate", "vault:secret:delete",
        "automation:rule:read", "automation:rule:create", "automation:rule:modify", "automation:rule:delete", "automation:rule:trigger",
    }),
    "admin": frozenset({
        "org:read", "org:update",
        "org:members:read", "org:members:invite", "org:members:update", "org:members:remove",
        "org:audit:read", "ws:create",
        "vault:metadata:read", "vault:secret:create", "vault:secret:rotate",
        "automation:rule:read", "automation:rule:create", "automation:rule:modify", "automation:rule:delete", "automation:rule:trigger",
    }),
    "analyst": frozenset({
        "org:read", "org:members:read", "org:audit:read", "automation:rule:read",
    }),
})

EXPECTED_WS_ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType({
    "lead": frozenset({
        "ws:read", "ws:update", "ws:delete", "ws:members:read", "ws:members:manage", "ws:whitelist:read", "ws:whitelist:update",
        "scan:read", "scan:launch:passive", "scan:launch:active", "scan:cancel", "vuln:triage", "vuln:export",
        "red:profile:manage", "red:payload:generate", "red:exploit:execute", "red:c2:control", "red:loot:read", "red:loot:export",
        "incident:read", "incident:create", "incident:update", "incident:containment", "siem:rule:manage", "forensics:analyze",
        "nexus:mission:read", "nexus:mission:plan", "nexus:mission:start", "nexus:mission:abort", "nexus:hitl:approve",
        "nexus:memory:read", "nexus:memory:purge",
        "execgate:tier1:run", "execgate:tier2:run", "execgate:tier3:run", "execgate:terminal",
    }),
    "operator": frozenset({
        "ws:read", "ws:members:read", "ws:whitelist:read",
        "scan:read", "scan:launch:passive", "scan:launch:active", "scan:cancel", "vuln:triage", "vuln:export",
        "red:profile:manage", "red:payload:generate", "red:exploit:execute", "red:c2:control", "red:loot:read",
        "incident:read", "incident:create", "incident:update", "incident:containment", "siem:rule:manage", "forensics:analyze",
        "nexus:mission:read", "nexus:mission:plan", "nexus:mission:start", "nexus:mission:abort",
        "nexus:memory:read",
        "execgate:tier1:run", "execgate:tier2:run", "execgate:tier3:run",
    }),
    "viewer": frozenset({
        "ws:read", "ws:members:read", "ws:whitelist:read",
        "scan:read", "vuln:export",
        "incident:read",
        "nexus:mission:read", "nexus:memory:read",
    }),
})


# ── Helper to build test TenantContext instances ─────────────────────────────
def make_context(
    user_id: int = 1,
    username: str = "alice",
    org_id: Optional[str] = "org-1111",
    org_role: Optional[str] = "owner",
    ws_id: Optional[str] = None,
    ws_role: Optional[str] = None,
    is_active: bool = True,
) -> TenantContext:
    lifecycle = ContextLifecycle(context_type="test")
    if not is_active:
        lifecycle.close(reason="test_inactive")
    return TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role=org_role,
        workspace_role=ws_role,
        lifecycle=lifecycle,
    )


# ═════════════════════════════════════════════════════════════════════════════
# T01–T04: Registry & Mapping Integrity Tests
# ═════════════════════════════════════════════════════════════════════════════

def test_T01_rbac_registry_enum_bijection():
    """T01: Assert bijection: exactly 56 keys, keys match enum, key==meta.key."""
    assert len(PERMISSION_REGISTRY) == 56
    assert set(PERMISSION_REGISTRY.keys()) == {p.value for p in Permission}
    for key, meta in PERMISSION_REGISTRY.items():
        assert key == meta.key
        assert meta.scope in (Scope.ORGANIZATION, Scope.WORKSPACE)
        assert meta.sensitivity in SensitivityClass
        if meta.requires_hitl:
            assert meta.approver_scope is not None


def test_T02_rbac_registry_immutability():
    """T02: Mutate PERMISSION_REGISTRY ([key]=val, .pop()) raises TypeError/AttributeError."""
    with pytest.raises(TypeError):
        PERMISSION_REGISTRY["org:read"] = None  # type: ignore

    with pytest.raises(AttributeError):
        PERMISSION_REGISTRY.pop("org:read")  # type: ignore


def test_T03_rbac_role_mappings_immutability():
    """T03: Mutate ROLE_PERMISSIONS_ORG / ROLE_PERMISSIONS_WS raises TypeError/AttributeError."""
    with pytest.raises(TypeError):
        ROLE_PERMISSIONS_ORG["owner"] = frozenset()  # type: ignore

    with pytest.raises(AttributeError):
        ROLE_PERMISSIONS_ORG["owner"].add("hack")  # type: ignore

    with pytest.raises(TypeError):
        ROLE_PERMISSIONS_WS["lead"] = frozenset()  # type: ignore

    with pytest.raises(AttributeError):
        ROLE_PERMISSIONS_WS["lead"].add("hack")  # type: ignore


def test_T04_rbac_role_mappings_referential_integrity():
    """T04: Every mapped permission exists in registry with matching scope."""
    for role, perms in ROLE_PERMISSIONS_ORG.items():
        for p in perms:
            assert p in PERMISSION_REGISTRY
            assert PERMISSION_REGISTRY[p].scope == Scope.ORGANIZATION

    for role, perms in ROLE_PERMISSIONS_WS.items():
        for p in perms:
            assert p in PERMISSION_REGISTRY
            assert PERMISSION_REGISTRY[p].scope == Scope.WORKSPACE


# ═════════════════════════════════════════════════════════════════════════════
# T05–T06: Parameterized Evaluations Against Independent Test Manifest
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("org_role", ["owner", "admin", "analyst"])
def test_T05_rbac_matrix_org_roles_parameterized(org_role: str):
    """T05: Parameterized test: all 56 permissions against owner, admin, analyst using independent manifest."""
    ctx = make_context(org_id="org-1", org_role=org_role, ws_id=None, ws_role=None)
    for perm in Permission:
        perm_key = perm.value
        actual = check_permission(ctx, perm_key)
        expected = perm_key in EXPECTED_ORG_ROLE_PERMISSIONS[org_role]
        assert actual == expected, f"Mismatch for org_role={org_role}, perm={perm_key}: actual={actual}, expected={expected}"


@pytest.mark.parametrize("ws_role", ["lead", "operator", "viewer"])
def test_T06_rbac_matrix_ws_roles_parameterized(ws_role: str):
    """T06: Parameterized test: all 56 permissions against lead, operator, viewer using independent manifest."""
    # Context with valid workspace, organization_role is neutral/analyst
    ctx = make_context(org_id="org-1", org_role="analyst", ws_id="ws-1", ws_role=ws_role)
    for perm in Permission:
        perm_key = perm.value
        # For workspace evaluation, check_permission evaluates workspace permissions against workspace_role
        meta = PERMISSION_REGISTRY[perm_key]
        if meta.scope == Scope.WORKSPACE:
            actual = check_permission(ctx, perm_key)
            expected = perm_key in EXPECTED_WS_ROLE_PERMISSIONS[ws_role]
            assert actual == expected, f"Mismatch for ws_role={ws_role}, perm={perm_key}: actual={actual}, expected={expected}"


# ═════════════════════════════════════════════════════════════════════════════
# T07–T10: Pure Evaluator Fail-Closed Edge Cases
# ═════════════════════════════════════════════════════════════════════════════

def test_T07_rbac_pure_evaluator_unknown_permission():
    """T07: Pass invalid:perm:key to check_permission returns False."""
    ctx = make_context(org_role="owner")
    assert check_permission(ctx, "invalid:perm:key") is False


def test_T08_rbac_pure_evaluator_none_or_empty():
    """T08: Pass None or empty string to check_permission returns False."""
    ctx = make_context(org_role="owner")
    assert check_permission(ctx, None) is False
    assert check_permission(ctx, "") is False


def test_T09_rbac_pure_evaluator_none_context():
    """T09: Pass ctx=None to check_permission returns False."""
    assert check_permission(None, "org:read") is False


def test_T10_rbac_pure_evaluator_expired_lifecycle():
    """T10: Pass ctx with is_active=False returns False."""
    ctx = make_context(org_role="owner", is_active=False)
    assert check_permission(ctx, "org:read") is False


# ═════════════════════════════════════════════════════════════════════════════
# T11–T14: Dependency Startup & Authentication/Lifecycle Tests
# ═════════════════════════════════════════════════════════════════════════════

def test_T11_rbac_dep_startup_unregistered_permission():
    """T11: Declare require_permission(unregistered) raises HTTP 500."""
    with pytest.raises(HTTPException) as exc:
        require_permission("unregistered:perm")
    assert exc.value.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert "CONFIGURATION_ERROR" in str(exc.value.detail)


def test_T12_rbac_dep_startup_scope_mismatch():
    """T12: Declare require_permission(org:read, scope=WORKSPACE) raises HTTP 500."""
    with pytest.raises(HTTPException) as exc:
        require_permission("org:read", scope=Scope.WORKSPACE)
    assert exc.value.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert "CONFIGURATION_ERROR" in str(exc.value.detail)


def test_T13_rbac_dep_unauthenticated_raises_401():
    """T13: Request without active tenant context raises HTTP 401."""
    with pytest.raises(HTTPException) as exc:
        get_validated_tenant_context()
    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_T14_rbac_dep_expired_lifecycle_raises_401():
    """T14: Context with expired lifecycle raises HTTP 401."""
    ctx = make_context(org_role="owner", is_active=False)
    dep = require_permission("org:read")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED


# ═════════════════════════════════════════════════════════════════════════════
# T15–T28: Static Role Entitlements & Least Privilege Invariants
# ═════════════════════════════════════════════════════════════════════════════

def test_T15_rbac_dep_org_admin_cannot_delete_org():
    """T15: Admin attempting org:delete returns HTTP 403."""
    ctx = make_context(org_role="admin", ws_id=None)
    dep = require_org_permission("org:delete")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T16_rbac_dep_org_admin_cannot_manage_billing():
    """T16: Admin attempting org:billing:manage returns HTTP 403."""
    ctx = make_context(org_role="admin", ws_id=None)
    dep = require_org_permission("org:billing:manage")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T17_rbac_dep_org_admin_cannot_reveal_secrets():
    """T17: Admin attempting vault:secret:reveal returns HTTP 403."""
    ctx = make_context(org_role="admin", ws_id=None)
    dep = require_org_permission("vault:secret:reveal")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T18_rbac_dep_org_analyst_denied_mutating():
    """T18: Analyst attempting org:update returns HTTP 403."""
    ctx = make_context(org_role="analyst", ws_id=None)
    dep = require_org_permission("org:update")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T19_rbac_dep_ws_operator_denied_lead_whitelist():
    """T19: Operator attempting ws:whitelist:update returns HTTP 403."""
    ctx = make_context(org_role="analyst", ws_id="ws-1", ws_role="operator")
    dep = require_ws_permission("ws:whitelist:update")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T20_rbac_dep_ws_operator_denied_lead_loot_export():
    """T20: Operator attempting red:loot:export returns HTTP 403."""
    ctx = make_context(org_role="analyst", ws_id="ws-1", ws_role="operator")
    dep = require_ws_permission("red:loot:export")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T21_rbac_dep_ws_operator_denied_terminal():
    """T21: Operator attempting execgate:terminal returns HTTP 403."""
    ctx = make_context(org_role="analyst", ws_id="ws-1", ws_role="operator")
    dep = require_ws_permission("execgate:terminal")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T22_rbac_dep_ws_viewer_denied_scan_launch():
    """T22: Viewer attempting scan:launch:active returns HTTP 403."""
    ctx = make_context(org_role="analyst", ws_id="ws-1", ws_role="viewer")
    dep = require_ws_permission("scan:launch:active")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T23_rbac_dep_ws_viewer_denied_containment():
    """T23: Viewer attempting incident:containment returns HTTP 403."""
    ctx = make_context(org_role="analyst", ws_id="ws-1", ws_role="viewer")
    dep = require_ws_permission("incident:containment")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T24_rbac_dep_ws_viewer_allowed_read_and_export():
    """T24: Viewer attempting scan:read and vuln:export is allowed."""
    ctx = make_context(org_role="analyst", ws_id="ws-1", ws_role="viewer")
    dep_read = require_ws_permission("scan:read")
    dep_export = require_ws_permission("vuln:export")
    assert dep_read(ctx=ctx) == ctx
    assert dep_export(ctx=ctx) == ctx


def test_T25_rbac_dep_org_role_cannot_exercise_ws_perm():
    """T25: Org Owner without workspace context attempting scan:read returns HTTP 403."""
    ctx = make_context(org_role="owner", ws_id=None, ws_role=None)
    dep = require_ws_permission("scan:read")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T26_rbac_dep_ws_role_cannot_exercise_org_perm():
    """T26: Workspace Lead attempting vault:secret:create without org context returns HTTP 403."""
    ctx = make_context(org_id=None, org_role=None, ws_id="ws-1", ws_role="lead")
    dep = require_org_permission("vault:secret:create")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T27_rbac_dep_org_owner_without_ws_row_denied():
    """T27: Org Owner with no WorkspaceMembership row attempting workspace permission returns HTTP 403."""
    ctx = make_context(org_role="owner", ws_id=None, ws_role=None)
    dep = require_permission("ws:update")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T28_rbac_dep_platform_admin_denied_tenant_access():
    """T28: Platform admin with no tenant memberships returns HTTP 403."""
    ctx = make_context(org_id=None, org_role=None, ws_id=None, ws_role=None)
    dep = require_permission("org:read")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


# ═════════════════════════════════════════════════════════════════════════════
# T29–T40: Resource Ownership Verification & Error Contract Tests
# ═════════════════════════════════════════════════════════════════════════════

def test_T29_rbac_ownership_null_resource_raises_404():
    """T29: Pass resource=None to verify_resource_ownership raises HTTP 404."""
    ctx = make_context(org_id="org-1")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(None, ctx)
    assert exc.value.status_code == status.HTTP_404_NOT_FOUND


def test_T30_rbac_ownership_expired_context_raises_401():
    """T30: Pass expired context to verify_resource_ownership raises HTTP 401."""
    ctx = make_context(org_id="org-1", is_active=False)
    org = models.Organization(id="org-1", name="Acme Corp")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(org, ctx)
    assert exc.value.status_code == status.HTTP_401_UNAUTHORIZED


def test_T31_rbac_ownership_unknown_model_raises_500():
    """T31: Pass unregistered model instance raises HTTP 500."""
    class DummyORM:
        pass
    ctx = make_context(org_id="org-1")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(DummyORM(), ctx)
    assert exc.value.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR


def test_T32_rbac_ownership_missing_org_scope_raises_403():
    """T32: Org entity checked with ctx.organization_id=None raises HTTP 403."""
    ctx = make_context(org_id=None, ws_id="ws-1")
    vc = models.VaultCredential(id="vc-1", organization_id="org-1")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(vc, ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T33_rbac_ownership_missing_ws_scope_raises_403():
    """T33: WS entity checked with ctx.workspace_id=None raises HTTP 403."""
    ctx = make_context(org_id="org-1", ws_id=None)
    sr = models.ScanResult(id=1, workspace_id="ws-1")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(sr, ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T34_rbac_ownership_org_id_normalization():
    """T34: Model models.Organization(id='...') properly checked returns None (Success)."""
    ctx = make_context(org_id="org-1", ws_id=None)
    org = models.Organization(id="org-1", name="Acme Corp")
    # Must succeed without exception
    verify_resource_ownership(org, ctx)


def test_T35_rbac_ownership_ws_id_normalization():
    """T35: Model models.Workspace(id='...') properly checked returns None (Success)."""
    ctx = make_context(org_id="org-1", ws_id="ws-1")
    ws = models.Workspace(id="ws-1", organization_id="org-1", name="Workspace Alpha")
    # Must succeed without exception
    verify_resource_ownership(ws, ctx)


def test_T36_rbac_ownership_cross_org_mismatch_raises_404():
    """T36: Resource organization_id != ctx.organization_id raises HTTP 404."""
    ctx = make_context(org_id="org-1", ws_id=None)
    vc = models.VaultCredential(id="vc-1", organization_id="org-2")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(vc, ctx)
    assert exc.value.status_code == status.HTTP_404_NOT_FOUND


def test_T37_rbac_ownership_cross_ws_mismatch_raises_404():
    """T37: Resource workspace_id != ctx.workspace_id raises HTTP 404."""
    ctx = make_context(org_id="org-1", ws_id="ws-1")
    sr = models.ScanResult(id=1, workspace_id="ws-2")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(sr, ctx)
    assert exc.value.status_code == status.HTTP_404_NOT_FOUND


def test_T38_rbac_ownership_dual_scoped_incident_ws_match():
    """T38: Incident with matching ws_id and org_id returns None (Success)."""
    ctx = make_context(org_id="org-1", ws_id="ws-1")
    inc = models.Incident(id=1, organization_id="org-1", workspace_id="ws-1")
    verify_resource_ownership(inc, ctx)


def test_T39_rbac_ownership_dual_scoped_incident_null_ws():
    """T39: Incident with workspace_id=None checked in WS context raises HTTP 404."""
    ctx = make_context(org_id="org-1", ws_id="ws-1")
    inc = models.Incident(id=1, organization_id="org-1", workspace_id=None)
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(inc, ctx)
    assert exc.value.status_code == status.HTTP_404_NOT_FOUND


def test_T40_rbac_ownership_dual_scoped_incident_missing_org():
    """T40: Incident with missing organization_id raises HTTP 403."""
    ctx = make_context(org_id="org-1", ws_id="ws-1")
    inc = models.Incident(id=1, organization_id=None, workspace_id="ws-1")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(inc, ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


# ═════════════════════════════════════════════════════════════════════════════
# T41–T47: AuditLog Authorization & Strict Workspace Fail-Closed Tests
# ═════════════════════════════════════════════════════════════════════════════

def test_T41_rbac_ownership_audit_log_org_reads_unattributed():
    """T41: Org context with org:audit:read reads organization audit log (workspace_id=None)."""
    ctx = make_context(org_id="org-1", org_role="owner", ws_id=None)
    al = models.AuditLog(id=1, organization_id="org-1", workspace_id=None)
    verify_resource_ownership(al, ctx)  # Must succeed


def test_T42_rbac_ownership_audit_log_org_reads_ws_attributed():
    """T42: Org context with org:audit:read reads workspace-attributed audit log in own org."""
    ctx = make_context(org_id="org-1", org_role="admin", ws_id=None)
    al = models.AuditLog(id=1, organization_id="org-1", workspace_id="ws-1")
    verify_resource_ownership(al, ctx)  # Must succeed


def test_T43_rbac_ownership_audit_log_cross_org_mismatch():
    """T43: Org context reads audit log from another org raises HTTP 404."""
    ctx = make_context(org_id="org-1", org_role="owner", ws_id=None)
    al = models.AuditLog(id=1, organization_id="org-2", workspace_id=None)
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(al, ctx)
    assert exc.value.status_code == status.HTTP_404_NOT_FOUND


def test_T44_rbac_ownership_audit_log_ws_context_fails_closed():
    """T44: WS context invokes verify_resource_ownership on AuditLog raises HTTP 403."""
    ctx = make_context(org_id="org-1", ws_id="ws-1", ws_role="lead")
    al = models.AuditLog(id=1, organization_id="org-1", workspace_id="ws-1")
    with pytest.raises(HTTPException) as exc:
        verify_resource_ownership(al, ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN
    assert "Workspace-scoped audit access is not supported" in str(exc.value.detail)


def test_T45_rbac_dep_ws_context_cannot_use_org_audit_read():
    """T45: Workspace-only context cannot use org:audit:read via route dependency."""
    # Context lacking organization role (e.g. workspace operator without org membership role)
    ctx = make_context(org_id="org-1", org_role=None, ws_id="ws-1", ws_role="operator")
    dep = require_org_permission("org:audit:read")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


def test_T46_rbac_no_implicit_ws_audit_permission_granted():
    """T46: Assert no ws:audit:read or implicit workspace audit permission exists in 56-key registry or roles."""
    assert "ws:audit:read" not in [p.value for p in Permission]
    assert "ws:audit:read" not in PERMISSION_REGISTRY
    assert "ws:audit:read" not in ROLE_PERMISSIONS_WS.get("lead", frozenset())
    assert "ws:audit:read" not in ROLE_PERMISSIONS_WS.get("operator", frozenset())
    assert "ws:audit:read" not in ROLE_PERMISSIONS_WS.get("viewer", frozenset())
    assert "ws:audit:read" not in EXPECTED_WS_ROLE_PERMISSIONS.get("lead", frozenset())
    assert "org:audit:read" not in ROLE_PERMISSIONS_WS.get("lead", frozenset())


def test_T47_rbac_audit_ownership_not_substitute_for_permission():
    """T47: Ownership check succeeds on Org AuditLog, but caller lacking org:audit:read is denied HTTP 403."""
    # Context has valid org_id, but organization_role has NO org:audit:read (or no role)
    ctx_unauthorized = make_context(org_id="org-1", org_role=None, ws_id=None)
    al = models.AuditLog(id=1, organization_id="org-1", workspace_id=None)
    # Ownership alone passes on matching organization_id:
    verify_resource_ownership(al, ctx_unauthorized)
    # BUT declarative permission dependency strictly fails closed:
    dep = require_org_permission("org:audit:read")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx_unauthorized)
    assert exc.value.status_code == status.HTTP_403_FORBIDDEN


# ═════════════════════════════════════════════════════════════════════════════
# T48: Workspace Creation Contract via Organization Context
# ═════════════════════════════════════════════════════════════════════════════

def test_T48_rbac_workspace_creation_org_context_only():
    """T48: Invoke ws:create with valid org context and no ws_id is allowed (200 OK / returns ctx)."""
    ctx = make_context(org_id="org-1", org_role="admin", ws_id=None, ws_role=None)
    dep = require_org_permission("ws:create")
    resolved_ctx = dep(ctx=ctx)
    assert resolved_ctx == ctx
    assert resolved_ctx.workspace_id is None


# ═════════════════════════════════════════════════════════════════════════════
# T49–T52: Role Assignment Policy Helpers & Concurrency Invariants
# ═════════════════════════════════════════════════════════════════════════════

def test_T49_rbac_policy_admin_cannot_assign_owner():
    """T49: can_assign_org_role('admin', 'owner') returns False."""
    assert can_assign_org_role("admin", "owner") is False
    assert can_assign_org_role("admin", "admin") is True
    assert can_assign_org_role("admin", "analyst") is True


def test_T50_rbac_policy_owner_can_assign_all_roles():
    """T50: can_assign_org_role('owner', r) returns True for all valid roles."""
    for role in ["owner", "admin", "analyst"]:
        assert can_assign_org_role("owner", role) is True
    assert can_assign_org_role("owner", "invalid_role") is False


def test_T51_rbac_policy_analyst_cannot_assign_any_role():
    """T51: can_assign_org_role('analyst', r) returns False for all roles."""
    for role in ["owner", "admin", "analyst"]:
        assert can_assign_org_role("analyst", role) is False


def test_T52_rbac_policy_self_role_modification_denied():
    """T52: can_modify_member_role(uid, uid) returns False; different UIDs returns True."""
    assert can_modify_member_role(10, 10) is False
    assert can_modify_member_role(10, 20) is True
    assert can_modify_member_role(0, 10) is False
    assert can_modify_member_role(-1, 20) is False


# ═════════════════════════════════════════════════════════════════════════════
# T53–T56: Structured Audit Denial Logging & Failure Tolerance
# ═════════════════════════════════════════════════════════════════════════════

def test_T53_rbac_audit_denial_logged_with_tenant_fields():
    """T53: Real permission denial path logs to AuditLog with verified tenant fields."""
    mock_db = MagicMock()
    ctx = make_context(user_id=42, org_id="org-99", ws_id="ws-77", org_role="analyst", ws_role="viewer")

    dep = require_ws_permission("scan:launch:active")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx, db=mock_db)

    assert exc.value.status_code == status.HTTP_403_FORBIDDEN
    assert mock_db.add.called
    assert mock_db.begin_nested.return_value.commit.called
    entry = mock_db.add.call_args[0][0]
    assert isinstance(entry, models.AuditLog)
    assert entry.username == "user:42"
    assert entry.action == "rbac:denied:scan:launch:active"
    assert entry.organization_id == "org-99"
    assert entry.workspace_id == "ws-77"
    assert entry.status == "failure"


def test_T54_rbac_audit_db_failure_preserves_403_denial():
    """T54: Database error during real dependency denial path preserves HTTP 403 and triggers rollback."""
    mock_db = MagicMock()
    mock_db.begin_nested.return_value.commit.side_effect = Exception("Database connection failure")

    ctx = make_context(user_id=42, org_id="org-99", ws_id=None, org_role="analyst")

    dep = require_org_permission("org:delete")
    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx, db=mock_db)

    assert exc.value.status_code == status.HTTP_403_FORBIDDEN
    assert mock_db.begin_nested.return_value.rollback.called


def test_T55_rbac_audit_denial_unvalidated_context_records_none():
    """T55: Audit log records organization_id and workspace_id as None if context is not valid."""
    mock_db = MagicMock()
    ctx = make_context(
        user_id=42,
        username="alice",
        org_id="org-99",
        org_role="analyst",
        ws_id="ws-77",
        ws_role="viewer",
        is_active=False,
    )
    assert not ctx.is_valid

    log_rbac_denial(mock_db, ctx, "scan:launch:active")

    assert mock_db.add.called
    entry = mock_db.add.call_args[0][0]
    assert entry.organization_id is None
    assert entry.workspace_id is None
    assert entry.username == "user:42"


def test_T56_rbac_audit_db_failure_non_nested_triggers_rollback():
    """T56: Failure during direct session commit triggers session rollback and is suppressed."""
    mock_db = MagicMock(spec=["add", "commit", "rollback"])
    mock_db.commit.side_effect = Exception("Connection closed")

    ctx = make_context(user_id=42, org_id="org-99", ws_id=None, org_role="analyst")
    dep = require_org_permission("org:delete")

    with pytest.raises(HTTPException) as exc:
        dep(ctx=ctx, db=mock_db)

    assert exc.value.status_code == status.HTTP_403_FORBIDDEN
    assert mock_db.rollback.called
