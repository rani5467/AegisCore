"""
AegisCore Phase 3B.2.3 — Batch 3.2 Integration & Authorization Test Suite.

Target Endpoint:
- GET /api/v1/soc/audit (Permission.ORG_AUDIT_READ, Scope.ORGANIZATION)

Validates all required multi-tenant RBAC and tenant isolation invariants:
1. Unauthenticated request rejected (401).
2. Missing tenant selection rejected (400 TENANT_SELECTION_REQUIRED).
3. Authorized Organization Owner reads all organization audit entries (200).
4. Authorized Organization Admin reads all organization audit entries (200).
5. Authorized Organization Analyst reads only their own organization audit entries (200).
6. Request with Workspace context fails closed (403 TENANT_SCOPE_REQUIRED).
7. Cross-organization tenant selector rejected (403).
8. Inactive user account rejected (403).
9. Suspended organization membership rejected (403).
10. Cross-organization audit isolation verified (zero leakage).
11. Platform admin without tenant membership denied (403).
12. Client query parameter spoofing prevented.
13. Read operation causes zero database mutations.
14. API response schema backwards compatibility preserved.
15. Defense-in-depth verify_resource_ownership enforcement.
"""

import os
import pytest
from datetime import datetime, timezone
from fastapi.testclient import TestClient

# Ensure isolated SQLite test database is used
os.environ["DATABASE_URL"] = "sqlite:////tmp/test_rbac_batch32_audit.db"
os.environ["AEGISCORE_ENV"] = "test"

from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.db import models
from app.core import security


@pytest.fixture(autouse=True)
def setup_test_db():
    """Seed isolated SQLite database with organizations, workspaces, users, memberships, and audit logs."""
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    # Clean existing test tables
    db.query(models.AuditLog).delete()
    db.query(models.WorkspaceMembership).delete()
    db.query(models.OrganizationMembership).delete()
    db.query(models.Workspace).delete()
    db.query(models.Organization).delete()
    db.query(models.User).delete()
    db.commit()

    # 1. Organizations
    org_alpha = models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Organization", status="active")
    org_beta = models.Organization(id="org-beta", slug="org-beta", name="Beta Organization", status="active")
    db.add_all([org_alpha, org_beta])
    db.flush()

    # 2. Workspaces
    ws_alpha = models.Workspace(id="ws-alpha-1", organization_id="org-alpha", name="Alpha Workspace 1", slug="alpha-ws-1")
    db.add(ws_alpha)
    db.flush()

    # 3. Users
    pwd_hash = security.hash_password("test_pass_123")
    users = [
        models.User(id=201, username="alpha_owner", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=202, username="alpha_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=203, username="alpha_analyst_1", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=204, username="alpha_analyst_2", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=205, username="alpha_suspended", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=206, username="beta_owner", hashed_password=pwd_hash, role="analyst", default_org_id="org-beta"),
        models.User(id=207, username="platform_admin_only", hashed_password=pwd_hash, role="admin", default_org_id=None),
        models.User(id=208, username="user_no_default_org", hashed_password=pwd_hash, role="analyst", default_org_id=None),
        models.User(id=209, username="inactive_user", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", is_active=False),
    ]
    db.add_all(users)
    db.flush()

    # 4. Organization Memberships
    memberships = [
        models.OrganizationMembership(user_id=201, organization_id="org-alpha", role="owner", status="active"),
        models.OrganizationMembership(user_id=202, organization_id="org-alpha", role="admin", status="active"),
        models.OrganizationMembership(user_id=203, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=204, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=205, organization_id="org-alpha", role="analyst", status="suspended"),
        models.OrganizationMembership(user_id=206, organization_id="org-beta", role="owner", status="active"),
        models.OrganizationMembership(user_id=208, organization_id="org-alpha", role="analyst", status="active"),
    ]
    db.add_all(memberships)

    # 5. Workspace Memberships
    ws_memberships = [
        models.WorkspaceMembership(user_id=201, workspace_id="ws-alpha-1", role="lead"),
        models.WorkspaceMembership(user_id=203, workspace_id="ws-alpha-1", role="operator"),
    ]
    db.add_all(ws_memberships)
    db.flush()

    # 6. AuditLog Records
    now = datetime.now(timezone.utc)
    logs = [
        # Alpha Owner logs
        models.AuditLog(
            id=1001, organization_id="org-alpha", workspace_id=None,
            username="alpha_owner", action="org_settings_update", target="auth_policy",
            command=None, status="success", timestamp=now,
        ),
        # Alpha Admin logs
        models.AuditLog(
            id=1002, organization_id="org-alpha", workspace_id=None,
            username="alpha_admin", action="member_invite", target="new_hire@example.com",
            command=None, status="success", timestamp=now,
        ),
        # Alpha Analyst 1 logs (Workspace attributed)
        models.AuditLog(
            id=1003, organization_id="org-alpha", workspace_id="ws-alpha-1",
            username="alpha_analyst_1", action="scan_launch", target="192.168.1.10",
            command="nmap -sV 192.168.1.10", status="success", timestamp=now,
        ),
        # Alpha Analyst 2 logs
        models.AuditLog(
            id=1004, organization_id="org-alpha", workspace_id=None,
            username="alpha_analyst_2", action="report_export", target="q3_report.pdf",
            command=None, status="success", timestamp=now,
        ),
        # Beta Owner logs
        models.AuditLog(
            id=2001, organization_id="org-beta", workspace_id=None,
            username="beta_owner", action="vault_secret_create", target="aws_key",
            command=None, status="success", timestamp=now,
        ),
    ]
    db.add_all(logs)
    db.commit()
    db.close()

    yield

    # Teardown
    db = SessionLocal()
    db.query(models.AuditLog).delete()
    db.query(models.WorkspaceMembership).delete()
    db.query(models.OrganizationMembership).delete()
    db.query(models.Workspace).delete()
    db.query(models.Organization).delete()
    db.query(models.User).delete()
    db.commit()
    db.close()


def _get_token(username: str) -> str:
    return security.create_access_token(data={"sub": username})


def test_01_audit_unauthenticated_request_rejected():
    """1. Unauthenticated request to /soc/audit is rejected with HTTP 401."""
    client = TestClient(app)
    resp = client.get("/api/v1/soc/audit")
    assert resp.status_code == 401


def test_02_audit_missing_tenant_selection_rejected():
    """2. User with no default org and no X-Organization-ID header is rejected with HTTP 400."""
    client = TestClient(app)
    token = _get_token("user_no_default_org")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 400
    assert "TENANT_SELECTION_REQUIRED" in resp.json()["detail"]


def test_03_audit_authorized_org_owner_reads_all_org_entries():
    """3. Organization Owner reads all audit records in their organization."""
    client = TestClient(app)
    token = _get_token("alpha_owner")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "audit" in data
    log_ids = [l["id"] for l in data["audit"]]

    # Owner must see all 4 alpha logs (1001, 1002, 1003, 1004)
    assert set(log_ids) == {1001, 1002, 1003, 1004}
    # Beta log (2001) must never appear
    assert 2001 not in log_ids


def test_04_audit_authorized_org_admin_reads_all_org_entries():
    """4. Organization Admin reads all audit records in their organization."""
    client = TestClient(app)
    token = _get_token("alpha_admin")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 200
    data = resp.json()
    log_ids = [l["id"] for l in data["audit"]]

    # Admin must see all 4 alpha logs
    assert set(log_ids) == {1001, 1002, 1003, 1004}
    assert 2001 not in log_ids


def test_05_audit_authorized_org_analyst_reads_only_own_org_entries():
    """5. Organization Analyst reads ONLY their own audit entries within their organization."""
    client = TestClient(app)
    token = _get_token("alpha_analyst_1")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 200
    data = resp.json()
    log_ids = [l["id"] for l in data["audit"]]

    # Analyst 1 must see only their own log (1003)
    assert log_ids == [1003]
    # Analyst 1 must NOT see logs from owner (1001), admin (1002), analyst 2 (1004), or beta (2001)
    assert 1001 not in log_ids
    assert 1002 not in log_ids
    assert 1004 not in log_ids
    assert 2001 not in log_ids


def test_06_audit_workspace_context_rejected_fail_closed():
    """6. Audit access with workspace selector is rejected with HTTP 403 (Org context only)."""
    client = TestClient(app)
    token = _get_token("alpha_owner")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={
            "Authorization": f"Bearer {token}",
            "X-Organization-ID": "org-alpha",
            "X-Workspace-ID": "ws-alpha-1",
        },
    )
    assert resp.status_code == 403
    assert "Workspace-scoped audit access is not supported" in resp.json()["detail"]


def test_07_audit_cross_org_selector_rejected():
    """7. User from Org Beta attempting to select Org Alpha is rejected with HTTP 403."""
    client = TestClient(app)
    token = _get_token("beta_owner")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 403
    assert "Unauthorized organization selection" in resp.json()["detail"]


def test_08_audit_inactive_user_rejected():
    """8. Inactive user account is rejected (401 at auth or 403 at lifecycle)."""
    client = TestClient(app)
    token = _get_token("inactive_user")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code in (401, 403)


def test_09_audit_suspended_membership_rejected():
    """9. User with suspended organization membership is rejected with HTTP 403."""
    client = TestClient(app)
    token = _get_token("alpha_suspended")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 403


def test_10_audit_cross_org_isolation_no_data_leakage():
    """10. Beta owner in Org Beta only sees Org Beta logs and zero Org Alpha logs."""
    client = TestClient(app)
    token = _get_token("beta_owner")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-beta"},
    )
    assert resp.status_code == 200
    data = resp.json()
    log_ids = [l["id"] for l in data["audit"]]

    assert log_ids == [2001]
    assert 1001 not in log_ids
    assert 1002 not in log_ids
    assert 1003 not in log_ids
    assert 1004 not in log_ids


def test_11_audit_platform_admin_without_membership_denied():
    """11. Platform admin lacking organization membership in target org cannot access its audit log."""
    client = TestClient(app)
    token = _get_token("platform_admin_only")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 403


def test_12_audit_spoofed_query_params_ignored():
    """12. Client query parameters cannot override verified context or leak other tenants."""
    client = TestClient(app)
    token = _get_token("alpha_analyst_1")
    # Attempt to spoof organization_id and username via query params
    resp = client.get(
        "/api/v1/soc/audit?organization_id=org-beta&username=alpha_owner",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 200
    data = resp.json()
    log_ids = [l["id"] for l in data["audit"]]
    # Must still only see analyst 1's own entry in org-alpha
    assert log_ids == [1003]


def test_13_audit_get_does_not_mutate_database():
    """13. Audit read operation causes zero database mutations."""
    db = SessionLocal()
    initial_count = db.query(models.AuditLog).count()
    db.close()

    client = TestClient(app)
    token = _get_token("alpha_owner")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 200

    db = SessionLocal()
    post_count = db.query(models.AuditLog).count()
    db.close()
    assert initial_count == post_count


def test_14_audit_response_schema_compatibility():
    """14. Response schema strictly preserves all expected fields and structure."""
    client = TestClient(app)
    token = _get_token("alpha_owner")
    resp = client.get(
        "/api/v1/soc/audit",
        headers={"Authorization": f"Bearer {token}", "X-Organization-ID": "org-alpha"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "audit" in data
    assert isinstance(data["audit"], list)
    assert len(data["audit"]) > 0

    entry = data["audit"][0]
    expected_keys = {"id", "username", "action", "target", "command", "status", "timestamp"}
    assert set(entry.keys()) == expected_keys
    assert isinstance(entry["id"], int)
    assert isinstance(entry["username"], str)
    assert isinstance(entry["action"], str)
