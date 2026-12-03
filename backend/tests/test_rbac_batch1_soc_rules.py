"""
AegisCore Phase 3B.2.3 — Batch 1 Integration & Authorization Test Suite.

Target Group: SOC Automation Rules (`backend/app/api/soc.py`)
Endpoints:
- POST   /api/v1/soc/rules          (automation:rule:create)
- GET    /api/v1/soc/rules          (automation:rule:read)
- DELETE /api/v1/soc/rules/{rule_id} (automation:rule:delete)

Validates all 15 mandatory authorization, tenant isolation, and compatibility scenarios:
1. Authorized Organization owner access.
2. Organization admin access where permitted.
3. Organization analyst read-only restrictions.
4. Workspace lead access in workspace context.
5. Workspace operator access.
6. Workspace viewer access.
7. Platform admin without tenant membership is denied.
8. Organization Owner without WorkspaceMembership is denied workspace access.
9. Cross-Organization access is denied.
10. Cross-Workspace isolation.
11. Client-supplied tenant ID mismatch is rejected / server-stamped.
12. Missing or expired TenantContext is rejected.
13. Unauthenticated requests remain rejected.
14. Existing API request/response schema compatibility.
15. Existing business workflows continue to work end-to-end.
"""

import os
import pytest
from fastapi.testclient import TestClient

# Ensure isolated SQLite test database is used
os.environ["DATABASE_URL"] = "sqlite:////tmp/test_rbac_batch1_soc_rules.db"
os.environ["AEGISCORE_ENV"] = "test"

from app.main import app
from app.db.session import Base, engine, SessionLocal
from app.db import models
from app.core import security


@pytest.fixture(autouse=True)
def seed_test_data():
    """Seed test database with isolated organizations, workspaces, users, and memberships before each test."""
    db = SessionLocal()

    # 1. Organizations
    org1 = models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Security Org", status="active")
    org2 = models.Organization(id="org-beta", slug="org-beta", name="Beta Security Org", status="active")
    db.add_all([org1, org2])
    db.flush()

    # 2. Workspaces
    ws1 = models.Workspace(id="ws-alpha-1", organization_id="org-alpha", slug="ws-1", name="Alpha Workspace")
    ws2 = models.Workspace(id="ws-beta-1", organization_id="org-beta", slug="ws-1", name="Beta Workspace")
    db.add_all([ws1, ws2])
    db.flush()

    # 3. Users
    pwd_hash = security.hash_password("test_pass_123")
    users = [
        models.User(id=10, username="user_owner", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=20, username="user_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=30, username="user_analyst", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha"),
        models.User(id=40, username="user_ws_lead", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1"),
        models.User(id=50, username="user_ws_operator", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1"),
        models.User(id=60, username="user_ws_viewer", hashed_password=pwd_hash, role="analyst", default_org_id="org-alpha", default_ws_id="ws-alpha-1"),
        models.User(id=70, username="platform_admin_no_membership", hashed_password=pwd_hash, role="admin"),
        models.User(id=80, username="user_beta_admin", hashed_password=pwd_hash, role="analyst", default_org_id="org-beta"),
    ]
    db.add_all(users)
    db.flush()

    # 4. Organization Memberships
    org_mems = [
        models.OrganizationMembership(user_id=10, organization_id="org-alpha", role="owner", status="active"),
        models.OrganizationMembership(user_id=20, organization_id="org-alpha", role="admin", status="active"),
        models.OrganizationMembership(user_id=30, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=40, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=50, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=60, organization_id="org-alpha", role="analyst", status="active"),
        models.OrganizationMembership(user_id=80, organization_id="org-beta", role="admin", status="active"),
    ]
    db.add_all(org_mems)

    # 5. Workspace Memberships
    ws_mems = [
        models.WorkspaceMembership(user_id=40, workspace_id="ws-alpha-1", role="lead"),
        models.WorkspaceMembership(user_id=50, workspace_id="ws-alpha-1", role="operator"),
        models.WorkspaceMembership(user_id=60, workspace_id="ws-alpha-1", role="viewer"),
    ]
    db.add_all(ws_mems)

    db.commit()
    db.close()
    yield


@pytest.fixture
def client():
    return TestClient(app)


def make_headers(username: str, org_id: str = "org-alpha", ws_id: str = None) -> dict:
    token = security.create_access_token(data={"sub": username})
    h = {"Authorization": f"Bearer {token}"}
    if org_id:
        h["X-Organization-ID"] = org_id
    if ws_id:
        h["X-Workspace-ID"] = ws_id
    return h


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 1: Authorized Organization Owner Access
# ═════════════════════════════════════════════════════════════════════════════

def test_01_owner_full_automation_rule_lifecycle(client):
    """1. Organization owner can create, read, and delete automation rules in their organization."""
    headers = make_headers("user_owner", org_id="org-alpha")

    # Create
    create_resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "ip.src == 192.168.1.10", "action": "isolate", "priority": "high"},
        headers=headers,
    )
    assert create_resp.status_code == 200
    rule = create_resp.json()
    assert rule["organization_id"] == "org-alpha"
    assert rule["created_by"] == "user_owner"
    assert rule["condition"] == "ip.src == 192.168.1.10"
    rule_id = rule["id"]

    # Read
    list_resp = client.get("/api/v1/soc/rules", headers=headers)
    assert list_resp.status_code == 200
    rule_ids = [r["id"] for r in list_resp.json()["rules"]]
    assert rule_id in rule_ids

    # Delete
    del_resp = client.delete(f"/api/v1/soc/rules/{rule_id}", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json() == {"status": "ok", "deleted": rule_id}


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 2: Organization Admin Access
# ═════════════════════════════════════════════════════════════════════════════

def test_02_admin_full_automation_rule_lifecycle(client):
    """2. Organization admin can create, read, and delete rules."""
    headers = make_headers("user_admin", org_id="org-alpha")

    # Create
    create_resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "packet.size > 1500", "action": "alert", "priority": "medium"},
        headers=headers,
    )
    assert create_resp.status_code == 200
    rule_id = create_resp.json()["id"]

    # Read
    list_resp = client.get("/api/v1/soc/rules", headers=headers)
    assert list_resp.status_code == 200
    assert any(r["id"] == rule_id for r in list_resp.json()["rules"])

    # Delete
    del_resp = client.delete(f"/api/v1/soc/rules/{rule_id}", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] == rule_id


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 3: Organization Analyst Read-Only Restrictions
# ═════════════════════════════════════════════════════════════════════════════

def test_03_analyst_read_only_restriction(client):
    """3. Analyst can list rules (automation:rule:read) but cannot create or delete."""
    admin_headers = make_headers("user_admin", org_id="org-alpha")
    analyst_headers = make_headers("user_analyst", org_id="org-alpha")

    # Admin seeds a rule
    rule_id = client.post(
        "/api/v1/soc/rules",
        json={"condition": "threat == True", "action": "log", "priority": "low"},
        headers=admin_headers,
    ).json()["id"]

    # Analyst read: ALLOWED (200)
    list_resp = client.get("/api/v1/soc/rules", headers=analyst_headers)
    assert list_resp.status_code == 200
    assert any(r["id"] == rule_id for r in list_resp.json()["rules"])

    # Analyst create: FORBIDDEN (403)
    create_resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "unauthorized == True", "action": "block"},
        headers=analyst_headers,
    )
    assert create_resp.status_code == 403
    assert "PERMISSION_DENIED" in create_resp.json()["detail"]

    # Analyst delete: FORBIDDEN (403)
    del_resp = client.delete(f"/api/v1/soc/rules/{rule_id}", headers=analyst_headers)
    assert del_resp.status_code == 403
    assert "PERMISSION_DENIED" in del_resp.json()["detail"]

    # Clean up with admin
    client.delete(f"/api/v1/soc/rules/{rule_id}", headers=admin_headers)


# ═════════════════════════════════════════════════════════════════════════════
# Scenarios 4–6: Workspace Context Access Denied for Org-Scoped Resources
# ═════════════════════════════════════════════════════════════════════════════

def test_04_workspace_lead_cannot_mutate_org_automation_rule(client):
    """4. Workspace lead in workspace context cannot create or delete organization-scoped rules."""
    lead_ws_headers = make_headers("user_ws_lead", org_id="org-alpha", ws_id="ws-alpha-1")
    resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "lead == True", "action": "alert"},
        headers=lead_ws_headers,
    )
    # Analyst role in org cannot create rules even if Lead in workspace
    assert resp.status_code == 403


def test_05_workspace_operator_cannot_mutate_org_automation_rule(client):
    """5. Workspace operator cannot create organization rules."""
    op_ws_headers = make_headers("user_ws_operator", org_id="org-alpha", ws_id="ws-alpha-1")
    resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "op == True", "action": "alert"},
        headers=op_ws_headers,
    )
    assert resp.status_code == 403


def test_06_workspace_viewer_read_only_restriction(client):
    """6. Workspace viewer cannot delete organization rules."""
    viewer_ws_headers = make_headers("user_ws_viewer", org_id="org-alpha", ws_id="ws-alpha-1")
    resp = client.delete("/api/v1/soc/rules/any_rule_id", headers=viewer_ws_headers)
    assert resp.status_code == 403


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 7: Platform Admin Without Tenant Membership is Denied
# ═════════════════════════════════════════════════════════════════════════════

def test_07_platform_admin_without_tenant_membership_denied(client):
    """7. Platform user with role='admin' but no OrganizationMembership row is denied access."""
    plat_headers = make_headers("platform_admin_no_membership", org_id="org-alpha")
    resp = client.get("/api/v1/soc/rules", headers=plat_headers)
    assert resp.status_code == 403
    assert "Unauthorized organization selection" in resp.json()["detail"]


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 8: Organization Owner Without Workspace Membership
# ═════════════════════════════════════════════════════════════════════════════

def test_08_org_owner_without_workspace_membership_denied_ws(client):
    """8. Organization owner without WorkspaceMembership cannot select workspace."""
    owner_attempt_ws = make_headers("user_owner", org_id="org-alpha", ws_id="ws-alpha-1")
    resp = client.get("/api/v1/soc/rules", headers=owner_attempt_ws)
    # Invariant: user_owner has no row in workspace_memberships for ws-alpha-1
    assert resp.status_code == 403
    assert "Unauthorized workspace selection" in resp.json()["detail"]


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 9: Cross-Organization Access is Denied (Isolation & Non-Enumerating 404)
# ═════════════════════════════════════════════════════════════════════════════

def test_09_cross_organization_isolation_and_non_enumerating_404(client):
    """9. Organization Beta admin cannot view or delete rules belonging to Organization Alpha."""
    alpha_headers = make_headers("user_admin", org_id="org-alpha")
    beta_headers = make_headers("user_beta_admin", org_id="org-beta")

    # Alpha creates a rule
    create_resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "alpha_secret == True", "action": "block"},
        headers=alpha_headers,
    )
    alpha_rule_id = create_resp.json()["id"]

    # Beta lists rules -> must NOT see Alpha's rule
    beta_list = client.get("/api/v1/soc/rules", headers=beta_headers)
    assert beta_list.status_code == 200
    beta_rule_ids = [r["id"] for r in beta_list.json()["rules"]]
    assert alpha_rule_id not in beta_rule_ids

    # Beta attempts to delete Alpha's rule -> Non-enumerating 404
    beta_del = client.delete(f"/api/v1/soc/rules/{alpha_rule_id}", headers=beta_headers)
    assert beta_del.status_code == 404
    assert "Rule not found or permission denied" in beta_del.json()["detail"]

    # Clean up
    client.delete(f"/api/v1/soc/rules/{alpha_rule_id}", headers=alpha_headers)


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 10: Cross-Workspace Query Isolation
# ═════════════════════════════════════════════════════════════════════════════

def test_10_cross_workspace_selection_rejected(client):
    """10. User in Org Alpha attempting to select Workspace belonging to Org Beta is rejected."""
    cross_ws_headers = make_headers("user_admin", org_id="org-alpha", ws_id="ws-beta-1")
    resp = client.get("/api/v1/soc/rules", headers=cross_ws_headers)
    assert resp.status_code == 403


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 11: Client-Supplied Tenant ID Mismatch is Overridden
# ═════════════════════════════════════════════════════════════════════════════

def test_11_client_supplied_tenant_id_in_payload_ignored(client):
    """11. If client supplies organization_id in request body, server stamps verified ctx.organization_id."""
    headers = make_headers("user_admin", org_id="org-alpha")

    # Client maliciously attempts to stamp rule for org-beta
    payload = {
        "organization_id": "org-beta",
        "condition": "spoofed == True",
        "action": "log",
        "priority": "low",
    }
    resp = client.post("/api/v1/soc/rules", json=payload, headers=headers)
    assert resp.status_code == 200
    rule = resp.json()
    assert rule["organization_id"] == "org-alpha"  # Verified server-side context wins!

    # Clean up
    client.delete(f"/api/v1/soc/rules/{rule['id']}", headers=headers)


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 12: Missing or Expired TenantContext is Rejected
# ═════════════════════════════════════════════════════════════════════════════

def test_12_invalid_or_expired_token_rejected(client):
    """12. Request with invalid or forged JWT token returns HTTP 401."""
    resp = client.get("/api/v1/soc/rules", headers={"Authorization": "Bearer invalid.jwt.token"})
    assert resp.status_code == 401


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 13: Unauthenticated Requests Remain Rejected
# ═════════════════════════════════════════════════════════════════════════════

def test_13_unauthenticated_requests_rejected(client):
    """13. Request without Authorization header returns HTTP 401."""
    resp = client.get("/api/v1/soc/rules")
    assert resp.status_code == 401

    resp_post = client.post("/api/v1/soc/rules", json={"condition": "c", "action": "a"})
    assert resp_post.status_code == 401

    resp_del = client.delete("/api/v1/soc/rules/any_id")
    assert resp_del.status_code == 401


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 14: Existing API Schema Compatibility Preserved
# ═════════════════════════════════════════════════════════════════════════════

def test_14_api_schema_compatibility(client):
    """14. Request and response JSON structures exactly match legacy endpoints."""
    headers = make_headers("user_admin", org_id="org-alpha")

    # POST returns full rule object
    create_resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "test_cond", "action": "test_act", "priority": "high"},
        headers=headers,
    )
    assert create_resp.status_code == 200
    rule = create_resp.json()
    for field in ["id", "condition", "action", "priority", "created_by", "organization_id", "created_at"]:
        assert field in rule

    # GET returns {"rules": [...]}
    list_resp = client.get("/api/v1/soc/rules", headers=headers)
    assert list_resp.status_code == 200
    assert "rules" in list_resp.json()
    assert isinstance(list_resp.json()["rules"], list)

    # DELETE returns {"status": "ok", "deleted": rule_id}
    del_resp = client.delete(f"/api/v1/soc/rules/{rule['id']}", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json() == {"status": "ok", "deleted": rule["id"]}


# ═════════════════════════════════════════════════════════════════════════════
# Scenario 15: End-to-End Business Workflows Preserved
# ═════════════════════════════════════════════════════════════════════════════

def test_15_end_to_end_rule_management_workflow(client):
    """15. Complete multi-step operational workflow: Admin adds rule, Analyst verifies, Admin deletes."""
    admin_headers = make_headers("user_admin", org_id="org-alpha")
    analyst_headers = make_headers("user_analyst", org_id="org-alpha")

    # Step 1: Admin creates production automation rule
    add_resp = client.post(
        "/api/v1/soc/rules",
        json={"condition": "event.severity == 'critical'", "action": "trigger_playbook_9", "priority": "critical"},
        headers=admin_headers,
    )
    assert add_resp.status_code == 200
    rule_id = add_resp.json()["id"]

    # Step 2: Analyst queries SOC dashboard rules
    view_resp = client.get("/api/v1/soc/rules", headers=analyst_headers)
    assert view_resp.status_code == 200
    retrieved = [r for r in view_resp.json()["rules"] if r["id"] == rule_id]
    assert len(retrieved) == 1
    assert retrieved[0]["action"] == "trigger_playbook_9"

    # Step 3: Admin deletes rule when incident is resolved
    del_resp = client.delete(f"/api/v1/soc/rules/{rule_id}", headers=admin_headers)
    assert del_resp.status_code == 200

    # Step 4: Verification: rule is no longer returned
    verify_resp = client.get("/api/v1/soc/rules", headers=analyst_headers)
    assert not any(r["id"] == rule_id for r in verify_resp.json()["rules"])
