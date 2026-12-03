"""
AegisCore Phase 2.1 — Backend /api/v1/auth/context & /auth/me Contract Tests.

Uses an isolated SQLite database under /tmp and never touches backend/cyberai.db.
"""

import os

os.environ["DATABASE_URL"] = "sqlite:////tmp/test_phase21_auth_context.db"
os.environ["AEGISCORE_ENV"] = "test"

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core import security
from app.core.rbac import ROLE_PERMISSIONS_ORG, ROLE_PERMISSIONS_WS, Permission
from app.db import models, session
from app.main import app

TEST_DB_URL = "sqlite:////tmp/test_phase21_auth_context.db"
test_engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


def override_get_db():
    db = TestSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture(autouse=True)
def seed_db():
    app.dependency_overrides[session.get_db] = override_get_db
    models.Base.metadata.drop_all(bind=test_engine)
    models.Base.metadata.create_all(bind=test_engine)
    db = TestSessionLocal()

    org_a = models.Organization(id="org-a", slug="org-a", name="Org Alpha", status="active", plan="enterprise")
    org_b = models.Organization(id="org-b", slug="org-b", name="Org Beta", status="active", plan="pro")
    org_arch = models.Organization(id="org-arch", slug="org-arch", name="Archived Org", status="active", is_archived=True)
    db.add_all([org_a, org_b, org_arch])
    db.flush()

    ws_a1 = models.Workspace(id="ws-a1", organization_id="org-a", slug="ws-a1", name="Alpha WS 1", environment="production")
    ws_a2 = models.Workspace(id="ws-a2", organization_id="org-a", slug="ws-a2", name="Alpha WS 2", environment="staging")
    ws_b1 = models.Workspace(id="ws-b1", organization_id="org-b", slug="ws-b1", name="Beta WS 1", environment="production")
    db.add_all([ws_a1, ws_a2, ws_b1])
    db.flush()

    pwd = security.hash_password("TestPass123!")
    u_owner_no_ws = models.User(
        id=1, username="owner_no_ws", hashed_password=pwd, role="analyst",
        email="owner@a.local", default_org_id="org-a", default_ws_id=None, is_active=True
    )
    u_multi = models.User(
        id=2, username="multi_user", hashed_password=pwd, role="analyst",
        email="multi@a.local", default_org_id="org-a", default_ws_id="ws-a1", is_active=True
    )
    u_plat_admin = models.User(
        id=3, username="plat_admin", hashed_password=pwd, role="admin",
        email="admin@plat.local", default_org_id=None, default_ws_id=None, is_active=True
    )
    u_no_default = models.User(
        id=4, username="no_default", hashed_password=pwd, role="analyst",
        email="nodef@a.local", default_org_id=None, default_ws_id=None, is_active=True
    )
    db.add_all([u_owner_no_ws, u_multi, u_plat_admin, u_no_default])
    db.flush()

    db.add_all([
        models.OrganizationMembership(user_id=1, organization_id="org-a", role="owner", status="active"),
        models.OrganizationMembership(user_id=1, organization_id="org-arch", role="owner", status="active"),
        models.OrganizationMembership(user_id=2, organization_id="org-a", role="admin", status="active"),
        models.OrganizationMembership(user_id=2, organization_id="org-b", role="analyst", status="active"),
        models.OrganizationMembership(user_id=4, organization_id="org-a", role="analyst", status="active"),
        models.WorkspaceMembership(user_id=2, workspace_id="ws-a1", role="lead"),
        models.WorkspaceMembership(user_id=2, workspace_id="ws-b1", role="viewer"),
        models.WorkspaceMembership(user_id=4, workspace_id="ws-a2", role="operator"),
    ])
    db.commit()
    db.close()
    yield
    app.dependency_overrides.clear()


def _token_for(username: str, role: str = "analyst") -> dict:
    tok = security.create_access_token({"sub": username, "role": role})
    return {"Authorization": f"Bearer {tok}"}


def test_unauthenticated_context_rejected():
    client = TestClient(app)
    resp = client.get("/api/v1/auth/context")
    assert resp.status_code == 401


def test_org_owner_does_not_get_auto_workspace_membership():
    client = TestClient(app)
    resp = client.get("/api/v1/auth/context", headers=_token_for("owner_no_ws"))
    assert resp.status_code == 200
    data = resp.json()
    assert [o["id"] for o in data["organizations"]] == ["org-a"]  # archived excluded
    assert data["workspaces"] == []
    assert data["tenant_selection_required"] is False
    ctx = data["active_context"]
    assert ctx["organization_id"] == "org-a"
    assert ctx["workspace_id"] is None
    assert ctx["organization_role"] == "owner"
    assert ctx["workspace_role"] is None
    assert set(ctx["org_permissions"]) == set(ROLE_PERMISSIONS_ORG["owner"])
    assert ctx["ws_permissions"] == []
    assert set(ctx["effective_permissions"]) == set(ROLE_PERMISSIONS_ORG["owner"])
    assert Permission.WS_READ.value not in ctx["effective_permissions"]


def test_platform_admin_without_membership_gets_zero_permissions():
    client = TestClient(app)
    resp = client.get("/api/v1/auth/context", headers=_token_for("plat_admin", role="admin"))
    assert resp.status_code == 200
    data = resp.json()
    assert data["user"]["role"] == "admin"
    assert data["organizations"] == []
    assert data["workspaces"] == []
    assert data["active_context"] is None
    assert data["tenant_selection_required"] is True


def test_multi_tenant_selector_and_invalid_selection_rejected():
    client = TestClient(app)
    headers = _token_for("multi_user")

    # Default org-a / ws-a1 -> admin + lead
    r1 = client.get("/api/v1/auth/context", headers=headers)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["active_context"]["organization_id"] == "org-a"
    assert d1["active_context"]["workspace_id"] == "ws-a1"
    assert set(d1["active_context"]["effective_permissions"]) == (
        set(ROLE_PERMISSIONS_ORG["admin"]) | set(ROLE_PERMISSIONS_WS["lead"])
    )

    # Switch to org-b / ws-b1 -> analyst + viewer
    r2 = client.get(
        "/api/v1/auth/context",
        headers={**headers, "X-Organization-ID": "org-b", "X-Workspace-ID": "ws-b1"},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["active_context"]["organization_id"] == "org-b"
    assert d2["active_context"]["workspace_id"] == "ws-b1"
    assert d2["active_context"]["organization_role"] == "analyst"
    assert d2["active_context"]["workspace_role"] == "viewer"
    assert set(d2["active_context"]["effective_permissions"]) == (
        set(ROLE_PERMISSIONS_ORG["analyst"]) | set(ROLE_PERMISSIONS_WS["viewer"])
    )

    # Cross-org mismatch rejected
    r_bad_combo = client.get(
        "/api/v1/auth/context",
        headers={**headers, "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-b1"},
    )
    assert r_bad_combo.status_code == 403

    # Unauthorized workspace rejected (multi_user has no membership in ws-a2)
    r_unauth_ws = client.get(
        "/api/v1/auth/context",
        headers={**headers, "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a2"},
    )
    assert r_unauth_ws.status_code == 403

    # Unauthorized organization rejected
    r_unauth_org = client.get(
        "/api/v1/auth/context",
        headers={**headers, "X-Organization-ID": "org-arch"},
    )
    assert r_unauth_org.status_code == 403


def test_user_with_membership_and_no_default_gets_selection_required():
    client = TestClient(app)
    headers = _token_for("no_default")

    r1 = client.get("/api/v1/auth/context", headers=headers)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["tenant_selection_required"] is True
    assert d1["active_context"] is None
    assert [o["id"] for o in d1["organizations"]] == ["org-a"]
    assert [w["id"] for w in d1["workspaces"]] == ["ws-a2"]

    r2 = client.get(
        "/api/v1/auth/context",
        headers={**headers, "X-Organization-ID": "org-a", "X-Workspace-ID": "ws-a2"},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["tenant_selection_required"] is False
    assert d2["active_context"]["organization_role"] == "analyst"
    assert d2["active_context"]["workspace_role"] == "operator"
