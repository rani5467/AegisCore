"""Phase 2.3.3.5A regression tests: Tenant isolation for collaboration subsystem."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app
from app.services import collaboration, mcp_bridge

TEST_DB_PATH = "/tmp/aegiscore_test_phase2335a_collab.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"

_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
IsoSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)


def _override_get_db():
    db = IsoSessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def _tenant_ctx(org_id: str | None, ws_id: str | None, user_id: int = 201):
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=user_id,
        username=f"user-{user_id}",
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role="owner",
        workspace_role="lead" if ws_id else None,
        request_id=f"req-{org_id}-{ws_id}",
        scope="workspace" if ws_id else "organization",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        yield ctx, lifecycle
    finally:
        lifecycle.close(reason="test_done")
        current_tenant_ctx.reset(token)


@pytest.fixture()
def isolated_collab_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)

    collab_dir = tmp_path / "collab_tenants"
    collab_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_COLLAB_DIR", str(collab_dir))

    # Plant a legacy collaboration.json near the test root to verify quarantine
    legacy_file = tmp_path / "collaboration.json"
    legacy_file.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "sf_legacy_1",
                        "title": "LEGACY_SECRET_FINDING",
                        "content": "Must never leak into tenant collaboration stores",
                        "source": "legacy",
                        "severity": "critical",
                        "tags": ["legacy"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(collaboration, "COLLAB_DB", str(legacy_file))

    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    session.SessionLocal = IsoSessionLocal

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2335a_pw")
        db.add_all([
            models.Organization(id="org-c-alpha", slug="org-c-alpha", name="Alpha", status="active"),
            models.Organization(id="org-c-beta", slug="org-c-beta", name="Beta", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id="ws-c-a1", organization_id="org-c-alpha", slug="ws-c-a1", name="Alpha WS 1"),
            models.Workspace(id="ws-c-a2", organization_id="org-c-alpha", slug="ws-c-a2", name="Alpha WS 2"),
            models.Workspace(id="ws-c-b1", organization_id="org-c-beta", slug="ws-c-b1", name="Beta WS 1"),
        ])
        db.flush()
        u_alpha = models.User(
            id=951, username="c_alpha", hashed_password=pwd_hash, role="admin",
            default_org_id="org-c-alpha", default_ws_id="ws-c-a1", is_active=True,
        )
        u_alpha_no_ws = models.User(
            id=952, username="c_alpha_nows", hashed_password=pwd_hash, role="admin",
            default_org_id="org-c-alpha", default_ws_id=None, is_active=True,
        )
        u_beta = models.User(
            id=953, username="c_beta", hashed_password=pwd_hash, role="admin",
            default_org_id="org-c-beta", default_ws_id="ws-c-b1", is_active=True,
        )
        db.add_all([u_alpha, u_alpha_no_ws, u_beta])
        db.flush()
        db.add_all([
            models.OrganizationMembership(user_id=951, organization_id="org-c-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=952, organization_id="org-c-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=953, organization_id="org-c-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=951, workspace_id="ws-c-a1", role="lead"),
            models.WorkspaceMembership(user_id=951, workspace_id="ws-c-a2", role="lead"),
            models.WorkspaceMembership(user_id=952, workspace_id="ws-c-a1", role="lead"),
            models.WorkspaceMembership(user_id=952, workspace_id="ws-c-a2", role="lead"),
            models.WorkspaceMembership(user_id=953, workspace_id="ws-c-b1", role="lead"),
        ])
        db.commit()
        tokens = {
            "alpha": security.create_access_token({"sub": "c_alpha", "role": "admin"}),
            "alpha_nows": security.create_access_token({"sub": "c_alpha_nows", "role": "admin"}),
            "beta": security.create_access_token({"sub": "c_beta", "role": "admin"}),
        }
        yield TestClient(app), tokens, collab_dir
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        session.SessionLocal = orig_session_local
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_same_finding_id_and_org_different_workspaces_isolated(isolated_collab_env):
    client, tokens, collab_dir = isolated_collab_env

    # Force identical generated UUID suffixes so both workspaces create the exact same finding ID.
    class _FixedUUID:
        hex = "deadbeef1234"

    with patch.object(collaboration.uuid, "uuid4", return_value=_FixedUUID()):
        with _tenant_ctx("org-c-alpha", "ws-c-a1"):
            f_a1 = json.loads(
                collaboration.share_finding("WS1 SQLi", "Alpha WS1 payload", source="sqlmap", tags="sqli", severity="high")
            )
        with _tenant_ctx("org-c-alpha", "ws-c-a2"):
            f_a2 = json.loads(
                collaboration.share_finding("WS2 XSS", "Alpha WS2 payload", source="xsstrike", tags="xss", severity="medium")
            )

    # Identical sf_1_* ID created cleanly in separate tenant files without overwriting each other
    assert f_a1["id"] == f_a2["id"]
    assert f_a1["organization_id"] == "org-c-alpha"
    assert f_a1["workspace_id"] == "ws-c-a1"
    assert f_a2["workspace_id"] == "ws-c-a2"

    # Separate tenant-specific JSON files inside isolated temp directory
    p_a1 = collaboration._tenant_storage_path("org-c-alpha", "ws-c-a1")
    p_a2 = collaboration._tenant_storage_path("org-c-alpha", "ws-c-a2")
    assert p_a1 != p_a2
    assert os.path.dirname(p_a1) == str(collab_dir.resolve())
    assert os.path.exists(p_a1) and os.path.exists(p_a2)

    # Updating & deleting in WS2 must not modify WS1's finding with the same ID
    with _tenant_ctx("org-c-alpha", "ws-c-a2"):
        updated = json.loads(collaboration.update_shared_finding(f_a2["id"], title="WS2 XSS Updated"))
        assert updated["title"] == "WS2 XSS Updated"
        assert json.loads(collaboration.delete_shared_finding(f_a2["id"]))["success"] is True
        assert json.loads(collaboration.get_shared_findings())["count"] == 0

    with _tenant_ctx("org-c-alpha", "ws-c-a1"):
        kept = json.loads(collaboration.get_shared_finding(f_a1["id"]))
        assert kept["title"] == "WS1 SQLi"
        assert kept["content"] == "Alpha WS1 payload"
        stats = json.loads(collaboration.get_collaboration_stats())
        assert stats["counts"]["total"] == 1


def test_02_api_cross_org_cross_ws_isolation_and_spoof_denial(isolated_collab_env):
    client, tokens, _ = isolated_collab_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-c-alpha", "X-Workspace-ID": "ws-c-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-c-alpha", "X-Workspace-ID": "ws-c-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-c-beta", "X-Workspace-ID": "ws-c-b1"}

    # Alpha WS1 shares a finding via API
    r_share = client.post(
        "/api/v1/collaboration/share",
        headers=h_a1,
        json={"title": "Alpha Secret", "content": "ws-a1-only", "severity": "critical", "tags": "auth"},
    )
    assert r_share.status_code == 200
    a1_item = json.loads(r_share.json()["result"])
    a1_id = a1_item["id"]

    # Alpha WS2 and Beta WS1 cannot list, read, update, delete, or see stats for Alpha WS1
    for other_headers in (h_a2, h_b1):
        r_list = client.get("/api/v1/collaboration/findings", headers=other_headers)
        assert r_list.status_code == 200
        assert json.loads(r_list.json()["findings"])["count"] == 0

        r_stats = client.get("/api/v1/collaboration/stats", headers=other_headers)
        assert r_stats.status_code == 200
        assert json.loads(r_stats.json()["stats"])["counts"]["total"] == 0

        r_get = client.get(f"/api/v1/collaboration/findings/{a1_id}", headers=other_headers)
        assert r_get.status_code == 404

        r_upd = client.post(
            "/api/v1/collaboration/findings/update",
            headers=other_headers,
            json={"finding_id": a1_id, "title": "Hijacked"},
        )
        assert r_upd.status_code == 404

        r_del = client.post(
            "/api/v1/collaboration/findings/delete",
            headers=other_headers,
            json={"finding_id": a1_id},
        )
        assert r_del.status_code == 404

    # Spoofed body/query tenant identifiers must be rejected (403)
    assert client.post(
        "/api/v1/collaboration/share",
        headers=h_b1,
        json={"title": "Spoof", "content": "x", "organization_id": "org-c-alpha", "workspace_id": "ws-c-a1"},
    ).status_code == 403
    assert client.get(
        "/api/v1/collaboration/findings",
        headers=h_a2,
        params={"workspace_id": "ws-c-a1"},
    ).status_code == 403
    assert client.get(
        f"/api/v1/collaboration/findings/{a1_id}",
        headers=h_a2,
        params={"workspace_id": "ws-c-a1"},
    ).status_code == 403

    # Alpha WS1 data remains completely intact
    r_verify = client.get(f"/api/v1/collaboration/findings/{a1_id}", headers=h_a1)
    assert r_verify.status_code == 200
    assert json.loads(r_verify.json()["result"])["title"] == "Alpha Secret"


def test_03_legacy_data_and_poisoned_entries_stay_quarantined(isolated_collab_env):
    client, tokens, collab_dir = isolated_collab_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-c-alpha", "X-Workspace-ID": "ws-c-a1"}

    # Legacy collaboration.json exists in tmp_path, but must not be loaded or migrated
    r_list = client.get("/api/v1/collaboration/findings", headers=h_a1)
    assert r_list.status_code == 200
    assert "LEGACY_SECRET_FINDING" not in r_list.json()["findings"]
    assert json.loads(r_list.json()["findings"])["count"] == 0

    # Poison tenant file with an untagged entry and another tenant's entry
    target_path = collaboration._tenant_storage_path("org-c-alpha", "ws-c-a1")
    with open(target_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "organization_id": "org-c-alpha",
                "workspace_id": "ws-c-a1",
                "findings": [
                    {"id": "sf_untagged", "title": "UNTAGGED_POISON", "content": "bad"},
                    {
                        "id": "sf_foreign",
                        "organization_id": "org-c-beta",
                        "workspace_id": "ws-c-b1",
                        "title": "FOREIGN_POISON",
                        "content": "bad",
                    },
                    {
                        "id": "sf_valid",
                        "organization_id": "org-c-alpha",
                        "workspace_id": "ws-c-a1",
                        "title": "VALID_A1",
                        "content": "good",
                        "source": "manual",
                        "severity": "info",
                        "tags": [],
                    },
                ],
            },
            f,
        )

    with _tenant_ctx("org-c-alpha", "ws-c-a1"):
        items = json.loads(collaboration.get_shared_findings())
        assert items["count"] == 1
        assert [i["id"] for i in items["findings"]] == ["sf_valid"]
        assert json.loads(collaboration.get_shared_finding("sf_untagged")).get("error")
        assert json.loads(collaboration.get_shared_finding("sf_foreign")).get("error")


def test_04_missing_expired_workspaceless_and_mismatched_context_fail_closed(isolated_collab_env):
    client, tokens, _ = isolated_collab_env

    # Service layer fails closed on missing TenantContext
    assert current_tenant_ctx.get(None) is None
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        collaboration.share_finding("NoCtx", "denied")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        collaboration.get_shared_findings()

    # Service layer fails closed on workspace-less TenantContext
    with _tenant_ctx("org-c-alpha", None):
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            collaboration.share_finding("OrgOnly", "denied")
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            collaboration.get_collaboration_stats()

    # Service layer fails closed on expired TenantContext lifecycle
    with _tenant_ctx("org-c-alpha", "ws-c-a1") as (_ctx, lifecycle):
        lifecycle.close(reason="expired_in_test")
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            collaboration.get_shared_findings()
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            collaboration.delete_shared_finding("sf_1")

    # Service layer fails closed on explicit org/workspace mismatch
    with _tenant_ctx("org-c-alpha", "ws-c-a1"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            collaboration.share_finding("MismatchWS", "denied", workspace_id="ws-c-a2")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            collaboration.get_shared_findings(organization_id="org-c-beta")

    # HTTP API fails closed on unauthenticated (401) and workspace-less org-only user (400)
    assert client.get("/api/v1/collaboration/findings").status_code == 401
    h_org_only = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-c-alpha"}
    assert client.get("/api/v1/collaboration/findings", headers=h_org_only).status_code == 400
    assert client.post(
        "/api/v1/collaboration/share",
        headers=h_org_only,
        json={"title": "OrgOnly", "content": "denied"},
    ).status_code == 400


@pytest.mark.asyncio
async def test_05_mcp_collaboration_callers_use_active_tenant_scope_and_fail_closed(isolated_collab_env):
    _client, _tokens, _ = isolated_collab_env

    # Without active TenantContext, MCP collaboration tools fail closed
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.share_finding("Unscoped", "must fail")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.get_shared_findings()

    # With active TenantContext, MCP tools read/write strictly in that tenant's partition
    with _tenant_ctx("org-c-alpha", "ws-c-a1"):
        created = json.loads(
            await mcp_bridge.share_finding("MCP Alpha1 Finding", "alpha1 detail", source="mcp", tags="mcp", severity="high")
        )
        fid = created["id"]
        assert created["organization_id"] == "org-c-alpha"
        assert created["workspace_id"] == "ws-c-a1"

    with _tenant_ctx("org-c-beta", "ws-c-b1"):
        beta_list = json.loads(await mcp_bridge.get_shared_findings())
        assert beta_list["count"] == 0
        assert json.loads(await mcp_bridge.get_shared_finding(fid)).get("error")
        assert json.loads(await mcp_bridge.update_shared_finding(fid, title="tamper")).get("error")
        assert json.loads(await mcp_bridge.delete_shared_finding(fid))["success"] is False
        assert json.loads(await mcp_bridge.get_collaboration_stats())["counts"]["total"] == 0

    with _tenant_ctx("org-c-alpha", "ws-c-a1"):
        alpha_got = json.loads(await mcp_bridge.get_shared_finding(fid))
        assert alpha_got["title"] == "MCP Alpha1 Finding"
        alpha_del = json.loads(await mcp_bridge.delete_shared_finding(fid))
        assert alpha_del["success"] is True
