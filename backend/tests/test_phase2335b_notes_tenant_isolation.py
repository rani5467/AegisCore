"""Phase 2.3.3.5B regression tests: Tenant isolation for notes_service, notes API, and MCP tools."""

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
from app.services import mcp_bridge, notes_service

TEST_DB_PATH = "/tmp/aegiscore_test_phase2335b_notes.db"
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
def _tenant_ctx(org_id: str | None, ws_id: str | None, user_id: int = 301):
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
def isolated_notes_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)

    notes_root = tmp_path / "notes_root"
    notes_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_NOTES_DIR", str(notes_root))

    # Plant legacy unscoped notes.jsonl and wiki file at notes_root to prove quarantine
    legacy_jsonl = notes_root / "notes.jsonl"
    legacy_jsonl.write_text(
        json.dumps(
            {
                "timestamp": "2026-01-01T00:00:00Z",
                "op": "create",
                "note_id": "legacy01",
                "note": {
                    "title": "LEGACY_UNSCOPED_NOTE",
                    "content": "Must never be exposed or adopted by any tenant",
                    "category": "findings",
                    "tags": ["legacy"],
                    "created_at": "2026-01-01T00:00:00Z",
                    "updated_at": "2026-01-01T00:00:00Z",
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    legacy_wiki = notes_root / "wiki"
    legacy_wiki.mkdir(parents=True, exist_ok=True)
    (legacy_wiki / "legacy01-legacy-wiki.md").write_text("# LEGACY WIKI", encoding="utf-8")

    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    session.SessionLocal = IsoSessionLocal

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2335b_pw")
        db.add_all([
            models.Organization(id="org-n-alpha", slug="org-n-alpha", name="Alpha", status="active"),
            models.Organization(id="org-n-beta", slug="org-n-beta", name="Beta", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id="ws-n-a1", organization_id="org-n-alpha", slug="ws-n-a1", name="Alpha WS 1"),
            models.Workspace(id="ws-n-a2", organization_id="org-n-alpha", slug="ws-n-a2", name="Alpha WS 2"),
            models.Workspace(id="ws-n-b1", organization_id="org-n-beta", slug="ws-n-b1", name="Beta WS 1"),
        ])
        db.flush()
        u_alpha = models.User(
            id=961, username="n_alpha", hashed_password=pwd_hash, role="admin",
            default_org_id="org-n-alpha", default_ws_id="ws-n-a1", is_active=True,
        )
        u_alpha_nows = models.User(
            id=962, username="n_alpha_nows", hashed_password=pwd_hash, role="admin",
            default_org_id="org-n-alpha", default_ws_id=None, is_active=True,
        )
        u_beta = models.User(
            id=963, username="n_beta", hashed_password=pwd_hash, role="admin",
            default_org_id="org-n-beta", default_ws_id="ws-n-b1", is_active=True,
        )
        db.add_all([u_alpha, u_alpha_nows, u_beta])
        db.flush()
        db.add_all([
            models.OrganizationMembership(user_id=961, organization_id="org-n-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=962, organization_id="org-n-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=963, organization_id="org-n-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=961, workspace_id="ws-n-a1", role="lead"),
            models.WorkspaceMembership(user_id=961, workspace_id="ws-n-a2", role="lead"),
            models.WorkspaceMembership(user_id=962, workspace_id="ws-n-a1", role="lead"),
            models.WorkspaceMembership(user_id=962, workspace_id="ws-n-a2", role="lead"),
            models.WorkspaceMembership(user_id=963, workspace_id="ws-n-b1", role="lead"),
        ])
        db.commit()
        tokens = {
            "alpha": security.create_access_token({"sub": "n_alpha", "role": "admin"}),
            "alpha_nows": security.create_access_token({"sub": "n_alpha_nows", "role": "admin"}),
            "beta": security.create_access_token({"sub": "n_beta", "role": "admin"}),
        }
        yield TestClient(app), tokens, notes_root
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        session.SessionLocal = orig_session_local
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_same_note_id_and_wiki_isolated_across_workspaces_same_org(isolated_notes_env):
    _client, _tokens, notes_root = isolated_notes_env

    class _FixedUUID:
        hex = "abcd1234ef56"

    with patch.object(notes_service.uuid, "uuid4", return_value=_FixedUUID()):
        with _tenant_ctx("org-n-alpha", "ws-n-a1"):
            r1 = notes_service.create_note("Shared Title", "WS1 Wiki Body", category="wiki", tags=["t1"])
        with _tenant_ctx("org-n-alpha", "ws-n-a2"):
            r2 = notes_service.create_note("Shared Title", "WS2 Wiki Body", category="wiki", tags=["t2"])

    assert r1["success"] and r2["success"]
    assert r1["note_id"] == r2["note_id"] == "abcd1234"

    dir_a1 = notes_service._tenant_notes_dir("org-n-alpha", "ws-n-a1")
    dir_a2 = notes_service._tenant_notes_dir("org-n-alpha", "ws-n-a2")
    assert dir_a1 != dir_a2
    assert dir_a1.is_relative_to((notes_root / "tenants").resolve())
    assert (dir_a1 / "wiki" / "abcd1234-shared-title.md").exists()
    assert (dir_a2 / "wiki" / "abcd1234-shared-title.md").exists()

    # Updating and deleting in WS2 must not affect WS1 note or wiki markdown
    with _tenant_ctx("org-n-alpha", "ws-n-a2"):
        upd = notes_service.update_note("abcd1234", content="WS2 Updated")
        assert upd["success"] is True
        dlt = notes_service.delete_note("abcd1234")
        assert dlt["success"] is True
        assert not (dir_a2 / "wiki" / "abcd1234-shared-title.md").exists()
        assert notes_service.list_notes()["total_count"] == 0

    with _tenant_ctx("org-n-alpha", "ws-n-a1"):
        got = notes_service.get_note("abcd1234")
        assert got["success"] is True
        assert got["note"]["content"] == "WS1 Wiki Body"
        assert got["note"]["workspace_id"] == "ws-n-a1"
        assert (dir_a1 / "wiki" / "abcd1234-shared-title.md").exists()


def test_02_api_cross_org_cross_ws_isolation_and_spoof_denial(isolated_notes_env):
    client, tokens, _ = isolated_notes_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-n-alpha", "X-Workspace-ID": "ws-n-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-n-alpha", "X-Workspace-ID": "ws-n-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-n-beta", "X-Workspace-ID": "ws-n-b1"}

    r_create = client.post(
        "/api/v1/notes/",
        headers=h_a1,
        json={"title": "Alpha Secret Note", "content": "ws-a1-only", "category": "findings", "tags": ["secret"]},
    )
    assert r_create.status_code == 200
    note_id = r_create.json()["note_id"]

    # Cross-workspace (same org) and cross-org must return empty lists and 404 on single-note R/U/D
    for other_h in (h_a2, h_b1):
        r_list = client.get("/api/v1/notes/", headers=other_h, params={"include_content": True})
        assert r_list.status_code == 200
        assert r_list.json()["total_count"] == 0

        assert client.get(f"/api/v1/notes/{note_id}", headers=other_h).status_code == 404
        assert client.patch(
            f"/api/v1/notes/{note_id}",
            headers=other_h,
            json={"title": "Tampered", "content": "Tampered"},
        ).status_code == 404
        assert client.delete(f"/api/v1/notes/{note_id}", headers=other_h).status_code == 404

    # Caller-supplied mismatched selectors must be rejected with 403
    assert client.post(
        "/api/v1/notes/",
        headers=h_b1,
        json={"title": "Spoof", "content": "bad", "organization_id": "org-n-alpha", "workspace_id": "ws-n-a1"},
    ).status_code == 403
    assert client.get("/api/v1/notes/", headers=h_a2, params={"workspace_id": "ws-n-a1"}).status_code == 403
    assert client.get(f"/api/v1/notes/{note_id}", headers=h_a2, params={"workspace_id": "ws-n-a1"}).status_code == 403
    assert client.patch(
        f"/api/v1/notes/{note_id}",
        headers=h_a2,
        json={"title": "Spoof", "workspace_id": "ws-n-a1"},
    ).status_code == 403
    assert client.delete(
        f"/api/v1/notes/{note_id}",
        headers=h_a2,
        params={"workspace_id": "ws-n-a1"},
    ).status_code == 403

    # Original note in Alpha WS1 stays intact
    r_ok = client.get(f"/api/v1/notes/{note_id}", headers=h_a1)
    assert r_ok.status_code == 200
    assert r_ok.json()["note"]["title"] == "Alpha Secret Note"


def test_03_legacy_notes_and_poisoned_jsonl_events_stay_quarantined(isolated_notes_env):
    client, tokens, _ = isolated_notes_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-n-alpha", "X-Workspace-ID": "ws-n-a1"}

    # Legacy root notes.jsonl must never be loaded or attributed to any tenant
    r_list = client.get("/api/v1/notes/", headers=h_a1, params={"include_content": True})
    assert r_list.status_code == 200
    assert r_list.json()["total_count"] == 0
    assert client.get("/api/v1/notes/legacy01", headers=h_a1).status_code == 404

    # Append untagged and cross-tenant poisoned records into tenant jsonl file
    t_jsonl = notes_service._get_jsonl_path("org-n-alpha", "ws-n-a1")
    with open(t_jsonl, "a", encoding="utf-8") as f:
        f.write(json.dumps({"op": "create", "note_id": "untagged1", "note": {"title": "UNTAGGED", "content": "bad"}}) + "\n")
        f.write(
            json.dumps(
                {
                    "organization_id": "org-n-beta",
                    "workspace_id": "ws-n-b1",
                    "op": "create",
                    "note_id": "foreign1",
                    "note": {
                        "organization_id": "org-n-beta",
                        "workspace_id": "ws-n-b1",
                        "title": "FOREIGN",
                        "content": "bad",
                    },
                }
            )
            + "\n"
        )

    with _tenant_ctx("org-n-alpha", "ws-n-a1"):
        notes_service.create_note("Clean A1 Note", "Clean content")
        listed = notes_service.list_notes(include_content=True)
        assert listed["total_count"] == 1
        assert listed["notes"][0]["title"] == "Clean A1 Note"
        assert notes_service.get_note("untagged1")["success"] is False
        assert notes_service.get_note("foreign1")["success"] is False


def test_04_missing_expired_workspaceless_and_mismatched_context_fail_closed(isolated_notes_env):
    client, tokens, _ = isolated_notes_env

    # Service fails closed on missing context
    assert current_tenant_ctx.get(None) is None
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        notes_service.create_note("NoCtx", "denied")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        notes_service.list_notes()

    # Service fails closed on workspace-less context
    with _tenant_ctx("org-n-alpha", None):
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            notes_service.create_note("OrgOnly", "denied")
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            notes_service.get_note("x")

    # Service fails closed on expired context
    with _tenant_ctx("org-n-alpha", "ws-n-a1") as (_ctx, lifecycle):
        lifecycle.close(reason="expired_in_test")
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            notes_service.list_notes()
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            notes_service.delete_note("x")

    # Service fails closed on explicit mismatch
    with _tenant_ctx("org-n-alpha", "ws-n-a1"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            notes_service.create_note("Mismatch", "bad", workspace_id="ws-n-a2")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            notes_service.list_notes(organization_id="org-n-beta")

    # HTTP API fails closed on unauthenticated (401) and workspace-less org-only user (400)
    assert client.get("/api/v1/notes/").status_code == 401
    h_org_only = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-n-alpha"}
    assert client.get("/api/v1/notes/", headers=h_org_only).status_code == 400
    assert client.post(
        "/api/v1/notes/",
        headers=h_org_only,
        json={"title": "OrgOnly", "content": "denied"},
    ).status_code == 400


@pytest.mark.asyncio
async def test_05_mcp_notes_tools_enforce_active_tenant_scope_and_fail_closed(isolated_notes_env):
    _client, _tokens, _ = isolated_notes_env

    # Without active TenantContext, MCP notes tools fail closed
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.notes_create("Unscoped", "must fail")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.notes_list()

    with _tenant_ctx("org-n-alpha", "ws-n-a1"):
        res = await mcp_bridge.notes_create("MCP Note A1", "A1 body", category="findings", tags="mcp,alpha")
        assert res["success"] is True
        nid = res["note_id"]

    with _tenant_ctx("org-n-beta", "ws-n-b1"):
        assert (await mcp_bridge.notes_list())["total_count"] == 0
        assert (await mcp_bridge.notes_get(nid))["success"] is False
        assert (await mcp_bridge.notes_update(nid, title="Tamper"))["success"] is False
        assert (await mcp_bridge.notes_delete(nid))["success"] is False

    with _tenant_ctx("org-n-alpha", "ws-n-a1"):
        got = await mcp_bridge.notes_get(nid)
        assert got["success"] is True
        assert got["note"]["title"] == "MCP Note A1"
        assert got["note"]["workspace_id"] == "ws-n-a1"
        upd = await mcp_bridge.notes_update(nid, title="MCP Note A1 Updated")
        assert upd["success"] is True
        dlt = await mcp_bridge.notes_delete(nid)
        assert dlt["success"] is True
