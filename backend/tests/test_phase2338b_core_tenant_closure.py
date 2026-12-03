"""Phase 2.3.3.8B regression tests: MCP middleware, Uploads, AuditLog/Terminal, and Blue Team isolation."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import blue_team, terminal
from app.core import config, security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app
from app.services import audit

TEST_DB_PATH = "/tmp/aegiscore_test_phase2338b_closure.db"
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
def _tenant_ctx(org_id: str, ws_id: str, username: str = "u8_alpha", user_id: int = 801):
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role="owner",
        workspace_role="lead",
        scope="workspace",
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        lifecycle.close(reason="test_cleanup")
        current_tenant_ctx.reset(token)


@pytest.fixture
def isolated_8b_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(tmp_path / "uploads"))
    monkeypatch.setenv("AEGISCORE_NOTES_DIR", str(tmp_path / "notes"))
    monkeypatch.setenv("AEGISCORE_COLLABORATION_DIR", str(tmp_path / "collaboration"))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(tmp_path / "evidence_logs"))
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(session, "SessionLocal", IsoSessionLocal)

    blue_team.SCAN_MONITOR.clear()
    blue_team.BLOCK_HISTORY.clear()
    blue_team.DECOY_CONFIG.clear()

    models.Base.metadata.create_all(bind=_engine)
    app.dependency_overrides[session.get_db] = _override_get_db

    db = IsoSessionLocal()
    try:
        for org_id, slug, name in [
            (models.LEGACY_ORG_ID, "default", "Default Org"),
            ("org-8b-alpha", "org-8b-alpha", "Org 8B Alpha"),
            ("org-8b-beta", "org-8b-beta", "Org 8B Beta"),
        ]:
            db.add(models.Organization(id=org_id, slug=slug, name=name, status="active", plan="enterprise"))
        db.flush()

        for ws_id, org_id, slug, name in [
            (models.LEGACY_WS_ID, models.LEGACY_ORG_ID, "default", "Default WS"),
            ("ws-8b-a1", "org-8b-alpha", "a1", "Alpha WS 1"),
            ("ws-8b-a2", "org-8b-alpha", "a2", "Alpha WS 2"),
            ("ws-8b-b1", "org-8b-beta", "b1", "Beta WS 1"),
        ]:
            db.add(models.Workspace(id=ws_id, organization_id=org_id, slug=slug, name=name))
        db.flush()

        pw = security.hash_password("TestPass123!")
        u_alpha = models.User(id=801, username="u8_alpha", hashed_password=pw, role="admin", email="a@8b.local", is_active=True)
        u_beta = models.User(id=802, username="u8_beta", hashed_password=pw, role="admin", email="b@8b.local", is_active=True)
        u_nows = models.User(id=803, username="u8_alpha_nows", hashed_password=pw, role="admin", email="n@8b.local", is_active=True)
        u_inactive = models.User(id=804, username="u8_inactive", hashed_password=pw, role="admin", email="i@8b.local", is_active=False)
        db.add_all([u_alpha, u_beta, u_nows, u_inactive])
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=801, organization_id="org-8b-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=802, organization_id="org-8b-beta", role="owner", status="active"),
            models.OrganizationMembership(user_id=803, organization_id="org-8b-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=804, organization_id="org-8b-alpha", role="owner", status="active"),
            models.WorkspaceMembership(user_id=801, workspace_id="ws-8b-a1", role="lead"),
            models.WorkspaceMembership(user_id=801, workspace_id="ws-8b-a2", role="lead"),
            models.WorkspaceMembership(user_id=802, workspace_id="ws-8b-b1", role="lead"),
            models.WorkspaceMembership(user_id=804, workspace_id="ws-8b-a1", role="lead"),
        ])
        db.commit()
    finally:
        db.close()

    tokens = {
        "alpha": security.create_access_token({"sub": "u8_alpha", "role": "admin"}),
        "beta": security.create_access_token({"sub": "u8_beta", "role": "admin"}),
        "alpha_nows": security.create_access_token({"sub": "u8_alpha_nows", "role": "admin"}),
        "inactive": security.create_access_token({"sub": "u8_inactive", "role": "admin"}),
    }
    try:
        yield TestClient(app), tokens, tmp_path
    finally:
        app.dependency_overrides.clear()
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_mcp_middleware_binds_verified_tenant_context_and_rejects_invalid(isolated_8b_env, monkeypatch):
    client, tokens, _ = isolated_8b_env
    monkeypatch.setattr(config, "MCP_BRIDGE_ENABLED", True)

    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8b-beta", "X-Workspace-ID": "ws-8b-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-8b-alpha"}
    h_spoof = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-beta", "X-Workspace-ID": "ws-8b-b1"}
    h_cross_ws = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-b1"}
    h_inactive = {"Authorization": f"Bearer {tokens['inactive']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a1"}

    # Auth and membership rejection before reaching MCP app
    assert client.post("/mcp/mcp", json={}).status_code == 401
    assert client.post("/mcp/mcp", headers=h_nows, json={}).status_code == 400
    assert client.post("/mcp/mcp", headers=h_spoof, json={}).status_code == 403
    assert client.post("/mcp/mcp", headers=h_cross_ws, json={}).status_code == 403
    assert client.post("/mcp/mcp", headers=h_inactive, json={}).status_code == 403

    # Verify verified TenantContext is bound inside /mcp execution for authorized callers
    observed_scopes = []
    from app.core.tenant_context import get_current_tenant_context
    from app.services import mcp_bridge

    async def _probe_mcp_app(scope, receive, send):
        ctx = get_current_tenant_context()
        observed_scopes.append((
            ctx.username if ctx else None,
            ctx.organization_id if ctx else None,
            ctx.workspace_id if ctx else None,
            ctx.is_valid if ctx else False,
        ))
        # Prove isolated MCP tools now succeed directly under bound middleware context
        res = await mcp_bridge.notes_create(title="MCPNote", content=f"secret_{ctx.workspace_id}")
        listed = await mcp_bridge.notes_list()
        if isinstance(res, str):
            res = json.loads(res)
        if isinstance(listed, str):
            listed = json.loads(listed)
        payload = json.dumps({"created": res, "listed": listed}).encode("utf-8")
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": payload})

    mcp_route = next(r for r in app.router.routes if getattr(r, "path", None) == "/mcp")
    with patch.object(mcp_route, "app", _probe_mcp_app):
        r_a1 = client.post("/mcp/probe", headers=h_a1)
        r_a2 = client.post("/mcp/probe", headers=h_a2)
        r_b1 = client.post("/mcp/probe", headers=h_b1)

    assert r_a1.status_code == 200 and r_a2.status_code == 200 and r_b1.status_code == 200
    assert observed_scopes == [
        ("u8_alpha", "org-8b-alpha", "ws-8b-a1", True),
        ("u8_alpha", "org-8b-alpha", "ws-8b-a2", True),
        ("u8_beta", "org-8b-beta", "ws-8b-b1", True),
    ]
    assert len(r_a1.json()["listed"]["notes"]) == 1 and "ws-8b-a1" in json.dumps(r_a1.json())
    assert len(r_a2.json()["listed"]["notes"]) == 1 and "ws-8b-a1" not in json.dumps(r_a2.json())
    assert len(r_b1.json()["listed"]["notes"]) == 1 and "ws-8b-a1" not in json.dumps(r_b1.json())


def test_02_uploads_isolated_with_legacy_quarantine_and_traversal_block(isolated_8b_env):
    client, tokens, tmp_path = isolated_8b_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8b-beta", "X-Workspace-ID": "ws-8b-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-8b-alpha"}

    # Seed flat legacy upload artifact outside tenants/
    uploads_root = tmp_path / "uploads"
    uploads_root.mkdir(parents=True, exist_ok=True)
    (uploads_root / "legacy_secret.bin").write_bytes(b"LEGACY_UNSCOPED_UPLOAD")

    r_up_a1 = client.post(
        "/api/v1/upload/file",
        headers=h_a1,
        files={"file": ("alpha_only.bin", b"ALPHA_UPLOAD_SECRET", "application/octet-stream")},
        data={"category": "binary"},
    )
    r_up_b1 = client.post(
        "/api/v1/upload/file",
        headers=h_b1,
        files={"file": ("beta_only.bin", b"BETA_UPLOAD_SECRET", "application/octet-stream")},
        data={"category": "binary"},
    )
    assert r_up_a1.status_code == 200 and r_up_a1.json()["workspace_id"] == "ws-8b-a1"
    assert r_up_b1.status_code == 200 and r_up_b1.json()["workspace_id"] == "ws-8b-b1"
    a1_stored = r_up_a1.json()["stored_name"]
    b1_stored = r_up_b1.json()["stored_name"]

    list_a1 = [f["filename"] for f in client.get("/api/v1/upload/list", headers=h_a1).json()["files"]]
    list_a2 = [f["filename"] for f in client.get("/api/v1/upload/list", headers=h_a2).json()["files"]]
    list_b1 = [f["filename"] for f in client.get("/api/v1/upload/list", headers=h_b1).json()["files"]]
    assert list_a1 == [a1_stored]
    assert list_a2 == []
    assert list_b1 == [b1_stored]
    assert "legacy_secret.bin" not in list_a1 + list_a2 + list_b1

    assert client.get(f"/api/v1/upload/download/{a1_stored}", headers=h_a1).content == b"ALPHA_UPLOAD_SECRET"
    assert client.get(f"/api/v1/upload/download/{a1_stored}", headers=h_a2).status_code == 404
    assert client.get(f"/api/v1/upload/download/{a1_stored}", headers=h_b1).status_code == 404
    assert client.get("/api/v1/upload/download/legacy_secret.bin", headers=h_a1).status_code == 404
    assert client.get("/api/v1/upload/download/..%5Clegacy_secret.bin", headers=h_a1).status_code == 403
    assert client.get(f"/api/v1/upload/download/{a1_stored}", headers=h_a2, params={"workspace_id": "ws-8b-a1"}).status_code == 403
    assert client.get("/api/v1/upload/list", headers=h_nows).status_code == 400
    assert client.post("/api/v1/upload/file", headers=h_nows, files={"file": ("x.bin", b"x", "application/octet-stream")}).status_code == 400
    assert client.get("/api/v1/upload/list").status_code == 401


@pytest.mark.asyncio
async def test_03_audit_log_terminal_exec_history_and_background_suggest_isolated(isolated_8b_env):
    client, tokens, _ = isolated_8b_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8b-beta", "X-Workspace-ID": "ws-8b-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-8b-alpha"}

    # Seed untagged legacy AuditLog row (must stay quarantined from tenant history queries)
    db = IsoSessionLocal()
    try:
        db.add(models.AuditLog(
            username="u8_alpha",
            action="terminal_exec",
            command="whoami_legacy",
            status="success",
            organization_id=None,
            workspace_id=None,
        ))
        db.commit()
    finally:
        db.close()

    # Direct audit helper: populates tenant inside active context, leaves (None, None) without context
    with _tenant_ctx("org-8b-alpha", "ws-8b-a1"):
        audit.audit_event("u8_alpha", "test:scoped", {"target": "10.0.0.1"})
    audit.audit_event("system", "test:boot", {"target": "local"})

    bg_contexts = []
    from app.core.tenant_context import get_current_tenant_context
    from app.services import ai_service

    async def _fake_gemma(prompt):
        ctx = get_current_tenant_context()
        bg_contexts.append((ctx.organization_id if ctx else None, ctx.workspace_id if ctx else None))
        return {"response": "next", "command": "nmap -p 80"}

    broadcast_calls = []

    async def _fake_broadcast(*args, **kwargs):
        broadcast_calls.append((args[0] if args else None, kwargs.get("organization_id"), kwargs.get("workspace_id")))
        return 1

    with patch("app.core.exec_gate.exec_gate", new=AsyncMock(return_value={"status": "success", "output": "open 80"})), \
         patch.object(ai_service, "call_local_gemma", new=_fake_gemma), \
         patch.object(terminal, "broadcast", new=_fake_broadcast):
        r1 = client.post("/api/v1/terminal/exec", headers=h_a1, json={"command": "nmap 10.1.1.1"})
        r2 = client.post("/api/v1/terminal/exec", headers=h_b1, json={"command": "curl http://10.2.2.2"})
        assert r1.status_code == 200 and r2.status_code == 200
        assert client.post("/api/v1/terminal/exec", headers=h_nows, json={"command": "ls"}).status_code == 400
        assert client.post("/api/v1/terminal/exec", headers=h_a2, json={"command": "ls", "workspace_id": "ws-8b-a1"}).status_code == 403

        # Verify background suggestion task revalidates context and preserves tenant scope
        await terminal._suggest_with_verified_context("nmap 10.1.1.1", "open", 801, "org-8b-alpha", "ws-8b-a1")
        assert ("org-8b-alpha", "ws-8b-a1") in bg_contexts
        assert ("terminal", "org-8b-alpha", "ws-8b-a1") in broadcast_calls

        # Terminal history strictly isolated per workspace even for admin users
        hist_a1 = [e["command"] for e in client.get("/api/v1/terminal/history", headers=h_a1).json()["history"]]
        hist_a2 = [e["command"] for e in client.get("/api/v1/terminal/history", headers=h_a2).json()["history"]]
        hist_b1 = [e["command"] for e in client.get("/api/v1/terminal/history", headers=h_b1).json()["history"]]
        assert hist_a1 == ["nmap 10.1.1.1"]
        assert hist_a2 == []
        assert hist_b1 == ["curl http://10.2.2.2"]
        assert "whoami_legacy" not in hist_a1 + hist_a2 + hist_b1
        assert client.get("/api/v1/terminal/history", headers=h_nows).status_code == 400
        assert client.get("/api/v1/terminal/history", headers=h_a2, params={"workspace_id": "ws-8b-a1"}).status_code == 403

        # Revoke membership -> background task fails closed and does NOT invoke LLM/broadcast
        prev_bg_len = len(bg_contexts)
        db = IsoSessionLocal()
        try:
            db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == 801,
                models.WorkspaceMembership.workspace_id == "ws-8b-a1",
            ).delete()
            db.commit()
        finally:
            db.close()
        await terminal._suggest_with_verified_context("nmap 10.1.1.1", "open", 801, "org-8b-alpha", "ws-8b-a1")
        assert len(bg_contexts) == prev_bg_len
        assert client.get("/api/v1/terminal/history", headers=h_a1).status_code == 403

    db = IsoSessionLocal()
    try:
        scoped_row = db.query(models.AuditLog).filter(models.AuditLog.action == "test:scoped").first()
        boot_row = db.query(models.AuditLog).filter(models.AuditLog.action == "test:boot").first()
        assert (scoped_row.organization_id, scoped_row.workspace_id) == ("org-8b-alpha", "ws-8b-a1")
        assert (boot_row.organization_id, boot_row.workspace_id) == (None, None)
    finally:
        db.close()


@pytest.mark.asyncio
async def test_04_blue_team_alerts_state_forensics_and_broadcast_isolated(isolated_8b_env):
    client, tokens, tmp_path = isolated_8b_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8b-alpha", "X-Workspace-ID": "ws-8b-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8b-beta", "X-Workspace-ID": "ws-8b-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-8b-alpha"}

    # Upload an artifact in A1 and another in B1 for forensic metadata containment check
    up_a1 = client.post(
        "/api/v1/upload/file",
        headers=h_a1,
        files={"file": ("evidence_a1.txt", b"a1-data", "text/plain")},
    ).json()["filepath"]
    up_b1 = client.post(
        "/api/v1/upload/file",
        headers=h_b1,
        files={"file": ("evidence_b1.txt", b"b1-data", "text/plain")},
    ).json()["filepath"]

    # Seed a legacy alert to prove quarantine
    db = IsoSessionLocal()
    try:
        db.add(models.Alert(
            id="legacy_alert_8b",
            workspace_id=models.LEGACY_WS_ID,
            severity="high",
            type="legacy",
            source_ip="10.250.0.1",
            description="legacy alert",
            status="new",
        ))
        db.commit()
    finally:
        db.close()

    broadcast_calls = []

    async def _capture_broadcast(*args, **kwargs):
        broadcast_calls.append((kwargs.get("organization_id"), kwargs.get("workspace_id")))
        return 1

    with patch.object(blue_team, "_gated", new=AsyncMock(return_value={"stdout": "EXIF OK", "returncode": 0})), \
         patch.object(blue_team.ai_service, "call_local_gemma", new=AsyncMock(return_value={"response": '{"score": 95, "reasoning": "attack"}'})), \
         patch.object(blue_team, "broadcast", new=_capture_broadcast), \
         patch("app.nexus.memory.store_evidence") as mock_store_ev:

        assert client.post("/api/v1/blue/analyze-log", headers=h_a1, json={"log": "Failed password from 10.1.1.10"}).status_code == 200
        assert client.post("/api/v1/blue/firewall/block", headers=h_a1, json={"ip": "10.1.1.11"}).status_code == 200
        assert client.post("/api/v1/blue/decoys/toggle", headers=h_a1, json={"decoy_id": "web"}).status_code == 200
        assert client.post("/api/v1/blue/emergency-lockdown", headers=h_a1).status_code == 200
        assert client.post("/api/v1/blue/monitor", headers=h_a1, json={"log": "scan port 80 from 10.1.1.12"}).status_code == 200
        assert client.post("/api/v1/blue/monitor", headers=h_b1, json={"log": "scan port 22 from 10.2.2.12"}).status_code == 200

        # Workspace missing rejection
        assert client.post("/api/v1/blue/analyze-log", headers=h_nows, json={"log": "Failed password"}).status_code == 400
        assert client.post("/api/v1/blue/monitor", headers=h_nows, json={"log": "10.1.1.1"}).status_code == 400
        assert client.get("/api/v1/blue/decoys", headers=h_nows).status_code == 400

        # State isolation: DECOY_CONFIG, BLOCK_HISTORY, SCAN_MONITOR
        a2_decoys = {d["id"]: d["active"] for d in client.get("/api/v1/blue/decoys", headers=h_a2).json()["decoys"]}
        assert a2_decoys["web"] is False
        assert "10.1.1.11" in blue_team.BLOCK_HISTORY.get(("org-8b-alpha", "ws-8b-a1"), set())
        assert "10.1.1.11" not in blue_team.BLOCK_HISTORY.get(("org-8b-alpha", "ws-8b-a2"), set())
        assert "10.1.1.12" in blue_team.SCAN_MONITOR.get(("org-8b-alpha", "ws-8b-a1"), {})
        assert "10.1.1.12" not in blue_team.SCAN_MONITOR.get(("org-8b-alpha", "ws-8b-a2"), {})

        # Broadcast calls strictly carry tenant coordinates (never unscoped)
        assert ("org-8b-alpha", "ws-8b-a1") in broadcast_calls
        assert ("org-8b-beta", "ws-8b-b1") in broadcast_calls
        assert all(org and ws for org, ws in broadcast_calls)

        # Forensic metadata: tenant path containment + tenant-scoped store_evidence
        with patch("app.core.paths.check_operation"):
            assert client.post("/api/v1/blue/forensic/metadata", headers=h_a1, params={"filepath": up_a1, "mission_id": "m_a1"}).status_code == 200
            mock_store_ev.assert_called_once()
            assert mock_store_ev.call_args.kwargs["organization_id"] == "org-8b-alpha"
            assert mock_store_ev.call_args.kwargs["workspace_id"] == "ws-8b-a1"

            # Cross-tenant artifact path denied (403)
            r_cross_meta = client.post("/api/v1/blue/forensic/metadata", headers=h_a1, params={"filepath": up_b1, "mission_id": "m_a1"})
            assert r_cross_meta.status_code == 403

    # Alerts visible via SOC API strictly within each workspace
    alerts_a1 = client.get("/api/v1/soc/alerts", headers=h_a1).json()["alerts"]
    alerts_a2 = client.get("/api/v1/soc/alerts", headers=h_a2).json()["alerts"]
    alerts_b1 = client.get("/api/v1/soc/alerts", headers=h_b1).json()["alerts"]
    assert len(alerts_a1) == 5
    assert alerts_a2 == []
    assert [a["source_ip"] for a in alerts_b1] == ["10.2.2.12"]
