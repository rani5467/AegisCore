"""Phase 2.3.3.7B regression tests: Tenant isolation for evidence_log, AI prompt injection, reports, MCP, and red_team."""

from __future__ import annotations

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

from app.api import red_team
from app.core import security
from app.core.tenant_context import (
    ContextLifecycle,
    TenantContext,
    current_tenant_ctx,
    get_current_tenant_context,
)
from app.db import models, session
from app.main import app
from app.services import ai_service, ctf_logger, mcp_bridge, report_generator

TEST_DB_PATH = "/tmp/aegiscore_test_phase2337_evidence.db"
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
def _tenant_ctx(org_id: str | None, ws_id: str | None, user_id: int = 981):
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
def isolated_evidence_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)

    evidence_root = tmp_path / "evidence_logs"
    evidence_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(evidence_root))

    reports_dir = tmp_path / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(report_generator, "REPORTS_DIR", str(reports_dir))

    # Plant legacy unscoped evidence_log.md files in tmp_path to prove quarantine
    legacy_log = tmp_path / "evidence_log.md"
    legacy_content = (
        "# Legacy Log\nHeader\n| h |\n| --- |\n"
        "| 2026-01-01 | PWN | legacy-host | LEGACY_TOP_SECRET_EVIDENCE |\n"
    )
    legacy_log.write_text(legacy_content, encoding="utf-8")
    monkeypatch.setattr(ctf_logger, "LOG_FILE", str(legacy_log))
    monkeypatch.setattr(mcp_bridge, "EVIDENCE_LOG", str(legacy_log))

    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    monkeypatch.setattr(session, "SessionLocal", IsoSessionLocal)

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2337_pw")
        db.add_all([
            models.Organization(id="org-e-alpha", slug="org-e-alpha", name="Alpha", status="active"),
            models.Organization(id="org-e-beta", slug="org-e-beta", name="Beta", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id="ws-e-a1", organization_id="org-e-alpha", slug="ws-e-a1", name="Alpha WS 1"),
            models.Workspace(id="ws-e-a2", organization_id="org-e-alpha", slug="ws-e-a2", name="Alpha WS 2"),
            models.Workspace(id="ws-e-b1", organization_id="org-e-beta", slug="ws-e-b1", name="Beta WS 1"),
        ])
        db.flush()
        u_alpha = models.User(
            id=981, username="e_alpha", hashed_password=pwd_hash, role="admin",
            default_org_id="org-e-alpha", default_ws_id="ws-e-a1", is_active=True,
        )
        u_alpha_nows = models.User(
            id=982, username="e_alpha_nows", hashed_password=pwd_hash, role="admin",
            default_org_id="org-e-alpha", default_ws_id=None, is_active=True,
        )
        u_beta = models.User(
            id=983, username="e_beta", hashed_password=pwd_hash, role="admin",
            default_org_id="org-e-beta", default_ws_id="ws-e-b1", is_active=True,
        )
        db.add_all([u_alpha, u_alpha_nows, u_beta])
        db.flush()
        db.add_all([
            models.OrganizationMembership(user_id=981, organization_id="org-e-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=982, organization_id="org-e-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=983, organization_id="org-e-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=981, workspace_id="ws-e-a1", role="lead"),
            models.WorkspaceMembership(user_id=981, workspace_id="ws-e-a2", role="lead"),
            models.WorkspaceMembership(user_id=982, workspace_id="ws-e-a1", role="lead"),
            models.WorkspaceMembership(user_id=982, workspace_id="ws-e-a2", role="lead"),
            models.WorkspaceMembership(user_id=983, workspace_id="ws-e-b1", role="lead"),
        ])
        db.commit()
        tokens = {
            "alpha": security.create_access_token({"sub": "e_alpha", "role": "admin"}),
            "alpha_nows": security.create_access_token({"sub": "e_alpha_nows", "role": "admin"}),
            "beta": security.create_access_token({"sub": "e_beta", "role": "admin"}),
        }
        yield TestClient(app), tokens, tmp_path, legacy_log, legacy_content
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        session.SessionLocal = orig_session_local
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_tenant_partitioned_storage_redaction_and_legacy_quarantine(isolated_evidence_env):
    _client, _tokens, _tmp_path, legacy_log, legacy_content = isolated_evidence_env

    secret_api_key = "AIzaSyD-1234567890ABCDEFGHIJKLMNOPQRSTUV"
    with _tenant_ctx("org-e-alpha", "ws-e-a1"):
        p_a1 = Path(ctf_logger.get_tenant_evidence_log_path())
        ctf_logger.log_evidence("Scan", "10.10.10.10", f"sshpass -p SuperSecret99 ssh root@10.10.10.10 {secret_api_key}")
        mcp_bridge.log_evidence("curl", f"curl -H 'Authorization: Bearer {secret_api_key}' http://10.10.10.10", "WS_A1_TOOL_OUTPUT")
        a1_recent = "\n".join(ctf_logger.get_recent_evidence(limit=10))

    with _tenant_ctx("org-e-alpha", "ws-e-a2"):
        p_a2 = Path(ctf_logger.get_tenant_evidence_log_path())
        ctf_logger.log_evidence("Scan", "10.10.10.10", "WS_A2_CLEAN_EVIDENCE")
        a2_recent = "\n".join(ctf_logger.get_recent_evidence(limit=10))

    with _tenant_ctx("org-e-beta", "ws-e-b1"):
        p_b1 = Path(ctf_logger.get_tenant_evidence_log_path())
        assert ctf_logger.get_recent_evidence(limit=10) == []

    assert len({p_a1, p_a2, p_b1}) == 3
    disk_a1 = p_a1.read_text(encoding="utf-8")
    assert "SuperSecret99" not in disk_a1
    assert secret_api_key not in disk_a1
    assert "WS_A1_TOOL_OUTPUT" in disk_a1
    assert "WS_A2_CLEAN_EVIDENCE" not in a1_recent
    assert "WS_A1_TOOL_OUTPUT" not in a2_recent
    assert "LEGACY_TOP_SECRET_EVIDENCE" not in a1_recent
    assert "LEGACY_TOP_SECRET_EVIDENCE" not in a2_recent
    # Legacy file untouched
    assert legacy_log.read_text(encoding="utf-8") == legacy_content


@pytest.mark.asyncio
async def test_02_ai_service_prompt_isolation_and_no_global_fallback(isolated_evidence_env, monkeypatch):
    _client, _tokens, _tmp_path, _legacy_log, _legacy_content = isolated_evidence_env

    captured_prompts = []

    async def _fake_local_gemma(enriched_message: str):
        captured_prompts.append(enriched_message)
        return {"response": "ok", "thought": "ok"}

    monkeypatch.setattr(ai_service.local_gemma_agent, "call_local_gemma", _fake_local_gemma)

    with _tenant_ctx("org-e-alpha", "ws-e-a1"):
        ctf_logger.log_evidence("Finding", "10.1.1.1", "ALPHA_WS1_ONLY_SIGNAL")
        await ai_service.call_local_gemma("q-a1")
        assert "ALPHA_WS1_ONLY_SIGNAL" in captured_prompts[-1]
        assert "LEGACY_TOP_SECRET_EVIDENCE" not in captured_prompts[-1]

    with _tenant_ctx("org-e-alpha", "ws-e-a2"):
        await ai_service.call_local_gemma("q-a2")
        assert "ALPHA_WS1_ONLY_SIGNAL" not in captured_prompts[-1]
        assert "LEGACY_TOP_SECRET_EVIDENCE" not in captured_prompts[-1]
        assert "--- EVIDENCE LOG ---\nNone" in captured_prompts[-1]

    # Missing or org-only TenantContext must inject "None" (compatible with test_phase12, zero leak)
    await ai_service.call_local_gemma("q-noctx")
    assert "--- EVIDENCE LOG ---\nNone" in captured_prompts[-1]
    assert "ALPHA_WS1_ONLY_SIGNAL" not in captured_prompts[-1]

    with _tenant_ctx("org-e-alpha", None):
        await ai_service.call_local_gemma("q-orgonly")
        assert "--- EVIDENCE LOG ---\nNone" in captured_prompts[-1]

    with _tenant_ctx("org-e-alpha", "ws-e-a1") as (_ctx, lc):
        lc.close(reason="expired")
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            await ai_service.call_local_gemma("q-expired")


@pytest.mark.asyncio
async def test_03_report_export_api_and_mcp_enforce_tenant_evidence_dir(isolated_evidence_env):
    client, tokens, _tmp_path, legacy_log, _legacy_content = isolated_evidence_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-e-alpha", "X-Workspace-ID": "ws-e-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-e-alpha", "X-Workspace-ID": "ws-e-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-e-beta", "X-Workspace-ID": "ws-e-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-e-alpha"}

    with _tenant_ctx("org-e-alpha", "ws-e-a1"):
        p_a1 = ctf_logger.get_tenant_evidence_log_path()
        ctf_logger.log_evidence("Exploit", "10.0.0.5", "WS_A1_EXPORT_MARKER")
    with _tenant_ctx("org-e-alpha", "ws-e-a2"):
        ctf_logger.log_evidence("Exploit", "10.0.0.6", "WS_A2_EXPORT_MARKER")

    # API exports only active workspace's own log
    res_a1 = client.post("/api/v1/report/evidence", headers=h_a1, json={})
    assert res_a1.status_code == 200
    rep_a1_path = json.loads(res_a1.json()["result"])["path"]
    rep_a1_text = Path(rep_a1_path).read_text(encoding="utf-8")
    assert "WS_A1_EXPORT_MARKER" in rep_a1_text
    assert "WS_A2_EXPORT_MARKER" not in rep_a1_text
    assert "LEGACY_TOP_SECRET_EVIDENCE" not in rep_a1_text

    # Arbitrary path targeting another tenant's log or legacy log is rejected (403)
    assert client.post("/api/v1/report/evidence", headers=h_a2, json={"evidence_log_path": p_a1}).status_code == 403
    assert client.post("/api/v1/report/evidence", headers=h_b1, json={"evidence_log_path": str(legacy_log)}).status_code == 403
    assert client.post("/api/v1/report/evidence", headers=h_a2, json={"workspace_id": "ws-e-a1"}).status_code == 403
    assert client.post("/api/v1/report/evidence", headers=h_nows, json={}).status_code == 400
    assert client.post("/api/v1/report/evidence", json={}).status_code == 401

    # MCP generate_evidence_report fails closed without context & across tenants
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.generate_evidence_report()

    with _tenant_ctx("org-e-alpha", "ws-e-a2"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            await mcp_bridge.generate_evidence_report(p_a1)
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            await mcp_bridge.generate_evidence_report(str(legacy_log))
        ok_mcp = json.loads(await mcp_bridge.generate_evidence_report())
        assert ok_mcp["workspace_id"] == "ws-e-a2"
        assert "WS_A2_EXPORT_MARKER" in Path(ok_mcp["path"]).read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_04_fail_closed_direct_calls_and_run_tool_no_fallback(isolated_evidence_env, caplog):
    _client, _tokens, _tmp_path, legacy_log, legacy_content = isolated_evidence_env

    # Direct calls without context fail closed
    for fn in (
        lambda: ctf_logger.log_evidence("Cat", "Src", "Data"),
        lambda: ctf_logger.log_flag("10.0.0.1", "root", "FLAG{nope}"),
        lambda: ctf_logger.get_recent_evidence(),
        lambda: mcp_bridge.log_evidence("nmap", "nmap 10.0.0.1", "out"),
    ):
        with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
            fn()

    # run_tool without active TenantContext fails closed before executing or touching legacy file
    with patch("app.core.exec_gate.exec_gate", new=AsyncMock(return_value={"output": "SECRET_RAW_TOOL_OUT"})) as mock_gate, \
            patch("app.core.request_identity.current_user_name", return_value="tester"), \
            patch("app.services.mcp_bridge.shutil.which", return_value="/usr/bin/nmap"), \
            patch("app.services.mcp_bridge.broadcast", new=AsyncMock()), \
            patch("app.services.mcp_bridge.memory.store_tool_output"):
        with caplog.at_level("WARNING"):
            with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
                await mcp_bridge.run_tool("nmap", ["nmap", "10.0.0.1"])
        mock_gate.assert_not_awaited()
        assert "SECRET_RAW_TOOL_OUT" not in caplog.text
        assert legacy_log.read_text(encoding="utf-8") == legacy_content

        # Expired TenantContext must NOT be swallowed silently by run_tool
        with _tenant_ctx("org-e-alpha", "ws-e-a1") as (_ctx, lc):
            lc.close(reason="expired_for_run_tool")
            with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
                await mcp_bridge.run_tool("nmap", ["nmap", "10.0.0.1"])


def test_05_red_team_evidence_endpoints_require_workspace_and_propagate_verified_bg_ctx(isolated_evidence_env):
    client, tokens, _tmp_path, legacy_log, legacy_content = isolated_evidence_env
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-e-alpha", "X-Workspace-ID": "ws-e-a2"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-e-alpha"}

    # Missing auth / workspace-less context rejected
    assert client.post("/api/v1/red/capture", json={"target": "10.0.0.1", "user": "root", "flag": "FLAG{x}"}).status_code == 401
    assert client.post("/api/v1/red/capture", headers=h_nows, json={"target": "10.0.0.1", "user": "root", "flag": "FLAG{x}"}).status_code == 400
    assert client.post("/api/v1/red/nmap", headers=h_nows, json={"target": "127.0.0.1"}).status_code == 400
    assert client.post("/api/v1/red/airecon", headers=h_nows, json={"target": "127.0.0.1"}).status_code == 400

    # submit_flag logs strictly to active tenant workspace
    r_flag = client.post(
        "/api/v1/red/capture",
        headers=h_a2,
        json={"target": "10.9.9.9", "user": "root", "flag": "FLAG{ws_a2_captured}"},
    )
    assert r_flag.status_code == 200
    with _tenant_ctx("org-e-alpha", "ws-e-a2"):
        a2_log_text = Path(ctf_logger.get_tenant_evidence_log_path()).read_text(encoding="utf-8")
        assert "FLAG{ws_a2_captured}" in a2_log_text
    with _tenant_ctx("org-e-alpha", "ws-e-a1"):
        assert ctf_logger.get_recent_evidence(limit=10) == []

    # trigger_airecon and nmap_scan propagate verified background_tenant_context to background tasks
    seen_bg_scopes = []

    async def fake_pipeline(target: str):
        ctx = get_current_tenant_context()
        seen_bg_scopes.append(("airecon", ctx.is_valid if ctx else False, ctx.organization_id if ctx else None, ctx.workspace_id if ctx else None))
        ctf_logger.log_evidence("AIRecon", target, "BG_AIRECON_A2")

    async def fake_chain(target: str, ports):
        ctx = get_current_tenant_context()
        seen_bg_scopes.append(("autochain", ctx.is_valid if ctx else False, ctx.organization_id if ctx else None, ctx.workspace_id if ctx else None))
        ctf_logger.log_evidence("Recon Chain", target, "BG_AUTOCHAIN_A2")

    with patch.object(red_team, "run_airecon_pipeline", side_effect=fake_pipeline), \
            patch.object(red_team, "auto_chain_recon", side_effect=fake_chain), \
            patch.object(red_team, "gated_kali", new=AsyncMock(return_value={"status": "success", "output": "", "command": "nmap", "elapsed": 1})):
        r_ai = client.post("/api/v1/red/airecon", headers=h_a2, json={"target": "127.0.0.1"})
        assert r_ai.status_code == 200
        r_nm = client.post("/api/v1/red/nmap", headers=h_a2, json={"target": "127.0.0.1"})
        assert r_nm.status_code == 200

    assert ("airecon", True, "org-e-alpha", "ws-e-a2") in seen_bg_scopes
    assert ("autochain", True, "org-e-alpha", "ws-e-a2") in seen_bg_scopes

    with _tenant_ctx("org-e-alpha", "ws-e-a2"):
        text_after = Path(ctf_logger.get_tenant_evidence_log_path()).read_text(encoding="utf-8")
        assert "BG_AIRECON_A2" in text_after
        assert "BG_AUTOCHAIN_A2" in text_after
    assert legacy_log.read_text(encoding="utf-8") == legacy_content
