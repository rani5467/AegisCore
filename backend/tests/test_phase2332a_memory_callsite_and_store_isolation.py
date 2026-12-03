"""Phase 2.3.3.2A regression tests: ChromaDB call-site correctness & test store isolation."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.core import config
from app.nexus import memory


def test_01_test_nexus_memory_dir_is_isolated_in_tmp():
    """Pytest must redirect NEXUS_MEMORY_DIR to an isolated /tmp directory before import."""
    configured = Path(config.NEXUS_MEMORY_DIR).resolve()
    live_dir = (Path(config.BASE_DIR) / "nexus_memory").resolve()
    assert configured != live_dir
    assert str(configured).startswith("/tmp/aegiscore_test_nexus_memory_")
    assert getattr(memory._client, "_path", str(configured)) != str(live_dir)


@pytest.mark.asyncio
async def test_02_mcp_bridge_store_tool_output_uses_keyword_args_not_output_as_mission_id():
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    from app.services import mcp_bridge

    captured: dict = {}

    def fake_store_tool_output(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs

    fake_output = "80/tcp open http Apache httpd 2.4.49"

    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="tester",
        organization_id="org-2332a",
        workspace_id="ws-2332a",
        organization_role="owner",
        workspace_role="lead",
        scope="workspace",
        lifecycle=lifecycle,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        with patch("app.core.exec_gate.exec_gate", new=AsyncMock(return_value={"output": fake_output})), \
                patch("app.core.request_identity.current_user_name", return_value="tester"), \
                patch("app.services.mcp_bridge.shutil.which", return_value="/usr/bin/nmap"), \
                patch("app.services.mcp_bridge.broadcast", new=AsyncMock()), \
                patch("app.services.mcp_bridge.log_evidence", MagicMock()), \
                patch.object(mcp_bridge.memory, "store_tool_output", side_effect=fake_store_tool_output):
            res = await mcp_bridge.run_tool(
                tool="nmap",
                cmd=["nmap", "-sV", "127.0.0.1"],
                mission_id="mission-mcp-42",
            )
    finally:
        current_tenant_ctx.reset(tok)
        lifecycle.close(reason="test_cleanup")

    assert res == fake_output
    assert captured["args"] == ()
    kw = captured["kwargs"]
    assert kw["mission_id"] == "mission-mcp-42"
    assert kw["organization_id"] == "org-2332a"
    assert kw["workspace_id"] == "ws-2332a"
    assert kw["output"] == fake_output
    assert kw["mission_id"] != fake_output
    assert kw["tool"] == "nmap"
    assert kw["command"] == "nmap -sV 127.0.0.1"
    assert str(kw["step_id"]).startswith("nmap_")


@pytest.mark.asyncio
async def test_03_kali_run_kali_tool_uses_keyword_args_not_output_as_mission_id(monkeypatch):
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    from app.services import kali, mcp_bridge

    captured: dict = {}

    def fake_store_tool_output(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs

    fake_output = "PORT 8080/tcp open http-proxy"
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="tester",
        organization_id="org-2332a",
        workspace_id="ws-2332a",
        organization_role="owner",
        workspace_role="lead",
        scope="workspace",
        lifecycle=lifecycle,
    )
    tok = current_tenant_ctx.set(ctx)
    m_tok = mcp_bridge.set_current_mission_id("mission-kali-77")
    try:
        with patch("app.services.kali.run_subprocess", new=AsyncMock(return_value={"status": "completed", "output": fake_output})), \
                patch.object(kali.memory, "store_tool_output", side_effect=fake_store_tool_output):
            res = await kali.run_kali_tool(["nmap", "-p", "8080", "127.0.0.1"])
    finally:
        mcp_bridge._MISSION_CTX_VAR.reset(m_tok)
        mcp_bridge._TENANT_ACTIVE_MISSIONS.pop(("org-2332a", "ws-2332a"), None)
        current_tenant_ctx.reset(tok)
        lifecycle.close(reason="test_cleanup")

    assert res["output"] == fake_output
    assert captured["args"] == ()
    kw = captured["kwargs"]
    assert kw["mission_id"] == "mission-kali-77"
    assert kw["organization_id"] == "org-2332a"
    assert kw["workspace_id"] == "ws-2332a"
    assert kw["output"] == fake_output
    assert kw["mission_id"] != fake_output
    assert kw["tool"] == "nmap"
    assert kw["command"] == "nmap -p 8080 127.0.0.1"
    assert str(kw["step_id"]).startswith("nmap_")


@pytest.mark.asyncio
async def test_04_blue_team_analyze_metadata_preserves_mission_id(tmp_path, monkeypatch):
    from app.api import blue_team
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx

    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(tmp_path / "evidence_logs"))
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(tmp_path / "uploads"))

    captured_calls: list[dict] = []

    def fake_store_evidence(*args, **kwargs):
        captured_calls.append({"args": args, "kwargs": kwargs})

    fake_user = SimpleNamespace(username="analyst1")
    fake_out = "File Name: sample.jpg\nCreator: Alice"

    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="analyst1",
        organization_id="org-2332a",
        workspace_id="ws-2332a",
        organization_role="analyst",
        workspace_role="operator",
        scope="workspace",
        lifecycle=lifecycle,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        with patch("app.core.paths.check_operation", return_value=None), \
                patch.object(blue_team, "_gated", new=AsyncMock(return_value={"returncode": 0, "stdout": fake_out})), \
                patch.object(memory, "store_evidence", side_effect=fake_store_evidence):
            resp1 = await blue_team.analyze_metadata(
                filepath="/tmp/sample.jpg",
                mission_id="mission-blue-99",
                user=fake_user,
                ctx=ctx,
            )
            resp2 = await blue_team.analyze_metadata(
                filepath="/tmp/sample.jpg",
                mission_id="   ",
                user=fake_user,
                ctx=ctx,
            )
    finally:
        current_tenant_ctx.reset(tok)
        lifecycle.close(reason="test_cleanup")

    assert resp1 == {"status": "success", "output": fake_out}
    assert resp2 == {"status": "success", "output": fake_out}
    assert len(captured_calls) == 2

    c1 = captured_calls[0]
    assert c1["args"] == ()
    assert c1["kwargs"]["mission_id"] == "mission-blue-99"
    assert isinstance(c1["kwargs"]["step_id"], int)
    assert c1["kwargs"]["findings"] == [f"Forensic Metadata for /tmp/sample.jpg:\n{fake_out}"]

    c2 = captured_calls[1]
    assert c2["args"] == ()
    assert c2["kwargs"]["mission_id"] == "ws_ws-2332a"
