"""Phase 2.3.3.8C-1 regression tests: TaskManager, ProcessManager, LAST_MISSION_CHAINS, and CURRENT_MISSION_ID isolation."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import contextmanager
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app
from app.nexus import attack_chain
from app.nexus.models import AttackChain, ChainEdge, MissionState
from app.services import kali, mcp_bridge, process_manager_service as pms, task_manager

TEST_DB_PATH = "/tmp/aegiscore_test_phase2338c1_isolation.db"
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
def _tenant_ctx(org_id: str, ws_id: str, username: str = "u8c1_alpha", user_id: int = 811):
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
def isolated_8c1_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(tmp_path / "evidence_logs"))
    monkeypatch.setattr(session, "SessionLocal", IsoSessionLocal)

    task_manager.manager.tasks.clear()
    with pms._registry_lock:
        pms._active_processes.clear()
    pms._advanced_cache._caches.clear()
    pms._advanced_cache._stats_by_tenant.clear()
    with pms._process_pool._lock:
        pms._process_pool._results.clear()
    attack_chain._MISSION_CHAINS_BY_TENANT.clear()
    mcp_bridge._TENANT_ACTIVE_MISSIONS.clear()

    models.Base.metadata.create_all(bind=_engine)
    app.dependency_overrides[session.get_db] = _override_get_db

    db = IsoSessionLocal()
    try:
        for org_id, slug, name in [
            ("org-8c1-alpha", "org-8c1-alpha", "Org 8C1 Alpha"),
            ("org-8c1-beta", "org-8c1-beta", "Org 8C1 Beta"),
        ]:
            db.add(models.Organization(id=org_id, slug=slug, name=name, status="active", plan="enterprise"))
        db.flush()

        for ws_id, org_id, slug, name in [
            ("ws-8c1-a1", "org-8c1-alpha", "a1", "Alpha WS 1"),
            ("ws-8c1-a2", "org-8c1-alpha", "a2", "Alpha WS 2"),
            ("ws-8c1-b1", "org-8c1-beta", "b1", "Beta WS 1"),
        ]:
            db.add(models.Workspace(id=ws_id, organization_id=org_id, slug=slug, name=name))
        db.flush()

        pw = security.hash_password("TestPass123!")
        db.add_all([
            models.User(id=811, username="u8c1_alpha", hashed_password=pw, role="admin", email="a@8c1.local", is_active=True),
            models.User(id=812, username="u8c1_beta", hashed_password=pw, role="admin", email="b@8c1.local", is_active=True),
            models.User(id=813, username="u8c1_nows", hashed_password=pw, role="admin", email="n@8c1.local", is_active=True),
            models.User(id=814, username="u8c1_analyst", hashed_password=pw, role="analyst", email="an@8c1.local", is_active=True),
        ])
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=811, organization_id="org-8c1-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=812, organization_id="org-8c1-beta", role="owner", status="active"),
            models.OrganizationMembership(user_id=813, organization_id="org-8c1-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=814, organization_id="org-8c1-alpha", role="analyst", status="active"),
            models.WorkspaceMembership(user_id=811, workspace_id="ws-8c1-a1", role="lead"),
            models.WorkspaceMembership(user_id=811, workspace_id="ws-8c1-a2", role="lead"),
            models.WorkspaceMembership(user_id=812, workspace_id="ws-8c1-b1", role="lead"),
            models.WorkspaceMembership(user_id=814, workspace_id="ws-8c1-a1", role="viewer"),
        ])
        db.commit()
    finally:
        db.close()

    tokens = {
        "alpha": security.create_access_token({"sub": "u8c1_alpha", "role": "admin"}),
        "beta": security.create_access_token({"sub": "u8c1_beta", "role": "admin"}),
        "nows": security.create_access_token({"sub": "u8c1_nows", "role": "admin"}),
        "analyst": security.create_access_token({"sub": "u8c1_analyst", "role": "analyst"}),
    }
    try:
        yield TestClient(app), tokens, tmp_path
    finally:
        app.dependency_overrides.clear()
        task_manager.manager.tasks.clear()
        with pms._registry_lock:
            pms._active_processes.clear()
        pms._advanced_cache._caches.clear()
        pms._advanced_cache._stats_by_tenant.clear()
        with pms._process_pool._lock:
            pms._process_pool._results.clear()
        attack_chain._MISSION_CHAINS_BY_TENANT.clear()
        mcp_bridge._TENANT_ACTIVE_MISSIONS.clear()
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


@pytest.mark.asyncio
async def test_01_task_manager_strict_tenant_ownership_and_mcp_gate(isolated_8c1_env):
    async def _noop(val: str):
        return val

    # Creating or reading tasks without context or explicit tenant fails closed
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await task_manager.manager.create_task("bad", "id", _noop("x"))
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        task_manager.manager.get_task("missing")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.get_task_status("missing")

    with _tenant_ctx("org-8c1-alpha", "ws-8c1-a1"):
        tid_a1 = await task_manager.manager.create_task("nmap", "nmap 10.1.1.1", _noop("SECRET_A1_OUTPUT"))
        await asyncio.sleep(0.02)
        assert task_manager.manager.get_task(tid_a1)["output"] == "SECRET_A1_OUTPUT"
        assert len(task_manager.manager.list_tasks()) == 1
        assert (await mcp_bridge.get_task_status(tid_a1))["output"] == "SECRET_A1_OUTPUT"

    # Cross-workspace (A2) and cross-org (B1) cannot read A1's task directly or via MCP
    with _tenant_ctx("org-8c1-alpha", "ws-8c1-a2"):
        assert task_manager.manager.get_task(tid_a1) is None
        assert task_manager.manager.list_tasks() == []
        assert "not found" in (await mcp_bridge.get_task_status(tid_a1)).lower()

    with _tenant_ctx("org-8c1-beta", "ws-8c1-b1", username="u8c1_beta", user_id=812):
        assert task_manager.manager.get_task(tid_a1) is None
        assert task_manager.manager.list_tasks() == []
        assert "not found" in (await mcp_bridge.get_task_status(tid_a1)).lower()


@pytest.mark.asyncio
async def test_02_process_manager_no_psutil_host_leak_and_strict_signal_cache_isolation(isolated_8c1_env, monkeypatch):
    client, tokens, _ = isolated_8c1_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8c1-beta", "X-Workspace-ID": "ws-8c1-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['nows']}", "X-Organization-ID": "org-8c1-alpha"}
    h_analyst = {"Authorization": f"Bearer {tokens['analyst']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a1"}

    # Empty workspace NEVER falls back to host OS psutil processes
    assert client.get("/api/v1/processes/list", headers=h_a1).json() == {"processes": [], "count": 0}
    assert client.get("/api/v1/processes/status/1", headers=h_a1).json() == {"error": "Process 1 not found"}
    assert client.get("/api/v1/processes/list", headers=h_nows).status_code == 400
    assert client.get("/api/v1/processes/list").status_code == 401

    # System/internal process registered outside tenant context stays invisible & untouchable by tenants
    pms.register_process(91001, "internal-daemon-only", process_obj=None)
    assert client.get("/api/v1/processes/list", headers=h_a1).json()["processes"] == []
    assert "not found" in client.get("/api/v1/processes/status/91001", headers=h_a1).json().get("error", "").lower()

    # Register processes in A1 and B1
    pms.register_process(92001, "nmap --secret-a1 10.1.0.1", organization_id="org-8c1-alpha", workspace_id="ws-8c1-a1")
    pms.register_process(92002, "nmap --secret-b1 10.2.0.1", organization_id="org-8c1-beta", workspace_id="ws-8c1-b1")

    a1_list = client.get("/api/v1/processes/list", headers=h_a1).json()["processes"]
    a2_list = client.get("/api/v1/processes/list", headers=h_a2).json()["processes"]
    b1_list = client.get("/api/v1/processes/list", headers=h_b1).json()["processes"]
    assert [p["pid"] for p in a1_list] == [92001]
    assert a2_list == []
    assert [p["pid"] for p in b1_list] == [92002]

    # Cross-tenant signals & AI/MCP inspections denied cleanly; P1-G role separation intact
    killed_signals = []
    monkeypatch.setattr(pms.os, "kill", lambda pid, sig: killed_signals.append((pid, sig)))

    assert client.post("/api/v1/processes/pause/92001", headers=h_analyst).status_code == 403
    assert "not a managed process" in client.post("/api/v1/processes/pause/92001", headers=h_a2).json().get("error", "").lower()
    assert "not a managed process" in client.post("/api/v1/processes/resume/92001", headers=h_b1).json().get("error", "").lower()
    assert "not found" in client.post("/api/v1/processes/terminate/92001", headers=h_b1).json().get("error", "").lower()
    assert killed_signals == []

    # Same-tenant admin signal succeeds
    assert client.post("/api/v1/processes/pause/92001", headers=h_a1).json().get("success") is True
    assert killed_signals == [(92001, pms.signal.SIGSTOP)]

    # MCP process tools fail closed without context & stay tenant-scoped
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.list_active_processes()
    with _tenant_ctx("org-8c1-alpha", "ws-8c1-a2"):
        assert json.loads(await mcp_bridge.list_active_processes()) == []
        assert "not found" in (await mcp_bridge.get_process_status(92001)).lower()
        assert "error" in json.loads(await mcp_bridge.terminate_process(92001))

    # Cache & ProcessPool task results strictly isolated per tenant
    pms._advanced_cache.set("shared_cmd", "ALPHA_CACHED_SECRET", organization_id="org-8c1-alpha", workspace_id="ws-8c1-a1")
    assert pms._advanced_cache.get("shared_cmd", organization_id="org-8c1-alpha", workspace_id="ws-8c1-a1") == "ALPHA_CACHED_SECRET"
    assert pms._advanced_cache.get("shared_cmd", organization_id="org-8c1-alpha", workspace_id="ws-8c1-a2") is None
    assert pms._advanced_cache.get("shared_cmd", organization_id="org-8c1-beta", workspace_id="ws-8c1-b1") is None

    tid_cache_a1 = pms.execute_command_async("shared_cmd", use_cache=True, organization_id="org-8c1-alpha", workspace_id="ws-8c1-a1")
    assert client.get(f"/api/v1/process/get-task-result/{tid_cache_a1}", headers=h_a1).json()["output"] == "ALPHA_CACHED_SECRET"
    assert client.get(f"/api/v1/process/get-task-result/{tid_cache_a1}", headers=h_a2).json() == {"status": "pending", "task_id": tid_cache_a1}
    assert client.get(f"/api/v1/process/get-task-result/{tid_cache_a1}", headers=h_b1).json() == {"status": "pending", "task_id": tid_cache_a1}
    assert client.post("/api/v1/process/clear-cache", headers=h_b1).status_code == 200
    assert pms._advanced_cache.get("shared_cmd", organization_id="org-8c1-alpha", workspace_id="ws-8c1-a1") == "ALPHA_CACHED_SECRET"


def test_03_attack_chains_snapshot_and_graph_chains_isolated(isolated_8c1_env):
    client, tokens, _ = isolated_8c1_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8c1-beta", "X-Workspace-ID": "ws-8c1-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['nows']}", "X-Organization-ID": "org-8c1-alpha"}

    st_a1 = MissionState(goal="Audit Alpha Secret", target="http://alpha-only.internal/admin", mission_id="m-a1")
    st_a1.attack_chains = [
        AttackChain(
            chain_id="ch_a1",
            objective_id="obj_a1",
            node_ids=["surf:/admin", "obj:flag"],
            edges=[ChainEdge(edge_id="e1", source="surf:/admin", target="obj:flag", edge_type="LEADS_TO", confidence=0.8)],
            confidence=0.8,
            score=0.9,
            status="READY",
        )
    ]
    st_b1 = MissionState(goal="Audit Beta Secret", target="http://beta-only.internal/api", mission_id="m-b1")
    st_b1.attack_chains = [
        AttackChain(
            chain_id="ch_b1",
            objective_id="obj_b1",
            node_ids=["surf:/api", "obj:flag"],
            edges=[ChainEdge(edge_id="e2", source="surf:/api", target="obj:flag", edge_type="LEADS_TO", confidence=0.7)],
            confidence=0.7,
            score=0.8,
            status="READY",
        )
    ]

    with _tenant_ctx("org-8c1-alpha", "ws-8c1-a1"):
        attack_chain._snapshot_mission(st_a1)
    with _tenant_ctx("org-8c1-beta", "ws-8c1-b1", username="u8c1_beta", user_id=812):
        attack_chain._snapshot_mission(st_b1)

    # Without context: safe empty snapshot, never leaks either tenant's chains
    empty_snap = attack_chain.mission_chain_snapshot()
    assert empty_snap["mission_id"] == "" and empty_snap["chains"] == [] and empty_snap["target"] == ""

    # HTTP /graph/chains requires workspace and isolates per workspace
    assert client.get("/api/v1/graph/chains", headers=h_nows).status_code == 400
    assert client.get("/api/v1/graph/chains", headers=h_a2, params={"workspace_id": "ws-8c1-a1"}).status_code == 403

    r_a1 = client.get("/api/v1/graph/chains", headers=h_a1).json()
    r_a2 = client.get("/api/v1/graph/chains", headers=h_a2).json()
    r_b1 = client.get("/api/v1/graph/chains", headers=h_b1).json()
    assert "alpha-only.internal" in r_a1["target"] and len(r_a1["chains"]) == 1
    assert r_a2["target"] == "" and r_a2["chains"] == []
    assert "beta-only.internal" in r_b1["target"] and "alpha-only.internal" not in json.dumps(r_b1)


@pytest.mark.asyncio
async def test_04_mission_id_tenant_bound_and_never_uses_default_mission_without_context(isolated_8c1_env):
    # Without valid TenantContext: kali.run_kali_tool MUST NOT persist to 'default_mission'
    stored_calls = []

    def _capture_store(*args, **kwargs):
        stored_calls.append(kwargs)

    with patch("app.services.kali.run_subprocess", new=AsyncMock(return_value={"status": "completed", "output": "ok"})), \
         patch.object(kali.memory, "store_tool_output", side_effect=_capture_store):
        await kali.run_kali_tool(["nmap", "-F", "127.0.0.1"])
        assert stored_calls == []

        with _tenant_ctx("org-8c1-alpha", "ws-8c1-a1"):
            tok_a1 = mcp_bridge.set_current_mission_id("mission-alpha-8c1")
            try:
                with _tenant_ctx("org-8c1-beta", "ws-8c1-b1", username="u8c1_beta", user_id=812):
                    tok_b1 = mcp_bridge.set_current_mission_id("mission-beta-8c1")
                    try:
                        await kali.run_kali_tool(["nmap", "-F", "10.2.0.1"])
                    finally:
                        mcp_bridge._MISSION_CTX_VAR.reset(tok_b1)
                await kali.run_kali_tool(["nmap", "-F", "10.1.0.1"])
            finally:
                mcp_bridge._MISSION_CTX_VAR.reset(tok_a1)

    assert len(stored_calls) == 2
    assert stored_calls[0]["organization_id"] == "org-8c1-beta"
    assert stored_calls[0]["workspace_id"] == "ws-8c1-b1"
    assert stored_calls[0]["mission_id"] == "mission-beta-8c1"
    assert stored_calls[1]["organization_id"] == "org-8c1-alpha"
    assert stored_calls[1]["workspace_id"] == "ws-8c1-a1"
    assert stored_calls[1]["mission_id"] == "mission-alpha-8c1"


def test_05_ai_triage_no_psutil_leak_and_pool_routes_admin_gated(isolated_8c1_env, monkeypatch):
    client, tokens, _ = isolated_8c1_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a1"}
    h_analyst = {"Authorization": f"Bearer {tokens['analyst']}", "X-Organization-ID": "org-8c1-alpha", "X-Workspace-ID": "ws-8c1-a1"}

    # Ensure psutil.Process cannot be invoked by triage_process even if pid=1 is queried
    import psutil
    monkeypatch.setattr(psutil, "Process", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("psutil.Process must not be called")))

    pms.register_process(93001, "nmap --owned-a1 10.1.0.5", organization_id="org-8c1-alpha", workspace_id="ws-8c1-a1")
    pms.register_process(93002, "nmap --secret-b1 10.2.0.5", organization_id="org-8c1-beta", workspace_id="ws-8c1-b1")

    # Host PID 1 and cross-tenant PID 93002 reveal no host/foreign metadata
    resp_host = client.post("/api/v1/processes/ai-triage", headers=h_a1, json={"pid": 1})
    assert resp_host.status_code == 200
    assert resp_host.json()["name"] == "unknown"
    assert resp_host.json()["command"] == "unknown"

    resp_other = client.post("/api/v1/processes/ai-triage", headers=h_a1, json={"pid": 93002})
    assert resp_other.status_code == 200
    assert resp_other.json()["name"] == "unknown"
    assert "--secret-b1" not in resp_other.json()["command"]

    # Explicitly registered tenant-owned PID enriches cleanly from registry
    resp_own = client.post("/api/v1/processes/ai-triage", headers=h_a1, json={"pid": 93001})
    assert resp_own.status_code == 200
    assert resp_own.json()["name"] == "nmap"
    assert resp_own.json()["command"] == "nmap --owned-a1 10.1.0.5"

    # Worker-pool inspection & scaling routes require admin (_signal_router) + workspace
    assert client.get("/api/v1/process/pool-stats", headers=h_analyst).status_code == 403
    assert client.post("/api/v1/process/auto-scaling", headers=h_analyst, json={"enabled": False}).status_code == 403
    assert client.post("/api/v1/process/scale-pool", headers=h_analyst, json={"count": 0}).status_code == 403

    assert client.get("/api/v1/process/pool-stats", headers=h_a1).status_code == 200
    assert client.post("/api/v1/process/auto-scaling", headers=h_a1, json={"enabled": False}).status_code == 200
    assert client.post("/api/v1/process/scale-pool", headers=h_a1, json={"count": 0}).status_code == 200
