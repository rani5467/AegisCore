"""Phase 2.3.3.8C-2 regression & cross-tenant isolation tests.

Covers:
1. Strix ProxyCapture, Sitemap, TodoManager, AI Triage, Export, and MCP tools strict tenant isolation.
2. Ghidra API & MCP tools workspace gating and cross-tenant storage partition boundaries.
3. BrowserAgent (BrowserManager) per-tenant instance & browser_close isolation via MCP.
4. Network Discovery API (require_admin + require_workspace) & daemon tenant-scoped snapshots/broadcasts.
"""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core import security
from app.core.paths import SafePathError
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app
from app.services import browser_agent, mcp_bridge, strix_service
from app.services.network_daemon import NetworkDiscoveryDaemon


TEST_DB_PATH = "/tmp/aegiscore_test_phase2338c2_isolation.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"


@contextmanager
def _tenant_ctx(org_id: str, ws_id: str, username: str = "u8c2", user_id: int = 8201):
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
    tok = current_tenant_ctx.set(ctx)
    try:
        yield ctx
    finally:
        current_tenant_ctx.reset(tok)
        lifecycle.close(reason="test_cleanup")


@pytest.fixture
def isolated_8c2_env(tmp_path):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

    _engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
    _SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)
    models.Base.metadata.create_all(bind=_engine)

    def _override_get_db():
        db = _SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[session.get_db] = _override_get_db

    db = _SessionLocal()
    try:
        org_a = models.Organization(id="org-8c2-alpha", slug="org-8c2-alpha", name="Alpha 8C2", status="active")
        org_b = models.Organization(id="org-8c2-beta", slug="org-8c2-beta", name="Beta 8C2", status="active")
        db.add_all([org_a, org_b])
        db.flush()

        ws_a1 = models.Workspace(
            id="ws-8c2-a1", organization_id="org-8c2-alpha", slug="a1", name="WS A1",
            target_whitelist=["10.99.0.0/24"],
        )
        ws_a2 = models.Workspace(
            id="ws-8c2-a2", organization_id="org-8c2-alpha", slug="a2", name="WS A2",
            target_whitelist=[],
        )
        ws_b1 = models.Workspace(
            id="ws-8c2-b1", organization_id="org-8c2-beta", slug="b1", name="WS B1",
            target_whitelist=["10.88.0.0/24"],
        )
        db.add_all([ws_a1, ws_a2, ws_b1])
        db.flush()

        u_alpha = models.User(
            id=8201, username="u8c2_alpha", email="u8c2_alpha@test.local",
            hashed_password=security.hash_password("Pass!123"), role="admin", is_active=True,
        )
        u_beta = models.User(
            id=8202, username="u8c2_beta", email="u8c2_beta@test.local",
            hashed_password=security.hash_password("Pass!123"), role="admin", is_active=True,
        )
        u_analyst = models.User(
            id=8203, username="u8c2_analyst", email="u8c2_analyst@test.local",
            hashed_password=security.hash_password("Pass!123"), role="analyst", is_active=True,
        )
        u_nows = models.User(
            id=8204, username="u8c2_nows", email="u8c2_nows@test.local",
            hashed_password=security.hash_password("Pass!123"), role="admin", is_active=True,
        )
        db.add_all([u_alpha, u_beta, u_analyst, u_nows])
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=8201, organization_id="org-8c2-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=8202, organization_id="org-8c2-beta", role="owner", status="active"),
            models.OrganizationMembership(user_id=8203, organization_id="org-8c2-alpha", role="analyst", status="active"),
            models.OrganizationMembership(user_id=8204, organization_id="org-8c2-alpha", role="owner", status="active"),
            models.WorkspaceMembership(user_id=8201, workspace_id="ws-8c2-a1", role="lead"),
            models.WorkspaceMembership(user_id=8201, workspace_id="ws-8c2-a2", role="lead"),
            models.WorkspaceMembership(user_id=8202, workspace_id="ws-8c2-b1", role="lead"),
            models.WorkspaceMembership(user_id=8203, workspace_id="ws-8c2-a1", role="operator"),
        ])
        db.commit()
    finally:
        db.close()

    tokens = {
        "alpha": security.create_access_token({"sub": "u8c2_alpha", "role": "admin"}),
        "beta": security.create_access_token({"sub": "u8c2_beta", "role": "admin"}),
        "analyst": security.create_access_token({"sub": "u8c2_analyst", "role": "analyst"}),
        "nows": security.create_access_token({"sub": "u8c2_nows", "role": "admin"}),
    }

    strix_service._proxy._requests_by_tenant.clear()
    strix_service._proxy._sitemap_ids_by_tenant.clear()
    strix_service._todo_manager._todos_by_tenant.clear()
    browser_agent.browser_manager._instances.clear()

    client = TestClient(app)
    try:
        yield client, tokens, tmp_path
    finally:
        app.dependency_overrides.clear()
        strix_service._proxy._requests_by_tenant.clear()
        strix_service._proxy._sitemap_ids_by_tenant.clear()
        strix_service._todo_manager._todos_by_tenant.clear()
        browser_agent.browser_manager._instances.clear()
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


@pytest.mark.asyncio
async def test_01_strix_proxy_todo_ai_export_and_mcp_strictly_tenant_isolated(isolated_8c2_env):
    client, tokens, _ = isolated_8c2_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8c2-beta", "X-Workspace-ID": "ws-8c2-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['nows']}", "X-Organization-ID": "org-8c2-alpha"}
    h_analyst = {"Authorization": f"Bearer {tokens['analyst']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a1"}

    # Auth, role, workspace, and 410 invariants
    assert client.get("/api/v1/strix/status").status_code == 401
    assert client.get("/api/v1/strix/status", headers=h_analyst).status_code == 403
    assert client.get("/api/v1/strix/status", headers=h_nows).status_code == 400
    assert client.post("/api/v1/strix/proxy/list-requests", headers=h_nows, json={}).status_code == 400
    assert client.post("/api/v1/strix/proxy/send-request", headers=h_nows, json={"method": "GET", "url": "http://127.0.0.1"}).status_code == 410

    # Direct service & MCP fail closed without TenantContext
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        strix_service.proxy_list_requests()
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.run_strix_proxy_list_requests()
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.run_strix_todo_list()

    # Tenant A1 records proxy request & todo
    req_a1_id = strix_service._proxy.capture_request(
        "GET", "https://alpha.internal/admin?token=ALPHA_SECRET_TOK",
        {"Authorization": "Bearer alpha-secret"}, "",
        organization_id="org-8c2-alpha", workspace_id="ws-8c2-a1",
    )
    todo_a1 = client.post(
        "/api/v1/strix/todo/create", headers=h_a1,
        json={"title": "Audit Alpha Secret", "description": "secret-a1", "priority": "high"},
    ).json()
    todo_a1_id = todo_a1["todo_id"]

    # Tenant A1 sees its own request, sitemap, todo, AI triage, and export
    assert client.post("/api/v1/strix/proxy/list-requests", headers=h_a1, json={}).json()["total_count"] == 1
    assert client.post("/api/v1/strix/proxy/view-request", headers=h_a1, json={"req_id": req_a1_id}).json()["id"] == req_a1_id
    assert client.post("/api/v1/strix/proxy/ai-analyze", headers=h_a1, json={"req_id": req_a1_id}).json()["findings_count"] >= 1
    assert "alpha.internal" in client.post("/api/v1/strix/export?format=markdown", headers=h_a1, json={"format": "markdown"}).text
    assert "Audit Alpha Secret" in client.post("/api/v1/strix/export?format=markdown", headers=h_a1, json={"format": "markdown"}).text

    # Workspace A2 and Org B1 CANNOT see, view, analyze, export, or mutate A1's state
    for h_other in (h_a2, h_b1):
        assert client.get("/api/v1/strix/status", headers=h_other).json()["captured_requests"] == 0
        assert client.get("/api/v1/strix/status", headers=h_other).json()["total_todos"] == 0
        assert client.post("/api/v1/strix/proxy/list-requests", headers=h_other, json={}).json()["requests"] == []
        assert "not found" in client.post("/api/v1/strix/proxy/view-request", headers=h_other, json={"req_id": req_a1_id}).json()["error"].lower()
        assert client.post("/api/v1/strix/proxy/sitemap", headers=h_other, json={}).json()["entries"] == []
        assert client.post("/api/v1/strix/proxy/ai-analyze", headers=h_other, json={"req_id": req_a1_id}).json()["findings_count"] == 0
        assert client.post("/api/v1/strix/todo/list", headers=h_other, json={}).json()["todos"] == []
        assert client.post("/api/v1/strix/todo/mark-done", headers=h_other, json={"todo_id": todo_a1_id}).json()["success"] is False
        assert client.post("/api/v1/strix/todo/delete", headers=h_other, json={"todo_id": todo_a1_id}).json()["success"] is False
        other_md = client.post("/api/v1/strix/export?format=markdown", headers=h_other, json={"format": "markdown"}).text
        assert "alpha.internal" not in other_md
        assert "Audit Alpha Secret" not in other_md

    # MCP proxy_clear / todo_delete in B1 never affects A1
    with _tenant_ctx("org-8c2-beta", "ws-8c2-b1", username="u8c2_beta", user_id=8202):
        assert json.loads(await mcp_bridge.run_strix_proxy_list_requests())["requests"] == []
        assert "not found" in json.loads(await mcp_bridge.run_strix_proxy_view_request(req_a1_id))["error"].lower()
        await mcp_bridge.run_strix_proxy_clear()
        assert json.loads(await mcp_bridge.run_strix_todo_list())["todos"] == []
        assert json.loads(await mcp_bridge.run_strix_todo_delete(todo_a1_id))["success"] is False

    assert client.post("/api/v1/strix/proxy/list-requests", headers=h_a1, json={}).json()["total_count"] == 1
    assert client.post("/api/v1/strix/todo/list", headers=h_a1, json={}).json()["total_count"] == 1


@pytest.mark.asyncio
async def test_02_ghidra_workspace_gating_and_tenant_binary_boundary(isolated_8c2_env, monkeypatch):
    client, tokens, tmp_path = isolated_8c2_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a1"}
    h_nows = {"Authorization": f"Bearer {tokens['nows']}", "X-Organization-ID": "org-8c2-alpha"}

    uploads_root = tmp_path / "uploads"
    reports_root = tmp_path / "reports"
    evidence_root = tmp_path / "evidence_logs"
    monkeypatch.setenv("AEGISCORE_UPLOADS_DIR", str(uploads_root))
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(reports_root))
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(evidence_root))

    from app.services.ghidra_headless_service import _tenant_partition_path

    a1_dir = _tenant_partition_path(uploads_root, "org-8c2-alpha", "ws-8c2-a1")
    a1_bin = a1_dir / "alpha.elf"
    b1_bin = _tenant_partition_path(uploads_root, "org-8c2-beta", "ws-8c2-b1") / "beta.elf"
    b1_report = _tenant_partition_path(reports_root, "org-8c2-beta", "ws-8c2-b1") / "secret.md"
    a1_report = _tenant_partition_path(reports_root, "org-8c2-alpha", "ws-8c2-a1") / "own_report.md"
    legacy_up = uploads_root / "legacy_unpartitioned.elf"
    shared_tmp_file = "/tmp/aegiscore_8c2_shared_probe.elf"
    shared_tmp_symlink = "/tmp/aegiscore_8c2_tmp_to_b1.elf"
    backend_py = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "app", "main.py"))

    for p in (a1_bin, b1_bin, b1_report, a1_report, legacy_up):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"\x7fELF_FAKE_DATA")
    with open(shared_tmp_file, "wb") as f:
        f.write(b"\x7fELF_SHARED_TMP")

    a1_symlink_to_b1 = a1_dir / "sym_to_b1.elf"
    a1_symlink_to_tmp = a1_dir / "sym_to_tmp.elf"
    a1_symlink_to_backend = a1_dir / "sym_to_backend.elf"
    a1_symlink_to_b1.symlink_to(b1_bin)
    a1_symlink_to_tmp.symlink_to(shared_tmp_file)
    a1_symlink_to_backend.symlink_to(backend_py)
    if os.path.lexists(shared_tmp_symlink):
        os.unlink(shared_tmp_symlink)
    os.symlink(str(b1_bin), shared_tmp_symlink)

    try:
        # API requires auth + workspace
        assert client.get("/api/v1/ghidra/status").status_code == 401
        assert client.get("/api/v1/ghidra/status", headers=h_nows).status_code == 400
        assert client.post("/api/v1/ghidra/list-strings", headers=h_nows, json={"binary_path": str(a1_bin)}).status_code == 400

        mock_svc = MagicMock()
        mock_svc.list_strings.return_value = json.dumps(["owned_ok"])
        mock_svc.analyze_binary.return_value = json.dumps({"ok": True})

        with patch("app.api.ghidra._get_service", return_value=mock_svc), \
                patch("app.services.ghidra_headless_service.GhidraHeadlessService", return_value=mock_svc):
            # Own upload allowed via HTTP and MCP
            ok_resp = client.post("/api/v1/ghidra/list-strings", headers=h_a1, json={"binary_path": str(a1_bin)})
            assert ok_resp.status_code == 200
            assert ok_resp.json() == ["owned_ok"]

            # Cross-tenant uploads/reports, legacy uploads, own non-upload report, shared /tmp,
            # backend source files, and symlink escapes must ALL be rejected with 403
            forbidden_paths = (
                str(b1_bin),
                str(b1_report),
                str(a1_report),
                str(legacy_up),
                shared_tmp_file,
                backend_py,
                str(a1_symlink_to_b1),
                str(a1_symlink_to_tmp),
                str(a1_symlink_to_backend),
                shared_tmp_symlink,
            )
            for target_path in forbidden_paths:
                resp = client.post("/api/v1/ghidra/list-strings", headers=h_a1, json={"binary_path": target_path})
                assert resp.status_code == 403, f"Expected 403 for {target_path}, got {resp.status_code}"

            # MCP fails closed without TenantContext, rejects cross-tenant/shared/symlinks & SafePath, allows own
            with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
                await mcp_bridge.analyze_binary_headless(str(a1_bin))
            with _tenant_ctx("org-8c2-alpha", "ws-8c2-a1"):
                assert json.loads(await mcp_bridge.analyze_binary_headless(str(a1_bin))) == {"ok": True}
                for target_path in forbidden_paths:
                    with pytest.raises(PermissionError, match="CROSS_TENANT_DENIED"):
                        await mcp_bridge.analyze_binary_headless(target_path)
                with pytest.raises(PermissionError, match="CROSS_TENANT_DENIED"):
                    await mcp_bridge.run_ghidra_decompile(str(a1_symlink_to_b1), "main")
                with pytest.raises(SafePathError):
                    await mcp_bridge.analyze_binary_headless("/etc/passwd")
    finally:
        for tmp_p in (shared_tmp_file, shared_tmp_symlink):
            if os.path.lexists(tmp_p):
                os.unlink(tmp_p)


@pytest.mark.asyncio
async def test_03_browser_manager_and_mcp_tools_strictly_tenant_partitioned(isolated_8c2_env, monkeypatch):
    launched = []

    class FakeBrowserInstance:
        def __init__(self):
            self.tabs = []
            self.closed = False

        async def launch(self, headless: bool = True):
            launched.append(self)

        async def goto(self, url: str, timeout: int = 30000):
            self.tabs.append({"id": f"tab_{len(self.tabs) + 1}", "url": url})
            return {"url": url, "status": 200}

        def list_tabs(self):
            return list(self.tabs)

        async def close(self):
            self.closed = True

    monkeypatch.setattr(browser_agent, "BrowserInstance", FakeBrowserInstance)

    # Without TenantContext, both direct BrowserManager and MCP tools fail closed
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await browser_agent.browser_manager.get_or_create()
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.browser_navigate("https://alpha.local")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.browser_close()

    with _tenant_ctx("org-8c2-alpha", "ws-8c2-a1"):
        await mcp_bridge.browser_navigate("https://alpha-secret.local/session")
        assert len(await mcp_bridge.browser_list_tabs()) == 1

    # Different tenant gets distinct instance & never sees A1 tabs; close_tenant only closes B1
    with _tenant_ctx("org-8c2-beta", "ws-8c2-b1", username="u8c2_beta", user_id=8202):
        assert await mcp_bridge.browser_list_tabs() == []
        await mcp_bridge.browser_navigate("https://beta.local")
        assert len(launched) == 2
        await mcp_bridge.browser_close()
        assert launched[1].closed is True
        assert launched[0].closed is False

    # A1 instance & tab remain intact
    with _tenant_ctx("org-8c2-alpha", "ws-8c2-a1"):
        tabs_a1 = await mcp_bridge.browser_list_tabs()
        assert tabs_a1 == [{"id": "tab_1", "url": "https://alpha-secret.local/session"}]
        await mcp_bridge.browser_close()
        assert launched[0].closed is True


@pytest.mark.asyncio
async def test_04_network_api_admin_workspace_gated_and_daemon_scoped_broadcast(isolated_8c2_env, monkeypatch):
    client, tokens, _ = isolated_8c2_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a1"}
    h_a2_empty = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-8c2-beta", "X-Workspace-ID": "ws-8c2-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['nows']}", "X-Organization-ID": "org-8c2-alpha"}
    h_analyst = {"Authorization": f"Bearer {tokens['analyst']}", "X-Organization-ID": "org-8c2-alpha", "X-Workspace-ID": "ws-8c2-a1"}

    # Auth, admin RBAC, workspace gate, and non-empty target_whitelist checks
    for method, path in (
        ("GET", "/api/v1/network/devices"),
        ("POST", "/api/v1/network/scan-now"),
        ("GET", "/api/v1/network/status"),
    ):
        assert getattr(client, method.lower())(path).status_code == 401
        assert getattr(client, method.lower())(path, headers=h_analyst).status_code == 403
        assert getattr(client, method.lower())(path, headers=h_nows).status_code == 400
        # Workspace A2 has empty target_whitelist=[] -> fail-closed 403 (never scans host LAN)
        assert getattr(client, method.lower())(path, headers=h_a2_empty).status_code == 403

    # Overly broad wildcard target_whitelist entries must be rejected
    from app.services.network_daemon import parse_authorized_networks
    with pytest.raises(ValueError, match="NETWORK_TARGET_TOO_BROAD"):
        parse_authorized_networks(["0.0.0.0/0"])

    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    # Simulate host having BOTH A1's 10.99.0.0/24 and an unrelated host LAN 192.168.50.0/24
    monkeypatch.setattr(
        daemon,
        "_discover_routes_and_interfaces",
        lambda: (
            ["10.99.0.1", "192.168.50.1"],
            [
                {"ip": "10.99.0.10", "subnet": "10.99.0.0/24", "name": "eth0"},
                {"ip": "192.168.50.10", "subnet": "192.168.50.0/24", "name": "wlan0"},
            ],
            ["192.168.50.53"],
        ),
    )
    monkeypatch.setattr(
        daemon,
        "_read_arp_and_neigh_cache",
        lambda: {
            "10.99.0.1": {"mac": "aa:bb:cc:dd:ee:01", "interface": "eth0"},
            "192.168.50.1": {"mac": "aa:bb:cc:dd:ee:99", "interface": "wlan0"},
        },
    )
    monkeypatch.setattr(daemon, "_discover_ssdp_devices", lambda: {"192.168.50.99": {"model_name": "LAN_TV"}})
    scanned_subnets = []

    async def _fake_scan_subnet(subnet_str: str, max_hosts: int = 60):
        scanned_subnets.append(subnet_str)
        return []

    monkeypatch.setattr(daemon, "_scan_subnet_range", _fake_scan_subnet)
    monkeypatch.setattr(daemon, "_deep_profile_device", AsyncMock(return_value={"open_ports": [], "services": [], "protocols": []}))

    broadcast_calls = []

    async def _fake_broadcast(event, data, **kwargs):
        broadcast_calls.append({"event": event, "data": data, "kwargs": kwargs})
        return 1

    with patch("app.api.network_api.network_daemon", daemon), \
            patch("app.api.ws.broadcast", side_effect=_fake_broadcast):
        # Background un-scoped cycle must NEVER emit an un-scoped broadcast
        await daemon.run_discovery_cycle()
        assert broadcast_calls == []
        scanned_subnets.clear()

        # Out-of-scope explicit target rejected 403 before scanning
        bad_scan = client.post("/api/v1/network/scan-now", headers=h_a1, json={"targets": ["192.168.50.0/24"]})
        assert bad_scan.status_code == 403
        assert scanned_subnets == []

        # Tenant B1 sees empty status/summary until B1 scans (no leak from A1 or background loop)
        st_b1 = client.get("/api/v1/network/status", headers=h_b1)
        assert st_b1.status_code == 200
        assert st_b1.json()["scan_count"] == 0
        assert st_b1.json()["total_devices_cached"] == 0

        # Tenant A1 triggers scan -> probes ONLY 10.99.0.0/24, excludes 192.168.50.* host devices
        scan_a1 = client.post("/api/v1/network/scan-now", headers=h_a1)
        assert scan_a1.status_code == 200
        assert scanned_subnets == ["10.99.0.0/24"]
        a1_data = scan_a1.json()
        assert a1_data["scan_count"] == 1
        assert a1_data["gateways"] == ["10.99.0.1"]
        assert all(d["ip"].startswith("10.99.0.") for d in a1_data["devices"])
        assert not any(d["ip"].startswith("192.168.50.") for d in a1_data["devices"])
        assert len(broadcast_calls) == 1
        assert broadcast_calls[0]["kwargs"] == {"organization_id": "org-8c2-alpha", "workspace_id": "ws-8c2-a1"}

        # Tenant B1 status STILL has scan_count == 0 and no cached devices or gateways from A1
        st_b1_after = client.get("/api/v1/network/status", headers=h_b1).json()
        assert st_b1_after["scan_count"] == 0
        assert st_b1_after["total_devices_cached"] == 0
        assert st_b1_after["gateways"] == []
        assert st_b1_after["interfaces"] == []
        assert st_b1_after["is_scanning"] is False
