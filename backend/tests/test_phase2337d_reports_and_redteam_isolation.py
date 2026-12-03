"""Phase 2.3.3.7D regression tests: Report artifacts, Loot, ScanResult, PIPELINE_STATUS, attack_graph & blue_team isolation."""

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

from app.api import blue_team, red_team
from app.core import security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app
from app.services import ctf_logger, mcp_bridge, report_generator

TEST_DB_PATH = "/tmp/aegiscore_test_phase2337d_reports_red.db"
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
def _tenant_ctx(org_id: str | None, ws_id: str | None, user_id: int = 991):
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
def isolated_7d_env(tmp_path, monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)

    reports_root = tmp_path / "reports"
    reports_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_REPORTS_DIR", str(reports_root))
    (reports_root / "legacy_old_report.md").write_text("# LEGACY REPORT SECRET", encoding="utf-8")

    evidence_root = tmp_path / "evidence_logs"
    evidence_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AEGISCORE_EVIDENCE_LOG_DIR", str(evidence_root))

    monkeypatch.setattr(red_team, "PIPELINE_STATUS", {})

    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    monkeypatch.setattr(session, "SessionLocal", IsoSessionLocal)

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2337d_pw")
        db.add_all([
            models.Organization(id=models.LEGACY_ORG_ID, slug="default", name="Legacy Org", status="active"),
            models.Organization(id="org-d-alpha", slug="org-d-alpha", name="Alpha", status="active"),
            models.Organization(id="org-d-beta", slug="org-d-beta", name="Beta", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id=models.LEGACY_WS_ID, organization_id=models.LEGACY_ORG_ID, slug="default", name="Legacy WS"),
            models.Workspace(id="ws-d-a1", organization_id="org-d-alpha", slug="ws-d-a1", name="Alpha WS 1"),
            models.Workspace(id="ws-d-a2", organization_id="org-d-alpha", slug="ws-d-a2", name="Alpha WS 2", target_whitelist=["10.254.0.0/24"]),
            models.Workspace(id="ws-d-b1", organization_id="org-d-beta", slug="ws-d-b1", name="Beta WS 1"),
        ])
        db.flush()
        u_alpha = models.User(
            id=991, username="d_alpha", hashed_password=pwd_hash, role="admin",
            default_org_id="org-d-alpha", default_ws_id="ws-d-a1", is_active=True,
        )
        u_alpha_nows = models.User(
            id=992, username="d_alpha_nows", hashed_password=pwd_hash, role="admin",
            default_org_id="org-d-alpha", default_ws_id=None, is_active=True,
        )
        u_beta = models.User(
            id=993, username="d_beta", hashed_password=pwd_hash, role="admin",
            default_org_id="org-d-beta", default_ws_id="ws-d-b1", is_active=True,
        )
        db.add_all([u_alpha, u_alpha_nows, u_beta])
        db.flush()
        db.add_all([
            models.OrganizationMembership(user_id=991, organization_id="org-d-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=992, organization_id="org-d-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=993, organization_id="org-d-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=991, workspace_id="ws-d-a1", role="lead"),
            models.WorkspaceMembership(user_id=991, workspace_id="ws-d-a2", role="lead"),
            models.WorkspaceMembership(user_id=992, workspace_id="ws-d-a1", role="lead"),
            models.WorkspaceMembership(user_id=992, workspace_id="ws-d-a2", role="lead"),
            models.WorkspaceMembership(user_id=993, workspace_id="ws-d-b1", role="lead"),
        ])
        db.commit()
        tokens = {
            "alpha": security.create_access_token({"sub": "d_alpha", "role": "admin"}),
            "alpha_nows": security.create_access_token({"sub": "d_alpha_nows", "role": "admin"}),
            "beta": security.create_access_token({"sub": "d_beta", "role": "admin"}),
        }
        yield TestClient(app), tokens, tmp_path
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        session.SessionLocal = orig_session_local
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


@pytest.mark.asyncio
async def test_01_reports_generate_list_download_and_mcp_isolated_with_legacy_quarantine(isolated_7d_env):
    client, tokens, _tmp_path = isolated_7d_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-d-beta", "X-Workspace-ID": "ws-d-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-d-alpha"}

    # Generate report & evidence report in A1
    r_gen_a1 = client.post(
        "/api/v1/report/generate",
        headers=h_a1,
        json={"findings_json": '[{"title":"A1_SECRET_FINDING","severity":"high"}]', "title": "A1 Report", "fmt": "md"},
    )
    assert r_gen_a1.status_code == 200
    a1_file = json.loads(r_gen_a1.json()["result"])["filename"]

    with _tenant_ctx("org-d-alpha", "ws-d-a1"):
        ctf_logger.log_evidence("Scan", "10.0.0.1", "A1_EVIDENCE_IN_REPORT")
    r_ev_a1 = client.post("/api/v1/report/evidence", headers=h_a1, json={})
    assert r_ev_a1.status_code == 200
    a1_ev_file = json.loads(r_ev_a1.json()["result"])["filename"]

    # Generate report in B1
    r_gen_b1 = client.post(
        "/api/v1/report/generate",
        headers=h_b1,
        json={"findings_json": '[{"title":"B1_SECRET_FINDING","severity":"critical"}]', "title": "B1 Report", "fmt": "md"},
    )
    assert r_gen_b1.status_code == 200
    b1_file = json.loads(r_gen_b1.json()["result"])["filename"]

    # /report/list shows ONLY active tenant's reports and NEVER legacy_old_report.md
    list_a1 = client.get("/api/v1/report/list", headers=h_a1).json()["reports"]
    list_a2 = client.get("/api/v1/report/list", headers=h_a2).json()["reports"]
    list_b1 = client.get("/api/v1/report/list", headers=h_b1).json()["reports"]
    assert set(list_a1) == {a1_file, a1_ev_file}
    assert list_a2 == []
    assert list_b1 == [b1_file]
    assert "legacy_old_report.md" not in list_a1 + list_a2 + list_b1

    # /report/download allows own files, denies cross-workspace/legacy (404), traversal/spoof (403)
    d_ok = client.get(f"/api/v1/report/download/{a1_file}", headers=h_a1)
    assert d_ok.status_code == 200 and "A1_SECRET_FINDING" in d_ok.text
    assert client.get(f"/api/v1/report/download/{a1_file}", headers=h_a2).status_code == 404
    assert client.get(f"/api/v1/report/download/{a1_ev_file}", headers=h_b1).status_code == 404
    assert client.get("/api/v1/report/download/legacy_old_report.md", headers=h_a1).status_code == 404
    assert client.get("/api/v1/report/download/..%2Flegacy_old_report.md", headers=h_a1).status_code == 404
    assert client.get("/api/v1/report/download/..%5Clegacy_old_report.md", headers=h_a1).status_code == 403
    with _tenant_ctx("org-d-alpha", "ws-d-a1"):
        with pytest.raises(ValueError, match="INVALID_REPORT_FILENAME"):
            report_generator.resolve_tenant_report_file("../legacy_old_report.md", "org-d-alpha", "ws-d-a1")
    assert client.get(f"/api/v1/report/download/{a1_file}", headers=h_a2, params={"workspace_id": "ws-d-a1"}).status_code == 403

    # Missing/workspace-less checks
    assert client.get("/api/v1/report/list", headers=h_nows).status_code == 400
    assert client.post("/api/v1/report/generate", headers=h_nows, json={"findings_json": "[]"}).status_code == 400
    assert client.get("/api/v1/report/list").status_code == 401

    # MCP generate_report & list_reports fail closed without context & stay tenant-scoped
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.list_reports()
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        await mcp_bridge.generate_report()
    with _tenant_ctx("org-d-alpha", "ws-d-a2"):
        assert json.loads(await mcp_bridge.list_reports())["reports"] == []
        mcp_rep = json.loads(await mcp_bridge.generate_report('[{"title":"MCP_A2","severity":"low"}]'))
        assert mcp_rep["workspace_id"] == "ws-d-a2"
        assert mcp_rep["filename"] in json.loads(await mcp_bridge.list_reports())["reports"]


def test_02_red_team_loot_creation_read_stats_verify_delete_export_isolated_for_admin(isolated_7d_env):
    client, tokens, _ = isolated_7d_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-d-beta", "X-Workspace-ID": "ws-d-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-d-alpha"}

    r_cap_a1 = client.post("/api/v1/red/capture", headers=h_a1, json={"target": "10.1.0.1", "user": "root", "flag": "FLAG{A1_ONLY}"})
    assert r_cap_a1.status_code == 200
    proof_a1 = r_cap_a1.json()["proof"]

    r_cap_b1 = client.post("/api/v1/red/capture", headers=h_b1, json={"target": "10.2.0.1", "user": "user", "flag": "FLAG{B1_ONLY}"})
    assert r_cap_b1.status_code == 200

    # Verify DB workspace_id is ws-d-a1 / ws-d-b1 (never LEGACY_WS_ID)
    db = IsoSessionLocal()
    try:
        rows = db.query(models.Loot).all()
        assert {r.workspace_id for r in rows} == {"ws-d-a1", "ws-d-b1"}
        loot_a1_id = next(r.id for r in rows if r.workspace_id == "ws-d-a1")
    finally:
        db.close()

    # Admin in ws-d-a2 (same org, same username!) and admin in ws-d-b1 cannot read/stats/export/verify/delete ws-d-a1 loot
    assert client.get("/api/v1/red/loot", headers=h_a2).json() == []
    assert [x["target"] for x in client.get("/api/v1/red/loot", headers=h_b1).json()] == ["10.2.0.1"]
    assert client.get("/api/v1/red/loot/stats", headers=h_a2).json()["total_loot"] == 0
    assert client.get("/api/v1/red/loot/export?format=json", headers=h_a2).json()["total"] == 0
    assert "10.1.0.1" not in client.get("/api/v1/red/loot/export?format=markdown", headers=h_b1).text

    assert client.post("/api/v1/red/loot/verify", headers=h_a2, json={"loot_id": loot_a1_id, "proof": proof_a1}).status_code == 404
    assert client.post("/api/v1/red/loot/verify", headers=h_b1, json={"proof": proof_a1}).json()["valid"] is False
    assert client.delete(f"/api/v1/red/loot/{loot_a1_id}", headers=h_a2).status_code == 404
    assert client.delete(f"/api/v1/red/loot/{loot_a1_id}", headers=h_b1).status_code == 404

    # Workspace-less & spoofed selector fail closed
    assert client.get("/api/v1/red/loot", headers=h_nows).status_code == 400
    assert client.get("/api/v1/red/loot", headers=h_a2, params={"workspace_id": "ws-d-a1"}).status_code == 403

    # Owning workspace ws-d-a1 can read, verify, and delete its own loot
    assert [x["id"] for x in client.get("/api/v1/red/loot", headers=h_a1).json()] == [loot_a1_id]
    assert client.post("/api/v1/red/loot/verify", headers=h_a1, json={"loot_id": loot_a1_id, "proof": proof_a1}).json()["valid"] is True
    assert client.delete(f"/api/v1/red/loot/{loot_a1_id}", headers=h_a1).status_code == 200


@pytest.mark.asyncio
async def test_03_pipeline_status_isolated_for_same_target_across_workspaces(isolated_7d_env):
    client, tokens, _ = isolated_7d_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-d-beta", "X-Workspace-ID": "ws-d-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-d-alpha"}

    with patch.object(red_team.mcp_bridge, "run_nmap", new=AsyncMock(return_value="open 80")), \
            patch.object(red_team.ai_service, "call_local_gemma", new=AsyncMock(side_effect=[
                {"thought": "a1-only", "command": "nmap 127.0.0.1 -p 80"},
                {"thought": "b1-only", "command": "curl http://127.0.0.1/b1"},
            ])), \
            patch("app.core.exec_gate.exec_gate", new=AsyncMock(side_effect=red_team.GateDenied("hitl_a1"))):
        with _tenant_ctx("org-d-alpha", "ws-d-a1"):
            await red_team.run_airecon_pipeline("127.0.0.1")

        with _tenant_ctx("org-d-beta", "ws-d-b1", user_id=993):
            await red_team.run_airecon_pipeline("127.0.0.1")

    s_a1 = client.get("/api/v1/red/status", headers=h_a1, params={"target": "127.0.0.1"}).json()
    s_a2 = client.get("/api/v1/red/status", headers=h_a2, params={"target": "127.0.0.1"}).json()
    s_b1 = client.get("/api/v1/red/status", headers=h_b1, params={"target": "127.0.0.1"}).json()

    assert s_a1["status"] == "Investigation Complete"
    assert s_b1["status"] == "Investigation Complete"
    assert s_a2 == {"phase": "idle", "status": "Ready"}
    assert ("org-d-alpha", "ws-d-a1", "127.0.0.1") in red_team.PIPELINE_STATUS
    assert ("org-d-beta", "ws-d-b1", "127.0.0.1") in red_team.PIPELINE_STATUS
    assert client.get("/api/v1/red/status", headers=h_nows, params={"target": "127.0.0.1"}).status_code == 400
    assert client.get("/api/v1/red/status", headers=h_a2, params={"target": "127.0.0.1", "workspace_id": "ws-d-a1"}).status_code == 403


@pytest.mark.asyncio
async def test_04_scan_result_red_team_attack_graph_and_blue_team_isolated(isolated_7d_env):
    client, tokens, _ = isolated_7d_env
    h_a1 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a1"}
    h_a2 = {"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-d-alpha", "X-Workspace-ID": "ws-d-a2"}
    h_b1 = {"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-d-beta", "X-Workspace-ID": "ws-d-b1"}
    h_nows = {"Authorization": f"Bearer {tokens['alpha_nows']}", "X-Organization-ID": "org-d-alpha"}

    # Seed one legacy ScanResult row directly to prove quarantine
    db = IsoSessionLocal()
    try:
        db.add(models.ScanResult(
            id="legacy_scan_1",
            workspace_id=models.LEGACY_WS_ID,
            type="nmap",
            target="10.250.0.1",
            scan_type="quick",
            ports=[{"port": 22, "service": "ssh"}],
            vulnerabilities=[{"cve": "CVE-1999-LEGACY", "severity": "high", "description": "legacy vuln"}],
            username="d_alpha",
        ))
        db.commit()
    finally:
        db.close()

    nmap_xml_a1 = "<nmaprun><host><ports><port protocol='tcp' portid='8081'><state state='open'/><service name='http'/></port></ports></host></nmaprun>"
    nmap_xml_b1 = "<nmaprun><host><ports><port protocol='tcp' portid='9091'><state state='open'/><service name='ssh'/></port></ports></host></nmaprun>"

    async def _fake_gated_kali(cmd, **kwargs):
        joined = " ".join(cmd)
        if cmd and cmd[0] == "nmap" and "10.1.1.1" in joined:
            return {"status": "success", "output": nmap_xml_a1, "command": joined, "elapsed": 1}
        if cmd and cmd[0] == "nmap" and "10.2.2.2" in joined:
            return {"status": "success", "output": nmap_xml_b1, "command": joined, "elapsed": 1}
        return {"status": "success", "output": "", "command": joined, "elapsed": 0}

    with patch.object(red_team, "gated_kali", new=AsyncMock(side_effect=_fake_gated_kali)):
        assert client.post("/api/v1/red/nmap", headers=h_a1, json={"target": "10.1.1.1"}).status_code == 200
        assert client.post("/api/v1/red/nmap", headers=h_b1, json={"target": "10.2.2.2"}).status_code == 200

    # blue_team.discover_local_network discovers identical IP in A1 and A2 without suppressing A2
    with patch.object(blue_team, "_gated", new=AsyncMock(side_effect=[
        {"stdout": "10.99.0.1 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE"},
        {"stdout": ""},
        {"stdout": "10.99.0.1 dev eth0 lladdr 00:11:22:33:44:66 REACHABLE"},
        {"stdout": ""},
    ])):
        with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
            await blue_team.discover_local_network(IsoSessionLocal(), "d_alpha")
        db_bt = IsoSessionLocal()
        try:
            with _tenant_ctx("org-d-alpha", "ws-d-a1"):
                await blue_team.discover_local_network(db_bt, "d_alpha")
            with _tenant_ctx("org-d-alpha", "ws-d-a2"):
                await blue_team.discover_local_network(db_bt, "d_alpha")
        finally:
            db_bt.close()

    # Check ScanResult workspace_ids in DB
    db = IsoSessionLocal()
    try:
        ws_targets = {(r.workspace_id, r.target) for r in db.query(models.ScanResult).all()}
        assert ("ws-d-a1", "10.1.1.1") in ws_targets
        assert ("ws-d-b1", "10.2.2.2") in ws_targets
        assert ("ws-d-a1", "10.99.0.1") in ws_targets
        assert ("ws-d-a2", "10.99.0.1") in ws_targets
        row_a1 = db.query(models.ScanResult).filter(
            models.ScanResult.workspace_id == "ws-d-a1", models.ScanResult.target == "10.1.1.1"
        ).first()
        row_b1 = db.query(models.ScanResult).filter(
            models.ScanResult.workspace_id == "ws-d-b1", models.ScanResult.target == "10.2.2.2"
        ).first()
        row_a1.vulnerabilities = [{"cve": "CVE-2024-1001", "severity": "high", "description": "a1 vuln"}]
        row_b1.vulnerabilities = [{"cve": "CVE-2024-2002", "severity": "high", "description": "b1 vuln"}]
        db.commit()
    finally:
        db.close()

    # attack_graph /graph/attack & /graph/sarif isolate strictly by active workspace (even for admin)
    g_a1_data = client.get("/api/v1/graph/attack", headers=h_a1).json()
    g_a2_data = client.get("/api/v1/graph/attack", headers=h_a2).json()
    g_b1_data = client.get("/api/v1/graph/attack", headers=h_b1).json()
    g_a1 = json.dumps(g_a1_data)
    g_a2 = json.dumps(g_a2_data)
    g_b1 = json.dumps(g_b1_data)
    assert g_a1_data["findings_count"] == 2 and "8081" in g_a1 and "CVE-2024-1001" in g_a1 and "9091" not in g_a1 and "CVE-1999-LEGACY" not in g_a1
    assert g_a2_data["findings_count"] == 0 and "8081" not in g_a2 and "9091" not in g_a2 and "CVE-1999-LEGACY" not in g_a2
    assert g_b1_data["findings_count"] == 2 and "9091" in g_b1 and "CVE-2024-2002" in g_b1 and "8081" not in g_b1 and "CVE-1999-LEGACY" not in g_b1

    sarif_a1 = json.dumps(client.get("/api/v1/graph/sarif", headers=h_a1).json())
    sarif_b1 = json.dumps(client.get("/api/v1/graph/sarif", headers=h_b1).json())
    assert "10.1.1.1" in sarif_a1 and "CVE-2024-1001" in sarif_a1 and "10.2.2.2" not in sarif_a1 and "10.250.0.1" not in sarif_a1 and "CVE-1999-LEGACY" not in sarif_a1
    assert "10.2.2.2" in sarif_b1 and "CVE-2024-2002" in sarif_b1 and "10.1.1.1" not in sarif_b1 and "10.250.0.1" not in sarif_b1 and "CVE-1999-LEGACY" not in sarif_b1

    assert client.get("/api/v1/graph/attack", headers=h_nows).status_code == 400
    assert client.get("/api/v1/graph/sarif", headers=h_a2, params={"workspace_id": "ws-d-a1"}).status_code == 403

    # blue_team /blue/assets & /blue/discover enforce require_workspace and isolate ScanResult
    with patch("app.services.network_daemon.network_daemon") as nd:
        nd.devices = [{"ip": "10.254.0.10"}]
        nd.get_devices.return_value = []
        nd.trigger_scan = AsyncMock()
        b_a1 = {a["ip"] for a in client.get("/api/v1/blue/assets", headers=h_a1).json()["assets"]}
        b_b1 = {a["ip"] for a in client.get("/api/v1/blue/assets", headers=h_b1).json()["assets"]}
        assert "10.1.1.1" in b_a1 and "10.2.2.2" not in b_a1 and "10.250.0.1" not in b_a1
        assert "10.2.2.2" in b_b1 and "10.1.1.1" not in b_b1 and "10.99.0.1" not in b_b1
        assert client.get("/api/v1/blue/assets", headers=h_nows).status_code == 400
        assert client.post("/api/v1/blue/discover", headers=h_nows).status_code == 400
        assert client.post("/api/v1/blue/discover", headers=h_a1).status_code == 403
        assert client.post("/api/v1/blue/discover", headers=h_a2).status_code == 200
