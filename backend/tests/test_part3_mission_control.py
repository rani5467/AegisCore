import asyncio
import datetime
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db import models
from app.db.session import SessionLocal
from app.core import security
from app.core.exec_gate import validate_exec_request, ExecRequest, GateDenied
from app.nexus.enterprise.gate import approval_store, sudo_store, ssh_store
from app.api.ai import MISSION_REGISTRY

@pytest.fixture
def auth_client(admin_token):
    db = SessionLocal()
    admin = db.query(models.User).filter(models.User.username == "admin").first()
    if admin:
        om = db.query(models.OrganizationMembership).filter(
            models.OrganizationMembership.user_id == admin.id,
            models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID
        ).first()
        if not om:
            db.add(models.OrganizationMembership(
                user_id=admin.id,
                organization_id=models.LEGACY_ORG_ID,
                role="owner",
                status="active"
            ))
        wm = db.query(models.WorkspaceMembership).filter(
            models.WorkspaceMembership.user_id == admin.id,
            models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID
        ).first()
        if not wm:
            db.add(models.WorkspaceMembership(
                user_id=admin.id,
                workspace_id=models.LEGACY_WS_ID,
                role="lead"
            ))
        db.commit()
    db.close()
    return TestClient(app, headers={
        "Authorization": f"Bearer {admin_token}",
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    })

def test_dashboard_stats_endpoint(auth_client):
    """Test /api/v1/dashboard/stats returns complete system statistics and tool matrix."""
    db = SessionLocal()
    # Seed alerts with various statuses
    alert1 = models.Alert(
        id="stat_alert_1", severity="critical", type="sqli",
        source_ip="192.168.1.50", description="SQL injection blocked",
        status="blocked", workspace_id=models.LEGACY_WS_ID
    )
    alert2 = models.Alert(
        id="stat_alert_2", severity="high", type="brute_force",
        source_ip="192.168.1.51", description="SSH brute force",
        status="new", workspace_id=models.LEGACY_WS_ID
    )
    alert3 = models.Alert(
        id="stat_alert_3", severity="medium", type="vulnerability",
        source_ip="192.168.1.52", description="CVE-2023-1234 detected",
        status="resolved", workspace_id=models.LEGACY_WS_ID
    )
    # Seed scan results
    scan1 = models.ScanResult(
        id="stat_scan_1", target="192.168.1.50", scan_type="nmap",
        command="nmap -sV 192.168.1.50", output="open ports", username="admin",
        workspace_id=models.LEGACY_WS_ID
    )
    scan2 = models.ScanResult(
        id="stat_scan_2", target="192.168.1.51", scan_type="nmap",
        command="nmap -sV 192.168.1.51", output="open ports", username="admin",
        workspace_id=models.LEGACY_WS_ID
    )
    db.add_all([alert1, alert2, alert3, scan1, scan2])
    db.commit()
    db.close()

    resp = auth_client.get("/api/v1/dashboard/stats")
    assert resp.status_code == 200, resp.text
    data = resp.json()

    # Verify metrics
    assert data["alerts_count"] >= 3
    assert data["scan_count"] >= 2
    assert data["threats_active"] >= 2  # alert1 (blocked) + alert2 (new)
    assert data["attacks_blocked"] >= 1
    assert data["cve_analyzed"] >= 1
    assert data["hosts_monitored"] >= 2

    # Verify AI models configuration dictionary
    ai_models = data["ai_models"]
    for model_key in ["claude", "deepseek", "gemini", "virustotal", "grok"]:
        assert model_key in ai_models
        assert isinstance(ai_models[model_key], bool)

    # Verify Kali tools matrix
    kali_tools = data["kali_tools"]
    for tool_name in ["nmap", "msf", "nikto", "sqlmap", "hydra", "gobuster", "hashcat", "john"]:
        assert tool_name in kali_tools
        assert isinstance(kali_tools[tool_name], bool)

    assert "timestamp" in data


def test_blue_assets_and_discover_endpoints(auth_client, monkeypatch):
    """Test /api/v1/blue/assets and /api/v1/blue/discover endpoints."""
    from unittest.mock import AsyncMock
    from app.services.network_daemon import network_daemon

    monkeypatch.setattr(network_daemon, "_discover_routes_and_interfaces", lambda: ([], [], []))
    monkeypatch.setattr(network_daemon, "_read_arp_and_neigh_cache", lambda: {})
    monkeypatch.setattr(network_daemon, "_discover_ssdp_devices", lambda: {})
    monkeypatch.setattr(network_daemon, "_scan_subnet_range", AsyncMock(return_value=[("10.254.0.1", "online", [443], 1.5)]))
    monkeypatch.setattr(network_daemon, "_deep_profile_device", AsyncMock(return_value={"open_ports": [443], "services": [], "protocols": []}))

    db = SessionLocal()
    target_ip = "10.0.1.99"
    scan = models.ScanResult(
        id="asset_scan_1",
        target=target_ip,
        scan_type="nmap_quick",
        command="nmap -F 10.0.1.99",
        output="22/tcp open",
        username="admin"
    )
    db.add(scan)
    ws = db.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
    orig_wl = list(ws.target_whitelist or []) if ws else []
    try:
        # Empty whitelist and prohibited loopback whitelist must remain denied (fail-closed)
        if ws is not None:
            ws.target_whitelist = []
            db.commit()
        assert auth_client.post("/api/v1/blue/discover").status_code == 403

        if ws is not None:
            ws.target_whitelist = ["127.0.0.1/32"]
            db.commit()
        assert auth_client.post("/api/v1/blue/discover").status_code == 403

        # Valid RFC1918 workspace target scope allows asset retrieval & discovery
        if ws is not None:
            ws.target_whitelist = ["10.254.0.1/32"]
            db.commit()
        db.close()

        # 1. Fetch assets via GET /api/v1/blue/assets
        resp = auth_client.get("/api/v1/blue/assets")
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert "assets" in data
        assert isinstance(data["assets"], list)

        matching = [a for a in data["assets"] if a.get("ip") == target_ip]
        assert len(matching) == 1
        asset = matching[0]
        assert asset["deviceName"] == f"Host-{target_ip.replace('.', '-')}"
        assert asset["healthStatus"] in ["Secure", "Compromised"]
        assert asset["riskLevel"] in ["Low", "Critical"]
        assert asset["status"] == "discovered"

        # 2. Trigger network discover via POST /api/v1/blue/discover
        resp_discover = auth_client.post("/api/v1/blue/discover")
        assert resp_discover.status_code == 200, resp_discover.text
        discover_data = resp_discover.json()
        assert "assets" in discover_data
        assert isinstance(discover_data["assets"], list)
        assert any(a.get("ip") == "10.254.0.1" for a in discover_data["assets"])
    finally:
        db = SessionLocal()
        ws_restore = db.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
        if ws_restore is not None:
            ws_restore.target_whitelist = orig_wl
            db.commit()
        db.close()
        network_daemon.invalidate_tenant_snapshot(models.LEGACY_ORG_ID, models.LEGACY_WS_ID)


def test_emergency_lockdown_gate_and_endpoint(auth_client, monkeypatch):
    """Test /api/v1/blue/emergency-lockdown executes iptables lockdown and records alert."""
    # 1. Validate that all 3 lockdown commands pass authoritative exec gate
    lockdown_cmds = [
        ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
        ["iptables", "-A", "INPUT", "-j", "DROP"],
    ]
    for argv in lockdown_cmds:
        v = validate_exec_request(ExecRequest(argv=argv, user="admin", source="blue-team"))
        assert v.tool == "iptables"

    # 2. Mock _gated execution to simulate non-blocking execution in unit test
    async def fake_gated(argv, **kwargs):
        return {"stdout": f"Executed: {' '.join(argv)}", "gated": True}
    monkeypatch.setattr("app.api.blue_team._gated", fake_gated)

    resp = auth_client.post("/api/v1/blue/emergency-lockdown")
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data.get("status") == "lockdown_active"
    assert "All incoming traffic dropped" in data.get("message", "")
    assert "details" in data
    assert len(data["details"]) == 3

    # Verify that a critical alert was recorded in database
    db = SessionLocal()
    lockdown_alert = db.query(models.Alert).filter(models.Alert.type == "emergency_lockdown").order_by(models.Alert.timestamp.desc()).first()
    assert lockdown_alert is not None
    assert lockdown_alert.severity == "critical"
    assert lockdown_alert.status == "blocked"
    assert lockdown_alert.source_ip == "0.0.0.0/0"
    db.close()


def test_soc_telemetry_risk_history(auth_client):
    """Test /api/v1/soc/telemetry/risk-history computes moving hourly risk telemetry."""
    db = SessionLocal()
    now = datetime.datetime.now(datetime.timezone.utc)

    # Add alerts at different time intervals
    a1 = models.Alert(
        id="risk_a1", severity="high", type="recon_probe",
        source_ip="192.168.1.10", description="probe", status="new",
        timestamp=now - datetime.timedelta(hours=2),
        workspace_id=models.LEGACY_WS_ID
    )
    a2 = models.Alert(
        id="risk_a2", severity="critical", type="exploit_attempt",
        source_ip="192.168.1.11", description="exploit", status="investigating",
        timestamp=now - datetime.timedelta(hours=1),
        workspace_id=models.LEGACY_WS_ID
    )
    s1 = models.ScanResult(
        id="risk_s1", target="192.168.1.10", scan_type="discovery",
        command="auto", output="ok", username="admin",
        timestamp=now - datetime.timedelta(hours=1),
        workspace_id=models.LEGACY_WS_ID
    )
    db.add_all([a1, a2, s1])
    db.commit()
    db.close()

    resp = auth_client.get("/api/v1/soc/telemetry/risk-history")
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert "risk_history" in data
    history = data["risk_history"]
    # Expect 12 hours of trend points
    assert len(history) == 12
    for pt in history:
        assert "t" in pt
        assert "risk" in pt
        assert 0 <= pt["risk"] <= 100

    assert "current_risk" in data
    assert 0 <= data["current_risk"] <= 100


async def test_ai_mission_status_and_stop(auth_client):
    """Test /api/v1/ai/mission/status and /api/v1/ai/stop."""
    # 1. Status when idle
    MISSION_REGISTRY.pop("admin", None)
    resp = auth_client.get("/api/v1/ai/mission/status")
    assert resp.status_code == 200, resp.text
    assert resp.json()["active"] is False
    assert "evidence" in resp.json()

    # 2. Stop when no mission is active
    resp_stop_idle = auth_client.post("/api/v1/ai/stop")
    assert resp_stop_idle.status_code == 200
    assert resp_stop_idle.json()["status"] == "idle"

    # 3. Simulate an active mission task
    dummy_task = asyncio.create_task(asyncio.sleep(30))
    MISSION_REGISTRY["admin"] = dummy_task

    resp_active = auth_client.get("/api/v1/ai/mission/status")
    assert resp_active.status_code == 200
    assert resp_active.json()["active"] is True

    # 4. Stop the active mission
    resp_stop = auth_client.post("/api/v1/ai/stop")
    assert resp_stop.status_code == 200
    assert resp_stop.json()["status"] == "success"
    assert "admin" not in MISSION_REGISTRY
    assert dummy_task.cancelling() or dummy_task.cancelled()


async def test_enterprise_hitl_approval_and_sudo(auth_client, client):
    """Test Human-in-the-Loop approval gate, sudo credential submission, and role enforcement."""
    loop = asyncio.get_running_loop()

    # 1. Approval workflow
    req_id = "test_req_hitl_1"
    fut = loop.create_future()
    approval_store.pending[req_id] = fut
    approval_store.request_user[req_id] = "admin"

    resp_approve = auth_client.post("/api/v1/enterprise/approve", json={"request_id": req_id})
    assert resp_approve.status_code == 200
    assert resp_approve.json()["status"] == "Command approved"
    assert fut.done()
    assert fut.result() is True

    # 2. Rejection workflow
    req_id_rej = "test_req_hitl_2"
    fut_rej = loop.create_future()
    approval_store.pending[req_id_rej] = fut_rej
    approval_store.request_user[req_id_rej] = "admin"

    resp_reject = auth_client.post("/api/v1/enterprise/reject", json={"request_id": req_id_rej})
    assert resp_reject.status_code == 200
    assert resp_reject.json()["status"] == "Command rejected"
    assert fut_rej.done()
    assert fut_rej.result() is False

    # 3. Sudo password submission
    sudo_req_id = "test_sudo_req_1"
    fut_sudo = loop.create_future()
    sudo_store.pending[sudo_req_id] = fut_sudo
    sudo_store.request_user[sudo_req_id] = "admin"

    resp_sudo = auth_client.post("/api/v1/enterprise/sudo_password", json={
        "request_id": sudo_req_id,
        "password": "kali_root_secret"
    })
    assert resp_sudo.status_code == 200
    assert resp_sudo.json()["status"] == "Password received"
    assert fut_sudo.done()
    assert fut_sudo.result() == "kali_root_secret"

    # 4. SSH credentials submission
    ssh_req_id = "test_ssh_req_1"
    fut_ssh = loop.create_future()
    ssh_store.pending[ssh_req_id] = fut_ssh
    ssh_store.request_user[ssh_req_id] = "admin"

    resp_ssh = auth_client.post("/api/v1/enterprise/ssh_credentials", json={
        "request_id": ssh_req_id,
        "password": "remote_ssh_secret"
    })
    assert resp_ssh.status_code == 200
    assert resp_ssh.json()["status"] == "SSH credentials received"
    assert fut_ssh.done()
    assert fut_ssh.result() == "remote_ssh_secret"

    # 5. Non-admin authorization enforcement
    db = SessionLocal()
    operator = models.User(
        username="operator_jim",
        hashed_password=security.hash_password("pass123"),
        role="operator",
        plan="standard",
        email="jim@cyberai.local"
    )
    db.add(operator)
    db.commit()
    db.close()

    resp_login = client.post("/api/auth/login", data={"username": "operator_jim", "password": "pass123"})
    op_token = resp_login.json()["access_token"]
    op_client = TestClient(app, headers={"Authorization": f"Bearer {op_token}"})

    assert op_client.post("/api/v1/enterprise/approve", json={"request_id": "any"}).status_code in (400, 403)
    assert op_client.post("/api/v1/enterprise/reject", json={"request_id": "any"}).status_code in (400, 403)
    assert op_client.post("/api/v1/enterprise/sudo_password", json={"request_id": "any", "password": "x"}).status_code in (400, 403)
    assert op_client.post("/api/v1/enterprise/ssh_credentials", json={"request_id": "any", "password": "x"}).status_code in (400, 403)
