"""Enterprise Network Supervision & EDR Integration Test Suite.

Validates:
1. Wazoh SIEM / EDR Connector (Standalone & Live Modes)
2. Zabbix Network Supervision Connector (Standalone & Live Modes)
3. Hardware MAC OUI Vendor & Mobile Privacy / Randomized MAC Resolution
4. SOC Device Classification (Gateways, Stealth Nodes, Containers, PLCs)
5. 60-Second Real-Time Discovery Engine
6. REST API Endpoints (/api/v1/network/* and /api/v1/integrations/*)
"""
import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient

from app.main import app
from app.services.integrations.wazoh import WazohConnector
from app.services.integrations.zabbix import ZabbixConnector
from app.services.network_daemon import (
    lookup_vendor,
    classify_device,
    network_daemon,
    NetworkDiscoveryDaemon,
)


@pytest.fixture
def api_client():
    from app.core.security import create_access_token
    token = create_access_token(data={"sub": "admin", "role": "admin"})
    client = TestClient(app)
    client.headers = {"Authorization": f"Bearer {token}"}
    return client


# ──────────────────────────────────────────────────────────────────────────────
# 1. Wazoh SIEM / EDR Connector Tests
# ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_wazoh_standalone_mode():
    """Wazoh connector must operate safely in standalone mode when unconfigured."""
    connector = WazohConnector(password="")
    assert not connector.is_configured
    status = await connector.get_status()
    assert status["status"] == "standalone_mode"
    assert status["connected"] is False
    assert status["configured"] is False
    assert await connector.authenticate() is False
    assert await connector.fetch_agents() == []
    assert await connector.fetch_recent_alerts() == []


@pytest.mark.asyncio
async def test_wazoh_mocked_live_flow():
    """Wazoh connector parses agents and alerts when credentials exist."""
    connector = WazohConnector(api_url="https://mock-wazoh:55000", user="admin", password="password123")
    assert connector.is_configured

    with patch("httpx.AsyncClient.post") as mock_post, patch("httpx.AsyncClient.get") as mock_get:
        # Mock auth
        mock_auth_resp = MagicMock()
        mock_auth_resp.status_code = 200
        mock_auth_resp.json.return_value = {"data": {"token": "fake_jwt_token"}}
        mock_post.return_value = mock_auth_resp

        # Mock agents
        mock_agents_resp = MagicMock()
        mock_agents_resp.status_code = 200
        mock_agents_resp.json.return_value = {
            "data": {
                "affected_items": [
                    {
                        "id": "001",
                        "name": "corporate-dc",
                        "ip": "192.168.100.5",
                        "status": "active",
                        "os": {"name": "Ubuntu 22.04"},
                        "version": "Wazoh v4.7.0",
                        "lastKeepAlive": "2026-10-23T16:00:00Z",
                    }
                ]
            }
        }
        mock_get.return_value = mock_agents_resp

        auth_ok = await connector.authenticate()
        assert auth_ok is True

        agents = await connector.fetch_agents()
        assert len(agents) == 1
        assert agents[0]["agent_id"] == "001"
        assert agents[0]["name"] == "corporate-dc"
        assert agents[0]["ip"] == "192.168.100.5"
        assert agents[0]["source"] == "wazoh"


# ──────────────────────────────────────────────────────────────────────────────
# 2. Zabbix Supervision Connector Tests
# ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_zabbix_standalone_mode():
    """Zabbix connector must operate safely in standalone mode when unconfigured."""
    connector = ZabbixConnector(password="", api_token="")
    assert not connector.is_configured
    status = await connector.get_status()
    assert status["status"] == "standalone_mode"
    assert status["connected"] is False
    assert status["configured"] is False
    assert await connector.authenticate() is False
    assert await connector.fetch_hosts() == []
    assert await connector.fetch_active_problems() == []


@pytest.mark.asyncio
async def test_zabbix_mocked_live_flow():
    """Zabbix connector parses JSON-RPC host inventory."""
    connector = ZabbixConnector(api_url="http://mock-zabbix/zabbix", api_token="zb_tok_123")
    assert connector.is_configured

    with patch.object(connector, "_jsonrpc_call") as mock_rpc:
        mock_rpc.return_value = [
            {
                "hostid": "10084",
                "host": "plc-s7-unit",
                "name": "Siemens S7-1500 Controller",
                "status": "0",
                "available": "1",
                "error": "",
                "interfaces": [{"interfaceid": "1", "ip": "192.168.100.20", "main": 1}],
            }
        ]

        hosts = await connector.fetch_hosts()
        assert len(hosts) == 1
        assert hosts[0]["host_id"] == "10084"
        assert hosts[0]["name"] == "Siemens S7-1500 Controller"
        assert hosts[0]["ip"] == "192.168.100.20"
        assert hosts[0]["status"] == "online"


# ──────────────────────────────────────────────────────────────────────────────
# 3. Hardware Vendor & Device Classification Tests
# ──────────────────────────────────────────────────────────────────────────────

def test_lookup_vendor_oui_and_randomized():
    # Known OUI vendors
    assert lookup_vendor("60:53:75:86:92:9C") == "Huawei Technologies"
    assert lookup_vendor("00:00:0C:12:34:56") == "Cisco Systems"
    assert lookup_vendor("B8:27:EB:AA:BB:CC") == "Raspberry Pi Foundation"
    assert lookup_vendor("24:0A:C4:01:02:03") == "Espressif Inc. (IoT / ESP32)"
    assert lookup_vendor("00:0E:8C:11:22:33") == "Siemens AG (Industrial)"

    # Mobile Privacy / Randomized MAC addresses (2nd hex digit is 2, 6, A, or E)
    assert "Randomized MAC" in lookup_vendor("ee:82:bd:86:68:2e")
    assert "Randomized MAC" in lookup_vendor("ce:28:50:88:3b:e8")
    assert "Randomized MAC" in lookup_vendor("a6:55:aa:cd:6c:f9")
    assert "Randomized MAC" in lookup_vendor("46:fd:94:87:95:37")

    # Virtual & Docker MACs
    assert "Docker" in lookup_vendor("02:42:ac:11:00:02")
    assert "Docker" in lookup_vendor("0a:ac:92:43:0d:a5")

    # Invalid / empty
    assert lookup_vendor("") == "Unknown"
    assert lookup_vendor("*") == "Unknown"


def test_classify_device_roles():
    # Gateway
    gw = classify_device("192.168.100.1", [80], is_gateway=True, is_local=False, is_stealth=False, vendor="Huawei", interface="wlan0")
    assert gw == "Gateway / Router"

    # Industrial PLC (Modbus Port 502)
    plc = classify_device("192.168.100.50", [502], is_gateway=False, is_local=False, is_stealth=False, vendor="Siemens", interface="eth0")
    assert plc == "Industrial / PLC Controller"

    # Stealth Node (Firewalled, drops ping, responded to TCP probe)
    stealth = classify_device("192.168.100.12", [], is_gateway=False, is_local=False, is_stealth=True, vendor="Unknown", interface="wlan0")
    assert stealth == "Stealth Node (ICMP Blocked)"

    # Windows Workstation / Server (SMB 445 / RDP 3389)
    win = classify_device("192.168.100.15", [445, 3389], is_gateway=False, is_local=False, is_stealth=False, vendor="Dell", interface="wlan0")
    assert win == "Windows Workstation / Server"

    # Linux / Web Server (SSH 22, HTTP 80)
    srv = classify_device("192.168.100.80", [22, 80], is_gateway=False, is_local=False, is_stealth=False, vendor="Intel", interface="eth0")
    assert srv == "Linux / Web Server"

    # Container Node
    cnt = classify_device("172.17.0.2", [3000], is_gateway=False, is_local=False, is_stealth=False, vendor="Docker", interface="docker0")
    assert cnt == "Container Node"


# ──────────────────────────────────────────────────────────────────────────────
# 4. Network Discovery Engine Tests
# ──────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_network_discovery_cycle_execution():
    daemon = NetworkDiscoveryDaemon(interval_seconds=60)
    summary = await daemon.run_discovery_cycle()

    assert "total_devices" in summary
    assert "online_count" in summary
    assert "stealth_count" in summary
    assert "gateways" in summary
    assert "devices" in summary
    assert summary["scan_count"] >= 1
    assert summary["is_scanning"] is False

    # Check that devices list is populated and structured
    devices = summary["devices"]
    assert len(devices) > 0
    first = devices[0]
    assert "ip" in first
    assert "mac" in first
    assert "status" in first
    assert "device_type" in first
    assert "vendor" in first


# ──────────────────────────────────────────────────────────────────────────────
# 5. REST API Endpoints Tests
# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def network_auth_headers(auth_headers):
    from app.core.whitelist_policy import WhitelistValidationError, validate_whitelist_entry
    from app.db import models
    from app.db.session import SessionLocal

    orig_wl = []
    db = SessionLocal()
    try:
        admin = db.query(models.User).filter(models.User.username == "admin").first()
        if admin:
            if not db.query(models.OrganizationMembership).filter(
                models.OrganizationMembership.user_id == admin.id,
                models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID,
            ).first():
                db.add(models.OrganizationMembership(
                    user_id=admin.id,
                    organization_id=models.LEGACY_ORG_ID,
                    role="owner",
                    status="active",
                ))
            if not db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == admin.id,
                models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID,
            ).first():
                db.add(models.WorkspaceMembership(
                    user_id=admin.id,
                    workspace_id=models.LEGACY_WS_ID,
                    role="lead",
                ))
            ws = db.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
            if ws is not None:
                orig_wl = list(ws.target_whitelist or [])
                _, ifaces, _ = network_daemon._discover_routes_and_interfaces()
                valid_subnets = []
                for iface in ifaces:
                    raw_sub = iface.get("subnet")
                    if raw_sub and not str(raw_sub).startswith("172.18."):
                        try:
                            valid_subnets.append(validate_whitelist_entry(raw_sub).cidr)
                        except WhitelistValidationError:
                            continue
                ws.target_whitelist = valid_subnets or ["10.254.0.0/24"]
            db.commit()
    finally:
        db.close()
    try:
        yield {
            **auth_headers,
            "X-Organization-ID": models.LEGACY_ORG_ID,
            "X-Workspace-ID": models.LEGACY_WS_ID,
        }
    finally:
        db_restore = SessionLocal()
        try:
            ws_restore = db_restore.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
            if ws_restore is not None:
                ws_restore.target_whitelist = orig_wl
                db_restore.commit()
        finally:
            db_restore.close()
        network_daemon.invalidate_tenant_snapshot(models.LEGACY_ORG_ID, models.LEGACY_WS_ID)


def test_get_network_devices_api(client, network_auth_headers):
    res = client.get("/api/v1/network/devices", headers=network_auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "total_devices" in data
    assert "devices" in data
    assert isinstance(data["devices"], list)


def test_get_network_status_api(client, network_auth_headers):
    res = client.get("/api/v1/network/status", headers=network_auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "status" in data
    assert "interval_seconds" in data
    assert data["interval_seconds"] == 60


def test_trigger_network_scan_api(client, network_auth_headers):
    res = client.post("/api/v1/network/scan-now", headers=network_auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "total_devices" in data
    assert "devices" in data


def test_get_integrations_status_api(client, auth_headers):
    res = client.get("/api/v1/integrations/status", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "wazoh" in data
    assert "zabbix" in data
    assert data["wazoh"]["status"] in ("standalone_mode", "connected")
    assert data["zabbix"]["status"] in ("standalone_mode", "connected")


def test_wazoh_test_endpoint(client, auth_headers):
    res = client.post("/api/v1/integrations/wazoh/test", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "connected" in data
    assert "message" in data


def test_zabbix_test_endpoint(client, auth_headers):
    res = client.post("/api/v1/integrations/zabbix/test", headers=auth_headers)
    assert res.status_code == 200
    data = res.json()
    assert "connected" in data
    assert "message" in data
