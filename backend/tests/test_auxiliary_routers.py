"""Parameterized Mock-Backed Route-Test Harness for Auxiliary FastAPI Routers.

Validates authentication gates, role-based authorization, request schemas,
parameter validation, and execution isolation across AegisCore's auxiliary tool routers.
Ensures no real offensive tools, Kali CLI commands, or external networks are executed.
"""
from __future__ import annotations

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.api.auth import get_current_user
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx, require_workspace
from app.db import models


class TestAuxiliaryRouterAuthentication(unittest.TestCase):
    """Verify that unauthenticated requests to protected tool routers are strictly rejected."""

    def setUp(self):
        self.client = TestClient(app)
        app.dependency_overrides.clear()

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_unauthenticated_requests_receive_401_or_403(self):
        """Test representative endpoints across all auxiliary router categories without token."""
        test_endpoints = [
            # (Method, Path, Sample JSON Body)
            ("POST", "/api/v1/osint/lookup", {"source": "shodan", "query": "example.com"}),
            ("POST", "/api/v1/osint/full", {"domain": "example.com"}),
            ("GET", "/api/v1/osint/sources", None),
            ("POST", "/api/v1/wireless/wifi-scan", {"interface": "wlan0"}),
            ("GET", "/api/v1/wireless/tools", None),
            ("POST", "/api/v1/linux-pe/suid", {}),
            ("POST", "/api/v1/linux-pe/cron", {}),
            ("POST", "/api/v1/windows-pe/services", {}),
            ("GET", "/api/v1/windows-pe/checklist", None),
            ("GET", "/api/v1/ghidra/status", None),
            ("POST", "/api/v1/red/nmap", {"target": "127.0.0.1"}),
            ("GET", "/api/v1/red/tools/status", None),
            ("GET", "/api/v1/automation/workflows", None),
            ("POST", "/api/v1/cloud/audit", {"provider": "aws", "target": "127.0.0.1"}),
            ("GET", "/api/v1/cloud/tools", None),
            ("POST", "/api/v1/container/enum", {"target": "127.0.0.1"}),
            ("GET", "/api/v1/container/tools", None),
            ("GET", "/api/v1/pivoting/tools", None),
            ("POST", "/api/v1/pivoting/setup", {"technique": "ssh_tunnel"}),
            ("POST", "/api/v1/payload/reverse-shell", {"lhost": "127.0.0.1", "lport": 4444, "payload_type": "bash"}),
            ("GET", "/api/v1/payload/types", None),
            ("POST", "/api/v1/vuln-aggregator/summary", {"mission_id": "test"}),
            ("GET", "/api/v1/vuln-intel/cves", None),
            ("GET", "/api/v1/bugbounty/status", None),
            ("POST", "/api/v1/ad/enum", {"domain": "corp.local"}),
        ]

        for method, path, payload in test_endpoints:
            with self.subTest(method=method, path=path):
                if method == "POST":
                    resp = self.client.post(path, json=payload or {})
                elif method == "GET":
                    resp = self.client.get(path)
                elif method == "DELETE":
                    resp = self.client.delete(path)
                else:
                    continue

                self.assertIn(
                    resp.status_code,
                    (401, 403),
                    f"Endpoint {method} {path} returned {resp.status_code} instead of 401/403 when unauthenticated"
                )

    def test_public_endpoints_allowed_without_auth(self):
        """Test deliberately public endpoints that do not require authentication."""
        # /api/health
        resp = self.client.get("/api/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json().get("status"), "operational")

        # /api/auth/login allows anonymous access (validates credentials or returns 422/401 credential error)
        resp = self.client.post("/api/auth/login", json={"username": "invalid", "password": "bad"})
        self.assertIn(resp.status_code, (401, 422))
        if resp.status_code == 401:
            self.assertNotEqual(resp.json().get("detail"), "Not authenticated")


class TestAuxiliaryRouterRoleAuthorization(unittest.TestCase):
    """Verify role-based access control (RBAC) across analyst and admin scopes."""

    def setUp(self):
        self.client = TestClient(app)
        app.dependency_overrides.clear()

    def tearDown(self):
        app.dependency_overrides.clear()

    def test_analyst_cannot_access_admin_endpoints(self):
        """Verify that standard analyst users receive 403 on admin-only routes."""
        mock_analyst = MagicMock()
        mock_analyst.username = "analyst_user"
        mock_analyst.role = "analyst"
        app.dependency_overrides[get_current_user] = lambda: mock_analyst

        resp = self.client.get("/api/v1/automation/workflows")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json().get("detail"), "Insufficient role")

        resp = self.client.post("/api/v1/automation/run", json={"workflow_id": "test"})
        self.assertEqual(resp.status_code, 403)

    def test_admin_passes_role_check(self):
        """Verify that admin users pass the role check on admin-only routes."""
        mock_admin = MagicMock()
        mock_admin.username = "admin_user"
        mock_admin.role = "admin"
        app.dependency_overrides[get_current_user] = lambda: mock_admin

        with patch("app.services.automation_engine.list_workflows", return_value=[]):
            resp = self.client.get("/api/v1/automation/workflows")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"workflows": []})


class TestAuxiliaryRouterMockExecution(unittest.TestCase):
    """Verify that authenticated requests cleanly invoke mock services and validate inputs."""

    def setUp(self):
        import os
        import shutil
        import tempfile

        self.client = TestClient(app)
        self._ev_tmpdir = tempfile.mkdtemp(prefix="aegiscore_aux_ev_")
        self._prev_ev_dir = os.environ.get("AEGISCORE_EVIDENCE_LOG_DIR")
        os.environ["AEGISCORE_EVIDENCE_LOG_DIR"] = self._ev_tmpdir
        mock_user = MagicMock()
        mock_user.id = 1
        mock_user.username = "test_operator"
        mock_user.role = "admin"
        self._tenant_lifecycle = ContextLifecycle(context_type="test")
        mock_ctx = TenantContext(
            user_id=1,
            username="test_operator",
            organization_id=models.LEGACY_ORG_ID,
            workspace_id=models.LEGACY_WS_ID,
            organization_role="owner",
            workspace_role="lead",
            scope="workspace",
            lifecycle=self._tenant_lifecycle,
        )
        self._ctx_token = current_tenant_ctx.set(mock_ctx)
        app.dependency_overrides[get_current_user] = lambda: mock_user
        app.dependency_overrides[require_workspace] = lambda: mock_ctx
        self._shutil = shutil

    def tearDown(self):
        import os

        app.dependency_overrides.clear()
        current_tenant_ctx.reset(self._ctx_token)
        self._tenant_lifecycle.close(reason="test_cleanup")
        if self._prev_ev_dir is None:
            os.environ.pop("AEGISCORE_EVIDENCE_LOG_DIR", None)
        else:
            os.environ["AEGISCORE_EVIDENCE_LOG_DIR"] = self._prev_ev_dir
        self._shutil.rmtree(self._ev_tmpdir, ignore_errors=True)

    def test_osint_mock_dispatch_and_schema_validation(self):
        """Verify OSINT endpoint parameter validation and mock dispatch."""
        resp_invalid = self.client.post("/api/v1/osint/lookup", json={})
        self.assertEqual(resp_invalid.status_code, 422)

        mock_result = {"domain": "target.local", "records": ["192.168.1.10"]}
        with patch("app.services.osint_suite.run_osint_lookup", new=AsyncMock(return_value=mock_result)) as mock_fn:
            resp_valid = self.client.post("/api/v1/osint/lookup", json={"source": "crtsh", "query": "target.local"})
            self.assertEqual(resp_valid.status_code, 200)
            self.assertEqual(resp_valid.json(), {"result": mock_result})
            mock_fn.assert_called_once_with("crtsh", "target.local")

    def test_ghidra_status_mock_dispatch(self):
        """Verify Ghidra headless service status endpoint with mocked backend."""
        mock_service = MagicMock()
        mock_service.get_status.return_value = {"status": "ready", "version": "11.0"}
        with patch("app.api.ghidra._get_service", return_value=mock_service):
            resp = self.client.get("/api/v1/ghidra/status")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"status": "ready", "version": "11.0"})

    def test_unauthenticated_request_never_dispatches_tool(self):
        """Proof that denied unauthenticated requests never dispatch the underlying service."""
        app.dependency_overrides.clear()

        with patch("app.services.osint_suite.run_osint_lookup", new=AsyncMock()) as mock_fn:
            resp = self.client.post("/api/v1/osint/lookup", json={"source": "crtsh", "query": "target.local"})
            self.assertEqual(resp.status_code, 401)
            mock_fn.assert_not_called()

    def test_red_team_nmap_behavioral_dispatch(self):
        """Verify red team nmap endpoint schema validation, execution gating, and mock dispatch."""
        with patch("app.api.red_team.gated_kali", new=AsyncMock(return_value={"stdout": "<nmaprun></nmaprun>", "returncode": 0})) as mock_nmap, \
             patch("app.api.red_team._run_auto_chain_recon_with_verified_context", new=AsyncMock()):
            resp = self.client.post("/api/v1/red/nmap", json={"target": "10.0.0.1", "scan_type": "quick"})
            self.assertEqual(resp.status_code, 200)
            mock_nmap.assert_called_once()
            called_cmd = mock_nmap.call_args[0][0]
            self.assertIn("10.0.0.1", called_cmd)

        # Unauthenticated request must return 401 and not dispatch
        app.dependency_overrides.clear()
        with patch("app.api.red_team.gated_kali", new=AsyncMock()) as mock_nmap:
            resp = self.client.post("/api/v1/red/nmap", json={"target": "10.0.0.1", "scan_type": "quick"})
            self.assertEqual(resp.status_code, 401)
            mock_nmap.assert_not_called()

    def test_red_team_sqlmap_behavioral_dispatch(self):
        """Verify sqlmap endpoint schema validation and mock dispatch."""
        with patch("app.api.red_team.gated_kali", new=AsyncMock(return_value={"stdout": "sqlmap 1.5", "returncode": 0})) as mock_sqlmap:
            resp = self.client.post("/api/v1/red/sqlmap", json={"target": "http://10.0.0.1/index.php?id=1"})
            self.assertEqual(resp.status_code, 200)
            mock_sqlmap.assert_called_once()
            called_cmd = mock_sqlmap.call_args[0][0]
            self.assertIn("sqlmap", called_cmd)

        app.dependency_overrides.clear()
        with patch("app.api.red_team.gated_kali", new=AsyncMock()) as mock_sqlmap:
            resp = self.client.post("/api/v1/red/sqlmap", json={"target": "http://10.0.0.1/index.php?id=1"})
            self.assertEqual(resp.status_code, 401)
            mock_sqlmap.assert_not_called()

    def test_terminal_exec_behavioral_controls(self):
        """Verify terminal endpoint blocks metacharacters, unknown binaries, and validates auth."""
        # Shell metacharacter injection blocked
        resp_inject = self.client.post("/api/v1/terminal/exec", json={"command": "nmap 10.0.0.1; rm -rf /"})
        self.assertEqual(resp_inject.status_code, 200)
        self.assertEqual(resp_inject.json().get("status"), "blocked")
        self.assertIn("metacharacters not allowed", resp_inject.json().get("output", ""))

        # Disallowed command blocked
        resp_disallowed = self.client.post("/api/v1/terminal/exec", json={"command": "evil_binary --flag"})
        self.assertEqual(resp_disallowed.status_code, 200)
        self.assertIn("non autorisée", resp_disallowed.json().get("output", ""))

        # Empty command handled cleanly
        resp_empty = self.client.post("/api/v1/terminal/exec", json={"command": "   "})
        self.assertEqual(resp_empty.status_code, 200)
        self.assertEqual(resp_empty.json().get("status"), "empty")

        # Unauthenticated request receives 401
        app.dependency_overrides.clear()
        resp_unauth = self.client.post("/api/v1/terminal/exec", json={"command": "nmap 10.0.0.1"})
        self.assertEqual(resp_unauth.status_code, 401)

    def test_linux_pe_behavioral_dispatch(self):
        """Verify Linux PE endpoints and service mock isolation."""
        with patch("app.services.linux_pe.run_linux_pe_suid", new=AsyncMock(return_value={"suid_binaries": ["/bin/mount"]})) as mock_suid:
            resp = self.client.post("/api/v1/linux-pe/suid")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"suid_binaries": ["/bin/mount"]}})
            mock_suid.assert_called_once()

        # Input validation on /full
        resp_bad = self.client.post("/api/v1/linux-pe/full", json="not a dict")
        self.assertEqual(resp_bad.status_code, 422)

        app.dependency_overrides.clear()
        with patch("app.services.linux_pe.run_linux_pe_suid", new=AsyncMock()) as mock_suid:
            resp = self.client.post("/api/v1/linux-pe/suid")
            self.assertEqual(resp.status_code, 401)
            mock_suid.assert_not_called()

    def test_windows_pe_behavioral_dispatch(self):
        """Verify Windows PE endpoints and service mock isolation."""
        with patch("app.services.windows_pe.run_windows_pe_services", new=AsyncMock(return_value={"unquoted_paths": []})) as mock_win:
            resp = self.client.post("/api/v1/windows-pe/services")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"unquoted_paths": []}})
            mock_win.assert_called_once()

        app.dependency_overrides.clear()
        with patch("app.services.windows_pe.run_windows_pe_services", new=AsyncMock()) as mock_win:
            resp = self.client.post("/api/v1/windows-pe/services")
            self.assertEqual(resp.status_code, 401)
            mock_win.assert_not_called()

    def test_container_security_behavioral_dispatch(self):
        """Verify Container Security endpoints and service mock isolation."""
        with patch("app.services.container_security.run_docker_escape_check", new=AsyncMock(return_value={"escapes": []})) as mock_escape:
            resp = self.client.post("/api/v1/container/escape-check")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"escapes": []}})
            mock_escape.assert_called_once()

        app.dependency_overrides.clear()
        with patch("app.services.container_security.run_docker_escape_check", new=AsyncMock()) as mock_escape:
            resp = self.client.post("/api/v1/container/escape-check")
            self.assertEqual(resp.status_code, 401)
            mock_escape.assert_not_called()

    def test_pivoting_behavioral_dispatch(self):
        """Verify Pivoting endpoints, schema validation, and mock dispatch."""
        resp_bad = self.client.post("/api/v1/pivoting/setup", json={})
        self.assertEqual(resp_bad.status_code, 422)

        with patch("app.services.pivoting.run_pivot_setup", new=AsyncMock(return_value={"tunnel_status": "active"})) as mock_pivot:
            resp = self.client.post("/api/v1/pivoting/setup", json={"tool": "chisel", "jump_host": "10.0.0.1"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"tunnel_status": "active"}})
            mock_pivot.assert_called_once()

        app.dependency_overrides.clear()
        with patch("app.services.pivoting.run_pivot_setup", new=AsyncMock()) as mock_pivot:
            resp = self.client.post("/api/v1/pivoting/setup", json={"tool": "chisel", "jump_host": "10.0.0.1"})
            self.assertEqual(resp.status_code, 401)
            mock_pivot.assert_not_called()

    def test_payload_extras_behavioral_dispatch(self):
        """Verify Payload Generation endpoints, schema validation, and mock dispatch."""
        resp_bad = self.client.post("/api/v1/payload/reverse-shell", json={"lhost": "10.0.0.1"})
        self.assertEqual(resp_bad.status_code, 422)

        with patch("app.services.payload_gen.generate_reverse_shell_code", new=AsyncMock(return_value="import socket...")) as mock_gen:
            resp = self.client.post("/api/v1/payload/reverse-shell", json={"lhost": "10.0.0.1", "lport": 4444, "lang": "python"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": "import socket..."})
            mock_gen.assert_called_once_with("10.0.0.1", 4444, "python")

        app.dependency_overrides.clear()
        with patch("app.services.payload_gen.generate_reverse_shell_code", new=AsyncMock()) as mock_gen:
            resp = self.client.post("/api/v1/payload/reverse-shell", json={"lhost": "10.0.0.1", "lport": 4444, "lang": "python"})
            self.assertEqual(resp.status_code, 401)
            mock_gen.assert_not_called()

    def test_ad_security_behavioral_dispatch(self):
        """Verify Active Directory endpoints, schema validation, and mock dispatch."""
        resp_bad = self.client.post("/api/v1/ad/enum", json={"domain": "corp.local"})
        self.assertEqual(resp_bad.status_code, 422)

        with patch("app.services.ad_security.run_ad_enum", new=AsyncMock(return_value={"users": ["admin"]})) as mock_ad:
            resp = self.client.post("/api/v1/ad/enum", json={"domain": "corp.local", "dc_ip": "10.0.0.2"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"users": ["admin"]}})
            mock_ad.assert_called_once()

        app.dependency_overrides.clear()
        with patch("app.services.ad_security.run_ad_enum", new=AsyncMock()) as mock_ad:
            resp = self.client.post("/api/v1/ad/enum", json={"domain": "corp.local", "dc_ip": "10.0.0.2"})
            self.assertEqual(resp.status_code, 401)
            mock_ad.assert_not_called()

    def test_cloud_security_behavioral_dispatch(self):
        """Verify Cloud Security endpoints and mock dispatch."""
        with patch("app.services.cloud_security.run_cloud_audit", new=AsyncMock(return_value={"findings": []})) as mock_cloud:
            resp = self.client.post("/api/v1/cloud/audit", json={"tool": "prowler", "target": "aws"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"findings": []}})
            mock_cloud.assert_called_once()

        app.dependency_overrides.clear()
        with patch("app.services.cloud_security.run_cloud_audit", new=AsyncMock()) as mock_cloud:
            resp = self.client.post("/api/v1/cloud/audit", json={"tool": "prowler", "target": "aws"})
            self.assertEqual(resp.status_code, 401)
            mock_cloud.assert_not_called()

    def test_wireless_iot_behavioral_dispatch(self):
        """Verify Wireless IoT endpoints and mock dispatch."""
        with patch("app.services.wireless_iot.run_wifi_scan", new=AsyncMock(return_value={"ssids": ["CorpNet"]})) as mock_wifi:
            resp = self.client.post("/api/v1/wireless/wifi-scan", json={"interface": "wlan0"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"result": {"ssids": ["CorpNet"]}})
            mock_wifi.assert_called_once_with("wlan0")

        app.dependency_overrides.clear()
        with patch("app.services.wireless_iot.run_wifi_scan", new=AsyncMock()) as mock_wifi:
            resp = self.client.post("/api/v1/wireless/wifi-scan", json={"interface": "wlan0"})
            self.assertEqual(resp.status_code, 401)
            mock_wifi.assert_not_called()

    def test_blue_team_firewall_behavioral_dispatch(self):
        """Verify Blue Team firewall blocking endpoint, input validation, and execution isolation."""
        resp_bad = self.client.post("/api/v1/blue/firewall/block", json={})
        self.assertEqual(resp_bad.status_code, 422)

        with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "Rule added", "returncode": 0})) as mock_gated:
            resp = self.client.post("/api/v1/blue/firewall/block", json={"ip": "192.168.1.50"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json().get("status"), "success")
            mock_gated.assert_called_once()
            called_cmd = mock_gated.call_args[0][0]
            self.assertIn("192.168.1.50", called_cmd)

        app.dependency_overrides.clear()
        with patch("app.api.blue_team._gated", new=AsyncMock()) as mock_gated:
            resp = self.client.post("/api/v1/blue/firewall/block", json={"ip": "192.168.1.50"})
            self.assertEqual(resp.status_code, 401)
            mock_gated.assert_not_called()


if __name__ == "__main__":
    unittest.main()
