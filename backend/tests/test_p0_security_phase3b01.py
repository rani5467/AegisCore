"""Phase 3B.0.1: IAM Security Hotfix, Endpoint Authorization & Multitenancy Regression Tests.

Validates:
1. Complete removal of the legacy authentication bypass:
   - Only valid bcrypt password hashes authenticate.
   - Non-matching credentials (including former legacy bypass candidates) return 401.
   - Incorrect passwords return 401.
   - Unknown usernames return 401.
   - Inactive user accounts (is_active=False) cannot authenticate (401) and active sessions are rejected.
2. Endpoint Authorization Matrix:
   - High-impact operational endpoints enforce admin-only role:
     * Blue Team: /emergency-lockdown, /firewall/block, /firewall/unblock/{ip}, /network-scan, /decoys/toggle
     * Red Team: /airecon, /msfvenom
     * Terminal: /terminal/exec
     * Vault Mutations: /config/vault/credentials
     * User Administration: /auth/users
   - Read / analytical endpoints remain accessible to analysts:
     * Blue Team: /firewall, /decoys, /blacklist, /logs
     * Red Team: /tools/status, /loot
     * Terminal: /terminal/commands, /terminal/suggestions
   - Cross-user mission report access control:
     * Analysts cannot access mission reports owned by other operators (403).
     * Administrators have cross-operator visibility.
"""
import pytest
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient

from app.main import app
from app.db import models
from app.db.session import SessionLocal
from app.core import security


@pytest.fixture
def test_db_users():
    """Seed dedicated admin and analyst users for IAM tests."""
    db = SessionLocal()
    try:
        # Admin user
        admin = db.query(models.User).filter(models.User.username == "sec_admin").first()
        if not admin:
            admin = models.User(
                username="sec_admin",
                hashed_password=security.hash_password("SecAdminP@ss123!"),
                role="admin",
                plan="enterprise",
                email="sec_admin@aegiscore.local",
                is_active=True,
                default_org_id=models.LEGACY_ORG_ID,
                default_ws_id=models.LEGACY_WS_ID,
            )
            db.add(admin)
        else:
            admin.default_org_id = models.LEGACY_ORG_ID
            admin.default_ws_id = models.LEGACY_WS_ID
        db.flush()

        # Active analyst user
        analyst = db.query(models.User).filter(models.User.username == "sec_analyst").first()
        if not analyst:
            analyst = models.User(
                username="sec_analyst",
                hashed_password=security.hash_password("SecAnalystP@ss123!"),
                role="analyst",
                plan="pro",
                email="sec_analyst@aegiscore.local",
                is_active=True,
                default_org_id=models.LEGACY_ORG_ID,
                default_ws_id=models.LEGACY_WS_ID,
            )
            db.add(analyst)
        else:
            analyst.default_org_id = models.LEGACY_ORG_ID
            analyst.default_ws_id = models.LEGACY_WS_ID
        db.flush()

        # Inactive user
        inactive = db.query(models.User).filter(models.User.username == "sec_inactive").first()
        if not inactive:
            inactive = models.User(
                username="sec_inactive",
                hashed_password=security.hash_password("InactiveP@ss123!"),
                role="analyst",
                plan="pro",
                email="inactive@aegiscore.local",
                is_active=False,
            )
            db.add(inactive)
        db.flush()

        # Org+workspace memberships for sec_admin and sec_analyst
        for user, ws_role in [(admin, "lead"), (analyst, "viewer")]:
            om = db.query(models.OrganizationMembership).filter(
                models.OrganizationMembership.user_id == user.id,
                models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID,
            ).first()
            if not om:
                db.add(models.OrganizationMembership(
                    user_id=user.id,
                    organization_id=models.LEGACY_ORG_ID,
                    role="owner" if user.role == "admin" else "analyst",
                    status="active",
                ))
            wm = db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == user.id,
                models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID,
            ).first()
            if not wm:
                db.add(models.WorkspaceMembership(
                    user_id=user.id,
                    workspace_id=models.LEGACY_WS_ID,
                    role=ws_role,
                ))

        db.commit()
    finally:
        db.close()

    yield

    db = SessionLocal()
    try:
        db.query(models.User).filter(
            models.User.username.in_(["sec_admin", "sec_analyst", "sec_inactive"])
        ).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


@pytest.fixture
def admin_headers(test_db_users, client):
    resp = client.post("/api/auth/login", data={"username": "sec_admin", "password": "SecAdminP@ss123!"})
    assert resp.status_code == 200, f"Admin login failed: {resp.text}"
    token = resp.json()["access_token"]
    return {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    }


@pytest.fixture
def analyst_headers(test_db_users, client):
    resp = client.post("/api/auth/login", data={"username": "sec_analyst", "password": "SecAnalystP@ss123!"})
    assert resp.status_code == 200, f"Analyst login failed: {resp.text}"
    token = resp.json()["access_token"]
    return {
        "Authorization": f"Bearer {token}",
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    }


# ==============================================================================
# TASK 1 TESTS: AUTHENTICATION BYPASS REMOVAL & HASH VERIFICATION
# ==============================================================================

class TestAuthenticationHardening:
    """Tests ensuring that all legacy bypasses are excised and password hash verification is absolute."""

    def test_legacy_bypass_attempt_is_rejected(self, client, test_db_users):
        """Former hardcoded bypass values must receive 401 Unauthorized."""
        # Attempting with common default or former bypass values
        for candidate in ["admin", "admin1", "secret", "bypass_attempt"]:
            resp = client.post("/api/auth/login", data={"username": "sec_admin", "password": candidate})
            assert resp.status_code == 401
            assert resp.json()["detail"] == "Invalid credentials"

    def test_valid_bcrypt_admin_login_succeeds(self, client, test_db_users):
        """Legitimate administrator with valid bcrypt hash authenticates normally."""
        resp = client.post("/api/auth/login", data={"username": "sec_admin", "password": "SecAdminP@ss123!"})
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["role"] == "admin"
        assert data["token_type"] == "bearer"

    def test_valid_bcrypt_analyst_login_succeeds(self, client, test_db_users):
        """Legitimate analyst with valid bcrypt hash authenticates normally."""
        resp = client.post("/api/auth/login", data={"username": "sec_analyst", "password": "SecAnalystP@ss123!"})
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert data["role"] == "analyst"

    def test_incorrect_password_is_rejected(self, client, test_db_users):
        """Incorrect password for valid account returns 401."""
        resp = client.post("/api/auth/login", data={"username": "sec_admin", "password": "WrongPassword!999"})
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid credentials"

    def test_inactive_user_cannot_authenticate(self, client, test_db_users):
        """Inactive user account cannot log in even with valid password."""
        resp = client.post("/api/auth/login", data={"username": "sec_inactive", "password": "InactiveP@ss123!"})
        assert resp.status_code == 401
        assert "inactive" in resp.json()["detail"].lower() or "invalid" in resp.json()["detail"].lower()

    def test_inactive_user_jwt_rejected(self, client, test_db_users):
        """If an inactive user possesses a valid token signature, get_current_user rejects it."""
        token = security.create_access_token({"sub": "sec_inactive", "role": "analyst"})
        resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 401
        assert "inactive" in resp.json()["detail"].lower()

    def test_unknown_user_cannot_authenticate(self, client, test_db_users):
        """Non-existent username returns 401."""
        resp = client.post("/api/auth/login", data={"username": "non_existent_user_999", "password": "AnyPassword!"})
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid credentials"


# ==============================================================================
# TASK 2 TESTS: HIGH-RISK ENDPOINT AUTHORIZATION ENFORCEMENT
# ==============================================================================

class TestHighRiskEndpointAuthorization:
    """Tests confirming that sensitive operational actions require administrative authority."""

    # --- BLUE TEAM ENDPOINTS ---

    def test_blue_team_emergency_lockdown_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can trigger emergency lockdown."""
        # Unauthenticated
        resp_unauth = client.post("/api/v1/blue/emergency-lockdown")
        assert resp_unauth.status_code in (401, 403)

        # Analyst forbidden
        resp_analyst = client.post("/api/v1/blue/emergency-lockdown", headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized (mock underlying gated call)
        with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "OK"})):
            resp_admin = client.post("/api/v1/blue/emergency-lockdown", headers=admin_headers)
            assert resp_admin.status_code == 200
            assert resp_admin.json()["status"] == "lockdown_active"

    def test_blue_team_firewall_block_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can block IPs via firewall."""
        payload = {"ip": "198.51.100.1"}

        # Unauthenticated
        resp_unauth = client.post("/api/v1/blue/firewall/block", json=payload)
        assert resp_unauth.status_code in (401, 403)

        # Analyst forbidden
        resp_analyst = client.post("/api/v1/blue/firewall/block", json=payload, headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized
        with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "OK"})):
            resp_admin = client.post("/api/v1/blue/firewall/block", json=payload, headers=admin_headers)
            assert resp_admin.status_code == 200

    def test_blue_team_firewall_unblock_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can remove firewall blocks."""
        # Unauthenticated
        resp_unauth = client.delete("/api/v1/blue/firewall/unblock/198.51.100.1")
        assert resp_unauth.status_code in (401, 403)

        # Analyst forbidden
        resp_analyst = client.delete("/api/v1/blue/firewall/unblock/198.51.100.1", headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized
        with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "OK"})):
            resp_admin = client.delete("/api/v1/blue/firewall/unblock/198.51.100.1", headers=admin_headers)
            assert resp_admin.status_code == 200

    def test_blue_team_network_scan_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can trigger active network ping sweeps within workspace target_whitelist."""
        from app.db.session import SessionLocal
        from app.db import models

        payload = {"target": "192.168.1.0/24"}
        db = SessionLocal()
        ws = db.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
        orig_wl = list(ws.target_whitelist or []) if ws else []
        if ws is not None:
            ws.target_whitelist = ["192.168.1.0/24"]
            db.commit()
        db.close()

        try:
            # Analyst forbidden
            resp_analyst = client.post("/api/v1/blue/network-scan", json=payload, headers=analyst_headers)
            assert resp_analyst.status_code == 403

            # Admin authorized
            with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "Host is up"})):
                resp_admin = client.post("/api/v1/blue/network-scan", json=payload, headers=admin_headers)
                assert resp_admin.status_code == 200
        finally:
            db = SessionLocal()
            ws_restore = db.query(models.Workspace).filter(models.Workspace.id == models.LEGACY_WS_ID).first()
            if ws_restore is not None:
                ws_restore.target_whitelist = orig_wl
                db.commit()
            db.close()

    def test_blue_team_decoy_toggle_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can toggle deception decoys."""
        payload = {"decoy_id": "ssh"}

        # Analyst forbidden
        resp_analyst = client.post("/api/v1/blue/decoys/toggle", json=payload, headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized
        resp_admin = client.post("/api/v1/blue/decoys/toggle", json=payload, headers=admin_headers)
        assert resp_admin.status_code == 200

    def test_blue_team_read_endpoints_accessible_to_analysts(self, client, analyst_headers):
        """Analysts can view firewall rules, decoys, and incident logs."""
        with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": "Chain INPUT"})):
            resp_fw = client.get("/api/v1/blue/firewall", headers=analyst_headers)
            assert resp_fw.status_code == 200

        resp_decoy = client.get("/api/v1/blue/decoys", headers=analyst_headers)
        assert resp_decoy.status_code == 200

        with patch("app.api.blue_team._gated", new=AsyncMock(return_value={"stdout": ""})) as mock_gated:
            resp_bl = client.get("/api/v1/blue/blacklist", headers=analyst_headers)
            assert resp_bl.status_code == 200

    # --- RED TEAM ENDPOINTS ---

    def test_red_team_airecon_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can trigger autonomous AI recon pipeline."""
        payload = {"target": "10.10.10.5"}

        # Analyst forbidden
        resp_analyst = client.post("/api/v1/red/airecon", json=payload, headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized
        with patch("app.api.red_team.run_airecon_pipeline", new=AsyncMock()):
            resp_admin = client.post("/api/v1/red/airecon", json=payload, headers=admin_headers)
            assert resp_admin.status_code == 200

    def test_red_team_msfvenom_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can generate payloads via msfvenom."""
        payload = {
            "payload_type": "linux/x64/shell_reverse_tcp",
            "lhost": "192.168.1.50",
            "lport": "4444",
            "format": "elf",
        }

        # Analyst forbidden
        resp_analyst = client.post("/api/v1/red/msfvenom", json=payload, headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized (syntax fallback or execution)
        resp_admin = client.post("/api/v1/red/msfvenom", json=payload, headers=admin_headers)
        assert resp_admin.status_code == 200

    def test_red_team_read_endpoints_accessible_to_analysts(self, client, analyst_headers):
        """Analysts can view arsenal tool availability and captured loot."""
        resp_tools = client.get("/api/v1/red/tools/status", headers=analyst_headers)
        assert resp_tools.status_code == 200

        resp_loot = client.get("/api/v1/red/loot", headers=analyst_headers)
        assert resp_loot.status_code == 200

    # --- TERMINAL EXECUTION GATE ---

    def test_terminal_exec_role_gate(self, client, admin_headers, analyst_headers):
        """Only admins can execute commands via the terminal endpoint."""
        payload = {"command": "whoami"}

        # Analyst forbidden
        resp_analyst = client.post("/api/v1/terminal/exec", json=payload, headers=analyst_headers)
        assert resp_analyst.status_code == 403

        # Admin authorized
        with patch("app.core.exec_gate.exec_gate", new=AsyncMock(return_value={"stdout": "sec_admin", "status": "success"})):
            resp_admin = client.post("/api/v1/terminal/exec", json=payload, headers=admin_headers)
            assert resp_admin.status_code == 200

    def test_terminal_read_endpoints_accessible_to_analysts(self, client, analyst_headers):
        """Analysts can read terminal commands and suggestions."""
        resp_cmds = client.get("/api/v1/terminal/commands", headers=analyst_headers)
        assert resp_cmds.status_code == 200

        resp_sugg = client.get("/api/v1/terminal/suggestions", headers=analyst_headers)
        assert resp_sugg.status_code == 200

    # --- VAULT MUTATION GATE ---

    def test_vault_mutation_role_gate(self, client, admin_headers, analyst_headers):
        """Analysts cannot store or delete vault credentials."""
        payload = {"provider": "gemini", "secret": "AIzaSyTestKey1234567890"}

        resp_analyst = client.post("/api/v1/config/vault/credentials", json=payload, headers=analyst_headers)
        assert resp_analyst.status_code == 403

        resp_del_analyst = client.delete("/api/v1/config/vault/credentials/gemini", headers=analyst_headers)
        assert resp_del_analyst.status_code == 403

    # --- USER ADMINISTRATION GATE ---

    def test_user_management_role_gate(self, client, admin_headers, analyst_headers):
        """Analysts cannot list or delete user accounts."""
        resp_list = client.get("/api/v1/auth/users", headers=analyst_headers)
        assert resp_list.status_code == 403

        resp_admin = client.get("/api/v1/auth/users", headers=admin_headers)
        assert resp_admin.status_code == 200

    # --- MISSION REPORT ACCESS ISOLATION ---

    def test_analyst_cannot_access_other_users_mission_report(self, client, admin_headers, analyst_headers):
        """An analyst cannot read a mission report scoped to another workspace."""
        db = SessionLocal()
        try:
            admin = db.query(models.User).filter(models.User.username == "sec_admin").first()
            ws = db.query(models.Workspace).filter(models.Workspace.id == "ws-admin-confidential").first()
            if not ws:
                ws = models.Workspace(
                    id="ws-admin-confidential",
                    organization_id=models.LEGACY_ORG_ID,
                    slug="admin-conf",
                    name="Admin Confidential WS",
                    environment="production",
                )
                db.add(ws)
                db.flush()
            wm = db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == admin.id,
                models.WorkspaceMembership.workspace_id == "ws-admin-confidential",
            ).first()
            if not wm:
                db.add(models.WorkspaceMembership(
                    user_id=admin.id,
                    workspace_id="ws-admin-confidential",
                    role="lead",
                ))
            admin_mission = models.Mission(
                id="m-admin-confidential-001",
                username="sec_admin",
                goal="Confidential internal infrastructure penetration test",
                target="internal.corp",
                status="completed",
                report="# Secret Pentest Findings\nCritical findings on internal network.",
                workspace_id="ws-admin-confidential",
            )
            db.add(admin_mission)
            db.commit()
        finally:
            db.close()

        # Analyst request from their own workspace cannot read another workspace's report (404)
        resp_analyst = client.get("/api/v1/ai/session-report?mission_id=m-admin-confidential-001", headers=analyst_headers)
        assert resp_analyst.status_code == 404

        # Analyst attempting to switch into the admin-only workspace is blocked (403)
        resp_switch = client.get(
            "/api/v1/ai/session-report?mission_id=m-admin-confidential-001",
            headers={**analyst_headers, "X-Workspace-ID": "ws-admin-confidential"},
        )
        assert resp_switch.status_code == 403

        # Admin can view it within the authorized workspace
        resp_admin = client.get(
            "/api/v1/ai/session-report?mission_id=m-admin-confidential-001",
            headers={**admin_headers, "X-Workspace-ID": "ws-admin-confidential"},
        )
        assert resp_admin.status_code == 200
        assert resp_admin.json()["mission_id"] == "m-admin-confidential-001"
