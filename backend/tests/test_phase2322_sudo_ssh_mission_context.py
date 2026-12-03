"""Phase 2.3.2.2 security regression suite: Privileged Credential Authorization & Mission Context Closure."""

import asyncio
import time
from unittest.mock import patch

import pytest

from app.api import ai as ai_mod
from app.core import security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models
from app.db.session import SessionLocal
from app.nexus import planner as planner_mod
from app.nexus.enterprise.gate import (
    PendingSSHRequest,
    PendingSudoRequest,
    ssh_store,
    sudo_store,
)
from app.nexus.models import MissionState
from app.services import mission_persistence


class _MockFuture:
    def __init__(self):
        self._done = False
        self._result = None

    def set_result(self, val):
        self._done = True
        self._result = val

    def done(self):
        return self._done

    def result(self):
        return self._result


@pytest.fixture
def tenant_fixtures(client):
    """Create two organizations, three workspaces, and users with canonical RBAC roles."""
    db = SessionLocal()
    try:
        org_a = models.Organization(
            id="org-2322-a", slug="org-2322-a", name="Org 2322 Alpha", status="active", plan="enterprise"
        )
        org_b = models.Organization(
            id="org-2322-b", slug="org-2322-b", name="Org 2322 Beta", status="active", plan="enterprise"
        )
        ws_a1 = models.Workspace(
            id="ws-2322-a1", organization_id="org-2322-a", slug="a1", name="Alpha One", environment="production"
        )
        ws_a2 = models.Workspace(
            id="ws-2322-a2", organization_id="org-2322-a", slug="a2", name="Alpha Two", environment="staging"
        )
        ws_b1 = models.Workspace(
            id="ws-2322-b1", organization_id="org-2322-b", slug="b1", name="Beta One", environment="production"
        )
        db.add_all([org_a, org_b, ws_a1, ws_a2, ws_b1])
        db.flush()

        # Lead in ws-2322-a1 (has execgate:terminal + execgate:tier3:run)
        lead_a = models.User(
            username="lead_2322",
            hashed_password=security.hash_password("pw123456"),
            role="operator",
            plan="enterprise",
            email="lead_2322@sec.local",
        )
        # Operator in ws-2322-a1, ws-2322-a2, ws-2322-b1 (has execgate:tier3:run, lacks execgate:terminal)
        op_a = models.User(
            username="op_2322",
            hashed_password=security.hash_password("pw123456"),
            role="operator",
            plan="enterprise",
            email="op_2322@sec.local",
        )
        # Viewer in ws-2322-a1 (lacks execgate:terminal, execgate:tier3:run, nexus:mission:start)
        viewer_a = models.User(
            username="viewer_2322",
            hashed_password=security.hash_password("pw123456"),
            role="viewer",
            plan="enterprise",
            email="viewer_2322@sec.local",
        )
        # Homeless platform admin (legacy role="admin" with ZERO tenant memberships)
        homeless_admin = models.User(
            username="homeless_admin_2322",
            hashed_password=security.hash_password("pw123456"),
            role="admin",
            plan="enterprise",
            email="homeless_2322@sec.local",
        )
        db.add_all([lead_a, op_a, viewer_a, homeless_admin])
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=lead_a.id, organization_id="org-2322-a", role="owner", status="active"),
            models.WorkspaceMembership(user_id=lead_a.id, workspace_id="ws-2322-a1", role="lead"),

            models.OrganizationMembership(user_id=op_a.id, organization_id="org-2322-a", role="analyst", status="active"),
            models.OrganizationMembership(user_id=op_a.id, organization_id="org-2322-b", role="analyst", status="active"),
            models.WorkspaceMembership(user_id=op_a.id, workspace_id="ws-2322-a1", role="operator"),
            models.WorkspaceMembership(user_id=op_a.id, workspace_id="ws-2322-a2", role="operator"),
            models.WorkspaceMembership(user_id=op_a.id, workspace_id="ws-2322-b1", role="operator"),

            models.OrganizationMembership(user_id=viewer_a.id, organization_id="org-2322-a", role="analyst", status="active"),
            models.WorkspaceMembership(user_id=viewer_a.id, workspace_id="ws-2322-a1", role="viewer"),
        ])
        db.commit()

        user_ids = {
            "lead_2322": lead_a.id,
            "op_2322": op_a.id,
            "viewer_2322": viewer_a.id,
            "homeless_admin_2322": homeless_admin.id,
        }
    finally:
        db.close()

    def _login(username: str) -> str:
        r = client.post("/api/auth/login", data={"username": username, "password": "pw123456"})
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    yield {
        "tokens": {u: _login(u) for u in user_ids},
        "user_ids": user_ids,
    }

    sudo_store.requests.clear()
    sudo_store.pending.clear()
    sudo_store.request_user.clear()
    sudo_store.clear_all()
    ssh_store.requests.clear()
    ssh_store.pending.clear()
    ssh_store.request_user.clear()
    ssh_store.clear()
    ai_mod.MISSION_REGISTRY.clear()
    ai_mod._MISSION_REGISTRY_SCOPE.clear()


def _hdrs(token: str, org_id: str | None = None, ws_id: str | None = None) -> dict[str, str]:
    out = {"Authorization": f"Bearer {token}"}
    if org_id:
        out["X-Organization-ID"] = org_id
    if ws_id:
        out["X-Workspace-ID"] = ws_id
    return out


class TestSudoCredentialSecurity:
    def test_sudo_valid_consume_and_replay_blocked(self, client, tenant_fixtures):
        tok_op = tenant_fixtures["tokens"]["op_2322"]
        op_id = tenant_fixtures["user_ids"]["op_2322"]
        fut = _MockFuture()
        req_id = "sudo_valid_1"
        sudo_store.requests[req_id] = PendingSudoRequest(
            id=req_id,
            reason="privilege escalation",
            requester_user_id=op_id,
            requester_username="op_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            mission_id="m-sudo-1",
            created_at=time.time(),
            future=fut,
        )
        sudo_store.pending[req_id] = fut

        secret = "SuperSecretSudo!99"
        resp = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": secret, "mission_id": "m-sudo-1"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a1"),
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "Password received"
        assert fut.done() and fut.result() == secret

        # Replay must be rejected (404 REQUEST_NOT_FOUND)
        replay = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "other", "mission_id": "m-sudo-1"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a1"),
        )
        assert replay.status_code == 404
        assert "REQUEST_NOT_FOUND" in replay.text
        assert secret not in replay.text

    def test_sudo_rbac_and_tenant_boundaries(self, client, tenant_fixtures):
        tok_op = tenant_fixtures["tokens"]["op_2322"]
        tok_lead = tenant_fixtures["tokens"]["lead_2322"]
        tok_viewer = tenant_fixtures["tokens"]["viewer_2322"]
        tok_homeless = tenant_fixtures["tokens"]["homeless_admin_2322"]
        op_id = tenant_fixtures["user_ids"]["op_2322"]

        req_id = "sudo_bound_1"
        fut = _MockFuture()
        sudo_store.requests[req_id] = PendingSudoRequest(
            id=req_id,
            reason="sudo",
            requester_user_id=op_id,
            requester_username="op_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            mission_id="m-sudo-bound",
            created_at=time.time(),
            future=fut,
        )
        sudo_store.pending[req_id] = fut

        # 1. Missing tenant headers -> 400
        assert (
            client.post(
                "/api/v1/enterprise/sudo_password",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_op),
            ).status_code
            == 400
        )

        # 2. Org-only headers (missing workspace scope) -> 403 TENANT_SCOPE_REQUIRED
        r_org_only = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "pw"},
            headers=_hdrs(tok_lead, "org-2322-a"),
        )
        assert r_org_only.status_code == 403
        assert "TENANT_SCOPE_REQUIRED" in r_org_only.text

        # 3. Viewer lacks execgate:terminal / execgate:tier3:run -> 403 PERMISSION_DENIED
        r_viewer = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "pw"},
            headers=_hdrs(tok_viewer, "org-2322-a", "ws-2322-a1"),
        )
        assert r_viewer.status_code == 403
        assert "PERMISSION_DENIED" in r_viewer.text

        # 4. Homeless platform admin has NO bypass via user.role == "admin"
        assert (
            client.post(
                "/api/v1/enterprise/sudo_password",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_homeless),
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/v1/enterprise/sudo_password",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_homeless, "org-2322-a", "ws-2322-a1"),
            ).status_code
            == 403
        )

        # 5. Wrong workspace -> 403 WORKSPACE_MISMATCH
        r_ws = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "pw"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a2"),
        )
        assert r_ws.status_code == 403
        assert "WORKSPACE_MISMATCH" in r_ws.text

        # 6. Cross-organization -> 403 ORGANIZATION_MISMATCH
        r_org = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "pw"},
            headers=_hdrs(tok_op, "org-2322-b", "ws-2322-b1"),
        )
        assert r_org.status_code == 403
        assert "ORGANIZATION_MISMATCH" in r_org.text

        # 7. Wrong mission -> 403 MISSION_MISMATCH
        r_mission = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "pw", "mission_id": "m-wrong"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a1"),
        )
        assert r_mission.status_code == 403
        assert "MISSION_MISMATCH" in r_mission.text

        # 8. Another user (even workspace lead!) cannot submit credentials to op_2322's request
        r_other_user = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": "pw", "mission_id": "m-sudo-bound"},
            headers=_hdrs(tok_lead, "org-2322-a", "ws-2322-a1"),
        )
        assert r_other_user.status_code == 403
        assert "REQUESTER_IDENTITY_MISMATCH" in r_other_user.text
        assert not fut.done()

    def test_sudo_expired_request_rejected_with_410(self, client, tenant_fixtures):
        tok_lead = tenant_fixtures["tokens"]["lead_2322"]
        lead_id = tenant_fixtures["user_ids"]["lead_2322"]
        req_id = "sudo_exp_1"
        fut = _MockFuture()
        sudo_store.requests[req_id] = PendingSudoRequest(
            id=req_id,
            reason="expired",
            requester_user_id=lead_id,
            requester_username="lead_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            created_at=time.time() - 180,
            future=fut,
        )
        sudo_store.pending[req_id] = fut

        secret = "SecretShouldNotLeak123!"
        resp = client.post(
            "/api/v1/enterprise/sudo_password",
            json={"request_id": req_id, "password": secret},
            headers=_hdrs(tok_lead, "org-2322-a", "ws-2322-a1"),
        )
        assert resp.status_code == 410
        assert "CREDENTIAL_REQUEST_EXPIRED" in resp.text
        assert secret not in resp.text


class TestSSHCredentialSecurity:
    def test_ssh_valid_consume_and_replay_blocked(self, client, tenant_fixtures):
        tok_lead = tenant_fixtures["tokens"]["lead_2322"]
        lead_id = tenant_fixtures["user_ids"]["lead_2322"]
        fut = _MockFuture()
        req_id = "ssh_valid_1"
        ssh_store.requests[req_id] = PendingSSHRequest(
            id=req_id,
            host="10.10.0.5",
            port=22,
            target_username="root",
            reason="SSH remote execution",
            requester_user_id=lead_id,
            requester_username="lead_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            mission_id="m-ssh-1",
            created_at=time.time(),
            future=fut,
        )
        ssh_store.pending[req_id] = fut

        secret = "SshPass!Secret42"
        resp = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": req_id, "password": secret, "mission_id": "m-ssh-1"},
            headers=_hdrs(tok_lead, "org-2322-a", "ws-2322-a1"),
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["status"] == "SSH credentials received"
        assert fut.done() and fut.result() == secret

        replay = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": req_id, "password": secret, "mission_id": "m-ssh-1"},
            headers=_hdrs(tok_lead, "org-2322-a", "ws-2322-a1"),
        )
        assert replay.status_code == 404
        assert "REQUEST_NOT_FOUND" in replay.text
        assert secret not in replay.text

    def test_ssh_rbac_tenant_and_expiry_boundaries(self, client, tenant_fixtures):
        tok_op = tenant_fixtures["tokens"]["op_2322"]
        tok_lead = tenant_fixtures["tokens"]["lead_2322"]
        tok_viewer = tenant_fixtures["tokens"]["viewer_2322"]
        tok_homeless = tenant_fixtures["tokens"]["homeless_admin_2322"]
        op_id = tenant_fixtures["user_ids"]["op_2322"]

        req_id = "ssh_bound_1"
        fut = _MockFuture()
        ssh_store.requests[req_id] = PendingSSHRequest(
            id=req_id,
            host="10.10.0.5",
            port=22,
            target_username="ubuntu",
            reason="SSH",
            requester_user_id=op_id,
            requester_username="op_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            mission_id="m-ssh-bound",
            created_at=time.time(),
            future=fut,
        )
        ssh_store.pending[req_id] = fut

        # Missing tenant headers -> 400
        assert (
            client.post(
                "/api/v1/enterprise/ssh_credentials",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_op),
            ).status_code
            == 400
        )

        # Org-only -> 403
        assert (
            client.post(
                "/api/v1/enterprise/ssh_credentials",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_lead, "org-2322-a"),
            ).status_code
            == 403
        )

        # Viewer lacking permission -> 403
        assert (
            client.post(
                "/api/v1/enterprise/ssh_credentials",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_viewer, "org-2322-a", "ws-2322-a1"),
            ).status_code
            == 403
        )

        # Homeless platform admin blocked
        assert (
            client.post(
                "/api/v1/enterprise/ssh_credentials",
                json={"request_id": req_id, "password": "pw"},
                headers=_hdrs(tok_homeless, "org-2322-a", "ws-2322-a1"),
            ).status_code
            == 403
        )

        # Wrong workspace -> 403 WORKSPACE_MISMATCH
        r_ws = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": req_id, "password": "pw"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a2"),
        )
        assert r_ws.status_code == 403 and "WORKSPACE_MISMATCH" in r_ws.text

        # Wrong org -> 403 ORGANIZATION_MISMATCH
        r_org = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": req_id, "password": "pw"},
            headers=_hdrs(tok_op, "org-2322-b", "ws-2322-b1"),
        )
        assert r_org.status_code == 403 and "ORGANIZATION_MISMATCH" in r_org.text

        # Wrong mission -> 403 MISSION_MISMATCH
        r_m = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": req_id, "password": "pw", "mission_id": "m-wrong"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a1"),
        )
        assert r_m.status_code == 403 and "MISSION_MISMATCH" in r_m.text

        # Different user (even lead) -> 403 REQUESTER_IDENTITY_MISMATCH
        r_other = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": req_id, "password": "pw", "mission_id": "m-ssh-bound"},
            headers=_hdrs(tok_lead, "org-2322-a", "ws-2322-a1"),
        )
        assert r_other.status_code == 403 and "REQUESTER_IDENTITY_MISMATCH" in r_other.text

        # Expired request -> 410
        exp_id = "ssh_exp_1"
        exp_fut = _MockFuture()
        ssh_store.requests[exp_id] = PendingSSHRequest(
            id=exp_id,
            host="10.10.0.5",
            port=22,
            target_username="root",
            reason="expired",
            requester_user_id=op_id,
            requester_username="op_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            created_at=time.time() - 180,
            future=exp_fut,
        )
        ssh_store.pending[exp_id] = exp_fut
        r_exp = client.post(
            "/api/v1/enterprise/ssh_credentials",
            json={"request_id": exp_id, "password": "pw"},
            headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a1"),
        )
        assert r_exp.status_code == 410 and "CREDENTIAL_REQUEST_EXPIRED" in r_exp.text


class TestMissionTenantContextEnforcement:
    def test_chat_and_mission_tenant_enforcement(self, client, tenant_fixtures):
        tok_op = tenant_fixtures["tokens"]["op_2322"]
        tok_viewer = tenant_fixtures["tokens"]["viewer_2322"]
        tok_homeless = tenant_fixtures["tokens"]["homeless_admin_2322"]

        async def fake_llm(*args, **kwargs):
            return {"response": "ok", "thought": "t"}

        async def fake_run_mission(*args, **kwargs):
            return MissionState(goal="g", target="10.0.0.5", status="complete").model_dump()

        class FakePlanner:
            def __init__(self, callback=None):
                pass

            async def create_initial_plan(self, goal, target):
                return MissionState(goal=goal, target=target)

        with patch.object(ai_mod, "call_litellm", fake_llm), \
             patch.object(ai_mod, "run_mission", fake_run_mission), \
             patch.object(planner_mod, "Planner", FakePlanner):

            # 1. mode="chat" without tenant context still works as pure conversation
            r_chat = client.post(
                "/api/v1/ai/chat",
                json={"message": "explain TLS", "mode": "chat"},
                headers=_hdrs(tok_op),
            )
            assert r_chat.status_code == 200
            assert r_chat.json()["status"] == "conversation"

            # 2. mode="mission" without tenant context -> 400 TENANT_SELECTION_REQUIRED
            r_no_ctx = client.post(
                "/api/v1/ai/chat",
                json={"message": "scan 10.0.0.5", "target": "10.0.0.5", "mode": "mission"},
                headers=_hdrs(tok_op),
            )
            assert r_no_ctx.status_code == 400
            assert "TENANT_SELECTION_REQUIRED" in r_no_ctx.text

            # 3. mode="mission" with org-only context (no workspace) -> 400 TENANT_SELECTION_REQUIRED
            r_org_only = client.post(
                "/api/v1/ai/chat",
                json={"message": "scan 10.0.0.5", "target": "10.0.0.5", "mode": "mission"},
                headers=_hdrs(tok_op, "org-2322-a"),
            )
            assert r_org_only.status_code == 400
            assert "TENANT_SELECTION_REQUIRED" in r_org_only.text

            # 4. mode="auto" resolving to mission without tenant context -> 400 TENANT_SELECTION_REQUIRED
            r_auto = client.post(
                "/api/v1/ai/chat",
                json={"message": "scan open ports on 10.0.0.5", "target": "10.0.0.5", "mode": "auto"},
                headers=_hdrs(tok_op),
            )
            assert r_auto.status_code == 400
            assert "TENANT_SELECTION_REQUIRED" in r_auto.text

            # 5. Viewer lacking nexus:mission:start -> 403 PERMISSION_DENIED
            r_viewer = client.post(
                "/api/v1/ai/chat",
                json={"message": "scan 10.0.0.5", "target": "10.0.0.5", "mode": "mission"},
                headers=_hdrs(tok_viewer, "org-2322-a", "ws-2322-a1"),
            )
            assert r_viewer.status_code == 403
            assert "PERMISSION_DENIED" in r_viewer.text

            # 6. Homeless platform admin blocked
            assert (
                client.post(
                    "/api/v1/ai/chat",
                    json={"message": "scan 10.0.0.5", "target": "10.0.0.5", "mode": "mission"},
                    headers=_hdrs(tok_homeless),
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/api/v1/ai/chat",
                    json={"message": "scan 10.0.0.5", "target": "10.0.0.5", "mode": "mission"},
                    headers=_hdrs(tok_homeless, "org-2322-a", "ws-2322-a1"),
                ).status_code
                == 403
            )

            # 7. Authorized operator with valid org+workspace starts mission & binds workspace_id
            r_ok = client.post(
                "/api/v1/ai/chat",
                json={"message": "scan 10.0.0.5", "target": "10.0.0.5", "mode": "mission"},
                headers=_hdrs(tok_op, "org-2322-a", "ws-2322-a1"),
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["status"] == "mission_started"

    def test_mission_persistence_context_resolution(self):
        # 1. Valid workspace-scoped ambient context resolves to that workspace_id
        ws_ctx = TenantContext(
            user_id=1,
            username="op_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            organization_role="analyst",
            workspace_role="operator",
        )
        tok = current_tenant_ctx.set(ws_ctx)
        try:
            assert mission_persistence._resolve_workspace_id(None) == "ws-2322-a1"
        finally:
            current_tenant_ctx.reset(tok)

        # 2. Org-only ambient context (missing workspace_id) raises ValueError
        org_ctx = TenantContext(
            user_id=1,
            username="op_2322",
            organization_id="org-2322-a",
            workspace_id=None,
            organization_role="analyst",
            workspace_role=None,
        )
        tok = current_tenant_ctx.set(org_ctx)
        try:
            with pytest.raises(ValueError):
                mission_persistence._resolve_workspace_id(None)
        finally:
            current_tenant_ctx.reset(tok)

        # 3. Closed/invalid ambient context raises ValueError (no silent LEGACY_WS_ID fallback)
        lifecycle = ContextLifecycle(context_type="request")
        closed_ctx = TenantContext(
            user_id=1,
            username="op_2322",
            organization_id="org-2322-a",
            workspace_id="ws-2322-a1",
            organization_role="analyst",
            workspace_role="operator",
            lifecycle=lifecycle,
        )
        lifecycle.close(reason="test_done")
        tok = current_tenant_ctx.set(closed_ctx)
        try:
            with pytest.raises(ValueError):
                mission_persistence._resolve_workspace_id(None)
        finally:
            current_tenant_ctx.reset(tok)
