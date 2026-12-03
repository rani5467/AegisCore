"""Phase 2.3.2.1 security regression suite for NEXUS Mission Isolation & HITL Closure."""

import asyncio
import json
import time

import pytest
from fastapi.testclient import TestClient

from app.core import config, security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models
from app.db.session import SessionLocal
from app.main import app
from app.nexus.enterprise.gate import PendingApproval, approval_store
from app.nexus.token_tracker import token_tracker
from app.services import mission_persistence
from app.api.ai import MISSION_REGISTRY, _MISSION_REGISTRY_SCOPE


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
    """Create two organizations, three workspaces, and users with realistic RBAC roles."""
    db = SessionLocal()
    try:
        org_a = models.Organization(
            id="org-sec-alpha", slug="sec-alpha", name="Sec Alpha", status="active", plan="enterprise"
        )
        org_b = models.Organization(
            id="org-sec-beta", slug="sec-beta", name="Sec Beta", status="active", plan="enterprise"
        )
        ws_a1 = models.Workspace(
            id="ws-sec-a1", organization_id="org-sec-alpha", slug="a1", name="Alpha One", environment="production"
        )
        ws_a2 = models.Workspace(
            id="ws-sec-a2", organization_id="org-sec-alpha", slug="a2", name="Alpha Two", environment="staging"
        )
        ws_b1 = models.Workspace(
            id="ws-sec-b1", organization_id="org-sec-beta", slug="b1", name="Beta One", environment="production"
        )
        db.add_all([org_a, org_b, ws_a1, ws_a2, ws_b1])
        db.flush()

        # Shared operator across ws-sec-a1, ws-sec-a2, and ws-sec-b1
        shared_op = models.User(
            username="shared_op",
            hashed_password=security.hash_password("pw123456"),
            role="operator",
            plan="enterprise",
            email="shared_op@sec.local",
        )
        # Org A owner + ws-sec-a1 lead
        alpha_lead = models.User(
            username="alpha_lead",
            hashed_password=security.hash_password("pw123456"),
            role="operator",
            plan="enterprise",
            email="alpha_lead@sec.local",
        )
        # Org A viewer (read only)
        alpha_viewer = models.User(
            username="alpha_viewer",
            hashed_password=security.hash_password("pw123456"),
            role="viewer",
            plan="enterprise",
            email="alpha_viewer@sec.local",
        )
        # Platform admin WITHOUT any organization/workspace memberships
        homeless_admin = models.User(
            username="homeless_admin",
            hashed_password=security.hash_password("pw123456"),
            role="admin",
            plan="enterprise",
            email="homeless_admin@sec.local",
        )
        db.add_all([shared_op, alpha_lead, alpha_viewer, homeless_admin])
        db.flush()

        db.add_all([
            models.OrganizationMembership(user_id=shared_op.id, organization_id="org-sec-alpha", role="analyst", status="active"),
            models.OrganizationMembership(user_id=shared_op.id, organization_id="org-sec-beta", role="analyst", status="active"),
            models.WorkspaceMembership(user_id=shared_op.id, workspace_id="ws-sec-a1", role="operator"),
            models.WorkspaceMembership(user_id=shared_op.id, workspace_id="ws-sec-a2", role="operator"),
            models.WorkspaceMembership(user_id=shared_op.id, workspace_id="ws-sec-b1", role="operator"),

            models.OrganizationMembership(user_id=alpha_lead.id, organization_id="org-sec-alpha", role="owner", status="active"),
            models.WorkspaceMembership(user_id=alpha_lead.id, workspace_id="ws-sec-a1", role="lead"),

            models.OrganizationMembership(user_id=alpha_viewer.id, organization_id="org-sec-alpha", role="analyst", status="active"),
            models.WorkspaceMembership(user_id=alpha_viewer.id, workspace_id="ws-sec-a1", role="viewer"),
        ])
        db.commit()
    finally:
        db.close()

    def token_for(username: str) -> str:
        r = client.post("/api/auth/login", data={"username": username, "password": "pw123456"})
        assert r.status_code == 200, r.text
        return r.json()["access_token"]

    tokens = {
        "shared_op": token_for("shared_op"),
        "alpha_lead": token_for("alpha_lead"),
        "alpha_viewer": token_for("alpha_viewer"),
        "homeless_admin": token_for("homeless_admin"),
    }

    token_tracker.reset_all()
    yield tokens
    token_tracker.reset_all()
    MISSION_REGISTRY.clear()
    _MISSION_REGISTRY_SCOPE.clear()


def _hdrs(token: str, org_id: str | None = None, ws_id: str | None = None) -> dict[str, str]:
    out = {"Authorization": f"Bearer {token}"}
    if org_id:
        out["X-Organization-ID"] = org_id
    if ws_id:
        out["X-Workspace-ID"] = ws_id
    return out


from contextlib import contextmanager


@contextmanager
def _seed_ws_ctx(org_id: str, ws_id: str, user_id: int = 99, username: str = "shared_op"):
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
        lifecycle.close(reason="seed_cleanup")
        current_tenant_ctx.reset(token)


class TestMissionTenantIsolation:
    def test_same_username_isolated_across_workspaces_and_switching(self, client, tenant_fixtures):
        tok = tenant_fixtures["shared_op"]
        with _seed_ws_ctx("org-sec-alpha", "ws-sec-a1", username="shared_op"):
            m_a1 = mission_persistence.persist_final_state(
                "shared_op",
                {"goal": "Alpha1 Secret Mission", "target": "10.1.0.1", "status": "complete", "report": "A1-SECRET"},
                workspace_id="ws-sec-a1",
            )
        with _seed_ws_ctx("org-sec-alpha", "ws-sec-a2", username="shared_op"):
            m_a2 = mission_persistence.persist_final_state(
                "shared_op",
                {"goal": "Alpha2 Secret Mission", "target": "10.2.0.1", "status": "complete", "report": "A2-SECRET"},
                workspace_id="ws-sec-a2",
            )
        with _seed_ws_ctx("org-sec-beta", "ws-sec-b1", username="shared_op"):
            m_b1 = mission_persistence.persist_final_state(
                "shared_op",
                {"goal": "Beta1 Secret Mission", "target": "10.3.0.1", "status": "complete", "report": "B1-SECRET"},
                workspace_id="ws-sec-b1",
            )

        r_a1 = client.get("/api/v1/missions", headers=_hdrs(tok, "org-sec-alpha", "ws-sec-a1"))
        assert r_a1.status_code == 200
        assert [m["id"] for m in r_a1.json()["missions"]] == [m_a1]

        # Switching same user to ws-sec-a2 sees only ws-sec-a2
        r_a2 = client.get("/api/v1/missions", headers=_hdrs(tok, "org-sec-alpha", "ws-sec-a2"))
        assert r_a2.status_code == 200
        assert [m["id"] for m in r_a2.json()["missions"]] == [m_a2]

        # Switching same user to org-beta/ws-sec-b1 sees only ws-sec-b1
        r_b1 = client.get("/api/v1/missions", headers=_hdrs(tok, "org-sec-beta", "ws-sec-b1"))
        assert r_b1.status_code == 200
        assert [m["id"] for m in r_b1.json()["missions"]] == [m_b1]

        # Cross-tenant detail returns 404 (not 200, not 403 enumeration)
        assert client.get(f"/api/v1/missions/{m_b1}", headers=_hdrs(tok, "org-sec-alpha", "ws-sec-a1")).status_code == 404
        assert client.get(f"/api/v1/missions/{m_a2}", headers=_hdrs(tok, "org-sec-alpha", "ws-sec-a1")).status_code == 404

    def test_cross_tenant_tokens_session_report_and_status_isolation(self, client, tenant_fixtures):
        tok_op = tenant_fixtures["shared_op"]
        with _seed_ws_ctx("org-sec-alpha", "ws-sec-a1", username="shared_op"):
            m_a1 = mission_persistence.persist_final_state(
                "shared_op",
                {"goal": "A1 Mission", "status": "complete", "report": "SECRET_ALPHA_REPORT"},
                workspace_id="ws-sec-a1",
            )
        with _seed_ws_ctx("org-sec-beta", "ws-sec-b1", username="shared_op"):
            m_b1 = mission_persistence.persist_final_state(
                "shared_op",
                {"goal": "B1 Mission", "status": "complete", "report": "SECRET_BETA_REPORT"},
                workspace_id="ws-sec-b1",
            )

        token_tracker.record_call(
            model="gemini-2.0-flash",
            prompt_tokens=111,
            completion_tokens=22,
            mission_id=m_a1,
            organization_id="org-sec-alpha",
            workspace_id="ws-sec-a1",
        )
        token_tracker.record_call(
            model="gemini-2.0-flash",
            prompt_tokens=900,
            completion_tokens=50,
            mission_id=m_b1,
            organization_id="org-sec-beta",
            workspace_id="ws-sec-b1",
        )

        # Cross-tenant mission token lookup returns 404
        assert (
            client.get(
                f"/api/v1/ai/tokens?mission_id={m_a1}",
                headers=_hdrs(tok_op, "org-sec-beta", "ws-sec-b1"),
            ).status_code
            == 404
        )

        # Workspace-level token aggregate returns ONLY ws-sec-b1 tokens (950), never ws-sec-a1 (133)
        tok_b = client.get("/api/v1/ai/tokens", headers=_hdrs(tok_op, "org-sec-beta", "ws-sec-b1"))
        assert tok_b.status_code == 200
        assert tok_b.json()["total_tokens"] == 950

        # Cross-tenant session-report returns 404
        assert (
            client.get(
                f"/api/v1/ai/session-report?mission_id={m_a1}",
                headers=_hdrs(tok_op, "org-sec-beta", "ws-sec-b1"),
            ).status_code
            == 404
        )
        # Same-tenant session-report omits foreign reports
        rep_b = client.get("/api/v1/ai/session-report", headers=_hdrs(tok_op, "org-sec-beta", "ws-sec-b1"))
        assert rep_b.status_code == 200
        assert rep_b.json()["mission_id"] == m_b1
        assert "SECRET_ALPHA_REPORT" not in rep_b.json()["report"]

    def test_cross_tenant_stop_and_status_do_not_affect_other_workspace(self, client, tenant_fixtures):
        tok_op = tenant_fixtures["shared_op"]
        tok_viewer = tenant_fixtures["alpha_viewer"]

        async def _check():
            dummy = asyncio.create_task(asyncio.sleep(60))
            key = "org-sec-alpha:ws-sec-a1:shared_op"
            MISSION_REGISTRY[key] = dummy
            _MISSION_REGISTRY_SCOPE[key] = {
                "organization_id": "org-sec-alpha",
                "workspace_id": "ws-sec-a1",
                "username": "shared_op",
                "mission_id": None,
            }
            try:
                # Same user in ws-sec-b1 sees active=False
                st_b = client.get("/api/v1/ai/mission/status", headers=_hdrs(tok_op, "org-sec-beta", "ws-sec-b1"))
                assert st_b.status_code == 200
                assert st_b.json()["active"] is False

                # Viewer in ws-sec-a1 lacks nexus:mission:abort -> 403
                ab_v = client.post("/api/v1/ai/stop", headers=_hdrs(tok_viewer, "org-sec-alpha", "ws-sec-a1"))
                assert ab_v.status_code == 403
                assert not dummy.done()

                # Same user calling /ai/stop from ws-sec-b1 cannot cancel ws-sec-a1 mission
                stop_b = client.post("/api/v1/ai/stop", headers=_hdrs(tok_op, "org-sec-beta", "ws-sec-b1"))
                assert stop_b.status_code == 200
                assert stop_b.json()["status"] == "idle"
                assert key in MISSION_REGISTRY
                assert not dummy.done()

                # Calling /ai/stop inside owning ws-sec-a1 succeeds
                stop_a = client.post("/api/v1/ai/stop", headers=_hdrs(tok_op, "org-sec-alpha", "ws-sec-a1"))
                assert stop_a.status_code == 200
                assert stop_a.json()["status"] == "success"
                assert key not in MISSION_REGISTRY
            finally:
                dummy.cancel()

        asyncio.run(_check())

    def test_missing_tenant_context_and_homeless_platform_admin_blocked(self, client, tenant_fixtures):
        tok_admin = tenant_fixtures["homeless_admin"]
        tok_op = tenant_fixtures["shared_op"]
        with _seed_ws_ctx("org-sec-alpha", "ws-sec-a1", username="shared_op"):
            m_a1 = mission_persistence.persist_final_state(
                "shared_op", {"goal": "A1", "status": "complete"}, workspace_id="ws-sec-a1"
            )

        # Missing TenantContext returns 400 TENANT_SELECTION_REQUIRED
        for path in [
            "/api/v1/missions",
            "/api/v1/missions/all",
            f"/api/v1/missions/{m_a1}",
            "/api/v1/ai/mission/status",
            "/api/v1/ai/tokens",
            "/api/v1/ai/session-report",
        ]:
            res = client.get(path, headers=_hdrs(tok_op))
            assert res.status_code == 400, f"{path} -> {res.status_code} {res.text}"
            assert "TENANT_SELECTION_REQUIRED" in res.text

        assert client.post("/api/v1/ai/stop", headers=_hdrs(tok_op)).status_code == 400

        # Homeless platform admin has NO bypass without membership
        assert client.get("/api/v1/missions", headers=_hdrs(tok_admin)).status_code == 400
        assert client.get("/api/v1/missions/all", headers=_hdrs(tok_admin)).status_code == 400
        assert client.get("/api/v1/missions", headers=_hdrs(tok_admin, "org-sec-alpha")).status_code == 403
        assert client.get("/api/v1/missions/all", headers=_hdrs(tok_admin, "org-sec-alpha")).status_code == 403
        assert client.get(f"/api/v1/missions/{m_a1}", headers=_hdrs(tok_admin, "org-sec-alpha", "ws-sec-a1")).status_code == 403

    def test_organization_level_access_only_for_owning_org(self, client, tenant_fixtures):
        tok_lead = tenant_fixtures["alpha_lead"]
        tok_op = tenant_fixtures["shared_op"]
        with _seed_ws_ctx("org-sec-alpha", "ws-sec-a1", username="alpha_lead"):
            m_a1 = mission_persistence.persist_final_state(
                "alpha_lead", {"goal": "OrgA1", "status": "complete"}, workspace_id="ws-sec-a1"
            )
        with _seed_ws_ctx("org-sec-alpha", "ws-sec-a2", username="shared_op"):
            m_a2 = mission_persistence.persist_final_state(
                "shared_op", {"goal": "OrgA2", "status": "complete"}, workspace_id="ws-sec-a2"
            )
        with _seed_ws_ctx("org-sec-beta", "ws-sec-b1", username="shared_op"):
            m_b1 = mission_persistence.persist_final_state(
                "shared_op", {"goal": "OrgB1", "status": "complete"}, workspace_id="ws-sec-b1"
            )

        # Org-only header (org:read) returns Org A workspaces only (never Org B)
        r_org = client.get("/api/v1/missions", headers=_hdrs(tok_lead, "org-sec-alpha"))
        assert r_org.status_code == 200
        got_ids = {m["id"] for m in r_org.json()["missions"]}
        assert got_ids == {m_a1, m_a2}
        assert m_b1 not in got_ids

        # /missions/all enforces org scope (rejects ws scope with 403, scopes org to own org only)
        assert client.get("/api/v1/missions/all", headers=_hdrs(tok_op, "org-sec-alpha", "ws-sec-a1")).status_code == 403
        r_all = client.get("/api/v1/missions/all", headers=_hdrs(tok_lead, "org-sec-alpha"))
        assert r_all.status_code == 200
        assert {m["id"] for m in r_all.json()["missions"]} == {m_a1, m_a2}


class TestHitlSecurityClosure:
    def test_ws_and_rest_hitl_enforce_canonical_rbac_expiry_replay_cross_tenant_and_sod(
        self, client, tenant_fixtures, monkeypatch
    ):
        tok_lead = tenant_fixtures["alpha_lead"]
        tok_op = tenant_fixtures["shared_op"]
        tok_viewer = tenant_fixtures["alpha_viewer"]
        tok_admin = tenant_fixtures["homeless_admin"]

        # 1. Unauthorized role cannot approve over WS OR REST
        with client.websocket_connect(
            "/ws/c_unauth?org_id=org-sec-alpha&ws_id=ws-sec-a1",
            headers={"Authorization": f"Bearer {tok_op}"},
        ) as ws:
            ws.send_text(json.dumps({"action": "approve_action", "request_id": "req-x"}))
            err = json.loads(ws.receive_text())
            assert err["type"] == "error"
            assert err["code"] == 403
            assert err["permission"] == "nexus:hitl:approve"

        assert (
            client.post(
                "/api/v1/enterprise/approve",
                json={"request_id": "req-x"},
                headers=_hdrs(tok_viewer, "org-sec-alpha", "ws-sec-a1"),
            ).status_code
            == 403
        )
        # Homeless platform admin lacks tenant membership -> blocked on REST approve
        assert (
            client.post(
                "/api/v1/enterprise/approve",
                json={"request_id": "req-x"},
                headers=_hdrs(tok_admin, "org-sec-alpha", "ws-sec-a1"),
            ).status_code
            == 403
        )

        # 2. Cross-tenant, wrong workspace & wrong mission rejected
        req_bound = "req_bound_a1"
        approval_store.requests[req_bound] = PendingApproval(
            id=req_bound,
            command="nmap -sV 10.0.0.1",
            requester_user_id=900,
            requester_username="planner",
            organization_id="org-sec-alpha",
            workspace_id="ws-sec-a1",
            mission_id="mission-a1",
            created_at=time.time(),
            future=_MockFuture(),
        )

        ctx_wrong_ws = TenantContext(
            user_id=101,
            username="alpha_lead",
            organization_id="org-sec-alpha",
            workspace_id="ws-sec-a2",
            organization_role="owner",
            workspace_role="lead",
        )
        ok, code, status_code, _ = asyncio.run(
            approval_store.try_consume_approval(req_bound, ctx_wrong_ws, True, "mission-a1")
        )
        assert not ok and code == "WORKSPACE_MISMATCH" and status_code == 403

        ctx_wrong_org = TenantContext(
            user_id=101,
            username="alpha_lead",
            organization_id="org-sec-beta",
            workspace_id="ws-sec-b1",
            organization_role="owner",
            workspace_role="lead",
        )
        ok, code, status_code, _ = asyncio.run(
            approval_store.try_consume_approval(req_bound, ctx_wrong_org, True, "mission-a1")
        )
        assert not ok and code in ("WORKSPACE_MISMATCH", "ORGANIZATION_MISMATCH") and status_code == 403

        ctx_valid = TenantContext(
            user_id=101,
            username="alpha_lead",
            organization_id="org-sec-alpha",
            workspace_id="ws-sec-a1",
            organization_role="owner",
            workspace_role="lead",
        )
        ok, code, status_code, _ = asyncio.run(
            approval_store.try_consume_approval(req_bound, ctx_valid, True, "wrong-mission")
        )
        assert not ok and code == "MISSION_MISMATCH" and status_code == 403

        # 3. Separation of duties in production
        monkeypatch.setattr(config, "PRODUCTION_MODE", True)
        req_sod = "req_sod_1"
        approval_store.requests[req_sod] = PendingApproval(
            id=req_sod,
            command="sqlmap -u http://target",
            requester_user_id=ctx_valid.user_id,
            requester_username="alpha_lead",
            organization_id="org-sec-alpha",
            workspace_id="ws-sec-a1",
            mission_id="mission-a1",
            created_at=time.time(),
            future=_MockFuture(),
        )
        ok, code, status_code, _ = asyncio.run(
            approval_store.try_consume_approval(req_sod, ctx_valid, True, "mission-a1")
        )
        assert not ok and code == "SEPARATION_OF_DUTIES_VIOLATION" and status_code == 403
        monkeypatch.setattr(config, "PRODUCTION_MODE", False)

        # 4. Expired (>600s) approval rejected with 410 APPROVAL_EXPIRED over WS
        req_exp = "req_expired_1"
        approval_store.requests[req_exp] = PendingApproval(
            id=req_exp,
            command="nikto -h 10.0.0.1",
            requester_user_id=900,
            requester_username="planner",
            organization_id="org-sec-alpha",
            workspace_id="ws-sec-a1",
            mission_id="mission-a1",
            created_at=time.time() - 700,
            future=_MockFuture(),
        )
        with client.websocket_connect(
            "/ws/c_exp?org_id=org-sec-alpha&ws_id=ws-sec-a1",
            headers={"Authorization": f"Bearer {tok_lead}"},
        ) as ws:
            ws.send_text(
                json.dumps({"action": "approve_action", "request_id": req_exp, "granted": True, "mission_id": "mission-a1"})
            )
            err = json.loads(ws.receive_text())
            assert err["type"] == "error"
            assert err["code"] == 410
            assert err["error"] == "APPROVAL_EXPIRED"

        # 5. Valid WS approve succeeds once; replay fails with 404 APPROVAL_NOT_FOUND
        with client.websocket_connect(
            "/ws/c_ok?org_id=org-sec-alpha&ws_id=ws-sec-a1",
            headers={"Authorization": f"Bearer {tok_lead}"},
        ) as ws:
            ws.send_text(
                json.dumps({"action": "approve_action", "request_id": req_bound, "granted": True, "mission_id": "mission-a1"})
            )
            ack = json.loads(ws.receive_text())
            assert ack["type"] == "ack"
            assert ack["action"] == "approve_action"
            assert ack.get("approval_token")

            # Replay attempt
            ws.send_text(
                json.dumps({"action": "approve_action", "request_id": req_bound, "granted": True, "mission_id": "mission-a1"})
            )
            replay = json.loads(ws.receive_text())
            assert replay["type"] == "error"
            assert replay["code"] == 404
            assert replay["error"] == "APPROVAL_NOT_FOUND"
