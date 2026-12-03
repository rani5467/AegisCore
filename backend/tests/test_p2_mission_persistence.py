"""P0-2 regression: the final MissionState must never be discarded.

Covers:
- run_mission's return value is persisted by the /ai/chat mission wrapper
  (the exact defect recorded in the remediation baseline)
- summary fields are derived from the redacted state dump
- persistence is best-effort (malformed dumps skipped, DB failures logged)
- retrieval API: owner scoping, admin-only listing, 404/403 semantics
"""

import asyncio
from contextlib import contextmanager
import time

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db.session import SessionLocal
from app.db import models
from app.services import mission_persistence
from app.nexus.models import MissionState, MissionStep


@contextmanager
def _test_ws_ctx(org_id: str, ws_id: str, user_id: int = 1, username: str = "admin"):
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


@pytest.fixture(autouse=True)
def legacy_persistence_unit_context(request):
    """Explicit legacy TenantContext only for pre-multitenancy service unit tests."""
    if request.cls in (TestPersistFinalState, TestF9RunningRowReconciliation):
        with _test_ws_ctx(models.LEGACY_ORG_ID, models.LEGACY_WS_ID, user_id=1, username="admin"):
            yield
    else:
        yield


def _final_state(**overrides) -> dict:
    state = MissionState(
        goal="find the flag on the shop",
        target="10.0.0.11:3000",
        steps=[MissionStep(id=1, description="recon", tool="nmap",
                           command="nmap -sV 10.0.0.11", status="done")],
        status="complete",
        stopped_reason="vulnerability_confirmed",
        iteration=7,
        flags_captured=["FLAG{abc}"],
    )
    state.start_time = time.time() - 30
    dump = state.model_dump()
    dump.update(overrides)
    return dump


@pytest.fixture(autouse=True)
def setup_persistence_test_tenant(admin_token):
    """Ensure admin user has org+workspace memberships — runs AFTER admin_token (which creates the user)."""
    db = SessionLocal()
    try:
        admin = db.query(models.User).filter(models.User.username == "admin").first()
        if admin:
            admin.default_org_id = models.LEGACY_ORG_ID
            admin.default_ws_id = models.LEGACY_WS_ID
            om = db.query(models.OrganizationMembership).filter(
                models.OrganizationMembership.user_id == admin.id,
                models.OrganizationMembership.organization_id == models.LEGACY_ORG_ID,
            ).first()
            if not om:
                db.add(models.OrganizationMembership(
                    user_id=admin.id,
                    organization_id=models.LEGACY_ORG_ID,
                    role="owner",
                    status="active",
                ))
            wm = db.query(models.WorkspaceMembership).filter(
                models.WorkspaceMembership.user_id == admin.id,
                models.WorkspaceMembership.workspace_id == models.LEGACY_WS_ID,
            ).first()
            if not wm:
                db.add(models.WorkspaceMembership(
                    user_id=admin.id,
                    workspace_id=models.LEGACY_WS_ID,
                    role="lead",
                ))
            db.commit()
    finally:
        db.close()


@pytest.fixture
def auth_headers(admin_token):
    return {
        "Authorization": f"Bearer {admin_token}",
        "X-Organization-ID": models.LEGACY_ORG_ID,
        "X-Workspace-ID": models.LEGACY_WS_ID,
    }


@pytest.fixture
def analyst_token(client):
    from app.core import security
    db = SessionLocal()
    org_other = db.query(models.Organization).filter(models.Organization.id == "org-p2-other").first()
    if not org_other:
        db.add(models.Organization(
            id="org-p2-other", slug="p2-other", name="P2 Other Org", status="active", plan="pro"
        ))
        db.flush()
    ws_other = db.query(models.Workspace).filter(models.Workspace.id == "ws-p2-other").first()
    if not ws_other:
        db.add(models.Workspace(
            id="ws-p2-other", organization_id="org-p2-other", slug="p2-ws", name="P2 Other WS", environment="staging"
        ))
        db.flush()

    user = db.query(models.User).filter(models.User.username == "analyst1").first()
    if not user:
        user = models.User(
            username="analyst1",
            hashed_password=security.hash_password("pw123456"),
            role="analyst", plan="pro", email="a1@cyberai.local",
            default_org_id="org-p2-other",
            default_ws_id="ws-p2-other",
        )
        db.add(user)
        db.flush()
    else:
        user.default_org_id = "org-p2-other"
        user.default_ws_id = "ws-p2-other"

    om = db.query(models.OrganizationMembership).filter(
        models.OrganizationMembership.user_id == user.id,
        models.OrganizationMembership.organization_id == "org-p2-other",
    ).first()
    if not om:
        db.add(models.OrganizationMembership(
            user_id=user.id,
            organization_id="org-p2-other",
            role="analyst",
            status="active",
        ))
    wm = db.query(models.WorkspaceMembership).filter(
        models.WorkspaceMembership.user_id == user.id,
        models.WorkspaceMembership.workspace_id == "ws-p2-other",
    ).first()
    if not wm:
        db.add(models.WorkspaceMembership(
            user_id=user.id,
            workspace_id="ws-p2-other",
            role="viewer",
        ))
    db.commit()
    db.close()
    resp = client.post("/api/auth/login",
                       data={"username": "analyst1", "password": "pw123456"})
    return resp.json()["access_token"]


@pytest.fixture
def analyst_headers(analyst_token):
    return {
        "Authorization": f"Bearer {analyst_token}",
        "X-Organization-ID": "org-p2-other",
        "X-Workspace-ID": "ws-p2-other",
    }


# ── persistence service ──────────────────────────────────────────────────────

class TestPersistFinalState:
    def test_persists_complete_state_with_derived_fields(self):
        mid = mission_persistence.persist_final_state("admin", _final_state())
        assert mid
        row = mission_persistence.get_mission(mid)
        assert row["status"] == "complete"
        assert row["stopped_reason"] == "vulnerability_confirmed"
        assert row["username"] == "admin"
        assert row["target"] == "10.0.0.11:3000"
        assert row["steps_total"] == 1
        assert row["iterations"] == 7
        assert row["flags_captured"] == ["FLAG{abc}"]
        assert 25 <= row["duration_seconds"] <= 120
        assert row["state"]["goal"] == "find the flag on the shop"
        assert row["report"] is not None

    def test_rejected_early_return_still_recorded(self):
        # run_mission's diagnostic-gate early return carries only 3 keys —
        # it must still leave a trace.
        mid = mission_persistence.persist_final_state("admin", {
            "status": "rejected",
            "error": "diagnostic query",
            "goal": "what is your context window",
        })
        assert mid
        row = mission_persistence.get_mission(mid)
        assert row["status"] == "rejected"
        assert row["target"] is None

    def test_unusable_state_skipped(self):
        assert mission_persistence.persist_final_state("admin", {}) is None
        assert mission_persistence.persist_final_state("admin", None) is None
        assert mission_persistence.persist_final_state("admin", ["x"]) is None

    def test_list_scopes_to_username_newest_first(self):
        m1 = mission_persistence.persist_final_state("userA", _final_state())
        time.sleep(0.01)
        m2 = mission_persistence.persist_final_state("userB", _final_state())
        rows_a = mission_persistence.list_missions(username="userA")
        assert [r["id"] for r in rows_a] == [m1]
        everything = mission_persistence.list_missions(username=None, include_all=True)
        ids = [r["id"] for r in everything]
        assert ids.index(m2) < ids.index(m1)


# ── ai.py wiring: the return value of run_mission reaches storage ────────────

class TestMissionWrapperPersists:
    def test_chat_mission_mode_persists_final_state(self, client, auth_headers):
        from app.api import ai as ai_mod
        from app.nexus import planner as planner_mod

        calls = {}

        async def fake_call_litellm(*args, **kwargs):
            return {"response": "analysis", "thought": "thinking"}

        async def fake_run_mission(*args, **kwargs):
            calls["kwargs"] = kwargs
            return _final_state()

        class FakePlanner:
            def __init__(self, callback=None):
                pass

            async def create_initial_plan(self, goal, target):
                return MissionState(goal=goal, target=target)

        captured = {}
        real_persist = mission_persistence.persist_final_state

        def spy_persist(username, final_state, mission_id=None, workspace_id=None, **kwargs):
            captured["username"] = username
            captured["state"] = final_state
            return real_persist(username, final_state, mission_id=mission_id, workspace_id=workspace_id)

        from unittest.mock import patch
        # dedicated portal so the background mission task survives across
        # requests while we poll the registry
        with TestClient(app) as wc:
            with patch.object(ai_mod, "call_litellm", fake_call_litellm), \
                 patch.object(ai_mod, "run_mission", fake_run_mission), \
                 patch.object(planner_mod, "Planner", FakePlanner), \
                 patch("app.services.mission_persistence.persist_final_state", spy_persist), \
                 patch.dict("app.api.ai.MISSION_REGISTRY", {}):
                resp = wc.post("/api/v1/ai/chat", json={
                    "message": "scan and exploit 10.0.0.11:3000 and get the flag",
                    "target": "10.0.0.11:3000",
                    "mode": "mission",
                }, headers=auth_headers)
                assert resp.status_code == 200
                assert resp.json()["status"] == "mission_started"

                # background task: wait for the registry to drain
                for _ in range(100):
                    if not ai_mod.MISSION_REGISTRY:
                        break
                    time.sleep(0.05)
                await_pending = ai_mod.MISSION_REGISTRY == {}
                assert await_pending, "mission task did not finish"

        assert calls["kwargs"]["explicit_mission"] is True
        assert captured["state"]["status"] == "complete"
        assert captured["username"] == "admin"

        missions = client.get("/api/v1/missions", headers=auth_headers).json()
        assert missions["count"] == 1
        assert missions["missions"][0]["status"] == "complete"


# ── retrieval API ────────────────────────────────────────────────────────────

class TestMissionAPI:
    def test_list_requires_auth(self, client: TestClient):
        assert client.get("/api/v1/missions").status_code == 401

    def test_owner_sees_own_mission_only(self, client, auth_headers, analyst_headers):
        with _test_ws_ctx(models.LEGACY_ORG_ID, models.LEGACY_WS_ID, user_id=1, username="admin"):
            mine = mission_persistence.persist_final_state("admin", _final_state(), workspace_id=models.LEGACY_WS_ID)
        with _test_ws_ctx("org-p2-other", "ws-p2-other", user_id=2, username="analyst1"):
            theirs = mission_persistence.persist_final_state("analyst1", _final_state(), workspace_id="ws-p2-other")

        own = client.get("/api/v1/missions", headers=auth_headers).json()
        assert [m["id"] for m in own["missions"]] == [mine]

        other = client.get("/api/v1/missions", headers=analyst_headers).json()
        assert [m["id"] for m in other["missions"]] == [theirs]

    def test_detail_owner_ok_foreign_forbidden_unknown_404(
            self, client, auth_headers, analyst_headers, analyst_token):
        with _test_ws_ctx(models.LEGACY_ORG_ID, models.LEGACY_WS_ID, user_id=1, username="admin"):
            mine = mission_persistence.persist_final_state("admin", _final_state(), workspace_id=models.LEGACY_WS_ID)

        detail = client.get(f"/api/v1/missions/{mine}", headers=auth_headers).json()
        assert detail["id"] == mine
        assert detail["state"]["status"] == "complete"

        foreign = client.get(f"/api/v1/missions/{mine}", headers=analyst_headers)
        assert foreign.status_code == 404

        unauthorized_ws = client.get(
            f"/api/v1/missions/{mine}",
            headers={
                "Authorization": f"Bearer {analyst_token}",
                "X-Organization-ID": models.LEGACY_ORG_ID,
                "X-Workspace-ID": models.LEGACY_WS_ID,
            },
        )
        assert unauthorized_ws.status_code == 403

        missing = client.get("/api/v1/missions/nonexistent000000000000000000",
                             headers=auth_headers)
        assert missing.status_code == 404

    def test_all_endpoint_admin_only(self, client, admin_token, analyst_token, analyst_headers):
        with _test_ws_ctx(models.LEGACY_ORG_ID, models.LEGACY_WS_ID, user_id=1, username="admin"):
            m_legacy_1 = mission_persistence.persist_final_state("admin", _final_state(), workspace_id=models.LEGACY_WS_ID)
            m_legacy_2 = mission_persistence.persist_final_state("admin", _final_state(), workspace_id=models.LEGACY_WS_ID)
        with _test_ws_ctx("org-p2-other", "ws-p2-other", user_id=2, username="analyst1"):
            m_other = mission_persistence.persist_final_state("analyst1", _final_state(), workspace_id="ws-p2-other")

        analyst_legacy_org_headers = {
            "Authorization": f"Bearer {analyst_token}",
            "X-Organization-ID": models.LEGACY_ORG_ID,
        }
        admin_org_headers = {
            "Authorization": f"Bearer {admin_token}",
            "X-Organization-ID": models.LEGACY_ORG_ID,
        }

        # Non-member of LEGACY_ORG_ID and workspace-scoped requests are rejected with 403
        assert client.get("/api/v1/missions/all", headers=analyst_legacy_org_headers).status_code == 403
        assert client.get("/api/v1/missions/all", headers=analyst_headers).status_code == 403

        allowed = client.get("/api/v1/missions/all", headers=admin_org_headers).json()
        assert allowed["count"] == 2
        got_ids = {m["id"] for m in allowed["missions"]}
        assert got_ids == {m_legacy_1, m_legacy_2}
        assert m_other not in got_ids


from unittest.mock import patch


class TestF9RunningRowReconciliation:
    """F-9: every mission leaves a trace — a status=running row at launch,
    reconciled to its terminal state on success, cancellation, crash, or
    process restart."""

    def test_mark_running_creates_row(self):
        from app.services.mission_persistence import mark_running, get_mission
        mid = mark_running("admin", "long recon", "10.0.0.11:3000")
        row = get_mission(mid)
        assert row["status"] == "running"
        assert row["username"] == "admin"

    def test_success_updates_same_row_no_duplicate(self):
        from app.services.mission_persistence import (
            mark_running, persist_final_state, get_mission)
        mid = mark_running("admin", "goal-x", None)
        returned = persist_final_state("admin", _final_state(), mission_id=mid)
        assert returned == mid
        assert len(mission_persistence.list_missions(username="admin")) == 1
        assert get_mission(mid)["status"] == "complete"

    def test_reconcile_interrupted_and_cancelled(self):
        from app.services.mission_persistence import (
            mark_running, reconcile_interrupted, get_mission)
        m1 = mark_running("admin", "g1", None)
        reconcile_interrupted(m1, "cancelled", "supervisor_stop")
        assert get_mission(m1)["status"] == "cancelled"
        assert get_mission(m1)["stopped_reason"] == "supervisor_stop"
        # only transitions FROM running (idempotent-ish guard)
        reconcile_interrupted(m1, "failed", "x")
        assert get_mission(m1)["status"] == "cancelled"

    def test_boot_sweep_reconciles_stale_running(self):
        from app.services.mission_persistence import (
            mark_running, reconcile_stale_running, get_mission)
        m1 = mark_running("admin", "dead-process", None)
        n = reconcile_stale_running()
        assert n >= 1
        assert get_mission(m1)["status"] == "interrupted"
        assert get_mission(m1)["stopped_reason"] == "process_restart"

    def test_cancelled_mission_via_api_leaves_row(self, client, auth_headers):
        """The exact defect: /ai/stop used to leave NO trace."""
        from app.api import ai as ai_mod
        from app.nexus import planner as planner_mod

        async def fake_llm(*a, **k):
            return {"response": "ok", "thought": "t"}

        class FP:
            def __init__(self, callback=None):
                pass
            async def create_initial_plan(self, g, t):
                return MissionState(goal=g, target=t)

        async def hang(*a, **k):
            await asyncio.sleep(600)

        with TestClient(app) as wc:
            with patch.object(ai_mod, "call_litellm", fake_llm), \
                 patch.object(ai_mod, "run_mission", hang), \
                 patch.object(planner_mod, "Planner", FP), \
                 patch.dict("app.api.ai.MISSION_REGISTRY", {}):
                resp = wc.post("/api/v1/ai/chat", json={
                    "message": "scan 10.0.0.11 open ports and exploit",
                    "target": "10.0.0.11:3000", "mode": "mission"},
                    headers=auth_headers)
                assert resp.json()["status"] == "mission_started"
                time.sleep(0.4)
                stop = wc.post("/api/v1/ai/stop", headers=auth_headers).json()
                assert stop["status"] == "success"
                for _ in range(100):
                    if not ai_mod.MISSION_REGISTRY:
                        break
                    time.sleep(0.05)

        rows = client.get("/api/v1/missions", headers=auth_headers).json()["missions"]
        cancelled = [m for m in rows if m["status"] == "cancelled"]
        assert cancelled, f"no cancelled row among {[m['status'] for m in rows]}"
