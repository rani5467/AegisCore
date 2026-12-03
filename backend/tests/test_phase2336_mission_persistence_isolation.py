"""Phase 2.3.3.6B regression tests: Tenant isolation for mission_persistence & ai.py lifecycle."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
import os
import time
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import ai as ai_mod
from app.core import security
from app.core.tenant_context import (
    ContextLifecycle,
    TenantContext,
    current_tenant_ctx,
    get_current_tenant_context,
)
from app.db import models, session
from app.main import app
from app.nexus import planner as planner_mod
from app.nexus.models import MissionState
from app.services import mission_persistence

TEST_DB_PATH = "/tmp/aegiscore_test_phase2336_mission_persistence.db"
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
def _tenant_ctx(
    org_id: str | None,
    ws_id: str | None,
    *,
    user_id: int = 971,
    username: str = "m_alpha",
    org_role: str | None = "owner",
    ws_role: str | None = "lead",
    scope: str | None = None,
):
    lifecycle = ContextLifecycle(context_type="test")
    eff_scope = scope or ("workspace" if ws_id else "organization")
    ctx = TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role=org_role,
        workspace_role=ws_role if ws_id else None,
        request_id=f"req-{org_id}-{ws_id}",
        scope=eff_scope,
        lifecycle=lifecycle,
    )
    token = current_tenant_ctx.set(ctx)
    try:
        yield ctx, lifecycle
    finally:
        lifecycle.close(reason="test_done")
        current_tenant_ctx.reset(token)


@pytest.fixture()
def isolated_mission_db(monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)

    orig_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[session.get_db] = _override_get_db
    monkeypatch.setattr(session, "SessionLocal", IsoSessionLocal)
    monkeypatch.setattr(mission_persistence, "SessionLocal", IsoSessionLocal)
    monkeypatch.setattr(ai_mod, "SessionLocal", IsoSessionLocal, raising=False)

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2336_pw")
        db.add_all([
            models.Organization(id=models.LEGACY_ORG_ID, slug="default", name="Legacy Org", status="active"),
            models.Organization(id="org-m-alpha", slug="org-m-alpha", name="Alpha", status="active"),
            models.Organization(id="org-m-beta", slug="org-m-beta", name="Beta", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id=models.LEGACY_WS_ID, organization_id=models.LEGACY_ORG_ID, slug="default", name="Legacy WS"),
            models.Workspace(id="ws-m-a1", organization_id="org-m-alpha", slug="ws-m-a1", name="Alpha WS 1"),
            models.Workspace(id="ws-m-a2", organization_id="org-m-alpha", slug="ws-m-a2", name="Alpha WS 2"),
            models.Workspace(id="ws-m-b1", organization_id="org-m-beta", slug="ws-m-b1", name="Beta WS 1"),
        ])
        db.flush()
        u_alpha = models.User(
            id=971, username="m_alpha", hashed_password=pwd_hash, role="admin",
            default_org_id="org-m-alpha", default_ws_id="ws-m-a1", is_active=True,
        )
        u_alpha_nows = models.User(
            id=972, username="m_alpha_nows", hashed_password=pwd_hash, role="admin",
            default_org_id="org-m-alpha", default_ws_id=None, is_active=True,
        )
        u_beta = models.User(
            id=973, username="m_beta", hashed_password=pwd_hash, role="admin",
            default_org_id="org-m-beta", default_ws_id="ws-m-b1", is_active=True,
        )
        db.add_all([u_alpha, u_alpha_nows, u_beta])
        db.flush()
        db.add_all([
            models.OrganizationMembership(user_id=971, organization_id="org-m-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=972, organization_id="org-m-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=973, organization_id="org-m-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=971, workspace_id="ws-m-a1", role="lead"),
            models.WorkspaceMembership(user_id=971, workspace_id="ws-m-a2", role="lead"),
            models.WorkspaceMembership(user_id=972, workspace_id="ws-m-a1", role="lead"),
            models.WorkspaceMembership(user_id=972, workspace_id="ws-m-a2", role="lead"),
            models.WorkspaceMembership(user_id=973, workspace_id="ws-m-b1", role="lead"),
        ])
        db.commit()
        tokens = {
            "alpha": security.create_access_token({"sub": "m_alpha", "role": "admin"}),
            "alpha_nows": security.create_access_token({"sub": "m_alpha_nows", "role": "admin"}),
            "beta": security.create_access_token({"sub": "m_beta", "role": "admin"}),
        }
        yield TestClient(app), tokens
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_mutations_fail_closed_on_missing_expired_workspaceless_context_never_legacy(isolated_mission_db):
    _client, _tokens = isolated_mission_db
    sample_state = {"goal": "Scan target", "target": "10.0.0.5", "status": "complete"}

    assert current_tenant_ctx.get(None) is None
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        mission_persistence.mark_running("m_alpha", "Scan target", "10.0.0.5")
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        mission_persistence.persist_final_state("m_alpha", sample_state)
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        mission_persistence.reconcile_interrupted("mid-1", "cancelled", "stop")

    # Even explicit workspace_id cannot bypass missing TenantContext
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        mission_persistence.persist_final_state("m_alpha", sample_state, workspace_id="ws-m-a1")

    with _tenant_ctx("org-m-alpha", None):
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            mission_persistence.mark_running("m_alpha", "OrgOnly", None)
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            mission_persistence.persist_final_state("m_alpha", sample_state)
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            mission_persistence.reconcile_interrupted("mid-1")

    with _tenant_ctx("org-m-alpha", "ws-m-a1") as (_ctx, lifecycle):
        lifecycle.close(reason="expired")
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            mission_persistence.mark_running("m_alpha", "Expired", None)
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            mission_persistence.persist_final_state("m_alpha", sample_state)
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            mission_persistence.reconcile_interrupted("mid-1")

    # Confirm zero rows were created (no silent LEGACY_WS_ID writes)
    db = IsoSessionLocal()
    try:
        assert db.query(models.Mission).count() == 0
    finally:
        db.close()


def test_02_cross_workspace_overwrite_reassignment_and_reconcile_denied(isolated_mission_db):
    _client, _tokens = isolated_mission_db

    with _tenant_ctx("org-m-alpha", "ws-m-a1"):
        m_a1 = mission_persistence.mark_running(
            "m_alpha", "Alpha1 Mission", "10.10.0.1", mission_id="shared_mid_1"
        )
        assert m_a1 == "shared_mid_1"

        # Mismatched explicit workspace_id fails closed
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.persist_final_state(
                "m_alpha", {"goal": "Mismatch", "status": "complete"}, workspace_id="ws-m-a2"
            )

    # Same-org different workspace (ws-m-a2) cannot collide, overwrite, move, or reconcile ws-m-a1's mission
    with _tenant_ctx("org-m-alpha", "ws-m-a2"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.mark_running(
                "m_alpha", "Collision", "10.20.0.1", mission_id="shared_mid_1"
            )
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.persist_final_state(
                "m_alpha",
                {"goal": "Hijacked Report", "status": "complete", "report": "OWNED_BY_A2"},
                mission_id="shared_mid_1",
                workspace_id="ws-m-a2",
            )
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.reconcile_interrupted("shared_mid_1", status="failed", reason="cross_ws_hijack")

    # Different organization (ws-m-b1) also rejected
    with _tenant_ctx("org-m-beta", "ws-m-b1", user_id=973, username="m_beta"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.persist_final_state(
                "m_beta",
                {"goal": "Beta Hijack", "status": "complete"},
                mission_id="shared_mid_1",
            )
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.reconcile_interrupted("shared_mid_1", status="cancelled", reason="beta_hijack")

    # Verify original row in ws-m-a1 is untouched and still running
    with _tenant_ctx("org-m-alpha", "ws-m-a1"):
        row = mission_persistence.get_mission("shared_mid_1")
        assert row is not None
        assert row["workspace_id"] == "ws-m-a1"
        assert row["status"] == "running"
        assert row["goal"] == "Alpha1 Mission"
        assert row["report"] == ""


def test_03_reads_strictly_scoped_and_org_wide_requires_verified_org_read(isolated_mission_db):
    _client, _tokens = isolated_mission_db

    # Seed one legacy row directly via ORM plus tenant rows via verified service calls
    db = IsoSessionLocal()
    try:
        db.add(models.Mission(
            id="legacy_row_1",
            workspace_id=models.LEGACY_WS_ID,
            goal="Legacy Secret",
            username="legacy_user",
            status="complete",
        ))
        db.commit()
    finally:
        db.close()

    with _tenant_ctx("org-m-alpha", "ws-m-a1"):
        m_a1 = mission_persistence.persist_final_state("m_alpha", {"goal": "A1", "status": "complete"})
    with _tenant_ctx("org-m-alpha", "ws-m-a2"):
        m_a2 = mission_persistence.persist_final_state("m_alpha", {"goal": "A2", "status": "complete"})
    with _tenant_ctx("org-m-beta", "ws-m-b1", user_id=973, username="m_beta"):
        m_b1 = mission_persistence.persist_final_state("m_beta", {"goal": "B1", "status": "complete"})

    # Missing context fails closed on reads
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        mission_persistence.list_missions(include_all=True)
    with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
        mission_persistence.get_mission(m_a1)

    # Workspace-scoped context cannot widen to organization or read other workspace/legacy rows
    with _tenant_ctx("org-m-alpha", "ws-m-a1"):
        rows = mission_persistence.list_missions(include_all=True, organization_id="org-m-alpha")
        assert [r["id"] for r in rows] == [m_a1]
        assert mission_persistence.get_mission(m_a2) is None
        assert mission_persistence.get_mission(m_b1) is None
        assert mission_persistence.get_mission("legacy_row_1") is None
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.list_missions(workspace_id="ws-m-a2")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.get_mission(m_b1, organization_id="org-m-beta")

    # Unprivileged or unverified org-only context cannot perform org-wide reads
    with _tenant_ctx("org-m-alpha", None, org_role=None, scope="organization"):
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            mission_persistence.list_missions(include_all=True)
    with _tenant_ctx("org-m-alpha", None, org_role="owner", scope="workspace"):
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            mission_persistence.get_mission(m_a1)

    # Verified org:read organization-scoped context can read org-m-alpha only (never beta or legacy),
    # and cannot target an unverified workspace_id directly
    with _tenant_ctx("org-m-alpha", None, org_role="owner", scope="organization"):
        org_rows = mission_persistence.list_missions(include_all=True)
        assert {r["id"] for r in org_rows} == {m_a1, m_a2}
        assert mission_persistence.get_mission(m_a2)["goal"] == "A2"
        assert mission_persistence.get_mission(m_b1) is None
        assert mission_persistence.get_mission("legacy_row_1") is None
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            mission_persistence.list_missions(workspace_id="ws-m-a1")


def test_04_reconcile_stale_running_preserves_workspace_at_boot(isolated_mission_db):
    _client, _tokens = isolated_mission_db

    with _tenant_ctx("org-m-alpha", "ws-m-a2"):
        mid = mission_persistence.mark_running("m_alpha", "Boot Sweep Target", "10.0.0.9")

    reconciled = mission_persistence.reconcile_stale_running()
    assert reconciled == 1

    with _tenant_ctx("org-m-alpha", "ws-m-a2"):
        row = mission_persistence.get_mission(mid)
        assert row["status"] == "interrupted"
        assert row["stopped_reason"] == "process_restart"
        assert row["workspace_id"] == "ws-m-a2"


def test_05_ai_chat_mission_wrapper_binds_active_context_for_mark_running_and_reconcile(isolated_mission_db):
    client, tokens = isolated_mission_db
    h_a2 = {
        "Authorization": f"Bearer {tokens['alpha']}",
        "X-Organization-ID": "org-m-alpha",
        "X-Workspace-ID": "ws-m-a2",
    }
    h_nows = {
        "Authorization": f"Bearer {tokens['alpha_nows']}",
        "X-Organization-ID": "org-m-alpha",
    }

    # Missing workspace context must fail closed at /ai/chat launch (400)
    r_bad = client.post(
        "/api/v1/ai/chat",
        headers=h_nows,
        json={"message": "scan 10.0.0.11", "target": "10.0.0.11", "mode": "mission"},
    )
    assert r_bad.status_code == 400

    seen_contexts = []
    real_mark = mission_persistence.mark_running
    real_reconcile = mission_persistence.reconcile_interrupted

    def spy_mark(*args, **kwargs):
        ctx = get_current_tenant_context()
        seen_contexts.append(("mark_running", ctx.is_valid if ctx else False, ctx.workspace_id if ctx else None))
        return real_mark(*args, **kwargs)

    def spy_reconcile(*args, **kwargs):
        ctx = get_current_tenant_context()
        seen_contexts.append(("reconcile_interrupted", ctx.is_valid if ctx else False, ctx.workspace_id if ctx else None))
        return real_reconcile(*args, **kwargs)

    async def fake_llm(*a, **k):
        return {"response": "ok", "thought": "t"}

    class FakePlanner:
        def __init__(self, callback=None):
            pass

        async def create_initial_plan(self, goal, target):
            return MissionState(goal=goal, target=target)

    async def hang_mission(*a, **k):
        await asyncio.sleep(60)

    with TestClient(app) as tc:
        with patch.object(ai_mod, "call_litellm", fake_llm), \
             patch.object(ai_mod, "run_mission", hang_mission), \
             patch.object(planner_mod, "Planner", FakePlanner), \
             patch("app.services.mission_persistence.mark_running", spy_mark), \
             patch("app.services.mission_persistence.reconcile_interrupted", spy_reconcile), \
             patch.dict("app.api.ai.MISSION_REGISTRY", {}):
            resp = tc.post(
                "/api/v1/ai/chat",
                headers=h_a2,
                json={"message": "scan 10.0.0.11 open ports", "target": "10.0.0.11", "mode": "mission"},
            )
            assert resp.status_code == 200
            assert resp.json()["status"] == "mission_started"
            time.sleep(0.3)
            stop_resp = tc.post("/api/v1/ai/stop", headers=h_a2)
            assert stop_resp.status_code == 200
            for _ in range(100):
                if not ai_mod.MISSION_REGISTRY:
                    break
                time.sleep(0.05)

    assert ("mark_running", True, "ws-m-a2") in seen_contexts
    assert ("reconcile_interrupted", True, "ws-m-a2") in seen_contexts

    # Verify cancelled mission row is stored only in ws-m-a2 (invisible to ws-m-a1)
    h_a1 = {
        "Authorization": f"Bearer {tokens['alpha']}",
        "X-Organization-ID": "org-m-alpha",
        "X-Workspace-ID": "ws-m-a1",
    }
    assert client.get("/api/v1/missions", headers=h_a1).json()["count"] == 0
    rows_a2 = client.get("/api/v1/missions", headers=h_a2).json()["missions"]
    assert len(rows_a2) == 1
    assert rows_a2[0]["status"] == "cancelled"
    assert rows_a2[0]["workspace_id"] == "ws-m-a2"
