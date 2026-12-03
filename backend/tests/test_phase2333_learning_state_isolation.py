"""Phase 2.3.3.3 regression tests: Tenant isolation for LEARNING_LOG & global learning state."""

from __future__ import annotations

import asyncio
import os
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import ai
from app.core import config, security
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.main import app
from app.nexus import observer, planner as planner_mod
from app.services import local_gemma_agent

TEST_DB_PATH = "/tmp/aegiscore_test_phase2333_learning.db"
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
def _ws_ctx(org_id: str | None, ws_id: str | None, user_id: int = 101):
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
def isolated_learning_env(monkeypatch):
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)
    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    session.SessionLocal = IsoSessionLocal
    monkeypatch.setattr(ai, "_LEARNING_LOGS", {})

    db = IsoSessionLocal()
    try:
        pwd_hash = security.hash_password("phase2333_pw")
        db.add_all([
            models.Organization(id="org-l-alpha", slug="org-l-alpha", name="Alpha", status="active"),
            models.Organization(id="org-l-beta", slug="org-l-beta", name="Beta", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id="ws-l-a1", organization_id="org-l-alpha", slug="ws-l-a1", name="Alpha 1"),
            models.Workspace(id="ws-l-a2", organization_id="org-l-alpha", slug="ws-l-a2", name="Alpha 2"),
            models.Workspace(id="ws-l-b1", organization_id="org-l-beta", slug="ws-l-b1", name="Beta 1"),
        ])
        db.flush()
        u_alpha = models.User(
            id=901, username="l_alpha", hashed_password=pwd_hash, role="admin",
            default_org_id="org-l-alpha", default_ws_id="ws-l-a1", is_active=True,
        )
        u_beta = models.User(
            id=902, username="l_beta", hashed_password=pwd_hash, role="admin",
            default_org_id="org-l-beta", default_ws_id="ws-l-b1", is_active=True,
        )
        db.add_all([u_alpha, u_beta])
        db.flush()
        db.add_all([
            models.OrganizationMembership(user_id=901, organization_id="org-l-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=902, organization_id="org-l-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=901, workspace_id="ws-l-a1", role="lead"),
            models.WorkspaceMembership(user_id=901, workspace_id="ws-l-a2", role="lead"),
            models.WorkspaceMembership(user_id=902, workspace_id="ws-l-b1", role="lead"),
        ])
        db.commit()
        tokens = {
            "alpha": security.create_access_token({"sub": "l_alpha", "role": "admin"}),
            "beta": security.create_access_token({"sub": "l_beta", "role": "admin"}),
        }
        yield TestClient(app), tokens
    finally:
        db.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        session.SessionLocal = orig_session_local
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


def test_01_learning_log_endpoint_and_helpers_isolated_across_workspaces(isolated_learning_env):
    client, tokens = isolated_learning_env

    # Workspace Alpha 1 records identical learning input
    with _ws_ctx("org-l-alpha", "ws-l-a1", user_id=901) as (ctx_a1, _):
        rec_a = ai.record_learning_entry(
            {"pattern": "SQLi login bypass", "source": "alpha-only-target"}, ctx=ctx_a1
        )
        assert rec_a["organization_id"] == "org-l-alpha"
        assert rec_a["workspace_id"] == "ws-l-a1"

    # Workspace Beta 1 records same learning input
    with _ws_ctx("org-l-beta", "ws-l-b1", user_id=902) as (ctx_b1, _):
        ai.record_learning_entry(
            {"pattern": "SQLi login bypass", "source": "beta-only-target"}, ctx=ctx_b1
        )

    r_a1 = client.get(
        "/api/v1/ai/learning-log",
        headers={"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-l-alpha", "X-Workspace-ID": "ws-l-a1"},
    )
    assert r_a1.status_code == 200
    assert len(r_a1.json()["log"]) == 1
    assert r_a1.json()["log"][0]["source"] == "alpha-only-target"

    r_a2 = client.get(
        "/api/v1/ai/learning-log",
        headers={"Authorization": f"Bearer {tokens['alpha']}", "X-Organization-ID": "org-l-alpha", "X-Workspace-ID": "ws-l-a2"},
    )
    assert r_a2.status_code == 200
    assert r_a2.json()["log"] == []

    r_b1 = client.get(
        "/api/v1/ai/learning-log",
        headers={"Authorization": f"Bearer {tokens['beta']}", "X-Organization-ID": "org-l-beta", "X-Workspace-ID": "ws-l-b1"},
    )
    assert r_b1.status_code == 200
    assert len(r_b1.json()["log"]) == 1
    assert r_b1.json()["log"][0]["source"] == "beta-only-target"


def test_02_learning_log_fails_closed_on_invalid_missing_or_mismatched_context(monkeypatch):
    monkeypatch.setattr(ai, "_LEARNING_LOGS", {})

    with pytest.raises(HTTPException) as exc1:
        ai.get_learning_entries()
    assert exc1.value.status_code == 401

    with _ws_ctx("org-l-alpha", None) as (org_only_ctx, _):
        with pytest.raises(HTTPException) as exc2:
            ai.record_learning_entry("test", ctx=org_only_ctx)
        assert exc2.value.status_code == 400

    with _ws_ctx("org-l-alpha", "ws-l-a1") as (ctx_a1, _):
        with pytest.raises(HTTPException) as exc3:
            ai.get_learning_entries(ctx=ctx_a1, workspace_id="ws-l-b1")
        assert exc3.value.status_code == 403


@pytest.mark.asyncio
async def test_03_ai_analysis_context_isolated_between_concurrent_tenants():
    results: dict[str, str] = {}

    async def worker(name: str, org_id: str, ws_id: str, secret_analysis: str, delay: float):
        with _ws_ctx(org_id, ws_id):
            planner_mod.set_ai_analysis(secret_analysis)
            await asyncio.sleep(delay)
            results[name] = planner_mod.get_ai_analysis()
            planner_mod.set_ai_analysis("")

    await asyncio.gather(
        worker("alpha", "org-alpha", "ws-alpha-1", "ALPHA_ANALYSIS_PAYLOAD", 0.03),
        worker("beta", "org-beta", "ws-beta-1", "BETA_ANALYSIS_PAYLOAD", 0.01),
    )
    assert results["alpha"] == "ALPHA_ANALYSIS_PAYLOAD"
    assert results["beta"] == "BETA_ANALYSIS_PAYLOAD"

    # Switching TenantContext inside same frame never leaks previous tenant's analysis
    with _ws_ctx("org-alpha", "ws-alpha-1"):
        planner_mod.set_ai_analysis("ALPHA_ONLY")
        with _ws_ctx("org-beta", "ws-beta-1"):
            assert planner_mod.get_ai_analysis() == ""
        assert planner_mod.get_ai_analysis() == "ALPHA_ONLY"
        planner_mod.set_ai_analysis("")

    # Org-only context fails closed
    with _ws_ctx("org-alpha", None):
        with pytest.raises(ValueError, match="TENANT_CONTEXT_INVALID"):
            planner_mod.set_ai_analysis("ORG_ONLY")
        assert planner_mod.get_ai_analysis() == ""


@pytest.mark.asyncio
async def test_04_observer_seen_headers_suppression_isolated_by_tenant(monkeypatch):
    monkeypatch.setattr(observer, "_seen_headers", set(), raising=False)

    class FakeObs:
        findings = ["Missing Content-Security-Policy header on root"]

    async def run_obs():
        with patch.object(observer, "store_tool_output", MagicMock()), \
                patch.object(observer, "store_evidence", MagicMock()), \
                patch.object(observer, "generate_validated", new=AsyncMock(return_value=FakeObs())), \
                patch("app.nexus.critic.critic_filter", return_value=[(FakeObs.findings[0], 0.9)]):
            return await observer.observe(1, "local_http_fetch", "local_http_fetch http://127.0.0.1:3000", "HTTP/1.1 200 OK", mission_id="default")

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        first_a = await run_obs()
        second_a = await run_obs()
        assert len(first_a) == 1
        assert second_a == []

    # Workspace B using identical mission_id="default" must NOT be suppressed by Workspace A
    with _ws_ctx("org-beta", "ws-beta-1"):
        first_b = await run_obs()
        assert len(first_b) == 1


@pytest.mark.asyncio
async def test_05_local_gemma_call_litellm_never_injects_global_mission_history(monkeypatch):
    monkeypatch.setattr(config, "MISSION_HISTORY", ["secret_tenant_alpha_cmd --token xyz"])
    captured_messages = []

    async def fake_acompletion(**kwargs):
        captured_messages.extend(kwargs["messages"])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content='{"response":"ok","thought":"t"}'))])

    fake_router = MagicMock()
    fake_router.select_models = AsyncMock(return_value=["ollama/gemma:2b"])
    fake_router.in_cooldown.return_value = False
    fake_router.record_success = AsyncMock()

    with patch("app.services.provider_router.get_router", return_value=fake_router), \
            patch.object(local_gemma_agent, "get_candidate_models", return_value=["ollama/gemma:2b"]), \
            patch.object(local_gemma_agent.litellm, "acompletion", side_effect=fake_acompletion):
        with _ws_ctx("org-beta", "ws-beta-1"):
            await local_gemma_agent.call_litellm("hello", system_prompt="SYS")

    system_msg = next(m["content"] for m in captured_messages if m["role"] == "system")
    assert "secret_tenant_alpha_cmd" not in system_msg
    assert "RECENT MISSION HISTORY" not in system_msg
