"""Phase 1.2 regression tests: P0 Vault tenant-isolation remediation.

Verifies organization-scoped isolation across:
- vault.retrieve_secret()
- vault.is_provider_configured()
- vault.store_secret()
- vault.get_runtime_credential() / vault.scoped_provider_credential()
- GET /api/v1/dashboard/stats
- ai_service.call_local_gemma() / local_gemma_agent.call_litellm()
- app.nexus.router.generate_validated()
- GET /api/v1/threat/ioc-check/{indicator}
"""

from __future__ import annotations

import base64
import datetime
import os
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

TEST_DB_PATH = "/tmp/aegiscore_test_phase12_vault.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"

test_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

from app.main import app
from app.core import config, security, vault
from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models, session
from app.nexus import router as nexus_router
from app.services import ai_service, local_gemma_agent


def _override_get_db():
    db = TestSessionLocal()
    try:
        yield db
    finally:
        db.close()


def _make_ctx(user_id: int, username: str, org_id: str, role: str = "owner", ws_id: str | None = None):
    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=user_id,
        username=username,
        organization_id=org_id,
        workspace_id=ws_id,
        organization_role=role,
        workspace_role="lead" if ws_id else None,
        request_id=f"req-{org_id}",
        scope="workspace" if ws_id else "organization",
        lifecycle=lifecycle,
    )
    return ctx, lifecycle


@pytest.fixture(scope="module", autouse=True)
def isolated_phase12_db():
    """Create a disposable SQLite database for Phase 1.2 tests and clean up on exit."""
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

    models.Base.metadata.create_all(bind=test_engine)
    orig_overrides = dict(app.dependency_overrides)
    orig_session_local = session.SessionLocal
    app.dependency_overrides[session.get_db] = _override_get_db
    session.SessionLocal = TestSessionLocal

    db = TestSessionLocal()
    try:
        pwd_hash = security.hash_password("phase12_test_pw")
        org_a = models.Organization(id="org-p12-alpha", slug="org-p12-alpha", name="Phase12 Alpha", status="active")
        org_b = models.Organization(id="org-p12-beta", slug="org-p12-beta", name="Phase12 Beta", status="active")
        db.add_all([org_a, org_b])
        db.flush()

        ws_a = models.Workspace(id="ws-p12-alpha", organization_id="org-p12-alpha", name="Alpha WS", slug="alpha-ws")
        ws_b = models.Workspace(id="ws-p12-beta", organization_id="org-p12-beta", name="Beta WS", slug="beta-ws")
        db.add_all([ws_a, ws_b])
        db.flush()

        users = [
            models.User(
                id=701,
                username="p12_alpha_owner",
                hashed_password=pwd_hash,
                role="admin",
                default_org_id="org-p12-alpha",
                default_ws_id="ws-p12-alpha",
                is_active=True,
            ),
            models.User(
                id=702,
                username="p12_alpha_admin",
                hashed_password=pwd_hash,
                role="analyst",
                default_org_id="org-p12-alpha",
                default_ws_id="ws-p12-alpha",
                is_active=True,
            ),
            models.User(
                id=703,
                username="p12_alpha_analyst",
                hashed_password=pwd_hash,
                role="analyst",
                default_org_id="org-p12-alpha",
                default_ws_id="ws-p12-alpha",
                is_active=True,
            ),
            models.User(
                id=704,
                username="p12_beta_owner",
                hashed_password=pwd_hash,
                role="admin",
                default_org_id="org-p12-beta",
                default_ws_id="ws-p12-beta",
                is_active=True,
            ),
            models.User(
                id=705,
                username="p12_unassigned",
                hashed_password=pwd_hash,
                role="analyst",
                is_active=True,
            ),
        ]
        db.add_all(users)
        db.flush()

        memberships = [
            models.OrganizationMembership(user_id=701, organization_id="org-p12-alpha", role="owner", status="active"),
            models.OrganizationMembership(user_id=702, organization_id="org-p12-alpha", role="admin", status="active"),
            models.OrganizationMembership(user_id=703, organization_id="org-p12-alpha", role="analyst", status="active"),
            models.OrganizationMembership(user_id=704, organization_id="org-p12-beta", role="owner", status="active"),
            models.WorkspaceMembership(user_id=701, workspace_id="ws-p12-alpha", role="lead"),
            models.WorkspaceMembership(user_id=702, workspace_id="ws-p12-alpha", role="operator"),
            models.WorkspaceMembership(user_id=703, workspace_id="ws-p12-alpha", role="viewer"),
            models.WorkspaceMembership(user_id=704, workspace_id="ws-p12-beta", role="lead"),
        ]
        db.add_all(memberships)
        db.commit()
    finally:
        db.close()

    try:
        yield
    finally:
        session.SessionLocal = orig_session_local
        app.dependency_overrides.clear()
        app.dependency_overrides.update(orig_overrides)
        test_engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            try:
                os.remove(TEST_DB_PATH)
            except OSError:
                pass


@pytest.fixture(autouse=True)
def _clean_vault_state(monkeypatch):
    """Reset TenantContext, Vault cache, and env provider keys around each test."""
    assert current_tenant_ctx.get(None) is None
    for attr in [
        "GEMINI_API_KEY",
        "CLAUDE_API_KEY",
        "ANTHROPIC_API_KEY",
        "DEEPSEEK_API_KEY",
        "XAI_API_KEY",
        "GROK_API_KEY",
        "VIRUSTOTAL_API_KEY",
        "HEXSTRIKE_CLOUD_API_KEY",
        "OPENROUTER_API_KEY",
        "OPENAI_API_KEY",
    ]:
        monkeypatch.setattr(config, attr, "", raising=False)
        monkeypatch.delenv(attr, raising=False)
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)

    with vault._cache_lock:
        vault._configured_provider_names.clear()

    db = TestSessionLocal()
    try:
        db.query(models.VaultCredential).delete()
        db.commit()
    finally:
        db.close()

    yield

    assert current_tenant_ctx.get(None) is None


def _auth_headers(username: str, org_id: str | None = None, ws_id: str | None = None) -> dict[str, str]:
    token = security.create_access_token(data={"sub": username})
    headers = {"Authorization": f"Bearer {token}"}
    if org_id:
        headers["X-Organization-ID"] = org_id
    if ws_id:
        headers["X-Workspace-ID"] = ws_id
    return headers


def test_01_org_a_cannot_retrieve_org_b_credential_same_provider():
    """Scenario 1: Org A cannot retrieve Org B's credential for the same provider and SQL enforces org filter."""
    db = TestSessionLocal()
    queries = []

    def _capture_sql(conn, cursor, statement, parameters, context, executemany):
        if "vault_credentials" in statement.lower() and "select" in statement.lower():
            queries.append((statement, str(parameters)))

    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="virustotal",
                secret="vt-synth-beta-999999",
                user="user:704",
                organization_id="org-p12-beta",
            )
            vault.store_secret(
                db,
                provider="deepseek",
                secret="sk-deepseek-beta-only-111",
                user="user:704",
                organization_id="org-p12-beta",
            )
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)

        ctx_a, lc_a = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
        tok_a = current_tenant_ctx.set(ctx_a)
        try:
            vault.store_secret(
                db,
                provider="virustotal",
                secret="vt-synth-alpha-111111",
                user="user:701",
                organization_id="org-p12-alpha",
            )

            event.listen(test_engine, "before_cursor_execute", _capture_sql)
            try:
                alpha_vt = vault.retrieve_secret(
                    db, "virustotal", user="user:701", organization_id="org-p12-alpha"
                )
                assert alpha_vt == "vt-synth-alpha-111111"

                # Org A lookup of provider only held by Org B must return None
                alpha_ds = vault.retrieve_secret(
                    db, "deepseek", user="user:701", organization_id="org-p12-alpha"
                )
                assert alpha_ds is None

                # Explicit cross-tenant targeting fails closed
                with pytest.raises(ValueError, match="Cross-tenant mismatch"):
                    vault.retrieve_secret(
                        db, "virustotal", user="user:701", organization_id="org-p12-beta"
                    )
            finally:
                event.remove(test_engine, "before_cursor_execute", _capture_sql)

            assert len(queries) >= 2
            for stmt, params in queries:
                low = stmt.lower()
                assert "provider" in low and "organization_id" in low, f"Missing composite filter: {stmt}"
                assert "org-p12-alpha" in params
                assert "org-p12-beta" not in params
        finally:
            lc_a.close()
            current_tenant_ctx.reset(tok_a)
    finally:
        db.close()


def test_02_org_a_cannot_see_org_b_provider_configuration_status():
    """Scenario 2: Org A cannot see Org B's configuration status even when startup cache synced."""
    db = TestSessionLocal()
    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="openai",
                secret="sk-openai-beta-secret-001",
                user="user:704",
                organization_id="org-p12-beta",
            )
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)

        # Populate legacy startup cache to confirm is_provider_configured never trusts global set
        synced = vault.sync_configured_providers_cache(db)
        assert "openai" in synced

        # Even if host config had a key attribute, vault.is_provider_configured checks org Vault only
        ctx_a, lc_a = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
        tok_a = current_tenant_ctx.set(ctx_a)
        try:
            assert vault.is_provider_configured("openai", db=db, organization_id="org-p12-alpha") is False
            assert vault.is_provider_configured("openai", organization_id="org-p12-alpha") is False

            with pytest.raises(ValueError, match="Cross-tenant mismatch"):
                vault.is_provider_configured("openai", db=db, organization_id="org-p12-beta")
        finally:
            lc_a.close()
            current_tenant_ctx.reset(tok_a)
    finally:
        db.close()


def test_03_provider_configured_only_in_org_b_is_not_configured_for_org_a(monkeypatch):
    """Scenario 3: Provider configured only in Org B returns False / excluded for Org A."""
    db = TestSessionLocal()
    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="claude",
                secret="sk-ant-beta-only-98765",
                user="user:704",
                organization_id="org-p12-beta",
            )
            assert vault.is_provider_configured("claude", db=db, organization_id="org-p12-beta") is True
            assert local_gemma_agent._provider_ok("anthropic/claude-3-5-sonnet") is True
            assert "anthropic/claude-3-haiku-20240307" in local_gemma_agent.get_candidate_models()
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)

        # Even if global env variable exists outside Vault, Vault status itself stays False for Org A
        monkeypatch.setattr(config, "CLAUDE_API_KEY", "sk-ant-global-not-in-vault", raising=False)
        ctx_a, lc_a = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
        tok_a = current_tenant_ctx.set(ctx_a)
        try:
            assert vault.is_provider_configured("claude", db=db, organization_id="org-p12-alpha") is False
        finally:
            lc_a.close()
            current_tenant_ctx.reset(tok_a)

        monkeypatch.setattr(config, "CLAUDE_API_KEY", "", raising=False)
        ctx_a2, lc_a2 = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
        tok_a2 = current_tenant_ctx.set(ctx_a2)
        try:
            assert local_gemma_agent._provider_ok("anthropic/claude-3-5-sonnet") is False
            assert "anthropic/claude-3-haiku-20240307" not in local_gemma_agent.get_candidate_models()
        finally:
            lc_a2.close()
            current_tenant_ctx.reset(tok_a2)
    finally:
        db.close()


def test_04_missing_or_expired_tenant_context_cannot_retrieve_any_credential():
    """Scenario 4: Missing or expired TenantContext fails closed for retrieval and status."""
    db = TestSessionLocal()
    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="gemini",
                secret="AIzaSy-Beta-Isolated-Key-42",
                user="user:704",
                organization_id="org-p12-beta",
            )
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)

        assert current_tenant_ctx.get(None) is None

        # 1. Missing TenantContext (both omitted and forged org_id)
        with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
            vault.retrieve_secret(db, "gemini")
        with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
            vault.retrieve_secret(db, "gemini", organization_id="org-p12-beta")
        with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
            vault.is_provider_configured("gemini", db=db, organization_id="org-p12-beta")
        with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
            vault.get_runtime_credential("gemini", db=db, organization_id="org-p12-beta")

        # 2. Expired ContextLifecycle fails closed
        ctx_exp, lc_exp = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_exp = current_tenant_ctx.set(ctx_exp)
        lc_exp.close(reason="expired_in_test")
        try:
            with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
                vault.retrieve_secret(db, "gemini", user="user:704", organization_id="org-p12-beta")
            with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
                vault.is_provider_configured("gemini", db=db, organization_id="org-p12-beta")
            with pytest.raises(ValueError, match="Active, validated TenantContext is required"):
                vault.get_runtime_credential("gemini", db=db, organization_id="org-p12-beta")
        finally:
            current_tenant_ctx.reset(tok_exp)
    finally:
        db.close()


def test_05_missing_organization_id_cannot_silently_use_ambient_contextvar():
    """Scenario 5: Active ambient TenantContext never supplies implicit organization_id when omitted."""
    db = TestSessionLocal()
    try:
        ctx_a, lc_a = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
        tok_a = current_tenant_ctx.set(ctx_a)
        try:
            with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
                vault.store_secret(
                    db,
                    provider="gemini",
                    secret="AIzaSy-Should-Never-Store",
                    user="user:701",
                    organization_id=None,
                )
            with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
                vault.store_secret(
                    db,
                    provider="gemini",
                    secret="AIzaSy-Should-Never-Store",
                    user="user:701",
                    organization_id="   ",
                )

            assert (
                db.query(models.VaultCredential)
                .filter(
                    models.VaultCredential.organization_id == "org-p12-alpha",
                    models.VaultCredential.provider == "gemini",
                )
                .count()
                == 0
            )

            with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
                vault.retrieve_secret(db, "gemini", user="user:701")
            with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
                vault.is_provider_configured("gemini", db=db, user="user:701")
            with pytest.raises(ValueError, match="organization_id is mandatory and non-empty"):
                vault.get_runtime_credential("gemini", db=db, user="user:701")
        finally:
            lc_a.close()
            current_tenant_ctx.reset(tok_a)
    finally:
        db.close()


def test_06_valid_same_organization_lookup_works():
    """Scenario 6: Legitimate same-organization store, status check, retrieve, and scoped access work."""
    db = TestSessionLocal()
    try:
        ctx_a, lc_a = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
        tok_a = current_tenant_ctx.set(ctx_a)
        try:
            cred = vault.store_secret(
                db,
                provider="gemini",
                secret="AIzaSy-Alpha-Legit-Secret-777",
                user="user:701",
                organization_id="org-p12-alpha",
            )
            assert cred.organization_id == "org-p12-alpha"
            assert vault.is_provider_configured("gemini", db=db, organization_id="org-p12-alpha") is True
            assert (
                vault.retrieve_secret(db, "gemini", user="user:701", organization_id="org-p12-alpha")
                == "AIzaSy-Alpha-Legit-Secret-777"
            )
            assert (
                vault.get_runtime_credential("gemini", db=db, user="user:701", organization_id="org-p12-alpha")
                == "AIzaSy-Alpha-Legit-Secret-777"
            )
            with vault.scoped_provider_credential(
                "gemini", db=db, organization_id="org-p12-alpha", user="user:701"
            ) as scoped_val:
                assert scoped_val == "AIzaSy-Alpha-Legit-Secret-777"
        finally:
            lc_a.close()
            current_tenant_ctx.reset(tok_a)
    finally:
        db.close()


def test_07_dashboard_stats_uses_authenticated_validated_org_scope():
    """Scenario 7: GET /api/v1/dashboard/stats uses validated tenant scope for ai_models flags."""
    db = TestSessionLocal()
    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="gemini",
                secret="AIzaSy-Beta-Dash-Key-1",
                user="user:704",
                organization_id="org-p12-beta",
            )
            vault.store_secret(
                db,
                provider="virustotal",
                secret="vt-Beta-Dash-Key-2",
                user="user:704",
                organization_id="org-p12-beta",
            )
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)
    finally:
        db.close()

    client = TestClient(app)
    headers_a = _auth_headers("p12_alpha_analyst", org_id="org-p12-alpha", ws_id="ws-p12-alpha")
    resp_a = client.get("/api/v1/dashboard/stats", headers=headers_a)
    assert resp_a.status_code == 200, resp_a.text
    models_a = resp_a.json()["ai_models"]
    assert models_a["gemini"] is False
    assert models_a["virustotal"] is False
    assert models_a["claude"] is False

    headers_b = _auth_headers("p12_beta_owner", org_id="org-p12-beta", ws_id="ws-p12-beta")
    resp_b = client.get("/api/v1/dashboard/stats", headers=headers_b)
    assert resp_b.status_code == 200, resp_b.text
    models_b = resp_b.json()["ai_models"]
    assert models_b["gemini"] is True
    assert models_b["virustotal"] is True

    # Alpha spoofing Beta organization selector is rejected
    spoof_headers = _auth_headers("p12_alpha_owner", org_id="org-p12-beta")
    resp_spoof = client.get("/api/v1/dashboard/stats", headers=spoof_headers)
    assert resp_spoof.status_code == 403

    # Unassigned user with no organization membership is rejected
    resp_unassigned = client.get("/api/v1/dashboard/stats", headers=_auth_headers("p12_unassigned"))
    assert resp_unassigned.status_code == 400


@pytest.mark.asyncio
async def test_08_runtime_credential_and_ai_threat_callers_cannot_cross_tenants(monkeypatch):
    """Scenario 8: get_runtime_credential, ai_service.call_local_gemma, nexus router, and threat check fail closed across orgs."""
    db = TestSessionLocal()
    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="gemini",
                secret="AIzaSy-Beta-Runtime-Secret",
                user="user:704",
                organization_id="org-p12-beta",
            )
            vault.store_secret(
                db,
                provider="virustotal",
                secret="vt-Beta-Runtime-Secret",
                user="user:704",
                organization_id="org-p12-beta",
            )
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)
    finally:
        db.close()

    # Direct get_runtime_credential isolation check
    ctx_a, lc_a = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
    tok_a = current_tenant_ctx.set(ctx_a)
    try:
        assert vault.get_runtime_credential("gemini", organization_id="org-p12-alpha") is None
        with pytest.raises(ValueError, match="Cross-tenant mismatch"):
            vault.get_runtime_credential("gemini", organization_id="org-p12-beta")
    finally:
        lc_a.close()
        current_tenant_ctx.reset(tok_a)

    # A. ai_service.call_local_gemma() -> local_gemma_agent -> get_runtime_credential()
    captured_litellm_keys = []

    class _DummyRouter:
        async def select_models(self, candidates):
            return ["gemini/gemini-2.5-flash"]

        def in_cooldown(self, model):
            return False

        async def record_success(self, model, latency):
            return None

        async def record_failure(self, model, reason):
            return None

    async def _fake_acompletion(**kwargs):
        captured_litellm_keys.append(kwargs.get("api_key"))
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="mocked tactical output"))],
            usage=None,
        )

    from app.services import provider_router
    monkeypatch.setattr(provider_router, "get_router", lambda: _DummyRouter())
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", _fake_acompletion)

    # 1) Unscoped call (no TenantContext) cannot pull Org B's Vault key
    await ai_service.call_local_gemma("ping without tenant context")
    assert captured_litellm_keys[-1] is None

    # 2) Org A context cannot pull Org B's Vault key
    ctx_a2, lc_a2 = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
    tok_a2 = current_tenant_ctx.set(ctx_a2)
    try:
        await ai_service.call_local_gemma("ping under org alpha without gemini key")
        assert captured_litellm_keys[-1] is None
    finally:
        lc_a2.close()
        current_tenant_ctx.reset(tok_a2)

    # 3) Org B context retrieves ONLY Org B's key
    ctx_b2, lc_b2 = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
    tok_b2 = current_tenant_ctx.set(ctx_b2)
    try:
        await ai_service.call_local_gemma("ping under org beta")
        assert captured_litellm_keys[-1] == "AIzaSy-Beta-Runtime-Secret"
    finally:
        lc_b2.close()
        current_tenant_ctx.reset(tok_b2)

    # B. nexus.router.generate_validated() isolation
    class _OutModel(BaseModel):
        ok: bool

    captured_nexus_keys = []

    class _FakeCompletions:
        async def create_with_completion(self, **kwargs):
            captured_nexus_keys.append(kwargs.get("api_key"))
            return _OutModel(ok=True), SimpleNamespace(usage=None)

    class _FakeInstructorClient:
        chat = SimpleNamespace(completions=_FakeCompletions())

    import instructor
    monkeypatch.setattr(instructor, "from_litellm", lambda *a, **kw: _FakeInstructorClient())

    await nexus_router.generate_validated("gemini/gemini-2.5-flash", "test prompt", _OutModel, system="sys")
    assert captured_nexus_keys[-1] is None

    ctx_a3, lc_a3 = _make_ctx(701, "p12_alpha_owner", "org-p12-alpha")
    tok_a3 = current_tenant_ctx.set(ctx_a3)
    try:
        await nexus_router.generate_validated("gemini/gemini-2.5-flash", "test prompt", _OutModel, system="sys")
        assert captured_nexus_keys[-1] is None
    finally:
        lc_a3.close()
        current_tenant_ctx.reset(tok_a3)

    ctx_b3, lc_b3 = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
    tok_b3 = current_tenant_ctx.set(ctx_b3)
    try:
        await nexus_router.generate_validated("gemini/gemini-2.5-flash", "test prompt", _OutModel, system="sys")
        assert captured_nexus_keys[-1] == "AIzaSy-Beta-Runtime-Secret"
    finally:
        lc_b3.close()
        current_tenant_ctx.reset(tok_b3)

    # C. threat.check_ioc() VirusTotal lookup isolation
    captured_vt_headers = []

    class _FakeVtResp:
        status = 200

        async def json(self):
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 10}}}}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    class _FakeClientSession:
        def get(self, url, headers=None, timeout=None):
            captured_vt_headers.append(headers or {})
            return _FakeVtResp()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    import aiohttp
    monkeypatch.setattr(aiohttp, "ClientSession", lambda *a, **kw: _FakeClientSession())

    client = TestClient(app)

    # Org A user must NOT trigger VT using Org B's key
    r_alpha = client.get("/api/v1/threat/ioc-check/8.8.8.8", headers=_auth_headers("p12_alpha_owner", org_id="org-p12-alpha"))
    assert r_alpha.status_code == 200
    assert "error" in r_alpha.json()
    assert captured_vt_headers == []

    # Unassigned user without org cannot trigger VT using Org B's key
    r_unassigned = client.get("/api/v1/threat/ioc-check/8.8.8.8", headers=_auth_headers("p12_unassigned"))
    assert r_unassigned.status_code == 200
    assert "error" in r_unassigned.json()
    assert captured_vt_headers == []

    # Spoofing Org B header is rejected cleanly
    r_spoof = client.get("/api/v1/threat/ioc-check/8.8.8.8", headers=_auth_headers("p12_alpha_owner", org_id="org-p12-beta"))
    assert r_spoof.status_code == 403
    assert captured_vt_headers == []

    # Authorized Org B user receives Org B's VT key
    r_beta = client.get("/api/v1/threat/ioc-check/8.8.8.8", headers=_auth_headers("p12_beta_owner", org_id="org-p12-beta"))
    assert r_beta.status_code == 200
    assert r_beta.json()["source"] == "VirusTotal"
    assert captured_vt_headers == [{"x-apikey": "vt-Beta-Runtime-Secret"}]


def test_09_vault_authorization_encryption_and_context_cleanup_intact():
    """Scenario 9: Existing RBAC roles, AES-256-GCM encryption nonces, and ContextVar cleanup hold."""
    client = TestClient(app)

    # Anonymous rejected
    assert client.get("/api/v1/config/vault/status").status_code == 401
    assert client.post("/api/v1/config/vault/credentials", json={"provider": "grok", "secret": "x"}).status_code == 401

    # Analyst cannot read vault metadata or write credentials
    h_analyst = _auth_headers("p12_alpha_analyst", org_id="org-p12-alpha")
    assert client.get("/api/v1/config/vault/status", headers=h_analyst).status_code == 403
    assert client.post("/api/v1/config/vault/credentials", json={"provider": "grok", "secret": "x"}, headers=h_analyst).status_code == 403

    # Admin can write, cannot delete (delete is owner-only)
    h_admin = _auth_headers("p12_alpha_admin", org_id="org-p12-alpha")
    secret_v1 = "xai-synth-alpha-key-v1-12345"
    secret_v2 = "xai-synth-alpha-key-v2-67890"
    r_post1 = client.post("/api/v1/config/vault/credentials", json={"provider": "grok", "secret": secret_v1}, headers=h_admin)
    assert r_post1.status_code == 200
    assert secret_v1 not in r_post1.text
    assert client.delete("/api/v1/config/vault/credentials/grok", headers=h_admin).status_code == 403

    db = TestSessionLocal()
    try:
        row1 = (
            db.query(models.VaultCredential)
            .filter(
                models.VaultCredential.organization_id == "org-p12-alpha",
                models.VaultCredential.provider == "grok",
            )
            .first()
        )
        assert row1 is not None
        assert row1.ciphertext != secret_v1
        assert len(base64.b64decode(row1.nonce)) == 12
        nonce_1 = row1.nonce
        ct_1 = row1.ciphertext
    finally:
        db.close()

    # Second write produces fresh random 12-byte nonce & ciphertext, and owner can delete
    h_owner = _auth_headers("p12_alpha_owner", org_id="org-p12-alpha")
    r_post2 = client.post("/api/v1/config/vault/credentials", json={"provider": "grok", "secret": secret_v2}, headers=h_owner)
    assert r_post2.status_code == 200

    db = TestSessionLocal()
    try:
        row2 = (
            db.query(models.VaultCredential)
            .filter(
                models.VaultCredential.organization_id == "org-p12-alpha",
                models.VaultCredential.provider == "grok",
            )
            .first()
        )
        assert row2.nonce != nonce_1
        assert row2.ciphertext != ct_1
    finally:
        db.close()

    r_status = client.get("/api/v1/config/vault/status", headers=h_owner)
    assert r_status.status_code == 200
    assert r_status.json()["providers"]["grok"]["configured"] is True
    assert secret_v2 not in r_status.text

    r_del = client.delete("/api/v1/config/vault/credentials/grok", headers=h_owner)
    assert r_del.status_code == 200
    assert current_tenant_ctx.get(None) is None


def test_10_ai_chat_endpoint_scopes_vault_keys_by_validated_org(monkeypatch):
    """POST /api/v1/ai/chat passes validated TenantContext to LLM path and rejects spoofed org headers."""
    db = TestSessionLocal()
    try:
        ctx_b, lc_b = _make_ctx(704, "p12_beta_owner", "org-p12-beta")
        tok_b = current_tenant_ctx.set(ctx_b)
        try:
            vault.store_secret(
                db,
                provider="gemini",
                secret="AIzaSy-Chat-Beta-Only-Key-888",
                user="user:704",
                organization_id="org-p12-beta",
            )
        finally:
            lc_b.close()
            current_tenant_ctx.reset(tok_b)
    finally:
        db.close()

    captured_keys = []

    class _ChatDummyRouter:
        async def select_models(self, candidates):
            return ["gemini/gemini-2.5-flash"]

        def in_cooldown(self, model):
            return False

        async def record_success(self, model, latency):
            return None

        async def record_failure(self, model, reason):
            return None

    async def _fake_chat_acompletion(**kwargs):
        captured_keys.append(kwargs.get("api_key"))
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content="ok chat"))],
            usage=None,
        )

    from app.services import provider_router
    from app.core.rate_limiter import limiter
    monkeypatch.setattr(provider_router, "get_router", lambda: _ChatDummyRouter())
    monkeypatch.setattr(local_gemma_agent.litellm, "acompletion", _fake_chat_acompletion)

    client = TestClient(app)

    try:
        # 1. Org A user does not get Org B's Vault key
        r_a = client.post(
            "/api/v1/ai/chat",
            json={"message": "summarize CVE-2024-0001", "mode": "chat"},
            headers=_auth_headers("p12_alpha_owner", org_id="org-p12-alpha"),
        )
        assert r_a.status_code == 200
        assert captured_keys[-1] is None

        # 2. Unassigned user without org does not get Org B's Vault key
        r_u = client.post(
            "/api/v1/ai/chat",
            json={"message": "summarize CVE-2024-0001", "mode": "chat"},
            headers=_auth_headers("p12_unassigned"),
        )
        assert r_u.status_code == 200
        assert captured_keys[-1] is None

        # 3. Spoofed Org B header from Org A user fails closed (403)
        r_spoof = client.post(
            "/api/v1/ai/chat",
            json={"message": "summarize CVE-2024-0001", "mode": "chat"},
            headers=_auth_headers("p12_alpha_owner", org_id="org-p12-beta"),
        )
        assert r_spoof.status_code == 403

        # 4. Authorized Org B user receives Org B's Vault key
        r_b = client.post(
            "/api/v1/ai/chat",
            json={"message": "summarize CVE-2024-0001", "mode": "chat"},
            headers=_auth_headers("p12_beta_owner", org_id="org-p12-beta"),
        )
        assert r_b.status_code == 200
        assert captured_keys[-1] == "AIzaSy-Chat-Beta-Only-Key-888"
        assert current_tenant_ctx.get(None) is None
    finally:
        limiter.reset()
