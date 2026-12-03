"""Phase 2.3.3.2B regression tests: ChromaDB techniques & enterprise_assets tenant isolation."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import chromadb
from chromadb.config import Settings
import pytest

from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.nexus import memory


@pytest.fixture()
def isolated_chroma_collections(tmp_path, monkeypatch):
    """Point memory.technique_memory and memory.assets_memory to an isolated tmp_path store."""
    client = chromadb.PersistentClient(
        path=str(tmp_path / "chroma_iso"),
        settings=Settings(anonymized_telemetry=False, allow_reset=True, is_persistent=True),
    )
    tech_col = client.get_or_create_collection(name="techniques", metadata={"hnsw:space": "cosine"})
    asset_col = client.get_or_create_collection(name="enterprise_assets", metadata={"hnsw:space": "cosine"})
    monkeypatch.setattr(memory, "technique_memory", tech_col)
    monkeypatch.setattr(memory, "assets_memory", asset_col)
    return tech_col, asset_col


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


def test_01_techniques_isolated_across_workspaces_and_legacy_quarantined(isolated_chroma_collections):
    tech_col, _ = isolated_chroma_collections

    # Seed an untagged legacy document directly in ChromaDB
    tech_col.upsert(
        ids=["tech_sqli_legacy_1"],
        documents=['{"challenge": "Legacy Secret Challenge", "vuln_type": "sqli", "tools": ["sqlmap"], "pattern": "legacy dump", "commands": ["sqlmap -u http://legacy.local"], "arch": "x86"}'],
        metadatas=[{"vuln_type": "sqli", "arch": "x86", "success": "True", "timestamp": "1"}],
    )

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        memory.store_technique(
            challenge_name="Alpha SQLi Vault",
            vulnerability_type="sqli",
            tools_used=["sqlmap"],
            exploit_pattern="Alpha UNION SELECT pattern",
            commands=["sqlmap -u http://alpha.internal/login"],
        )
        alpha_matches = memory.query_similar_challenges("sqli login", top_k=5)
        assert len(alpha_matches) == 1
        assert alpha_matches[0]["challenge"] == "Alpha SQLi Vault"
        assert "Legacy Secret Challenge" not in memory.get_technique_summary("sqli login")

    # Different org + workspace cannot read Alpha or Legacy
    with _ws_ctx("org-beta", "ws-beta-1"):
        assert memory.query_similar_challenges("sqli login", top_k=5) == []
        assert memory.get_technique_summary("sqli login") == ""

        memory.store_technique(
            challenge_name="Beta XSS Portal",
            vulnerability_type="xss",
            tools_used=["dalfox"],
            exploit_pattern="Beta reflected script",
            commands=["dalfox url http://beta.internal/search"],
        )
        beta_matches = memory.query_similar_challenges("xss search", top_k=5)
        assert len(beta_matches) == 1
        assert beta_matches[0]["challenge"] == "Beta XSS Portal"

    # Same org, different workspace cannot read Alpha
    with _ws_ctx("org-alpha", "ws-alpha-2"):
        assert memory.query_similar_challenges("sqli login", top_k=5) == []
        assert memory.get_technique_summary("sqli login") == ""

    raw = tech_col.get()
    by_id = dict(zip(raw["ids"], raw["metadatas"]))
    alpha_ids = [doc_id for doc_id in by_id if doc_id.startswith("ws-alpha-1:")]
    beta_ids = [doc_id for doc_id in by_id if doc_id.startswith("ws-beta-1:")]
    assert len(alpha_ids) == 1
    assert len(beta_ids) == 1
    assert by_id[alpha_ids[0]]["organization_id"] == "org-alpha"
    assert by_id[alpha_ids[0]]["workspace_id"] == "ws-alpha-1"
    assert by_id[beta_ids[0]]["organization_id"] == "org-beta"
    assert by_id[beta_ids[0]]["workspace_id"] == "ws-beta-1"


def test_02_enterprise_assets_isolated_same_ip_no_overwrite_and_legacy_quarantined(isolated_chroma_collections):
    _, asset_col = isolated_chroma_collections

    # Untagged legacy IP entry
    asset_col.upsert(
        ids=["10.0.0.50"],
        documents=["Asset IP: 10.0.0.50. OS: LegacyOS. Authorized: True"],
        metadatas=[{"ip": "10.0.0.50", "os": "LegacyOS", "authorized": True}],
    )

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        # Legacy record is quarantined
        assert memory.is_asset_authorized("10.0.0.50") is False
        assert memory.get_discovered_assets() == []

        memory.store_asset("10.0.0.10", "Linux-Alpha", is_authorized=True)
        assert memory.is_asset_authorized("10.0.0.10") is True
        alpha_assets = memory.get_discovered_assets()
        assert len(alpha_assets) == 1
        assert alpha_assets[0]["os"] == "Linux-Alpha"
        assert alpha_assets[0]["workspace_id"] == "ws-alpha-1"

    # Workspace B cannot see Alpha's authorization and cannot overwrite Alpha's document for same IP
    with _ws_ctx("org-beta", "ws-beta-1"):
        assert memory.is_asset_authorized("10.0.0.10") is False
        assert memory.is_asset_authorized("10.0.0.50") is False
        assert memory.get_discovered_assets() == []

        memory.store_asset("10.0.0.10", "Windows-Beta", is_authorized=False)
        assert memory.is_asset_authorized("10.0.0.10") is False
        beta_assets = memory.get_discovered_assets()
        assert len(beta_assets) == 1
        assert beta_assets[0]["os"] == "Windows-Beta"

    # Verify Alpha's record remained intact
    with _ws_ctx("org-alpha", "ws-alpha-1"):
        assert memory.is_asset_authorized("10.0.0.10") is True
        alpha_assets_after = memory.get_discovered_assets()
        assert len(alpha_assets_after) == 1
        assert alpha_assets_after[0]["os"] == "Linux-Alpha"

    raw_assets = asset_col.get()
    assert "ws-alpha-1:10.0.0.10" in raw_assets["ids"]
    assert "ws-beta-1:10.0.0.10" in raw_assets["ids"]


def test_03_missing_expired_workspaceless_or_mismatched_context_fails_closed(isolated_chroma_collections):
    # 1. No TenantContext bound
    assert current_tenant_ctx.get(None) is None
    for call in [
        lambda: memory.store_technique("g", "sqli", ["sqlmap"], "p", ["cmd"]),
        lambda: memory.store_technique("g", "sqli", ["sqlmap"], "p", ["cmd"], organization_id="org-a", workspace_id="ws-a"),
        lambda: memory.query_similar_challenges("sqli"),
        lambda: memory.get_technique_summary("sqli"),
        lambda: memory.store_asset("10.0.0.1", "Linux", True),
        lambda: memory.is_asset_authorized("10.0.0.1"),
        lambda: memory.get_discovered_assets(),
    ]:
        with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
            call()

    # 2. Expired ContextLifecycle
    lifecycle = ContextLifecycle(context_type="test")
    expired_ctx = TenantContext(
        user_id=101,
        username="u101",
        organization_id="org-alpha",
        workspace_id="ws-alpha-1",
        organization_role="owner",
        workspace_role="lead",
        lifecycle=lifecycle,
    )
    lifecycle.close(reason="expired")
    tok = current_tenant_ctx.set(expired_ctx)
    try:
        for call in [
            lambda: memory.store_technique("g", "sqli", ["sqlmap"], "p", ["cmd"]),
            lambda: memory.query_similar_challenges("sqli"),
            lambda: memory.store_asset("10.0.0.1", "Linux", True),
            lambda: memory.is_asset_authorized("10.0.0.1"),
            lambda: memory.get_discovered_assets(),
        ]:
            with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
                call()
    finally:
        current_tenant_ctx.reset(tok)

    # 3. Organization-only (workspace_id=None) context
    with _ws_ctx("org-alpha", None):
        for call in [
            lambda: memory.store_technique("g", "sqli", ["sqlmap"], "p", ["cmd"]),
            lambda: memory.query_similar_challenges("sqli"),
            lambda: memory.store_asset("10.0.0.1", "Linux", True),
            lambda: memory.is_asset_authorized("10.0.0.1"),
            lambda: memory.get_discovered_assets(),
        ]:
            with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
                call()

    # 4. Cross-tenant explicit mismatch
    with _ws_ctx("org-alpha", "ws-alpha-1"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.store_technique("g", "sqli", ["sqlmap"], "p", ["cmd"], workspace_id="ws-beta-1")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.query_similar_challenges("sqli", organization_id="org-beta")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.store_asset("10.0.0.1", "Linux", True, workspace_id="ws-beta-1")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.is_asset_authorized("10.0.0.1", organization_id="org-beta")


@pytest.mark.asyncio
async def test_04_planner_technique_retrieval_is_tenant_scoped(isolated_chroma_collections):
    from app.nexus import planner as planner_mod

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        memory.store_technique(
            challenge_name="AlphaSecretChallenge",
            vulnerability_type="sqli",
            tools_used=["sqlmap"],
            exploit_pattern="AlphaOnlyExploitSignature",
            commands=["sqlmap -u http://alpha.local/secret"],
        )

    prompts_seen: dict[str, str] = {}

    class FakePlan:
        steps = []

    fake_router = MagicMock()
    fake_router.select_models = AsyncMock(return_value=["m"])
    fake_router.get_tactical_recommendations.return_value = {"tools": [], "strategy": ""}

    fake_skills = MagicMock()
    fake_skills.get_skill_summaries.return_value = ""
    fake_skills.extract_playbook_section.return_value = ""

    async def _run_plan(label: str):
        async def fake_generate_validated(model, prompt, schema, system=None, max_retries=1):
            prompts_seen[label] = prompt
            return FakePlan()

        with patch.object(planner_mod, "generate_validated", fake_generate_validated), \
                patch("app.services.local_gemma_agent.get_candidate_models", return_value=["m"]), \
                patch("app.services.provider_router.get_router", return_value=fake_router), \
                patch("app.nexus.skills_loader.skills_loader", fake_skills), \
                patch("app.nexus.skill_dispatcher.get_script_suggestions", return_value=""), \
                patch("app.services.security_memory.load_target_memory", return_value={}):
            await planner_mod.Planner().create_initial_plan("sqli login bypass", "127.0.0.1:3000")

    with _ws_ctx("org-beta", "ws-beta-1"):
        await _run_plan("beta")

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        await _run_plan("alpha")

    assert "AlphaSecretChallenge" not in prompts_seen["beta"]
    assert "AlphaOnlyExploitSignature" not in prompts_seen["beta"]
    assert "AlphaSecretChallenge" in prompts_seen["alpha"]
    assert "AlphaOnlyExploitSignature" in prompts_seen["alpha"]


def test_05_discovery_deterministic_scan_preserves_caller_workspace(isolated_chroma_collections):
    from app.nexus.enterprise import discovery

    with patch("app.services.gated_exec.gated_exec", new=AsyncMock(return_value={"output": ""})):
        with _ws_ctx("org-alpha", "ws-alpha-1"):
            with patch.object(discovery, "ping_host", return_value={"ip": "10.0.0.42", "status": "up", "os": "Linux"}):
                res = discovery.deterministic_scan("10.0.0.42")
            assert len(res) == 1
            assert memory.is_asset_authorized("10.0.0.42") is True

        with _ws_ctx("org-beta", "ws-beta-1"):
            assert memory.is_asset_authorized("10.0.0.42") is False

        # Context-free deterministic_scan fails closed when trying to persist discovered assets
        with patch.object(discovery, "ping_host", return_value={"ip": "10.0.0.43", "status": "up", "os": "Linux"}):
            with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
                discovery.deterministic_scan("10.0.0.43")
