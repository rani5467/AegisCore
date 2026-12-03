"""Phase 2.3.3.2C regression tests: ChromaDB mission_evidence & tool_outputs tenant isolation."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock

import chromadb
from chromadb.config import Settings
import pytest

from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.nexus import memory


@pytest.fixture()
def isolated_mission_chroma(tmp_path, monkeypatch):
    """Redirect memory._client, mission_memory, and collection caches to tmp_path."""
    client = chromadb.PersistentClient(
        path=str(tmp_path / "chroma_mission_iso"),
        settings=Settings(anonymized_telemetry=False, allow_reset=True, is_persistent=True),
    )
    mission_col = client.get_or_create_collection(name="mission_evidence", metadata={"hnsw:space": "cosine"})
    monkeypatch.setattr(memory, "_client", client)
    monkeypatch.setattr(memory, "mission_memory", mission_col)
    monkeypatch.setattr(memory, "_mission_collections", {})
    monkeypatch.setattr(memory, "_evidence_collections", {})
    return client, mission_col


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


def test_01_evidence_isolated_across_workspaces_even_with_same_mission_id(isolated_mission_chroma):
    _, mission_col = isolated_mission_chroma

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        memory.store_evidence(1, ["Alpha SQLi on /login"], mission_id="default")
        memory.store_evidence(2, ["Alpha IDOR on /orders/1"], mission_id="shared-mid-1")
        assert memory.get_recent_evidence("default") == ["Alpha SQLi on /login"]
        assert memory.get_recent_evidence("shared-mid-1") == ["Alpha IDOR on /orders/1"]

    # Different org/ws using identical mission_id cannot see Alpha evidence and cannot overwrite
    with _ws_ctx("org-beta", "ws-beta-1"):
        assert memory.get_recent_evidence("default") == []
        assert memory.get_recent_evidence("shared-mid-1") == []

        memory.store_evidence(1, ["Beta XSS on /search"], mission_id="default")
        memory.store_evidence(2, ["Beta SSRF on /fetch"], mission_id="shared-mid-1")
        assert memory.get_recent_evidence("default") == ["Beta XSS on /search"]
        assert memory.get_recent_evidence("shared-mid-1") == ["Beta SSRF on /fetch"]

    # Same org, different workspace cannot see Alpha or Beta
    with _ws_ctx("org-alpha", "ws-alpha-2"):
        assert memory.get_recent_evidence("default") == []
        assert memory.get_recent_evidence("shared-mid-1") == []

    # Alpha data remains completely intact
    with _ws_ctx("org-alpha", "ws-alpha-1"):
        assert memory.get_recent_evidence("default") == ["Alpha SQLi on /login"]
        assert memory.get_recent_evidence("shared-mid-1") == ["Alpha IDOR on /orders/1"]

    # Cache keys are distinct per workspace, and mission_evidence records carry workspace metadata & prefixed IDs
    assert len(memory._evidence_collections) == 6
    raw = mission_col.get()
    assert len(raw["ids"]) == 4
    by_id = dict(zip(raw["ids"], raw["metadatas"]))
    assert any(k.startswith("ws-alpha-1:") and v["workspace_id"] == "ws-alpha-1" and v["organization_id"] == "org-alpha" for k, v in by_id.items())
    assert any(k.startswith("ws-beta-1:") and v["workspace_id"] == "ws-beta-1" and v["organization_id"] == "org-beta" for k, v in by_id.items())


def test_02_tool_outputs_isolated_across_workspaces_even_with_same_mission_id(isolated_mission_chroma):
    with _ws_ctx("org-alpha", "ws-alpha-1"):
        memory.store_tool_output("step1", "nmap", "nmap 10.0.0.1", "Alpha 80/tcp open", mission_id="shared-mid-1")
        assert memory.get_all_tool_outputs("shared-mid-1") == ["Alpha 80/tcp open"]

    with _ws_ctx("org-beta", "ws-beta-1"):
        assert memory.get_all_tool_outputs("shared-mid-1") == []
        memory.store_tool_output("step1", "nmap", "nmap 10.0.0.2", "Beta 443/tcp open", mission_id="shared-mid-1")
        assert memory.get_all_tool_outputs("shared-mid-1") == ["Beta 443/tcp open"]

    with _ws_ctx("org-alpha", "ws-alpha-2"):
        assert memory.get_all_tool_outputs("shared-mid-1") == []

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        assert memory.get_all_tool_outputs("shared-mid-1") == ["Alpha 80/tcp open"]

    assert len(memory._mission_collections) == 3


def test_03_untagged_legacy_records_in_collection_stay_quarantined(isolated_mission_chroma):
    with _ws_ctx("org-alpha", "ws-alpha-1"):
        ev_coll = memory.get_mission_evidence_collection("m-legacy-check")
        ev_coll.upsert(
            ids=["legacy_ev_1"],
            documents=["Untagged legacy evidence"],
            metadatas=[{"step_id": 1, "mission_id": "m-legacy-check"}],
        )
        to_coll = memory.get_mission_collection("m-legacy-check")
        to_coll.upsert(
            ids=["legacy_to_1"],
            documents=["Untagged legacy tool output"],
            metadatas=[{"step_id": "1", "tool": "nmap", "command": "nmap 127.0.0.1"}],
        )

        assert memory.get_recent_evidence("m-legacy-check") == []
        assert memory.get_all_tool_outputs("m-legacy-check") == []


def test_04_missing_expired_workspaceless_or_mismatched_context_fails_closed(isolated_mission_chroma):
    assert current_tenant_ctx.get(None) is None
    for call in [
        lambda: memory.get_mission_collection("m1"),
        lambda: memory.get_mission_evidence_collection("m1"),
        lambda: memory.store_evidence(1, ["f1"], mission_id="m1"),
        lambda: memory.get_recent_evidence("m1"),
        lambda: memory.store_tool_output("1", "nmap", "nmap 127.0.0.1", "out", mission_id="m1"),
        lambda: memory.get_all_tool_outputs("m1"),
    ]:
        with pytest.raises(ValueError, match="TENANT_CONTEXT_REQUIRED"):
            call()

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
            lambda: memory.get_mission_collection("m1"),
            lambda: memory.get_mission_evidence_collection("m1"),
            lambda: memory.store_evidence(1, ["f1"], mission_id="m1"),
            lambda: memory.get_recent_evidence("m1"),
            lambda: memory.store_tool_output("1", "nmap", "nmap 127.0.0.1", "out", mission_id="m1"),
            lambda: memory.get_all_tool_outputs("m1"),
        ]:
            with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
                call()
    finally:
        current_tenant_ctx.reset(tok)

    with _ws_ctx("org-alpha", None):
        for call in [
            lambda: memory.get_mission_collection("m1"),
            lambda: memory.get_mission_evidence_collection("m1"),
            lambda: memory.store_evidence(1, ["f1"], mission_id="m1"),
            lambda: memory.get_recent_evidence("m1"),
            lambda: memory.store_tool_output("1", "nmap", "nmap 127.0.0.1", "out", mission_id="m1"),
            lambda: memory.get_all_tool_outputs("m1"),
        ]:
            with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
                call()

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.store_evidence(1, ["f1"], mission_id="m1", workspace_id="ws-beta-1")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.get_recent_evidence("m1", organization_id="org-beta")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.store_tool_output("1", "nmap", "cmd", "out", mission_id="m1", workspace_id="ws-beta-1")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            memory.get_all_tool_outputs("m1", organization_id="org-beta")


@pytest.mark.asyncio
async def test_05_ai_mission_status_org_only_does_not_leak_or_crash(isolated_mission_chroma):
    from app.api import ai

    with _ws_ctx("org-alpha", "ws-alpha-1"):
        memory.store_evidence(1, ["Alpha ws evidence"], mission_id="m-org-test")

    fake_db = MagicMock()
    fake_db.query.return_value.join.return_value.filter.return_value.order_by.return_value.first.return_value = SimpleNamespace(
        id="m-org-test", workspace_id="ws-alpha-1"
    )

    with _ws_ctx("org-alpha", None) as (org_ctx, _):
        res = await ai.mission_status(ctx=org_ctx, db=fake_db)
        assert res["active"] is False
        assert res["evidence"] == []
