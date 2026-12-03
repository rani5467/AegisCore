"""Phase 2.3.3.1B regression tests: SQL Persistent Security Memory workspace isolation.

Uses an isolated disposable SQLite database in /tmp with foreign keys enabled.
Verifies strict workspace isolation across:
- get_or_create_target_profile()
- load_target_memory()
- record_test_attempt()
- save_confirmed_finding()
- sync_mission_to_persistent_memory()
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
from app.db import models
from app.nexus.models import EvidenceItem, Finding, MissionState, MissionStep
from app.nexus.validation import resolve_verified_execution, sign_validator_record
from app.services.security_memory import (
    canonical_origin,
    compute_finding_fingerprint,
    compute_test_signature,
    get_or_create_target_profile,
    load_target_memory,
    record_test_attempt,
    save_confirmed_finding,
    sync_mission_to_persistent_memory,
)

TEST_DB_PATH = "/tmp/aegiscore_test_phase2331b_memory_isolation.db"
TEST_DB_URL = f"sqlite:///{TEST_DB_PATH}"

_engine = create_engine(
    TEST_DB_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)


@event.listens_for(_engine, "connect")
def _enable_sqlite_fk(dbapi_conn, _conn_record):
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


IsoSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)


@pytest.fixture()
def isolated_db():
    """Provide a fresh isolated temporary SQLite session with seeded orgs & workspaces."""
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)
    models.Base.metadata.create_all(bind=_engine)
    db = IsoSessionLocal()
    try:
        db.add_all([
            models.Organization(id="org-alpha", slug="org-alpha", name="Alpha Org", status="active"),
            models.Organization(id="org-beta", slug="org-beta", name="Beta Org", status="active"),
        ])
        db.flush()
        db.add_all([
            models.Workspace(id="ws-alpha-1", organization_id="org-alpha", slug="ws-alpha-1", name="Alpha WS 1"),
            models.Workspace(id="ws-alpha-2", organization_id="org-alpha", slug="ws-alpha-2", name="Alpha WS 2"),
            models.Workspace(id="ws-beta-1", organization_id="org-beta", slug="ws-beta-1", name="Beta WS 1"),
        ])
        db.commit()
        yield db
    finally:
        db.close()
        _engine.dispose()
        if os.path.exists(TEST_DB_PATH):
            os.remove(TEST_DB_PATH)


@contextmanager
def _active_ws_context(org_id: str, ws_id: str | None, user_id: int = 101):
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


def _create_signed_vr(
    state: MissionState,
    validator_id: str,
    target: str,
    candidate_id: str,
    fact: str,
    outcome: str = "CONFIRMED",
    evidence_ids: list[str] | None = None,
) -> dict:
    ev_ids = evidence_ids or ["ev-iso-1"]
    step = MissionStep(
        id=len(state.steps) + 1,
        tool=validator_id,
        command=f"{validator_id} {target}",
        status="done",
        output=f"Execution successful: authentication bypass confirmed ({fact})",
        description=f"Validate {candidate_id}",
    )
    state.steps.append(step)

    for eid in ev_ids:
        if not any(e.id == eid for e in state.evidence_items):
            state.evidence_items.append(
                EvidenceItem(
                    id=eid,
                    target=target,
                    source_tool="http_client",
                    observation=f"Observed {eid}",
                    normalized_fact=f"Observed {eid}",
                    confidence=0.9,
                )
            )

    exec_proof = resolve_verified_execution(
        state,
        validator_id=validator_id,
        target=target,
        candidate_id=candidate_id,
        tool=validator_id,
        fact=fact,
        evidence_refs=ev_ids,
        result_class=outcome,
    )
    vr = {
        "candidate_id": candidate_id,
        "validator_id": validator_id,
        "target": target,
        "fact": fact,
        "outcome": outcome,
        "result_class": outcome,
        "evidence_ids": ev_ids,
        "evidence_refs": ev_ids,
        "execution_id": exec_proof.execution_id,
        "mission_id": exec_proof.mission_id,
        "run_id": exec_proof.run_id,
        "tool": validator_id,
        "is_trusted": True,
        "timestamp": time.time(),
    }
    sign_validator_record(vr, execution=exec_proof, state=state)
    return vr


def test_01_same_target_creates_separate_profiles_and_isolates_reads(isolated_db):
    origin = "http://127.0.0.1:3000"
    sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")

    with _active_ws_context("org-alpha", "ws-alpha-1"):
        prof_a, _ = get_or_create_target_profile(isolated_db, origin, fingerprint="fp-a")
        state_a = MissionState(goal="Pentest", target=origin, mission_id="m-alpha-1")
        vr_a = _create_signed_vr(
            state_a,
            validator_id="auth_bypass_probe",
            target=f"{origin}/rest/user/login",
            candidate_id="pf-a",
            fact="auth bypass confirmed in alpha",
        )
        saved_a = save_confirmed_finding(
            isolated_db,
            prof_a.id,
            origin,
            {
                "title": "Alpha SQLi Login",
                "category": "web_authentication",
                "normalized_endpoint": "/rest/user/login",
                "http_method": "POST",
                "root_cause_signature": "auth_bypass_probe",
            },
            vr_a,
            mission_id="m-alpha-1",
        )
        assert saved_a is not None
        assert saved_a.workspace_id == "ws-alpha-1"

        tl_a = record_test_attempt(
            isolated_db,
            prof_a.id,
            origin,
            sig,
            "/rest/user/login",
            "POST",
            "web_authentication",
            "auth_bypass_probe",
            "CONFIRMED",
            mission_id="m-alpha-1",
            terminal_outcome="CONFIRMED",
        )
        assert tl_a is not None
        assert tl_a.workspace_id == "ws-alpha-1"
        isolated_db.commit()

        mem_a = load_target_memory(origin, db=isolated_db)
        assert len(mem_a["confirmed_findings"]) == 1
        assert sig in mem_a["skipped_test_signatures"]

    # Workspace B (different org) and Workspace A2 (same org, different workspace)
    for org_id, ws_id in [("org-beta", "ws-beta-1"), ("org-alpha", "ws-alpha-2")]:
        with _active_ws_context(org_id, ws_id):
            mem_other = load_target_memory(origin, db=isolated_db)
            assert mem_other["target_profile_id"] != prof_a.id
            assert mem_other["confirmed_findings"] == []
            assert mem_other["finding_fingerprints"] == set()
            assert mem_other["test_ledger"] == {}
            assert mem_other["skipped_test_signatures"] == set()
            assert "Alpha SQLi Login" not in mem_other["startup_summary"]
            assert sig not in mem_other["startup_summary"]

    profiles = (
        isolated_db.query(models.TargetProfile)
        .filter(models.TargetProfile.target_origin == canonical_origin(origin))
        .all()
    )
    assert {p.workspace_id for p in profiles} == {"ws-alpha-1", "ws-beta-1", "ws-alpha-2"}


def test_02_identical_fingerprints_and_signatures_cannot_overwrite_cross_workspace(isolated_db):
    origin = "http://127.0.0.1:3000"
    finding_payload = {
        "title": "Shared Route SQLi",
        "category": "web_authentication",
        "normalized_endpoint": "/rest/user/login",
        "http_method": "POST",
        "affected_parameter": "email",
        "root_cause_signature": "auth_bypass_probe",
    }
    fp = compute_finding_fingerprint(
        origin, "web_authentication", "/rest/user/login", "POST", "email", "auth_bypass_probe"
    )
    sig = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")

    with _active_ws_context("org-alpha", "ws-alpha-1"):
        prof_a, _ = get_or_create_target_profile(isolated_db, origin)
        state_a = MissionState(goal="Pentest", target=origin, mission_id="m-alpha")
        vr_a = _create_signed_vr(
            state_a, "auth_bypass_probe", f"{origin}/rest/user/login", "pf-1", "sqli in alpha"
        )
        row_a = save_confirmed_finding(isolated_db, prof_a.id, origin, finding_payload, vr_a, mission_id="m-alpha")
        tl_a = record_test_attempt(
            isolated_db,
            prof_a.id,
            origin,
            sig,
            "/rest/user/login",
            "POST",
            "web_authentication",
            "auth_bypass_probe",
            "CONFIRMED",
            mission_id="m-alpha",
            terminal_outcome="CONFIRMED",
        )
        isolated_db.commit()
        orig_a_id = row_a.id
        orig_a_last_obs = row_a.last_observed_at
        orig_tl_a_attempts = tl_a.attempt_count

    with _active_ws_context("org-beta", "ws-beta-1"):
        prof_b, _ = get_or_create_target_profile(isolated_db, origin)
        state_b = MissionState(goal="Pentest", target=origin, mission_id="m-beta")
        vr_b = _create_signed_vr(
            state_b, "auth_bypass_probe", f"{origin}/rest/user/login", "pf-1", "sqli in beta"
        )
        row_b = save_confirmed_finding(isolated_db, prof_b.id, origin, finding_payload, vr_b, mission_id="m-beta")
        tl_b = record_test_attempt(
            isolated_db,
            prof_b.id,
            origin,
            sig,
            "/rest/user/login",
            "POST",
            "web_authentication",
            "auth_bypass_probe",
            "REFUTED",
            mission_id="m-beta",
            terminal_outcome="REFUTED",
        )
        # Update B a second time to verify attempt_count increments only in B
        tl_b2 = record_test_attempt(
            isolated_db,
            prof_b.id,
            origin,
            sig,
            "/rest/user/login",
            "POST",
            "web_authentication",
            "auth_bypass_probe",
            "REFUTED",
            mission_id="m-beta-2",
            terminal_outcome="REFUTED",
        )
        isolated_db.commit()
        assert row_b.id != orig_a_id
        assert row_b.workspace_id == "ws-beta-1"
        assert tl_b2.attempt_count == 2

    # Verify Workspace A rows remain completely untouched
    refetched_a = (
        isolated_db.query(models.FindingMemory)
        .filter(models.FindingMemory.workspace_id == "ws-alpha-1", models.FindingMemory.finding_fingerprint == fp)
        .one()
    )
    assert refetched_a.id == orig_a_id
    assert refetched_a.mission_id == "m-alpha"
    assert refetched_a.last_observed_at == orig_a_last_obs

    refetched_tl_a = (
        isolated_db.query(models.TestLedger)
        .filter(models.TestLedger.workspace_id == "ws-alpha-1", models.TestLedger.test_signature == sig)
        .one()
    )
    assert refetched_tl_a.mission_id == "m-alpha"
    assert refetched_tl_a.attempt_count == orig_tl_a_attempts
    assert refetched_tl_a.status == "CONFIRMED"


def test_03_cross_workspace_profile_id_and_explicit_mismatch_fail_closed(isolated_db):
    origin = "http://127.0.0.1:3000"
    with _active_ws_context("org-alpha", "ws-alpha-1"):
        prof_a, _ = get_or_create_target_profile(isolated_db, origin)
        isolated_db.commit()

    state_b = MissionState(goal="Pentest", target=origin, mission_id="m-beta")
    vr_b = _create_signed_vr(
        state_b, "auth_bypass_probe", f"{origin}/rest/user/login", "pf-1", "auth bypass"
    )
    f_data = {
        "title": "Test",
        "category": "web_authentication",
        "normalized_endpoint": "/rest/user/login",
        "http_method": "POST",
    }

    with _active_ws_context("org-beta", "ws-beta-1"):
        # Explicit workspace_id mismatch rejected on all operations
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            get_or_create_target_profile(isolated_db, origin, workspace_id="ws-alpha-1")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            load_target_memory(origin, db=isolated_db, workspace_id="ws-alpha-1")
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            record_test_attempt(
                isolated_db, prof_a.id, origin, "sig-x", "/login", "POST",
                "web_authentication", "auth_bypass_probe", "ATTEMPTED", "m-beta",
                workspace_id="ws-alpha-1",
            )
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            save_confirmed_finding(
                isolated_db, prof_a.id, origin, f_data, vr_b, "m-beta", workspace_id="ws-alpha-1"
            )
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            sync_mission_to_persistent_memory(state_b, db=isolated_db, workspace_id="ws-alpha-1")

        # Foreign TargetProfile ID without explicit workspace_id also rejected
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            record_test_attempt(
                isolated_db, prof_a.id, origin, "sig-y", "/login", "POST",
                "web_authentication", "auth_bypass_probe", "ATTEMPTED", "m-beta",
            )
        with pytest.raises(ValueError, match="CROSS_TENANT_DENIED"):
            save_confirmed_finding(isolated_db, prof_a.id, origin, f_data, vr_b, "m-beta")

    # Zero mutations occurred in ws-beta-1 or ws-alpha-1 findings/ledgers
    assert isolated_db.query(models.FindingMemory).count() == 0
    assert isolated_db.query(models.TestLedger).count() == 0
    assert isolated_db.query(models.TargetProfile).count() == 1


def test_04_missing_expired_or_workspaceless_context_fails_closed(isolated_db):
    origin = "http://127.0.0.1:3000"
    state = MissionState(goal="Pentest", target=origin, mission_id="m-noctx")
    vr = _create_signed_vr(
        state, "auth_bypass_probe", f"{origin}/rest/user/login", "pf-1", "auth bypass"
    )
    f_data = {"category": "web_authentication", "normalized_endpoint": "/rest/user/login"}

    # 1. Missing TenantContext (None)
    assert current_tenant_ctx.get(None) is None
    for call in [
        lambda: get_or_create_target_profile(isolated_db, origin),
        lambda: get_or_create_target_profile(isolated_db, origin, workspace_id=models.LEGACY_WS_ID),
        lambda: load_target_memory(origin, db=isolated_db),
        lambda: record_test_attempt(
            isolated_db, "tp-none", origin, "sig", "/login", "GET",
            "web_authentication", "auth_bypass_probe", "ATTEMPTED", "m1",
        ),
        lambda: save_confirmed_finding(isolated_db, "tp-none", origin, f_data, vr, "m1"),
        lambda: sync_mission_to_persistent_memory(state, db=isolated_db),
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
    lifecycle.close(reason="expired_in_test")
    tok = current_tenant_ctx.set(expired_ctx)
    try:
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            load_target_memory(origin, db=isolated_db)
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            get_or_create_target_profile(isolated_db, origin)
        with pytest.raises(ValueError, match="TENANT_CONTEXT_EXPIRED"):
            sync_mission_to_persistent_memory(state, db=isolated_db)
    finally:
        current_tenant_ctx.reset(tok)

    # 3. Organization-only (workspace_id=None) context fails closed
    with _active_ws_context("org-alpha", None):
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            get_or_create_target_profile(isolated_db, origin)
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            load_target_memory(origin, db=isolated_db)
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            record_test_attempt(
                isolated_db, "tp-none", origin, "sig", "/login", "GET",
                "web_authentication", "auth_bypass_probe", "ATTEMPTED", "m1",
            )
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            save_confirmed_finding(isolated_db, "tp-none", origin, f_data, vr, "m1")
        with pytest.raises(ValueError, match="TENANT_WORKSPACE_REQUIRED"):
            sync_mission_to_persistent_memory(state, db=isolated_db)

    assert isolated_db.query(models.TargetProfile).count() == 0
    assert isolated_db.query(models.FindingMemory).count() == 0
    assert isolated_db.query(models.TestLedger).count() == 0


def test_05_sync_mission_to_persistent_memory_isolates_workspaces(isolated_db):
    origin = "http://127.0.0.1:3000"

    def _build_mission(mid: str, finding_title: str) -> MissionState:
        st = MissionState(goal="Pentest", target=origin, mission_id=mid, run_id=f"run-{mid}")
        vr = _create_signed_vr(
            st, "auth_bypass_probe", f"{origin}/rest/user/login", "pf-sync", f"bypass {mid}"
        )
        st.validator_results = [vr]
        st.findings = [
            Finding(
                id=f"f-{mid}",
                title=finding_title,
                severity="critical",
                affected_asset="/rest/user/login",
                category="web_authentication",
                validator_id="auth_bypass_probe",
                validation_status="confirmed",
                finding_status="confirmed",
                evidence_refs=["ev-iso-1"],
            )
        ]
        st.execution_outcomes = [
            {
                "command": f"local_http_fetch {origin}/rest/user/login -m POST",
                "tool": "auth_bypass_probe",
                "target": f"{origin}/rest/user/login",
                "result_class": "CONFIRMED",
            }
        ]
        return st

    with _active_ws_context("org-alpha", "ws-alpha-1"):
        res_a = sync_mission_to_persistent_memory(
            _build_mission("m-sync-a", "Alpha Tenant SQLi Finding"), db=isolated_db
        )
        assert res_a["status"] == "success"
        assert res_a["confirmed_synced"] == 1
        assert res_a["total_findings"] == 1

    with _active_ws_context("org-beta", "ws-beta-1"):
        res_b = sync_mission_to_persistent_memory(
            _build_mission("m-sync-b", "Beta Tenant SQLi Finding"), db=isolated_db
        )
        assert res_b["status"] == "success"
        assert res_b["confirmed_synced"] == 1
        assert res_b["total_findings"] == 1

        mem_b = load_target_memory(origin, db=isolated_db)
        assert len(mem_b["confirmed_findings"]) == 1
        assert mem_b["confirmed_findings"][0]["title"] == "Beta Tenant SQLi Finding"
        assert "Alpha Tenant SQLi Finding" not in mem_b["startup_summary"]

    with _active_ws_context("org-alpha", "ws-alpha-1"):
        mem_a = load_target_memory(origin, db=isolated_db)
        assert len(mem_a["confirmed_findings"]) == 1
        assert mem_a["confirmed_findings"][0]["title"] == "Alpha Tenant SQLi Finding"
        assert "Beta Tenant SQLi Finding" not in mem_a["startup_summary"]
