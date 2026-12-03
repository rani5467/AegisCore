"""Phase 4.1 — Regression test suite for memory-based work-item suppression.

Verifies:
1. A candidate already suppressed by persistent memory does not generate a redundant pending work item or cheap probe.
2. A matching previously tested step is skipped before execution.
3. A different endpoint remains eligible.
4. A different vulnerability family on the same endpoint remains eligible.
5. A candidate without a matching memory record remains eligible.
6. A changed target fingerprint permits the intended reassessment.
7. Suppression logic does not recurse, create a circular import, or repeatedly regenerate filtered items.
"""

import pytest
from app.nexus.models import MissionState, MissionStep, PotentialFinding
from app.nexus.validation import cheap_validation_probe, pending_validation_candidates
from app.nexus.validation_control import is_candidate_skipped_by_memory
from app.nexus.planner import is_step_skipped_by_memory
from app.nexus.work_item import (
    get_eligible_work_items,
    get_pending_work_items,
    register_work_item,
    sync_pending_work_items,
    work_item_to_step,
)
from app.services.security_memory import compute_test_signature


def _build_test_state(target: str = "http://127.0.0.1:3000", fingerprint: str = "fp-v1", changed: bool = False):
    sig_login_auth = compute_test_signature("POST", "/rest/user/login", "web_authentication", "auth_bypass_probe")
    state = MissionState(goal="Pentest target", target=target, mission_id="test-p4-1-mission")
    state.security_memory = {
        "target_origin": target,
        "target_fingerprint": fingerprint,
        "is_fingerprint_changed": changed,
        "skipped_test_signatures": {sig_login_auth},
    }
    return state, sig_login_auth


def test_suppressed_candidate_does_not_generate_work_item_or_cheap_probe():
    """Case 1: Candidate suppressed by persistent memory does not generate a work item or cheap probe."""
    state, _ = _build_test_state()
    cand = PotentialFinding(
        id="pf_auth",
        category="web_authentication",
        target=f"{state.target}/rest/user/login",
        confidence=0.85,
    )
    state.potential_findings = [cand]

    # Verify candidate is identified as skipped
    is_sk, reason = is_candidate_skipped_by_memory(state, cand)
    assert is_sk is True
    assert "previously confirmed" in reason

    # Sync pending work items — must not sync this suppressed candidate
    count = sync_pending_work_items(state)
    pending_items = get_pending_work_items(state)
    assert len(pending_items) == 0

    # Eligible work items must be empty
    eligible = get_eligible_work_items(state)
    assert len(eligible) == 0

    # Cheap probe must NOT target the suppressed endpoint
    probe = cheap_validation_probe(state)
    assert probe is None or "/rest/user/login" not in probe.command


def test_matching_previously_tested_step_skipped():
    """Case 2: A matching previously tested step is skipped before execution."""
    state, sig = _build_test_state()
    step = MissionStep(
        id=1,
        tool="local_http_fetch",
        command=f"local_http_fetch -m POST --data '{{\"email\":\"\' OR 1=1--\"}}' {state.target}/rest/user/login",
        description="auth bypass step",
    )
    is_sk, reason = is_step_skipped_by_memory(state, step)
    assert is_sk is True
    assert "duplicate test skipped" in reason


def test_different_endpoint_remains_eligible():
    """Case 3: A different endpoint remains eligible for testing."""
    state, _ = _build_test_state()
    cand_profile = PotentialFinding(
        id="pf_profile",
        category="web_authentication",
        target=f"{state.target}/rest/user/profile",
        confidence=0.85,
    )
    state.potential_findings = [cand_profile]

    # Candidate level check
    is_sk, _ = is_candidate_skipped_by_memory(state, cand_profile)
    assert is_sk is False

    # Sync into work items
    sync_pending_work_items(state)
    eligible = get_eligible_work_items(state)
    assert any(it.get("application_path") == "/rest/user/profile" for it in eligible)


def test_different_vulnerability_family_remains_eligible():
    """Case 4: A different vulnerability family on the same endpoint remains eligible."""
    state, _ = _build_test_state()
    # Stored memory has web_authentication on /rest/user/login.
    # An XSS or SSRF candidate on /rest/user/login must remain eligible.
    cand_xss = PotentialFinding(
        id="pf_xss",
        category="cross_site_scripting",
        target=f"{state.target}/rest/user/login",
        confidence=0.85,
    )
    state.potential_findings = [cand_xss]

    is_sk, _ = is_candidate_skipped_by_memory(state, cand_xss)
    assert is_sk is False

    sync_pending_work_items(state)
    eligible = get_eligible_work_items(state)
    assert any(it.get("hypothesis") == "cross_site_scripting" for it in eligible)


def test_candidate_without_matching_memory_record_remains_eligible():
    """Case 5: A candidate without a matching memory record remains eligible."""
    state, _ = _build_test_state()
    cand_api = PotentialFinding(
        id="pf_api",
        category="api_access",
        target=f"{state.target}/api/v1/products",
        confidence=0.75,
    )
    state.potential_findings = [cand_api]

    is_sk, _ = is_candidate_skipped_by_memory(state, cand_api)
    assert is_sk is False

    sync_pending_work_items(state)
    eligible = get_eligible_work_items(state)
    assert any(it.get("application_path") == "/api/v1/products" for it in eligible)


def test_changed_target_fingerprint_permits_reassessment():
    """Case 6: A changed target fingerprint permits the intended reassessment."""
    state, _ = _build_test_state(fingerprint="fp-v2", changed=True)
    cand_login = PotentialFinding(
        id="pf_auth",
        category="web_authentication",
        target=f"{state.target}/rest/user/login",
        confidence=0.85,
    )
    state.potential_findings = [cand_login]

    # When fingerprint is changed, suppression MUST be disabled to permit reassessment
    is_sk, _ = is_candidate_skipped_by_memory(state, cand_login)
    assert is_sk is False

    step = MissionStep(
        id=1,
        tool="local_http_fetch",
        command=f"local_http_fetch -m POST --data '{{\"email\":\"\' OR 1=1--\"}}' {state.target}/rest/user/login",
        description="auth bypass test",
    )
    is_step_sk, _ = is_step_skipped_by_memory(state, step)
    assert is_step_sk is False

    sync_pending_work_items(state)
    eligible = get_eligible_work_items(state)
    assert any(it.get("application_path") == "/rest/user/login" for it in eligible)


def test_suppression_logic_does_not_recurse_or_regenerate_filtered_items():
    """Case 7: Suppression does not recurse, cause circular import, or regenerate filtered items."""
    state, _ = _build_test_state()
    cand = PotentialFinding(
        id="pf_auth",
        category="web_authentication",
        target=f"{state.target}/rest/user/login",
        confidence=0.85,
    )
    state.potential_findings = [cand]

    # Repeated calls must be idempotent and loop-free
    for _ in range(5):
        sync_pending_work_items(state)
        eligible = get_eligible_work_items(state)
        assert len(eligible) == 0
        probe = cheap_validation_probe(state)
        assert probe is None or "/rest/user/login" not in probe.command
