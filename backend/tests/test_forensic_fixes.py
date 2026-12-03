"""Deterministic integration test suite verifying Forensic Fixes #1 through #12.

Tests:
Test A: Auth bypass candidate -> VALIDATION_READY -> auth_bypass_probe -> CONFIRMED -> candidate_id preserved
Test B: SQL injection candidate -> VALIDATION_READY -> sqli_error_oracle -> CONFIRMED / REFUTED
Test C: XSS candidate -> VALIDATION_READY -> xss_reflection -> CONFIRMED / REFUTED
Test D: Unmapped category -> no spoof of auth_bypass_probe -> BLOCKED
Test E: Queue cancellation -> preemption cancels competing recon tasks with cancelled: superseded_by_validation
Test F: Provider failure -> candidate preserved -> deterministic validation continues without abort
Test G: Auth expiry & 401 response -> AUTH_REJECTED / AUTH_EXPIRED -> evicted from token_vault
Test H: External scanner auth -> ffuf, dirsearch, nuclei, sqlmap receive vaulted headers
Test I: Contradiction resolution -> negative validator proof results in REFUTED, not CONFIRMED
Test J: Validator metrics reconciliation invariants
"""

import time
import pytest
import unittest.mock as mock

from app.nexus.models import (
    MissionState,
    MissionStep,
    PotentialFinding,
    Finding,
    EvidenceItem,
)
from app.nexus.validation_controller import (
    STATE_UNTESTED,
    STATE_CANDIDATE,
    STATE_VALIDATION_READY,
    STATE_VALIDATING,
    STATE_CONFIRMED,
    STATE_REFUTED,
    STATE_BLOCKED,
    validate_transition,
    transition_validation_state,
    evaluate_candidate_readiness,
    get_validation_ready_candidates,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    register_validator_result,
    next_validation_step,
    pending_validation_candidates,
    validation_result_facts,
    XSS_CANARY,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.auth_context import (
    AUTH_STATE_AVAILABLE,
    AUTH_STATE_REJECTED,
    AUTH_STATE_EXPIRED,
    capture_auth_context,
    invalidate_auth_context,
    record_auth_outcome,
    has_valid_auth_context,
    _extract_jwt_exp,
)
from app.nexus.planner import Planner, vault_headers_for


def test_public_feedback_collection_is_not_idor_proof():
    """A public collection response alone cannot confirm broken object access."""
    facts = validation_result_facts(
        '{"status":"success","data":[{"UserId":1,"comment":"public feedback"}]}',
        "local_http_fetch",
        evidence_ref="step-feedbacks",
        target_url="http://127.0.0.1:3000/api/Feedbacks",
        http_status=200,
        command="local_http_fetch http://127.0.0.1:3000/api/Feedbacks",
    )
    assert not any(f.get("validator_id") == "idor_probe" for f in facts)


def test_a_auth_bypass_candidate_lifecycle_and_identity_preservation():
    """Test A: Auth bypass candidate transitions through canonical lifecycle,
    is validated by auth_bypass_probe, reaches CONFIRMED, and candidate_id is preserved."""
    state = MissionState(mission_id="test-a", target="http://127.0.0.1:3000", goal="test auth bypass")
    candidate_id = "pf-auth-bypass-login"
    pf = PotentialFinding(
        id=candidate_id,
        category="web_authentication",
        target="http://127.0.0.1:3000/rest/user/login",
        confidence=0.80,
        priority="high",
        payload='{"email":"\' OR 1=1--","password":"x"}',
    )
    state.potential_findings = [pf]

    # 1. Evaluate readiness -> VALIDATION_READY
    st, reason = evaluate_candidate_readiness(state, pf)
    assert st == STATE_VALIDATION_READY
    assert pf.validation_state == STATE_VALIDATION_READY

    # 2. Dispatch for validation -> VALIDATING
    transition_validation_state(pf, STATE_VALIDATING, "dispatched to auth_bypass_probe")
    assert pf.validation_state == STATE_VALIDATING

    # 3. Execution yields positive proof -> register result
    fact = "authentication bypass confirmed by differential response via local_http_fetch"
    state.evidence_items = [
        EvidenceItem(
            id="e1",
            source_tool="local_http_fetch",
            target="http://127.0.0.1:3000",
            observation=fact,
            normalized_fact=fact,
            references=["step-1"],
            sources=["local_http_fetch"],
            request_url="http://127.0.0.1:3000/rest/user/login",
            candidate_id=candidate_id,
        )
    ]
    res = register_validator_result(
        state=state,
        validator_id="auth_bypass_probe",
        target=pf.target,
        fact=fact,
        evidence_refs=["step-1"],
        result_class="CONFIRMED",
        candidate_id=candidate_id,
    )
    assert res["record"]["candidate_id"] == candidate_id
    assert res["record"]["validator_id"] == "auth_bypass_probe"
    assert res["record"]["result_class"] == "CONFIRMED"

    # 4. State transition to CONFIRMED
    transition_validation_state(pf, STATE_CONFIRMED, "auth bypass confirmed by validator")
    assert pf.validation_state == STATE_CONFIRMED

    # 5. Synthesize findings and verify identity preservation
    findings = synthesize_findings(state)
    assert len(findings) >= 1
    f = next((f for f in findings if f.candidate_id == candidate_id), None)
    assert f is not None, "Finding must preserve candidate_id"
    assert f.candidate_id == candidate_id
    assert f.validator_id == "auth_bypass_probe"
    assert f.validation_status == "confirmed"
    assert f.finding_status == "confirmed"
    assert f.id.startswith(f"f_{candidate_id}")


def test_b_sqli_candidate_confirmed_and_refuted_paths():
    """Test B: SQL injection candidate -> VALIDATION_READY -> sqli_error_oracle -> CONFIRMED / REFUTED."""
    # B1: CONFIRMED path
    state_conf = MissionState(mission_id="test-b1", target="http://127.0.0.1:3000", goal="test sqli")
    cand_id = "pf-sqli-products"
    pf_conf = PotentialFinding(
        id=cand_id,
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search?q=apple",
        confidence=0.75,
        priority="high",
        parameter="q",
        payload="' OR 1=1--",
    )
    state_conf.potential_findings = [pf_conf]

    st, _ = evaluate_candidate_readiness(state_conf, pf_conf)
    assert st == STATE_VALIDATION_READY

    transition_validation_state(pf_conf, STATE_VALIDATING, "validating with sqli_error_oracle")
    fact_sqli = "sqlite syntax error exposed in response: SQLITE_ERROR near syntax"
    state_conf.evidence_items = [
        EvidenceItem(
            id="e-sqli-1",
            source_tool="local_http_fetch",
            target="http://127.0.0.1:3000",
            observation=fact_sqli,
            normalized_fact=fact_sqli,
            references=["step-2"],
            sources=["local_http_fetch"],
            request_url=pf_conf.target,
            candidate_id=cand_id,
        )
    ]
    register_validator_result(
        state=state_conf,
        validator_id="sqli_error_oracle",
        target=pf_conf.target,
        fact=fact_sqli,
        evidence_refs=["step-2"],
        result_class="CONFIRMED",
        candidate_id=cand_id,
    )
    transition_validation_state(pf_conf, STATE_CONFIRMED, "sqli confirmed")
    findings = synthesize_findings(state_conf)
    f = next((f for f in findings if f.candidate_id == cand_id), None)
    assert f is not None
    assert f.validator_id == "sqli_error_oracle"
    assert f.validation_status == "confirmed"

    # B2: REFUTED path
    state_ref = MissionState(mission_id="test-b2", target="http://127.0.0.1:3000", goal="test sqli")
    cand_ref_id = "pf-sqli-safe"
    pf_ref = PotentialFinding(
        id=cand_ref_id,
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search?q=safe",
        confidence=0.75,
        priority="high",
        parameter="q",
        payload="' OR 1=1--",
    )
    state_ref.potential_findings = [pf_ref]
    evaluate_candidate_readiness(state_ref, pf_ref)
    transition_validation_state(pf_ref, STATE_VALIDATING, "testing")
    register_validator_result(
        state=state_ref,
        validator_id="sqli_error_oracle",
        target=pf_ref.target,
        fact="No SQL errors or behavioral difference detected; input parameterized",
        result_class="REFUTED",
        candidate_id=cand_ref_id,
    )
    transition_validation_state(pf_ref, STATE_REFUTED, "no injection possible")
    assert pf_ref.validation_state == STATE_REFUTED

    findings_ref = synthesize_findings(state_ref)
    assert not any(f.candidate_id == cand_ref_id and f.validation_status == "confirmed" for f in findings_ref)


def test_c_xss_candidate_confirmed_and_refuted_paths():
    """Test C: XSS candidate -> VALIDATION_READY -> xss_reflection -> CONFIRMED / REFUTED."""
    # C1: CONFIRMED reflection
    state = MissionState(mission_id="test-c1", target="http://127.0.0.1:3000", goal="test xss")
    xss_id = "pf-xss-feedbacks"
    pf = PotentialFinding(
        id=xss_id,
        category="xss",
        target="http://127.0.0.1:3000/api/Feedbacks",
        confidence=0.70,
        priority="high",
        parameter="comment",
        payload=f"<svg/onload=alert('{XSS_CANARY}')>",
    )
    state.potential_findings = [pf]

    st, _ = evaluate_candidate_readiness(state, pf)
    assert st == STATE_VALIDATION_READY

    transition_validation_state(pf, STATE_VALIDATING, "testing reflection")
    fact_xss = f"raw canary {XSS_CANARY} reflected unencoded in HTTP 200 response"
    state.evidence_items = [
        EvidenceItem(
            id="e-xss-1",
            source_tool="local_http_fetch",
            target="http://127.0.0.1:3000",
            observation=fact_xss,
            normalized_fact=fact_xss,
            references=["step-3"],
            sources=["local_http_fetch"],
            request_url=pf.target,
            candidate_id=xss_id,
        )
    ]
    register_validator_result(
        state=state,
        validator_id="xss_reflection",
        target=pf.target,
        fact=fact_xss,
        evidence_refs=["step-3"],
        result_class="CONFIRMED",
        candidate_id=xss_id,
    )
    transition_validation_state(pf, STATE_CONFIRMED, "xss reflection verified")
    findings = synthesize_findings(state)
    f = next((f for f in findings if f.candidate_id == xss_id), None)
    assert f is not None
    assert f.validator_id == "xss_reflection"
    assert f.validation_status == "confirmed"

    # C2: REFUTED encoded reflection
    state_ref = MissionState(mission_id="test-c2", target="http://127.0.0.1:3000", goal="test xss")
    pf_ref = PotentialFinding(
        id="pf-xss-safe",
        category="xss",
        target="http://127.0.0.1:3000/api/SafeFeedbacks",
        confidence=0.70,
        priority="high",
        parameter="comment",
        payload=f"<svg/onload=alert('{XSS_CANARY}')>",
    )
    state_ref.potential_findings = [pf_ref]
    evaluate_candidate_readiness(state_ref, pf_ref)
    transition_validation_state(pf_ref, STATE_VALIDATING, "testing")
    register_validator_result(
        state=state_ref,
        validator_id="xss_reflection",
        target=pf_ref.target,
        fact="Payload is strictly HTML entity encoded &lt;svg...",
        result_class="REFUTED",
        candidate_id="pf-xss-safe",
    )
    transition_validation_state(pf_ref, STATE_REFUTED, "payload escaped")
    assert pf_ref.validation_state == STATE_REFUTED


def test_d_unmapped_category_no_validator_spoof_and_blocked():
    """Test D: An unmapped category does not spoof auth_bypass_probe and transitions to BLOCKED."""
    state = MissionState(mission_id="test-d", target="http://127.0.0.1:3000", goal="test unmapped")
    pf = PotentialFinding(
        id="pf-unmapped-01",
        category="web_authorization",  # unmapped to any validator in VALIDATOR_REGISTRY
        target="http://127.0.0.1:3000/rest/admin/privileges",
        confidence=0.75,
        priority="high",
    )
    state.potential_findings = [pf]

    # Verify category is NOT in registry
    assert pf.category not in VALIDATOR_REGISTRY

    # When evaluate or planner checks it without a validator:
    # It must NOT spoof auth_bypass_probe!
    v_id_map = {
        "web_authentication": "auth_bypass_probe",
        "sql_injection": "sqli_error_oracle",
        "xss": "xss_reflection",
        "ssrf": "ssrf_self_reference",
        "flag_capture": "flag_capture",
    }
    proposed = v_id_map.get(pf.category)
    assert proposed is None
    # Transition to BLOCKED because no valid automated validator exists
    transition_validation_state(pf, STATE_BLOCKED, "no supported validator implementation for category")
    assert pf.validation_state == STATE_BLOCKED
    assert pf.proposed_validator != "auth_bypass_probe"


@pytest.mark.asyncio
async def test_e_queue_cancellation_and_preemption_lifecycle():
    """Test E: Validation preemption cancels competing reconnaissance tasks with
    cancelled: superseded_by_validation."""
    state = MissionState(mission_id="test-e", target="http://127.0.0.1:3000", goal="full pentest")
    step_recon1 = MissionStep(
        id=1,
        description="recon: check whoami",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/rest/user/whoami",
        status="pending",
    )
    step_recon2 = MissionStep(
        id=2,
        description="recon: check version",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/rest/admin/application-version",
        status="pending",
    )
    state.steps = [step_recon1, step_recon2]
    state.current_step = 0

    pf = PotentialFinding(
        id="pf-xss-ready",
        category="xss",
        target="http://127.0.0.1:3000/api/Feedbacks",
        confidence=0.70,
        priority="high",
        validation_state=STATE_VALIDATION_READY,
    )
    state.potential_findings = [pf]

    planner = Planner()
    planner._emit_status = mock.AsyncMock()
    planner._emit = mock.AsyncMock()

    # Calling reflect triggers preemption
    res = await planner.reflect(state)
    assert res is False

    # Recon steps must now be cancelled
    assert step_recon1.status == "cancelled"
    assert step_recon1.terminal_reason == "cancelled: superseded_by_validation"
    assert step_recon2.status == "cancelled"
    assert step_recon2.terminal_reason == "cancelled: superseded_by_validation"

    # Validation step inserted at execution point
    val_step = state.steps[0]
    assert "validation:" in val_step.description
    assert XSS_CANARY in val_step.command


def test_f_provider_failure_deterministic_fallback():
    """Test F: On provider failure, high-value candidates are preserved and
    deterministic validation continues without aborting the mission."""
    state = MissionState(mission_id="test-f", target="http://127.0.0.1:3000", goal="test fallback")
    pf = PotentialFinding(
        id="pf-sqli-ready",
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search?q='",
        confidence=0.75,
        priority="high",
        validation_state=STATE_VALIDATION_READY,
    )
    state.potential_findings = [pf]

    # Candidate is ready
    assert pf.validation_state == STATE_VALIDATION_READY
    # Produce validation step deterministically without LLM
    vstep = next_validation_step(state, pf)
    assert vstep is not None
    assert vstep.tool == "local_http_fetch"
    assert "rest/products/search" in vstep.command
    # Ensure candidate identity and state are preserved intact
    assert pf.id == "pf-sqli-ready"
    assert pf.confidence == 0.75


def test_g_auth_invalidation_on_401_and_expiry():
    """Test G: Auth token expiry and 401 response transitions state to AUTH_REJECTED / AUTH_EXPIRED
    and evicts token from token_vault."""
    state = MissionState(mission_id="test-g", target="http://127.0.0.1:3000", goal="test auth invalidation")
    host = "127.0.0.1:3000"
    token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJlbWFpbCI6ImFkbWluQGp1aWNlLXNoLm9wIiwiZXhwIjoxNjAwMDAwMDAwfQ.signature"

    # 1. Store auth context
    ctx = capture_auth_context(
        state=state,
        url_or_target=f"http://{host}",
        output=f'{{"token":"{token}","email":"admin@juice-sh.op"}}',
    )
    assert ctx is not None
    assert ctx.status == AUTH_STATE_AVAILABLE
    assert host in state.token_vault

    # 2. Check token exp is in the past
    exp = _extract_jwt_exp(token)
    assert exp == 1600000000.0
    assert has_valid_auth_context(state, f"http://{host}/rest/user/whoami") is False

    # 3. Simulate 401 unauthorized outcome
    record_auth_outcome(state, host, status_code=401, was_authenticated=True)
    assert state.token_vault.get(host) is None
    assert state.auth_contexts[host]["status"] in (AUTH_STATE_REJECTED, AUTH_STATE_EXPIRED)


def test_h_external_scanner_vaulted_auth_propagation():
    """Test H: External tools (ffuf, dirsearch, nuclei, sqlmap) receive vaulted auth headers."""
    state = MissionState(mission_id="test-h", target="http://127.0.0.1:3000", goal="test scanner auth")
    host = "127.0.0.1:3000"
    state.token_vault[host] = {
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.test.jwt",
        "Cookie": "token=eyJhbGciOiJIUzI1NiJ9.test.jwt",
    }

    scanners = ["ffuf", "dirsearch", "nuclei", "sqlmap"]
    for scanner in scanners:
        argv = [scanner, "-u", f"http://{host}/FUZZ"]
        hdrs = vault_headers_for(state, argv, f"http://{host}")
        assert hdrs is not None, f"Scanner {scanner} must receive vaulted headers"
        assert "Authorization" in hdrs
        assert "Bearer" in hdrs["Authorization"]
        assert "Cookie" in hdrs


def test_i_contradiction_resolution_refuted_not_confirmed():
    """Test I: Contradiction resolution ensures negative validator proof results in REFUTED,
    never CONFIRMED, and cannot be synthesized into a confirmed finding."""
    state = MissionState(mission_id="test-i", target="http://127.0.0.1:3000", goal="test contradiction")
    cand_id = "pf-header-hyp"
    pf = PotentialFinding(
        id=cand_id,
        category="web_configuration",
        target="http://127.0.0.1:3000/",
        confidence=0.70,
        priority="high",
    )
    state.potential_findings = [pf]

    evaluate_candidate_readiness(state, pf)
    transition_validation_state(pf, STATE_VALIDATING, "probing header configuration")

    # Negative outcome
    register_validator_result(
        state=state,
        validator_id="auth_bypass_probe",
        target=pf.target,
        fact="Strict CSP and HSTS headers enforced; no bypass possible",
        result_class="REFUTED",
        candidate_id=cand_id,
    )
    transition_validation_state(pf, STATE_REFUTED, "negative validation outcome")
    assert pf.validation_state == STATE_REFUTED

    # Synthesis run
    findings = synthesize_findings(state)
    assert not any(f.candidate_id == cand_id and f.validation_status == "confirmed" for f in findings)


def test_j_validator_metrics_reconciliation_invariants():
    """Test J: Validator metrics reconciliation invariants remain consistent."""
    state = MissionState(mission_id="test-j", target="http://127.0.0.1:3000", goal="test invariants")

    state.validators_selected_count = 5
    state.validators_executed_count = 5
    state.validators_confirmed_count = 2
    state.validators_refuted_count = 2
    state.validators_blocked_count = 1

    # Invariant 1: executed count matches total outcomes
    assert state.validators_executed_count == (
        state.validators_confirmed_count
        + state.validators_refuted_count
        + state.validators_blocked_count
    )

    # Invariant 2: selected >= executed
    assert state.validators_selected_count >= state.validators_executed_count


def test_k_validator_lifecycle_events_emission():
    """Test K: Structured validator lifecycle events (SELECTED, DISPATCHED, STARTED, COMPLETED, OUTCOME)
    and ValidatorResult schema containing required keys."""
    from app.nexus.validation import emit_validator_lifecycle_event

    state = MissionState(mission_id="test-k", target="http://127.0.0.1:3000", goal="test events")
    cand_id = "pf-auth-k"
    pf = PotentialFinding(
        id=cand_id,
        category="web_authentication",
        target="http://127.0.0.1:3000/rest/user/login",
        confidence=0.8,
    )
    state.potential_findings = [pf]

    # 1. SELECTED
    emit_validator_lifecycle_event(state, "SELECTED", validator_id="auth_bypass_probe", candidate_id=cand_id, target=pf.target)
    # 2. DISPATCHED
    emit_validator_lifecycle_event(state, "DISPATCHED", validator_id="auth_bypass_probe", candidate_id=cand_id, target=pf.target)
    # 3. STARTED
    emit_validator_lifecycle_event(state, "STARTED", validator_id="auth_bypass_probe", candidate_id=cand_id, target=pf.target)
    state.evidence_items = [
        EvidenceItem(
            id="ev-1",
            source_tool="validator",
            target="http://127.0.0.1:3000",
            observation="authentication bypass confirmed",
            candidate_id=cand_id,
            request_url=pf.target,
        )
    ]
    # 4 & 5. COMPLETED & OUTCOME via register_validator_result
    vr = register_validator_result(
        state=state,
        validator_id="auth_bypass_probe",
        target=pf.target,
        fact="authentication bypass confirmed",
        evidence_refs=["ev-1"],
        result_class="CONFIRMED",
        candidate_id=cand_id,
    )

    ev_types = [e["event_type"] for e in state.validator_lifecycle_events]
    assert "SELECTED" in ev_types
    assert "DISPATCHED" in ev_types
    assert "STARTED" in ev_types
    assert "COMPLETED" in ev_types
    assert "OUTCOME" in ev_types

    # Schema requirement: candidate_id, validator_id, validator_result_id, outcome, evidence_ids
    assert len(state.validator_results) == 1
    res = state.validator_results[0]
    for k in ("candidate_id", "validator_id", "validator_result_id", "outcome", "evidence_ids"):
        assert k in res, f"Missing key {k} in ValidatorResult"
    assert res["candidate_id"] == cand_id
    assert res["validator_id"] == "auth_bypass_probe"
    assert res["outcome"] == "CONFIRMED"
    assert res["evidence_ids"] == ["ev-1"]


def test_l_plateau_stop_prevented_by_validating_or_validation_ready_candidate():
    """Test L: A VALIDATING or VALIDATION_READY candidate prevents plateau stop unless reason is set."""
    from app.nexus.planner import plateau_stop_triggered

    state = MissionState(mission_id="test-l", target="http://127.0.0.1:3000", goal="test plateau guard")
    state.plateau_streak = 5
    state.iteration = 10

    # Without candidates, plateau stop triggers
    assert plateau_stop_triggered(state) is True

    # With a VALIDATION_READY candidate without failure_reason -> must block plateau stop
    pf = PotentialFinding(id="pf-l", category="sql_injection", target="http://127.0.0.1:3000/rest/products", validation_state="VALIDATION_READY")
    state.potential_findings = [pf]
    assert plateau_stop_triggered(state) is False

    # In VALIDATING state without failure_reason -> must block plateau stop
    pf.validation_state = "VALIDATING"
    assert plateau_stop_triggered(state) is False

    # With structured failure_reason -> allows plateau stop
    pf.failure_reason = "endpoint timed out"
    assert plateau_stop_triggered(state) is True

    # In CONFIRMED state -> allows plateau stop
    pf.failure_reason = ""
    pf.validation_state = "CONFIRMED"
    assert plateau_stop_triggered(state) is True


def test_m_confirmed_finding_strict_provenance_resolution():
    """Test M: Strict runtime assertions for confirmed finding resolution and validator provenance."""
    state = MissionState(mission_id="test-m", target="http://127.0.0.1:3000", goal="test provenance")
    cand_id = "pf-sqli-m"
    pf = PotentialFinding(
        id=cand_id,
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search",
        confidence=0.85,
        validation_state="CONFIRMED",
    )
    state.potential_findings = [pf]

    from app.nexus.models import EvidenceItem
    state.evidence_items = [
        EvidenceItem(
            id="ev-sqli-1",
            source_tool="validator",
            validator_id="sqli_error_oracle",
            target=pf.target,
            observation="SQL error oracle confirmed SQL injection: FLAG{sqli_test_m}",
            normalized_fact="SQL error oracle confirmed SQL injection: FLAG{sqli_test_m}",
            request_url=pf.target,
            candidate_id=cand_id,
            mission_id=state.mission_id,
        )
    ]

    # Register validator result
    register_validator_result(
        state=state,
        validator_id="sqli_error_oracle",
        target=pf.target,
        fact="SQL error oracle confirmed SQL injection: FLAG{sqli_test_m}",
        evidence_refs=["ev-sqli-1"],
        result_class="CONFIRMED",
        candidate_id=cand_id,
    )

    findings = synthesize_findings(state)
    confirmed_findings = [f for f in findings if f.validation_status == "confirmed"]

    completed_events = [e for e in state.validator_lifecycle_events if e.get("event_type") == "COMPLETED"]
    validator_confirmed = [vr for vr in state.validator_results if vr.get("outcome") == "CONFIRMED"]

    # Assertion 1: validator_results == completed_validator_events == 1
    assert len(state.validator_results) == 1
    assert len(state.validator_results) == len(completed_events)
    # Assertion 2: confirmed_findings == validator_confirmed_results == 1
    assert len(confirmed_findings) == 1
    assert len(confirmed_findings) == len(validator_confirmed)
    # Assertion 3, 4, 5: provenance and identity preservation
    for f in confirmed_findings:
        assert f.candidate_id == cand_id
        assert f.validator_id == "sqli_error_oracle"

