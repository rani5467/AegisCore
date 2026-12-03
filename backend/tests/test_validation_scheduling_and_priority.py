"""Regression test suite for AegisCore validation scheduling and priority hardening.

Verifies:
1. Feedback endpoint /api/Feedbacks is unauthenticated and NOT blocked by auth context check.
2. Parameter discovery on /api/Feedbacks resolves valid test inputs (e.g. comment) and generates XSS validation step.
3. High-confidence validation candidate immediately preempts generic recon probes.
4. HTTP 401 authentication enforcement is not classified or synthesized as a vulnerability.
5. Missing browser hygiene headers (e.g. permissions-policy, CSP) do not become vulnerability candidates.
6. Repeated unauthenticated probes to already tested auth endpoints are suppressed by diminishing-returns logic.
7. Provider temporary failure falls back to deterministic validation work instead of aborting.
"""

import pytest
import unittest.mock as mock
from app.nexus.models import MissionState, MissionStep, PotentialFinding, EvidenceItem
from app.nexus.validation_controller import (
    evaluate_candidate_readiness,
    STATE_VALIDATION_READY,
    STATE_BLOCKED,
    is_auth_required_for_candidate,
)
from app.nexus.validation import (
    next_validation_step,
    generate_validation_candidates,
    pending_validation_candidates,
    _known_query_param,
    _payload_probe_step,
    detect_payload_probe_facts,
    XSS_CANARY,
)
from app.nexus.evidence_classifier import (
    classify_semantic_evidence,
    SEMANTIC_ATTACK_SURFACE,
    SEMANTIC_BENIGN_OBSERVATION,
    is_valid_vulnerability_candidate,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.planner import Planner, _is_redundant_action


def test_feedback_endpoint_not_auth_blocked():
    """Verify that /api/Feedbacks does not require authentication and transitions to VALIDATION_READY."""
    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    pf = PotentialFinding(
        id="pf-feedbacks-xss",
        category="xss",
        target="http://127.0.0.1:3000/api/Feedbacks",
        confidence=0.70,
        priority="high",
    )
    assert is_auth_required_for_candidate(pf) is False
    status, reason = evaluate_candidate_readiness(state, pf)
    assert status == STATE_VALIDATION_READY
    assert pf.validation_state == STATE_VALIDATION_READY


def test_xss_feedback_parameter_resolution_and_probe_generation():
    """Verify that /api/Feedbacks resolves 'comment' parameter and generates a canary probe."""
    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    pf = PotentialFinding(
        id="pf-feedbacks-xss",
        category="xss",
        target="http://127.0.0.1:3000/api/Feedbacks",
        confidence=0.70,
        priority="high",
        validation_state=STATE_VALIDATION_READY,
    )
    state.potential_findings = [pf]

    # Parameter resolution falls back to comment for feedback routes
    param = _known_query_param(state, pf)
    assert param in ("comment", "message", "feedback")

    # Step generation creates local_http_fetch carrying XSS canary
    step = next_validation_step(state, pf)
    assert step is not None
    assert step.tool == "local_http_fetch"
    assert XSS_CANARY in step.command
    assert "/api/Feedbacks" in step.command


def test_post_xss_reflection_detection():
    """Verify that detect_payload_probe_facts recognizes reflected XSS from POST and GET probes."""
    cmd = (
        'local_http_fetch -m POST --data \'{"comment":"<svg/onload=alert('
        + XSS_CANARY
        + ')"}\' http://127.0.0.1:3000/api/Feedbacks'
    )
    output = f'HTTP/1.1 200 OK\n{{"status":"success","comment":"<svg/onload=alert({XSS_CANARY})>"}}'
    facts = detect_payload_probe_facts(cmd, output, 200, "http://127.0.0.1:3000")
    assert len(facts) >= 1
    assert "xss reflection detected" in facts[0]


@pytest.mark.asyncio
async def test_validation_preemption_over_recon():
    """Verify that a high-value or VALIDATION_READY candidate preempts generic recon probes."""
    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    recon_step = MissionStep(
        id=1,
        description="generic recon: probe /rest/user/whoami",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/rest/user/whoami",
        status="pending",
    )
    state.steps = [recon_step]
    state.current_step = 0

    pf = PotentialFinding(
        id="pf-feedbacks-xss",
        category="xss",
        target="http://127.0.0.1:3000/api/Feedbacks",
        confidence=0.70,
        priority="high",
        validation_state=STATE_VALIDATION_READY,
    )
    state.potential_findings = [pf]

    planner = Planner()
    # Mock emit to avoid needing active network / WS
    planner._emit_status = mock.AsyncMock()
    planner._emit = mock.AsyncMock()

    # Call reflect: it should detect pf and preempt recon_step
    result = await planner.reflect(state)
    assert result is False  # Mission does not complete; validation inserted
    assert state.steps[0].tool == "local_http_fetch"
    assert XSS_CANARY in state.steps[0].command
    assert "validation:" in state.steps[0].description


def test_401_auth_enforcement_not_vulnerability_hypothesis():
    """Verify that a 401 response for missing auth token is not classified as vulnerability."""
    obs = "unauthorized access detected: 401 status returned due to missing Authorization header"
    sem = classify_semantic_evidence(obs, target="http://127.0.0.1:3000/rest/user/whoami")
    assert sem == SEMANTIC_ATTACK_SURFACE
    assert not is_valid_vulnerability_candidate(sem)

    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    item = EvidenceItem(
        id="e-401",
        source_tool="local_http_fetch",
        target="http://127.0.0.1:3000/rest/user/whoami",
        normalized_fact=obs,
        observation=obs,
        semantic_classification=sem,
    )
    state.evidence_items = [item]

    # Synthesis must not create a suspected finding
    findings = synthesize_findings(state)
    assert len(findings) == 0

    # Validation candidate generator must not create a candidate
    candidates = generate_validation_candidates(state)
    assert len(candidates) == 0


def test_missing_browser_headers_not_vulnerability():
    """Verify that missing browser security headers are not classified as vulnerabilities."""
    obs = "missing permissions-policy header allows unauthorized browser feature usage"
    sem = classify_semantic_evidence(obs, target="http://127.0.0.1:3000/")
    assert sem == SEMANTIC_BENIGN_OBSERVATION
    assert not is_valid_vulnerability_candidate(sem)

    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    item = EvidenceItem(
        id="e-hdr",
        source_tool="browser_observe",
        target="http://127.0.0.1:3000/",
        normalized_fact=obs,
        observation=obs,
        semantic_classification=sem,
    )
    state.evidence_items = [item]

    findings = synthesize_findings(state)
    assert len(findings) == 0

    candidates = generate_validation_candidates(state)
    assert len(candidates) == 0


def test_unauthenticated_repeated_recon_probe_suppression():
    """Verify that repeated unauthenticated probes to tested auth routes are suppressed."""
    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    from app.nexus.surface_tracker import register_surfaces, mark_surface_activity
    register_surfaces(state, [("/rest/user/whoami", 401)], source_tool="local_http_fetch")
    mark_surface_activity(state, "/rest/user/whoami", tool="local_http_fetch", result_class="NO_SIGNAL")

    step = MissionStep(
        id=2,
        description="probe /rest/user/whoami",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/rest/user/whoami",
    )
    is_red, reason = _is_redundant_action(state, step)
    assert is_red is True
    assert "suppressed" in reason.lower()


@pytest.mark.asyncio
async def test_planner_provider_failure_resilience():
    """Verify that planner falls back to deterministic validation work instead of aborting on provider failure."""
    state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
    pf = PotentialFinding(
        id="pf-feedbacks-xss",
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

    from app.nexus.router import ProviderTemporaryFailure
    # Mock both generate_validated and generate_ai_response to raise ProviderTemporaryFailure
    with mock.patch("app.nexus.planner.generate_validated", side_effect=ProviderTemporaryFailure("429 Too Many Requests")), \
         mock.patch("app.nexus.planner.generate_ai_response", side_effect=ProviderTemporaryFailure("429 Too Many Requests")):
        # reflect() should recover by scheduling deterministic work and return False (not True/terminate)
        result = await planner.reflect(state)
        assert result is False
        assert len(state.steps) >= 1
        assert XSS_CANARY in state.steps[-1].command
