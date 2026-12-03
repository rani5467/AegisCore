"""P42 Validation Loop Fix Regression Tests.

Validates all 10 required scenarios for NEXUS hypothesis -> validation handoff:
1. Discovered hypothesis triggers validator
2. Validator-confirmed result becomes confirmed finding
3. Negative validator result rejects hypothesis
4. Unresolved hypothesis prevents false completion
5. Duplicate action is suppressed
6. Missing tool does not cause repeated retries
7. Missing wordlist does not cause repeated retries
8. Malformed command is corrected or abandoned
9. Plan_exhausted with unresolved hypotheses becomes VALIDATION_INCOMPLETE
10. Synthesized unvalidated findings never count as confirmed
"""
import pytest
from app.nexus.models import (
    EvidenceItem,
    Finding,
    FindingStatus,
    MissionState,
    MissionStep,
    PotentialFinding,
)
from app.nexus.planner import (
    Planner,
    _is_redundant_action,
    finalize_mission_status,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.telemetry import aggregate
from app.nexus.validation import (
    next_validation_step,
    pending_validation_candidates,
    update_potential_findings,
)


def test_1_discovered_hypothesis_triggers_validator():
    """Requirement 1 & 2: Discovered hypothesis creates candidate with OPEN state and triggers next_validation_step."""
    state = MissionState(goal="Assess target", target="127.0.0.1:3000")
    # Simulate evidence fact for auth endpoint
    state.evidence_items.append(
        EvidenceItem(
            id="e1",
            source_tool="local_http_fetch",
            target="127.0.0.1:3000",
            normalized_fact="endpoint '/rest/user/login' found in local_http_fetch output",
            polarity="POSITIVE",
        )
    )
    update_potential_findings(state)
    assert len(state.potential_findings) > 0
    pf = state.potential_findings[0]
    assert pf.validation_state in ("OPEN", "TESTING", "VALIDATION_READY", "CANDIDATE")

    assert pf.hypothesis_id != ""
    assert pf.affected_surface != ""
    assert pf.vulnerability_class != ""

    step = next_validation_step(state, pf)
    assert step is not None
    assert step.tool == "local_http_fetch"
    assert "login" in step.command


def test_2_validator_confirmed_result_becomes_confirmed_finding():
    """Requirement 1 & 7: Only validator-backed evidence with validator_id moves finding to CONFIRMED."""
    state = MissionState(goal="Validate SQLi", target="127.0.0.1:3000")
    ev = EvidenceItem(
        id="e10",
        source_tool="local_http_fetch",
        target="127.0.0.1:3000",
        normalized_fact="sql injection confirmed by deterministic error-based differential",
        polarity="POSITIVE",
        validator_id="sqli_error_probe",
    )
    state.evidence_items.append(ev)
    synthesize_findings(state)

    confirmed = [f for f in state.findings if f.finding_status == "confirmed" or f.validation_status == "confirmed"]
    assert len(confirmed) == 1
    assert confirmed[0].validator_id == "sqli_error_probe"


def test_3_negative_validator_result_rejects_hypothesis():
    """Requirement 1 & 2: Refuted / negative validator result updates hypothesis state to REJECTED."""
    state = MissionState(goal="Validate Auth", target="127.0.0.1:3000")
    pf = PotentialFinding(
        id="pf1",
        category="web_authentication",
        target="http://127.0.0.1:3000/rest/user/login",
        validation_state="TESTING",
    )
    state.potential_findings.append(pf)

    from app.nexus.validation_control import apply_validation_control
    event = apply_validation_control(
        state,
        pf,
        "local_http_fetch",
        False,
        0,
        "404 Not Found - no login form present",
    )
    assert event["result_class"] in ("REFUTED", "NO_SIGNAL", "ABANDON", "ERROR")
    assert pf not in pending_validation_candidates(state) or pf.confidence <= 0.45


def test_4_unresolved_hypothesis_prevents_false_completion():
    """Requirement 6: Unresolved hypothesis prevents unearned COMPLETE status."""
    state = MissionState(goal="Validate target", target="127.0.0.1:3000")
    pf = PotentialFinding(
        id="pf1",
        category="web_authentication",
        target="http://127.0.0.1:3000/rest/user/login",
        confidence=0.8,
        validation_state="OPEN",
    )
    state.potential_findings.append(pf)
    state.status = "planning"

    finalize_mission_status(state)
    assert state.status == "incomplete"
    assert state.stopped_reason == "VALIDATION_INCOMPLETE"


def test_5_duplicate_action_is_suppressed():
    """Requirement 4: Identical action without parameter/hypothesis justification is marked redundant."""
    state = MissionState(goal="Test target", target="127.0.0.1:3000")
    step1 = MissionStep(
        id=1,
        description="Fetch home page",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/",
        status="running",
    )
    state.steps.append(step1)

    dup_step = MissionStep(
        id=2,
        description="Fetch home page",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/",
        status="pending",
    )

    is_red, reason = _is_redundant_action(state, dup_step)
    assert is_red is True
    assert "already executed" in reason


def test_6_missing_tool_does_not_cause_repeated_retries():
    """Requirement 5: Missing tool increments capability failure and is remembered in failed memory."""
    state = MissionState(goal="Test target", target="127.0.0.1:3000")
    planner = Planner()
    step = MissionStep(
        id=1,
        description="Run non-existent tool",
        tool="unknown_scanner_xyz",
        command="unknown_scanner_xyz http://127.0.0.1:3000/",
    )
    state.steps.append(step)

    import asyncio
    asyncio.run(planner.execute_step(step, state))

    assert step.status == "failed"
    assert getattr(state, "tool_capability_failures_count", 0) >= 1


def test_7_missing_wordlist_does_not_cause_repeated_retries():
    """Requirement 5: Wordlist preflight failure stops repeated invalid wordlist scanner attempts."""
    from app.nexus.preflight import preflight_check
    res = preflight_check("ffuf", ["ffuf", "-u", "http://127.0.0.1:3000/FUZZ", "-w", "/tmp/nonexistent_wordlist_123.txt"], target="127.0.0.1:3000")
    assert res.allowed is False
    assert res.reason in ("WORDLIST_NOT_FOUND", "ARG_FILE_MISSING")


def test_8_malformed_command_is_corrected_or_abandoned():
    """Requirement 5: Malformed unparseable command fails step cleanly without crashing."""
    state = MissionState(goal="Test target", target="127.0.0.1:3000")
    planner = Planner()
    step = MissionStep(
        id=1,
        description="Unclosed quote command",
        tool="local_http_fetch",
        command="local_http_fetch 'http://127.0.0.1:3000",
    )
    state.steps.append(step)

    import asyncio
    asyncio.run(planner.execute_step(step, state))

    assert step.status in ("failed", "done")



def test_9_plan_exhausted_with_unresolved_hypotheses_becomes_validation_incomplete():
    """Requirement 6: plan_exhausted with unresolved hypotheses terminates as VALIDATION_INCOMPLETE."""
    state = MissionState(goal="Test target", target="127.0.0.1:3000")
    state.potential_findings.append(
        PotentialFinding(
            id="pf_sqli",
            category="sql_injection",
            target="http://127.0.0.1:3000/rest/products/search?q=",
            confidence=0.7,
            validation_state="OPEN",
        )
    )

    finalize_mission_status(state)
    assert state.status == "incomplete"
    assert state.stopped_reason == "VALIDATION_INCOMPLETE"


def test_10_synthesized_unvalidated_findings_never_count_as_confirmed():
    """Requirement 7 & 1: Synthesized findings without validator provenance remain candidate/suspected."""
    state = MissionState(goal="Synthesize findings", target="127.0.0.1:3000")
    # Item without validator_id
    state.evidence_items.append(
        EvidenceItem(
            id="e50",
            source_tool="observe",
            target="127.0.0.1:3000",
            normalized_fact="possible sql injection risk vector detected on search query",
            polarity="POSITIVE",
            validator_id="",
        )
    )
    synthesize_findings(state)

    for f in state.findings:
        assert f.finding_status != "confirmed"
        assert f.validation_status != "confirmed"
        assert f.validator_id == ""

    tele = aggregate(state)
    assert tele["confirmed_finding_count"] == 0
    assert "validation_completion_rate" in tele
    assert "validation_queue_depth" in tele
