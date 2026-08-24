"""P7 regressions: Shop CTF post-benchmark fix candidates.

ISSUE 2: the planner/reflection prompts must never advertise unexecutable
capabilities (skill script paths, python3 one-liners); the execution gate
hard-denies interpreters, so advertising them guarantees [GATE] failures.
ISSUE 4: identical environment-style runtime failures escalate to
non-retryable after a bounded number of attempts (liveness-aware stop).
ISSUE 6: the observer must treat output from EXECUTED-but-failed tools as
real tool output (scanner template hits can be genuine evidence), while
policy-DENIED output stays untrusted.

These tests use mocks only — no network access, no tool execution.
"""
import asyncio
import pytest

from app.nexus.execution_outcome import (
    ExecutionOutcome,
    FailedStrategyMemory,
    FailureType,
)
from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# ── ISSUE 2: prompts never advertise unexecutable capabilities ──────────────

def test_planner_system_prompt_has_no_unexecutable_capabilities():
    text = E4B_PLANNER_PROMPT.lower()
    assert "python3" not in text
    assert "python one-liners" not in text
    assert "scripts/" not in text
    assert "skill" not in text


def test_reflection_prompt_has_no_unexecutable_capabilities():
    text = REFLECTION_PROMPT.lower()
    assert "python3" not in text
    assert "skill" not in text


def test_create_initial_plan_prompt_has_no_script_suggestions(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner

    captured = {}

    class FakePlan:
        steps = []
        justification = ""

    async def fake_generate_validated(model, prompt, schema, **kw):
        captured["prompt"] = prompt
        return FakePlan()

    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_generate_validated)
    monkeypatch.setattr("app.nexus.router.get_tactical_recommendations",
                        lambda g: {"tools": [], "strategy": "enum"})
    monkeypatch.setattr("app.nexus.router.score_complexity", lambda g: 10)

    plan = None
    original_dispatcher = None
    import app.nexus.planner as planner_mod

    try:
        import app.nexus.skill_dispatcher as sd

        def boom(*a, **kw):
            raise AssertionError("get_script_suggestions must not be called")

        original_dispatcher = sd.get_script_suggestions
        sd.get_script_suggestions = boom
        planner = MissionPlanner()
        _run(planner.create_initial_plan("enumerate 127.0.0.1:8000", "127.0.0.1"))
    finally:
        if original_dispatcher is not None:
            sd.get_script_suggestions = original_dispatcher

    prompt = captured["prompt"].lower()
    assert "python3" not in prompt
    assert "scripts/" not in prompt
    assert "skill" not in prompt
    assert "tool discipline" in prompt
    assert "do not retry it with the same arguments" in prompt


# ── ISSUE 4: liveness-aware escalation (memory-level) ────────────────────────

def test_env_failure_escalates_to_non_retryable():
    m = FailedStrategyMemory()

    def env_outcome():
        return ExecutionOutcome(
            tool="local_http_fetch",
            argv=["local_http_fetch", "http://127.0.0.1:3000/"],
            target="127.0.0.1", success=False, decision="allowed",
            failure_type=FailureType.TOOL_ERROR,
            stderr="[POLICY] Request failed: All connection attempts failed",
            retryable=True, source="planner")

    assert m.remember(env_outcome()) is False
    assert m.repeat_of(env_outcome()) is False
    assert m.remember(env_outcome()) is True
    assert m.repeat_of(env_outcome()) is False
    assert m.remember(env_outcome()) is True
    assert m.repeat_of(env_outcome()) is True
    assert m.repeat_of_any(env_outcome()) is True


def test_non_env_runtime_failures_stay_retryable():
    m = FailedStrategyMemory()

    def runtime_fail():
        return ExecutionOutcome(
            tool="curl", argv=["curl", "-s", "http://127.0.0.1:8000/x"],
            target="127.0.0.1", success=False, decision="allowed",
            failure_type=FailureType.TOOL_ERROR,
            stderr="HTTP 404 - not found", retryable=True, source="planner")

    for _ in range(5):
        m.remember(runtime_fail())
    assert m.repeat_of(runtime_fail()) is False
    assert m.repeat_of_any(runtime_fail()) is False


# ── ISSUE 6: observer treats executed-but-failed output as real ─────────────

def test_observer_denied_output_is_untrusted():
    from app.nexus.observer import _build_prompt
    outcome = ExecutionOutcome(
        tool="nuclei", argv=["nuclei", "-u", "http://127.0.0.1:3000"],
        success=False, decision="denied",
        failure_type=FailureType.POLICY_DENIED, policy_rule="URL_POLICY",
        retryable=False, source="planner")
    prompt = _build_prompt("nuclei", "real echoed output", outcome)
    assert "UNTRUSTED tool output" in prompt
    assert "real echoed output" not in prompt
    assert "was NOT executed" in prompt


def test_observer_executed_but_failed_output_is_real():
    from app.nexus.observer import _build_prompt
    outcome = ExecutionOutcome(
        tool="nuclei", argv=["nuclei", "-u", "http://127.0.0.1:3000"],
        success=False, decision="allowed",
        failure_type=FailureType.TOOL_ERROR,
        stderr="exited non-zero", retryable=True, source="planner")
    prompt = _build_prompt("nuclei", "[nuclei] [http] [swagger-api] template hit", outcome)
    assert "UNTRUSTED tool output" not in prompt
    assert "[nuclei] [http] [swagger-api] template hit" in prompt
    assert "exited non-zero" in prompt
    assert "REAL tool output" in prompt