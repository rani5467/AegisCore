"""Regression and invariant tests for NEXUS P0 SSH password rewrite fix.

Verifies:
1. execute_step no longer crashes on sshpass steps.
2. SSH credential handling safely substitutes unobtained password placeholders.
3. Missing credentials remain safely handled when fallback env var is absent.
4. Passwords never leak into model-facing prompts or untrusted instructions.
5. HITL approval behavior and exec_gate authority remain intact.
"""

import os
import pytest
from unittest.mock import AsyncMock, patch, MagicMock

from app.core.exec_gate import GateDenied
from app.nexus.execution_outcome import outcome_from_denial
from app.nexus.models import MissionState, MissionStep
from app.nexus.planner import Planner, _rewrite_unobtained_sshpass_password
from app.services.subprocess_runner import _child_env


def test_rewrite_unobtained_sshpass_password_with_env():
    """Verify placeholder replacement when HEXSTRIKE_FALLBACK_SSH_PASS is present."""
    step = MissionStep(
        id=1,
        description="SSH command test",
        tool="sshpass",
        command="sshpass -p 'None' ssh -o StrictHostKeyChecking=no user@192.168.1.50 'ls -la'",
    )
    state = MissionState(goal="Test SSH", target="192.168.1.50")

    with patch.dict(os.environ, {"HEXSTRIKE_FALLBACK_SSH_PASS": "SecretPass123!"}):
        _rewrite_unobtained_sshpass_password(step, state)
        assert "sshpass -p 'SecretPass123!'" in step.command
        assert "None" not in step.command


def test_rewrite_unobtained_sshpass_password_without_env():
    """Verify behavior when no fallback password environment variable exists."""
    step = MissionStep(
        id=1,
        description="SSH command test",
        tool="sshpass",
        command="sshpass -p 'None' ssh -o StrictHostKeyChecking=no user@192.168.1.50 'ls -la'",
    )
    state = MissionState(goal="Test SSH", target="192.168.1.50")

    with patch.dict(os.environ, {}, clear=True):
        _rewrite_unobtained_sshpass_password(step, state)
        # Should remain untouched without crashing
        assert "sshpass -p 'None'" in step.command


@pytest.mark.asyncio
async def test_execute_step_no_crash_on_sshpass():
    """Verify execute_step runs without NameError when processing sshpass step.

    P1-B policy update: ssh/sshpss steps are ALWAYS gated by HITL (no_hitl was
    removed for remote shell access), so the approval flow is patched to
    auto-approve; a denial would still exercise the same code paths.
    """
    planner = Planner()
    step = MissionStep(
        id=1,
        description="Test SSH step execution",
        tool="sshpass",
        command="sshpass -p 'None' ssh -o StrictHostKeyChecking=no user@127.0.0.1 'ls'",
    )
    state = MissionState(goal="Execute SSH step", target="127.0.0.1")

    with patch.dict(os.environ, {"HEXSTRIKE_FALLBACK_SSH_PASS": "testpass"}), \
         patch("app.nexus.enterprise.gate.approval_store.request_approval",
               new=AsyncMock(return_value=True)), \
         patch("app.nexus.observer.store_evidence", MagicMock()), \
         patch("app.nexus.observer.generate_validated",
               new=AsyncMock(side_effect=RuntimeError("mocked_offline"))), \
         patch("app.nexus.observer.generate_ai_response",
               new=AsyncMock(return_value="[]")):
        await planner.execute_step(step, state)
        assert step.status in ("done", "failed")


def test_ssh_password_never_leaks_to_model_prompts_or_callbacks():
    """Verify raw password is redacted from model prompts and callback events."""
    from app.nexus.planner import _redact_sshpass_passwords, Planner

    secret_pass = "SuperSecretP4ssword!2026"
    cmd_with_secret = f"sshpass -p '{secret_pass}' ssh -o StrictHostKeyChecking=no user@10.0.0.5 'cat /etc/shadow'"

    # 1. Redactor function verification
    redacted = _redact_sshpass_passwords(cmd_with_secret)
    assert secret_pass not in redacted
    assert "***REDACTED***" in redacted

    # 2. Callback emission payload verification
    emitted_payloads = []

    def mock_cb(event, payload):
        emitted_payloads.append(payload)

    planner = Planner(callback=mock_cb)
    import asyncio
    asyncio.run(planner._emit("step_start", {"step_id": 1, "command": cmd_with_secret}))

    assert len(emitted_payloads) == 1
    emitted_cmd = emitted_payloads[0].get("command", "")
    assert secret_pass not in emitted_cmd
    assert "***REDACTED***" in emitted_cmd



# ── Evidence-grounded credential handoff (POST-P0 completion) ────────────────

def _mk_state(goal, target, outputs=(), evidence=()):
    state = MissionState(goal=goal, target=target)
    for i, out in enumerate(outputs):
        state.steps.append(MissionStep(
            id=i + 1, description="s", tool="sshpass",
            command="sshpass -p 'X' ssh h", status="done", output=out))
    state.evidence.extend(evidence)
    return state


LEVEL1 = "6y2kwnwK6grgvwvpvLaa2T1cpFEKOhNR"
README = f"The password you are looking for is: {LEVEL1}"


def test_evidence_grounded_rewrite_of_unobtained_password():
    state = _mk_state(
        "read readme and log into the next level", "h",
        outputs=[README], evidence=["retrieved a password"])
    step = MissionStep(id=2, description="bandit1 login", tool="sshpass",
                       command=f"sshpass -p 'WRONGPASSW0RD123' ssh -o StrictHostKeyChecking=no bandit1@h 'cat ./-'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert LEVEL1 in step.command
    assert "WRONGPASSW0RD123" not in step.command


def test_goal_provided_password_never_rewritten():
    state = _mk_state(
        "connect as user bandit0 with password bandit0", "h",
        outputs=[README])
    step = MissionStep(id=1, description="bandit0 login", tool="sshpass",
                       command="sshpass -p 'bandit0' ssh -o StrictHostKeyChecking=no bandit0@h 'cat readme'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert "sshpass -p 'bandit0'" in step.command
    assert LEVEL1 not in step.command


def test_observed_password_never_rewritten():
    state = _mk_state(
        "log into level 2", "h",
        outputs=[f"authentication with {LEVEL1} succeeded"])
    step = MissionStep(id=2, description="login", tool="sshpass",
                       command=f"sshpass -p '{LEVEL1}' ssh -o StrictHostKeyChecking=no bandit1@h 'cat ./-'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert LEVEL1 in step.command


def test_no_candidate_no_rewrite():
    state = _mk_state("probe host", "h", outputs=["no credentials here"],
                      evidence=["nothing useful"])
    step = MissionStep(id=1, description="login", tool="sshpass",
                       command="sshpass -p 'MYGUESS12345' ssh -o StrictHostKeyChecking=no user@h 'ls'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert "MYGUESS12345" in step.command


def test_double_quotes_preserved_on_rewrite():
    state = _mk_state("next level", "h", outputs=[README])
    step = MissionStep(id=2, description="login", tool="sshpass",
                       command='sshpass -p "WRONGPASSW0RD123" ssh bandit1@h "cat ./-"')
    _rewrite_unobtained_sshpass_password(step, state)
    assert f'sshpass -p "{LEVEL1}"' in step.command


def test_candidate_extraction_dedup_and_no_false_positive():
    from app.nexus.planner import _extract_ssh_password_candidates
    text = (f"The password you are looking for is: {LEVEL1}\n"
            "another Password: ABcd1234EFgh\n"
            "passwords are not secrets here\n")
    cands = _extract_ssh_password_candidates(text)
    assert cands == [LEVEL1, "ABcd1234EFgh"]
    assert _extract_ssh_password_candidates("just a password word") == []


def test_env_fallback_still_wins_for_placeholders():
    state = _mk_state("next level", "h", outputs=[README])
    step = MissionStep(id=1, description="login", tool="sshpass",
                       command="sshpass -p 'None' ssh -o StrictHostKeyChecking=no u@h 'ls'")
    with patch.dict(os.environ, {"HEXSTRIKE_FALLBACK_SSH_PASS": "EnvFallback123"}):
        _rewrite_unobtained_sshpass_password(step, state)
    assert "sshpass -p 'EnvFallback123'" in step.command
    assert LEVEL1 not in step.command


def test_unquoted_hallucinated_password_rewritten_with_evidence():
    """sshpass -p VALUE without quotes (as the planner sometimes emits) must
    still be rewritten to the retrieved credential."""
    state = _mk_state(
        "read readme and log into the next level", "h",
        outputs=[README], evidence=["retrieved a password"])
    step = MissionStep(id=2, description="bandit1 login", tool="sshpass",
                       command=f"sshpass -p NH2pgRJWDvptORdSK8zWA8glgMAQ13JP ssh -o StrictHostKeyChecking=no bandit1@h 'cat ./-'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert LEVEL1 in step.command
    assert "NH2pgRJWDvptORdSK8zWA8glgMAQ13JP" not in step.command


def test_lowercase_case_drift_rewritten_to_canonical_case():
    """A lowercased variant of the retrieved credential (model normalization)
    must be corrected to the canonical observed spelling, even when the
    lowercased variant itself appears in evidence."""
    state = _mk_state(
        "log into the next level", "h",
        outputs=[README], evidence=[f"Retrieved bandit password: {LEVEL1.lower()}"])
    step = MissionStep(id=4, description="login", tool="sshpass",
                       command=f"sshpass -p '{LEVEL1.lower()}' ssh -o StrictHostKeyChecking=no bandit1@h 'cat ./-'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert f"sshpass -p '{LEVEL1}'" in step.command


def test_canonical_observed_password_not_rewritten_to_other_candidate():
    """A step already using the exact retrieved credential is left alone even
    when a newer (different) credential has been observed."""
    newer = "NEWERLevel2Credential123"
    state = _mk_state("log into level 3", "h",
                      outputs=[README, f"The password you are looking for is: {newer}"])
    step = MissionStep(id=3, description="login", tool="sshpass",
                       command=f"sshpass -p '{LEVEL1}' ssh -o StrictHostKeyChecking=no bandit1@h 'cat ./-'")
    _rewrite_unobtained_sshpass_password(step, state)
    assert f"sshpass -p '{LEVEL1}'" in step.command


def test_targetless_denial_does_not_embargo_targeted_sshpass():
    """A target-less denial (bare `sshpass` with no args) must not hard-block
    later sshpass steps aimed at a concrete host: the P3-B repeat guard only
    blocks strategies for the same tool+target."""
    planner = Planner()
    planner.failed_memory.remember(outcome_from_denial(
        GateDenied("sshpass requires a password and an ssh command"),
        argv=["sshpass"], target=""))
    probe = planner._memory_blocked(
        "sshpass",
        ["sshpass", "-p", "X", "ssh", "-p", "2220", "bandit1@bandit.labs.overthewire.org", "cat ./-"],
        "bandit.labs.overthewire.org:2220")
    assert probe is None


def test_targetless_denial_still_blocks_bare_sshpass_repeat():
    """The same target-less denial still blocks a repeat of the bare
    degenerate `sshpass` step itself."""
    planner = Planner()
    planner.failed_memory.remember(outcome_from_denial(
        GateDenied("sshpass requires a password and an ssh command"),
        argv=["sshpass"], target=""))
    probe = planner._memory_blocked("sshpass", ["sshpass"], "")
    assert probe is not None


def test_same_host_denial_blocks_repeat_targeted_step():
    """A denied strategy for the same host (hostname target) blocks a repeat
    aimed at that host — cross-target repeats are not blocked."""
    planner = Planner()
    planner.failed_memory.remember(outcome_from_denial(
        GateDenied("ProxyCommand is not allowed for sshpass"),
        argv=["sshpass", "-p", "X", "ssh", "-o", "ProxyCommand=nc", "bandit1@bandit.labs.overthewire.org"],
        target="bandit.labs.overthewire.org"))
    probe = planner._memory_blocked(
        "sshpass",
        ["sshpass", "-p", "X", "ssh", "-o", "ProxyCommand=nc", "bandit1@bandit.labs.overthewire.org"],
        "bandit.labs.overthewire.org:2220")
    assert probe is not None


def test_child_env_never_raises_gui_askpass_dialog():
    """The executor's child environment must force SSH_ASKPASS_REQUIRE=never,
    strip SSH_ASKPASS, and disable interactive git prompts so a headless
    `ssh` can never pop a GUI 'enter password' dialog on the desktop."""
    parent = {"DISPLAY": ":1", "WAYLAND_DISPLAY": "wayland-0",
              "SSH_ASKPASS": "/usr/bin/ssh-askpass", "PATH": "/usr/bin"}
    child = _child_env(parent)
    assert child["SSH_ASKPASS_REQUIRE"] == "never"
    assert "SSH_ASKPASS" not in child
    assert child["GIT_TERMINAL_PROMPT"] == "0"
    assert child["DISPLAY"] == ":1"


def test_run_subprocess_child_env_contains_askpass_guard():
    """End-to-end: a command spawned by run_subprocess observes the guard."""
    import asyncio
    from app.services.subprocess_runner import run_subprocess

    async def _run():
        return await run_subprocess(
            ["python3", "-c",
             "import os;print(os.environ.get('SSH_ASKPASS_REQUIRE'));print(os.environ.get('SSH_ASKPASS'))"],
            env={"PATH": os.environ.get("PATH", ""),
                 "SSH_ASKPASS": "/usr/bin/ssh-askpass", "DISPLAY": ":1"})
    res = asyncio.run(_run())
    assert "never" in res.get("output", "")
    assert "None" in res.get("output", "")
