"""Regression coverage for the live planner preflight boundary.

The planner used to define ``preflight_check`` but never call it from the
actual execution path, so reflected steps could invoke tools with missing
wordlists.  This test proves the gate is not reached for that condition.
"""

import asyncio

from app.nexus.models import MissionState, MissionStep
from app.nexus.planner import Planner


def test_execute_step_blocks_missing_wordlist_before_exec_gate(monkeypatch):
    gate_calls = {"count": 0}

    async def fake_exec_gate(*args, **kwargs):
        gate_calls["count"] += 1
        return {"returncode": 0, "stdout": "should not run", "stderr": ""}

    monkeypatch.setattr("app.nexus.planner.exec_gate", fake_exec_gate)
    state = MissionState(goal="enumerate local web target", target="127.0.0.1:3000")
    step = MissionStep(
        id=1,
        tool="ffuf",
        description="directory enumeration",
        command=("ffuf -u http://127.0.0.1:3000/FUZZ -w "
                 "/tmp/aegiscore-missing-wordlist.txt"),
    )
    state.steps.append(step)

    asyncio.run(Planner().execute_step(step, state))

    assert gate_calls["count"] == 0
    assert step.status == "failed"
    assert step.outcome["policy_rule"] == "ARG_FILE_MISSING"
    assert "PREFLIGHT ARG_FILE_MISSING" in step.output
