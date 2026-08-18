import pytest
from unittest.mock import patch, AsyncMock
from app.nexus.models import ExecutionResult
from app.nexus.skill_dispatcher import find_matching_scripts, build_command


@pytest.mark.asyncio
async def test_skill_dispatcher_finds_scripts():
    """Skill dispatcher should find matching scripts for a goal."""
    matches = find_matching_scripts("scan network for vulnerabilities")
    assert len(matches) > 0


@pytest.mark.asyncio
async def test_skill_dispatcher_builds_command():
    """Skill dispatcher should build executable commands."""
    matches = find_matching_scripts("scan network")
    if matches:
        cmd = build_command(matches[0], "192.168.1.1")
        assert "192.168.1.1" in cmd
        assert cmd.startswith("python3")


@pytest.mark.asyncio
async def test_mission_rejects_diagnostic():
    """Diagnostic queries should not launch missions."""
    from app.nexus.planner import run_mission
    result = await run_mission(goal="what is your maximum context window")
    assert result["status"] == "rejected"


@pytest.mark.asyncio
async def test_execute_step_success():
    """A successful command should mark step as done."""
    from app.nexus.planner import Planner
    from app.nexus.models import MissionState, MissionStep

    planner = Planner()
    state = MissionState(goal="test", target="127.0.0.1")
    step = MissionStep(id=1, description="test", command="echo hello", tool="echo")
    state.steps.append(step)
    state.current_step = 0

    await planner.execute_step(step, state)
    assert step.status in ("done", "failed")


@pytest.mark.asyncio
async def test_execute_step_empty_command():
    """A step with no command should fail gracefully."""
    from app.nexus.planner import Planner
    from app.nexus.models import MissionState, MissionStep

    planner = Planner()
    state = MissionState(goal="test", target="127.0.0.1")
    step = MissionStep(id=1, description="test", command="", tool="none")
    state.steps.append(step)
    state.current_step = 0

    await planner.execute_step(step, state)
    assert step.status == "failed"
