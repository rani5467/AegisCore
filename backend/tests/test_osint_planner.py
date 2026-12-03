import pytest
import asyncio
from app.api.ai import extract_target_from_prompt
from app.nexus.target_resolver import resolve_target_pipeline
from app.nexus.planner import Planner, _generate_fallback_plan

def test_extract_target_osint():
    msg = "find me in the internet somwane his name is si tayeb toufik from algerai"
    # When no explicit target or default 127.0.0.1 was sent
    tgt = extract_target_from_prompt(msg, "")
    assert tgt == "osint_entity", f"Expected osint_entity, got {tgt}"

    tgt2 = extract_target_from_prompt(msg, "127.0.0.1")
    assert tgt2 == "osint_entity", f"Expected osint_entity, got {tgt2}"

def test_resolve_target_osint():
    goal = "find me in the internet somwane his name is si tayeb toufik from algerai"
    resolved = resolve_target_pipeline("osint_entity", goal)
    assert not resolved.is_unresolved, "OSINT target should not be unresolved"
    assert resolved.canonical_asset.protocol == "osint"
    assert resolved.canonical_asset.domain == "OSINT"
    assert resolved.execution_target == "osint_entity"

def test_fallback_plan_osint():
    goal = "find me in the internet somwane his name is si tayeb toufik from algerai"
    steps = _generate_fallback_plan(goal, "osint_entity")
    assert len(steps) >= 1
    tools = [s["tool"] for s in steps]
    assert "sherlock" in tools, f"Expected sherlock in tools, got {tools}"
    # Verify no local_http_fetch or loopback
    for s in steps:
        assert s["tool"] != "local_http_fetch"
        assert "127.0.0.1" not in s["command"]

@pytest.mark.asyncio
async def test_initial_plan_osint_no_loopback():
    planner = Planner(callback=None)
    goal = "find me in the internet somwane his name is si tayeb toufik from algerai"
    state = await planner.create_initial_plan(goal, "osint_entity")
    assert len(state.steps) >= 1
    for s in state.steps:
        # Crucial: Must NEVER inject local_http_fetch http://127.0.0.1
        assert s.command != "local_http_fetch http://127.0.0.1/", f"Invalid web step on OSINT: {s.command}"
        assert s.command != "local_http_fetch http://127.0.0.1/robots.txt", f"Invalid robots.txt on OSINT: {s.command}"
        assert s.command != "local_http_fetch http://127.0.0.1/sitemap.xml", f"Invalid sitemap.xml on OSINT: {s.command}"
        assert "127.0.0.1" not in s.command, f"Unexpected loopback in OSINT command: {s.command}"

def test_fallback_plan_web_uses_curl():
    steps = _generate_fallback_plan("Audit web application", "http://127.0.0.1:3000")
    assert len(steps) >= 1
    assert steps[0]["tool"] == "curl"
    assert steps[0]["command"].startswith("curl ")
    assert steps[2]["tool"] == "curl"
    assert steps[2]["command"].startswith("curl ")

