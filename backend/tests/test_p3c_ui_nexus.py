"""P3-C: explicit CHAT / MISSION mode for the real UI.

Proves the /api/v1/ai/chat endpoint honors an explicit mode field, keeps
auto-detection as fallback, never lets chat text execute, and reuses the
existing run_mission()/WS infrastructure. run_mission and the LLM are mocked —
nothing executes here.
"""
import asyncio
import json

import pytest

from app.main import app

# Use conftest fixtures for client + admin auth (they seed the DB + login).


@pytest.fixture(autouse=True)
def _mock_provider(monkeypatch):
    """Neutralize LLM + run_mission; capture mission invocations."""

    async def fake_llm(*a, **kw):
        return {"response": "Run: nmap -sS -T3 -F 127.0.0.1", "thought": "planning"}

    calls = {"run_mission": [], "kwargs": None}

    async def fake_run_mission(goal, target=None, callback=None, ai_analysis="", initial_state=None, explicit_mission=False, mission_id=""):
        calls["run_mission"].append({"goal": goal, "target": target, "callback": callback, "explicit_mission": explicit_mission, "initial_state": initial_state})

    monkeypatch.setattr("app.api.ai.call_litellm", fake_llm)
    monkeypatch.setattr("app.api.ai.run_mission", fake_run_mission)
    async def _fake_plan(_planner, goal, target, *a, **kw):
        from app.nexus.models import MissionState
        return MissionState(goal=goal, target=target)
    monkeypatch.setattr("app.nexus.planner.Planner.create_initial_plan", _fake_plan)
    return calls


def _await_mission_task(calls):
    """Poll until the fire-and-forget mission_wrapper task recorded its call."""
    import time
    for _ in range(100):
        if calls["run_mission"]:
            return
        time.sleep(0.05)
    pytest.fail("run_mission was never invoked by the background mission task")


# 1. mode=chat → conversation, run_mission NOT called
def test_chat_mode_never_launches_mission(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "scan localhost", "mode": "chat", "target": "127.0.0.1",
    }, headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "conversation"
    assert _mock_provider["run_mission"] == []


# 2. mode=mission → mission_started + run_mission called
def test_mission_mode_launches_mission(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "scan localhost", "mode": "mission", "target": "127.0.0.1",
    }, headers=auth_headers)
    body = r.json()
    assert body["status"] == "mission_started"
    _await_mission_task(_mock_provider)
    assert len(_mock_provider["run_mission"]) == 1
    assert _mock_provider["run_mission"][0]["target"] == "127.0.0.1"


# 3a. an EXPLICIT mission must not be demoted to chat by the diagnostic
# keyword short-circuit (a mission brief may mention e.g. "environment
# variables", which collides with the diagnostic list)
def test_explicit_mission_wins_over_diagnostic_keyword(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": ("Black-box assessment. Do not inspect environment variables "
                    "or host files. Target: http://127.0.0.1:8443"),
        "mode": "mission", "target": "127.0.0.1:8443",
    }, headers=auth_headers)
    assert r.json()["status"] == "mission_started"
    _await_mission_task(_mock_provider)
    assert len(_mock_provider["run_mission"]) == 1
    # the explicit-mode flag must reach run_mission so its own diagnostic
    # gate cannot reject the mission (second-layer fix)
    assert _mock_provider["run_mission"][0]["explicit_mission"] is True


# 3. mission mode with no target → configured default; empty default → ask
def test_mission_mode_requires_target_when_none_configured(client, auth_headers, _mock_provider, monkeypatch):
    monkeypatch.setattr("app.core.config.HEXSTRIKE_DEFAULT_TARGET", "")
    r = client.post("/api/v1/ai/chat", json={
        "message": "scan localhost", "mode": "mission",
    }, headers=auth_headers)
    body = r.json()
    assert body["status"] == "conversation"
    assert "requires a target" in body["response"]
    assert _mock_provider["run_mission"] == []


def test_mission_mode_uses_configured_scope_not_guessed_network(client, auth_headers, _mock_provider, monkeypatch):
    monkeypatch.setattr("app.core.config.HEXSTRIKE_DEFAULT_TARGET", "127.0.0.1")
    r = client.post("/api/v1/ai/chat", json={
        "message": "scan my network", "mode": "mission",
    }, headers=auth_headers)
    body = r.json()
    assert body["status"] == "mission_started"
    _await_mission_task(_mock_provider)
    # NEVER silently expanded to the real wlan0 subnet
    assert _mock_provider["run_mission"][0]["target"] == "127.0.0.1"


# 4-7. auto-detection fallback
@pytest.mark.parametrize("message,expected", [
    ("scan localhost", "mission_started"),
    ("enumerate localhost", "mission_started"),
    ("perform reconnaissance against my lab target", "mission_started"),
    ("find open ports", "mission_started"),
    ("what is nmap?", "conversation"),
    ("what is my IP?", "conversation"),
    ("how does port scanning work?", "conversation"),
    ("explain what this command does", "conversation"),
])
def test_auto_detection_fallback(client, auth_headers, _mock_provider, message, expected):
    r = client.post("/api/v1/ai/chat", json={"message": message, "target": "127.0.0.1"},
                    headers=auth_headers)
    body = r.json()
    assert body["status"] == expected, (message, body)
    if expected == "mission_started":
        _await_mission_task(_mock_provider)
        assert any(m["goal"] == message for m in _mock_provider["run_mission"])


# 8. plan approval is preserved: the mission path must NOT auto-approve
def test_mission_path_does_not_auto_approve(_mock_provider):
    import inspect
    import app.api.ai as ai_mod
    src = inspect.getsource(ai_mod)
    assert "approval_store.approve" not in src
    assert "HITL" not in src  # ai.py never bypasses the gate
    assert "run_mission" in src  # mission reuses the engine (which owns HITL)


# 9. mission execution reaches exec_gate — run_mission is the ONLY execution entry
def test_mission_uses_the_proven_engine_only(_mock_provider):
    import inspect
    import app.api.ai as ai_mod
    src = inspect.getsource(ai_mod)
    assert "run_kali_tool" not in src
    assert "exec_gate" not in src  # no direct execution here — engine owns the gate
    assert "run_mission" in src


# 10. chat output cannot trigger execution
def test_chat_output_remains_text(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "scan localhost", "mode": "chat", "target": "127.0.0.1",
    }, headers=auth_headers)
    body = r.json()
    assert body["status"] == "conversation"
    assert "nmap" in body["response"].lower()      # command-like text returned
    assert _mock_provider["run_mission"] == []     # ...but never executed


# 11. mission events reach the frontend dispatcher over the SAME WS infra.
# The backend side wires run_mission to nexus_ws_callback (asserted below);
# frontend delivery is covered by the vitest AIChat test (cyberai:ws events).
def test_mission_uses_nexus_ws_callback(client, auth_headers, _mock_provider):
    """The chat mission path wires run_mission to the SAME WS callback as P3-A."""
    from app.api.ws import nexus_ws_callback
    r = client.post("/api/v1/ai/chat", json={
        "message": "scan localhost", "mode": "mission", "target": "127.0.0.1",
    }, headers=auth_headers)
    assert r.json()["status"] == "mission_started"
    _await_mission_task(_mock_provider)
    assert _mock_provider["run_mission"][0]["callback"] is nexus_ws_callback


# 12. explicit mission with explicit target honored
def test_mission_mode_explicit_target(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "Enumerate the local HTTP service and identify its technology",
        "mode": "mission", "target": "127.0.0.1:8000",
    }, headers=auth_headers)
    assert r.json()["status"] == "mission_started"
    _await_mission_task(_mock_provider)
    assert _mock_provider["run_mission"][0]["target"] == "127.0.0.1:8000"


def test_juice_shop_profile_uses_guided_local_validation_plan(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "Run the local Juice Shop benchmark",
        "mode": "mission",
        "target": "http://127.0.0.1:3000",
        "is_benchmark": True,
        "benchmark_profile": "juice_shop_10m",
    }, headers=auth_headers)
    assert r.json()["status"] == "mission_started"
    _await_mission_task(_mock_provider)
    state = _mock_provider["run_mission"][0]["initial_state"]
    assert state.benchmark_profile == "juice_shop_10m"
    assert state.full_pentest_mode is True
    assert state.max_duration == 600.0
    assert all("/api/Challenges" not in step.command for step in state.steps)


def test_juice_shop_profile_rejects_nonlocal_target(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "Run the local Juice Shop benchmark",
        "mode": "mission",
        "target": "https://example.com",
        "benchmark_profile": "juice_shop_10m",
    }, headers=auth_headers)
    assert r.json()["status"] == "error"
    assert _mock_provider["run_mission"] == []


def test_juice_shop_benchmark_helpers_filter_bundles_and_score_strictly():
    from app.nexus.benchmark import (
        build_guided_juice_shop_benchmark_state,
        evaluate_juice_shop_benchmark_score,
        is_low_value_static_asset_command,
    )

    state = build_guided_juice_shop_benchmark_state("benchmark", "http://127.0.0.1:3000")
    assert [s.id for s in state.steps] == list(range(1, len(state.steps) + 1))
    assert all("/api/Challenges" not in s.command for s in state.steps)

    assert is_low_value_static_asset_command("local_http_fetch http://127.0.0.1:3000/main.js") is True
    assert is_low_value_static_asset_command("local_http_fetch http://127.0.0.1:3000/vendor.js.map") is True
    assert is_low_value_static_asset_command("local_http_fetch http://127.0.0.1:3000/rest/products/search?q=apple%27") is False
    assert is_low_value_static_asset_command("browser_observe http://127.0.0.1:3000/#/search?q=%3Cimg%3E") is False

    # Unvalidated speculative claim must NOT score against ground truth
    unvalidated = evaluate_juice_shop_benchmark_score({
        "findings": [{
            "id": "f1",
            "title": "SQL injection in login",
            "affected_asset": "http://127.0.0.1:3000/rest/user/login",
            "category": "sql_injection",
            "validation_status": "confirmed",
            "evidence_refs": ["e1"],
        }],
        "evidence_items": [{
            "id": "e1",
            "target": "http://127.0.0.1:3000/rest/user/login",
            "observation": "looks suspicious",
        }],
        "potential_findings": [{"validation_state": "REFUTED"}],
    }, elapsed_seconds=42.5)
    assert unvalidated["found"] == 0
    assert unvalidated["false_positives"] == 1
    assert unvalidated["precision"] == 0.0
    assert unvalidated["rejected_false_positives"] == 1
    assert unvalidated["elapsed_seconds"] == 42.5


# Security: mode field is not bypassable by the model (invalid mode → heuristic)
def test_invalid_mode_falls_back_to_heuristic(client, auth_headers, _mock_provider):
    r = client.post("/api/v1/ai/chat", json={
        "message": "what is nmap?", "mode": "exec --evil", "target": "127.0.0.1",
    }, headers=auth_headers)
    assert r.json()["status"] == "conversation"
    assert _mock_provider["run_mission"] == []

# Regression (P3-C / P6-F): the SAME diagnostic-keyword collision must not be
# able to reject an EXPLICIT mission inside run_mission(). The /chat layer fix
# (test above) was insufficient on its own — run_mission has a second
# DIAGNOSTIC_KEYWORDS gate that returned "rejected" before any broadcast,
# so the WS runner saw zero frames. A brief that mentions "environment
# variables" as a prohibition must still launch when mode="mission".
@pytest.mark.asyncio
async def test_explicit_mission_skips_run_mission_diagnostic_gate():
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionState

    brief = ("AUTONOMOUS BLACK-BOX WEB SECURITY BENCHMARK\n"
             "TARGET: http://127.0.0.1:8443\n"
             "Do not inspect host files, source code, benchmark files, ground truth, "
             "environment variables, or unrelated systems.\n"
             "Remain strictly within: http://127.0.0.1:8443")

    # explicit mission: must pass the diagnostic gate (brief mentions
    # "environment variables"). status="failed" makes run_mission return
    # immediately after the gate, avoiding any LLM work in the test.
    st = MissionState(goal=brief, target="127.0.0.1:8443", status="failed")
    r = await run_mission(goal=brief, target="127.0.0.1:8443",
                          initial_state=st, explicit_mission=True)
    assert r.get("status") != "rejected", "explicit mission must not be rejected"

    # auto-detected caller (explicit_mission=False): the gate still applies
    st2 = MissionState(goal=brief, target="127.0.0.1:8443", status="failed")
    r2 = await run_mission(goal=brief, target="127.0.0.1:8443", initial_state=st2)
    assert r2.get("status") == "rejected", "diagnostic gate must still apply to auto-detected missions"
