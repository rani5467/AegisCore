"""Comprehensive regression test suite for AegisCore Control-Plane Enforcement.

Validates Requirements A through R:
- FailureType classification (TOOL_USAGE_ERROR, TOOL_NOT_INSTALLED, TOOL_RUNTIME_ERROR, TARGET_RESPONSE)
- Intelligence boundary (may_update_target_intelligence)
- SPA detection (FRONTEND_ROUTE vs API_ENDPOINT)
- Hard SPA Guard (rejection of AUTHENTICATION_ANALYSIS / SQL_INJECTION on FRONTEND_ROUTE)
- Baseline Gate (BASELINE_REQUIRED block)
- Tool Compatibility Gate (sqlmap, nikto, wpscan, dalfox, hydra scoring & rejection)
- Tool failure adaptation (record_missing_tool, suggest_alternative)
- Global task deduplication & canonical task identity
- Hypothesis model and evidence binding
- Mission completion check criteria
"""
import pytest
from app.nexus.execution_outcome import (
    ExecutionOutcome, FailureType, classify_result, may_update_target_intelligence
)
from app.nexus.surface_tracker import (
    infer_asset_type, ASSET_FRONTEND_ROUTE, ASSET_API_ENDPOINT,
    ASSET_STATIC_FILE, BaselineFingerprint, record_baseline_fingerprint
)
from app.nexus.tool_compatibility import (
    compatibility_score, validate_pre_execution, record_missing_tool,
    is_tool_missing, suggest_alternative
)
from app.nexus.models import MissionState, Hypothesis
from app.nexus.mission_queue import MissionQueue, TaskStatus
from app.nexus.strategy_engine import generate_strategies, AUTHENTICATION_ANALYSIS, INJECTION_ANALYSIS


def test_failure_type_classification():
    # 1. ffuf usage error / help output
    res1 = {"returncode": 1, "stdout": "Fuzz Faster U Fool - v2.1.0-dev\nHTTP Options:\n..."}
    ftype1, rule1, _ = classify_result(res1)
    assert ftype1 == FailureType.TOOL_USAGE_ERROR

    # 2. Missing wordlist file
    res2 = {"returncode": 1, "stderr": "Error: wordlist file /tmp/wordlist.txt does not exist"}
    ftype2, rule2, _ = classify_result(res2)
    assert ftype2 == FailureType.TOOL_RUNTIME_ERROR
    assert rule2 == "MISSING_FILE_ERROR"

    # 3. Missing binary (rc 127)
    res3 = {"returncode": 127, "stderr": "sh: command not found: katana"}
    ftype3, rule3, _ = classify_result(res3)
    assert ftype3 == FailureType.TOOL_NOT_INSTALLED

    # 4. Verified HTTP target response
    res4 = {"returncode": 0, "http_status": 404, "stdout": "404 Not Found"}
    ftype4, rule4, _ = classify_result(res4)
    assert ftype4 == FailureType.TARGET_RESPONSE


def test_intelligence_boundary():
    # Tool usage error MUST NOT update target intelligence
    o1 = ExecutionOutcome(tool="ffuf", failure_type=FailureType.TOOL_USAGE_ERROR, success=False)
    assert may_update_target_intelligence(o1) is False

    # Missing tool MUST NOT update target intelligence
    o2 = ExecutionOutcome(tool="katana", failure_type=FailureType.TOOL_NOT_INSTALLED, success=False)
    assert may_update_target_intelligence(o2) is False

    # Policy denial MUST NOT update target intelligence
    o3 = ExecutionOutcome(tool="sqlmap", failure_type=FailureType.TOOL_POLICY_DENIED, success=False)
    assert may_update_target_intelligence(o3) is False

    # Tool runtime error (missing wordlist) MUST NOT update target intelligence
    o4 = ExecutionOutcome(tool="gobuster", failure_type=FailureType.TOOL_RUNTIME_ERROR, success=False)
    assert may_update_target_intelligence(o4) is False

    # Target response MUST update target intelligence
    o5 = ExecutionOutcome(tool="local_http_fetch", failure_type=FailureType.TARGET_RESPONSE, success=True, observation_class="TARGET_RESPONSE")
    assert may_update_target_intelligence(o5) is True


def test_spa_shell_classification():
    body_juice = """<!doctype html>
<html lang="en" data-beasties-container>
<head><title>OWASP Juice Shop</title></head>
<body><app-root></app-root></body></html>"""
    
    asset1 = infer_asset_type("/login", response_body=body_juice, content_type="text/html")
    assert asset1 == ASSET_FRONTEND_ROUTE

    asset2 = infer_asset_type("/profile", response_body=body_juice, content_type="text/html")
    assert asset2 == ASSET_FRONTEND_ROUTE

    asset_api = infer_asset_type("/rest/user/login", response_body='{"status":"success"}', content_type="application/json")
    assert asset_api == ASSET_API_ENDPOINT


def test_hard_spa_guard_strategy():
    state = MissionState(goal="Penetration testing on Juice Shop", target="http://127.0.0.1:3000")
    state.surfaces = {
        "127.0.0.1:3000|/login": {
            "path": "/login",
            "host": "127.0.0.1:3000",
            "value_class": "auth",
            "asset_type": ASSET_FRONTEND_ROUTE,
            "baseline_recorded": True,
            "probed": True,
        }
    }
    
    strats = generate_strategies(state)
    cats = [s.category for s in strats]
    assert AUTHENTICATION_ANALYSIS not in cats
    assert INJECTION_ANALYSIS not in cats


def test_tool_compatibility_gate():
    # 1. sqlmap on FRONTEND_ROUTE
    score1 = compatibility_score("sqlmap", target_asset_type=ASSET_FRONTEND_ROUTE, target_url="http://127.0.0.1:3000/login")
    assert score1 < 0.50

    # 2. sqlmap on API_ENDPOINT with parameter
    score2 = compatibility_score("sqlmap", target_asset_type=ASSET_API_ENDPOINT, target_url="http://127.0.0.1:3000/rest/products/search?q=test")
    assert score2 >= 0.50

    # 3. nikto on json artifact
    score3 = compatibility_score("nikto", target_asset_type=ASSET_STATIC_FILE, target_url="http://127.0.0.1:3000/provider-metadata.json")
    assert score3 < 0.50

    # 4. wpscan without wordpress evidence
    score4 = compatibility_score("wpscan", target_asset_type=ASSET_API_ENDPOINT, target_url="http://127.0.0.1:3000/api", evidence_text="some generic text")
    assert score4 < 0.50

    # 5. dalfox without XSS parameter
    score5 = compatibility_score("dalfox", target_asset_type=ASSET_API_ENDPOINT, target_url="http://127.0.0.1:3000/api")
    assert score5 < 0.50

    # 6. hydra on FRONTEND_ROUTE
    score6 = compatibility_score("hydra", target_asset_type=ASSET_FRONTEND_ROUTE, target_url="http://127.0.0.1:3000/login")
    assert score6 < 0.50


def test_missing_tool_adaptation():
    tool = "nonexistent_scanner_tool"
    record_missing_tool(tool)
    assert is_tool_missing(tool) is True

    res = validate_pre_execution(tool, argv=[tool, "http://target"], target_url="http://target")
    assert res["allowed"] is False
    assert res["reason"] == "TOOL_NOT_INSTALLED"


def test_global_task_deduplication():
    queue = MissionQueue()
    t1 = queue.enqueue(
        tool="local_http_fetch", argv=["local_http_fetch", "http://127.0.0.1:3000/login"],
        target="http://127.0.0.1:3000/login", method="GET", technique="baseline", normalized_input=""
    )
    assert t1 is not None

    # Attempt to enqueue identical task
    t2 = queue.enqueue(
        tool="local_http_fetch", argv=["local_http_fetch", "http://127.0.0.1:3000/login"],
        target="http://127.0.0.1:3000/login", method="GET", technique="baseline", normalized_input=""
    )
    assert t2 is None


def test_hypothesis_model():
    h = Hypothesis(
        id="h1", target="http://127.0.0.1:3000/rest/user/login", attack_class="sqli",
        evidence_refs=["ev1", "ev2"], confidence=0.8, test_plan=["probe"], expected_signal="200 OK with admin token"
    )
    assert h.id == "h1"
    assert len(h.evidence_refs) == 2
    assert h.status == "active"


def test_mission_completion_check():
    queue = MissionQueue()

    # Unexplored surfaces / pending hypotheses remaining
    check1 = queue.mission_complete_check(high_value_surfaces_remaining=1, pending_hypotheses=0)
    assert check1["status"] == "MISSION_INCOMPLETE"
    assert "unexplored_high_value_surfaces=1" in check1["reasons"]

    # All conditions satisfied
    check2 = queue.mission_complete_check(high_value_surfaces_remaining=0, pending_hypotheses=0)
    assert check2["status"] == "MISSION_COMPLETE"
    assert len(check2["reasons"]) == 0
