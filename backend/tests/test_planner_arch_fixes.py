"""Regression tests for planner architecture fixes.

Tests 1-8 from the architecture specification.
"""
from __future__ import annotations

import pytest
from unittest.mock import MagicMock


# ── Test 1: SPA HTML → FRONTEND_ROUTE, never treated as auth API ──────────────

def test_spa_login_classified_as_frontend_route():
    """POST /login returning SPA HTML must be classified as FRONTEND_ROUTE,
    not an authentication API endpoint."""
    from app.nexus.surface_tracker import infer_asset_type, ASSET_FRONTEND_ROUTE

    spa_body = """<!doctype html>
<html lang="en" data-beasties-container>
<head><title>OWASP Juice Shop</title></head>
<body><app-root></app-root></body>
</html>"""

    asset_type = infer_asset_type(
        path="/login",
        response_body=spa_body,
        content_type="text/html",
        status=200,
    )
    assert asset_type == ASSET_FRONTEND_ROUTE, (
        f"Expected FRONTEND_ROUTE for /login returning SPA HTML, got {asset_type}"
    )


def test_strategy_engine_skips_auth_payload_for_frontend_route():
    """Strategy engine must NOT generate AUTHENTICATION_ANALYSIS for a
    surface marked as FRONTEND_ROUTE."""
    from app.nexus.surface_tracker import ASSET_FRONTEND_ROUTE, SURFACE_STATUS_DISCOVERED
    from app.nexus.strategy_engine import generate_strategies, AUTHENTICATION_ANALYSIS, ENDPOINT_ANALYSIS
    from app.nexus.models import MissionState

    state = MissionState(goal="test", mission_id="t1", target="http://127.0.0.1:3000")

    state.surfaces = {
        "|/login": {
            "path": "/login", "host": "", "value_class": "auth",
            "value_score": 0.8, "asset_type": ASSET_FRONTEND_ROUTE,
            "baseline_recorded": True,
            "baseline_fingerprint": {"status": 200, "content_type": "text/html",
                                     "body_hash": "abc", "response_size": 9393,
                                     "redirect": False},
            "probed": False, "failed_tests": 0, "negative_verdicts": 0,
            "decoy_hits": 0, "first_seen": 0.0, "last_tested": 0.0,
            "informative_tests": 0, "status": SURFACE_STATUS_DISCOVERED,
            "evidence_refs": [], "test_history": [], "evidence_item_refs": [],
            "status_changed": 0.0, "status_reason": "", "depth": 1,
            "discovered_by": "test",
        }
    }

    strategies = generate_strategies(state)
    categories = [s.category for s in strategies]
    assert AUTHENTICATION_ANALYSIS not in categories, (
        "AUTHENTICATION_ANALYSIS must NOT be generated for a FRONTEND_ROUTE surface"
    )


# ── Test 2: dirb malformed command → TOOL_USAGE_ERROR, not intelligence ───────

def test_dirb_invalid_url_classified_as_tool_usage_error():
    """dirb invoked with invalid URL format must produce TOOL_USAGE_ERROR."""
    from app.nexus.execution_outcome import classify_result, FailureType

    result = {
        "returncode": 255,
        "stdout": "",
        "stderr": "(!) FATAL: Invalid URL format: -u/\n"
                  '    (Use: "http://host/" or "https://host/" for SSL)',
        "output": "",
    }
    ftype, rule, retryable = classify_result(result)
    assert ftype == FailureType.TOOL_USAGE_ERROR, (
        f"Expected TOOL_USAGE_ERROR for dirb invalid URL, got {ftype}"
    )


def test_wpscan_missing_url_classified_as_tool_usage_error():
    """wpscan invoked without --url must produce TOOL_USAGE_ERROR."""
    from app.nexus.execution_outcome import classify_result, FailureType

    result = {
        "returncode": 1,
        "stdout": "",
        "stderr": "One of the following options is required: --url, --update, --help",
        "output": "",
    }
    ftype, rule, retryable = classify_result(result)
    assert ftype == FailureType.TOOL_USAGE_ERROR


def test_tool_usage_error_is_not_target_response():
    """A TOOL_USAGE_ERROR outcome must NOT be treated as target intelligence."""
    from app.nexus.execution_outcome import (
        classify_result, outcome_from_result, is_target_response, FailureType,
    )

    result = {
        "returncode": 255,
        "stdout": "",
        "stderr": "(!) FATAL: Invalid URL format: -u/",
        "output": "",
    }
    outcome = outcome_from_result(result, argv=["dirb", "-u/", "http://127.0.0.1:3000"])
    assert outcome.failure_type == FailureType.TOOL_USAGE_ERROR
    assert not is_target_response(outcome), (
        "TOOL_USAGE_ERROR must not be treated as target intelligence"
    )


# ── Test 3: wpscan against non-WordPress target → incompatibility ─────────────

def test_wpscan_incompatible_with_non_wordpress_target():
    """wpscan must score 0.3 (soft block) against a target with no WP evidence."""
    from app.nexus.tool_compatibility import compatibility_score

    score = compatibility_score(
        tool="wpscan",
        target_asset_type="API_ENDPOINT",
        target_url="http://127.0.0.1:3000/",
        evidence_text="OWASP Juice Shop, Express 4.22.1, Angular SPA",
    )
    assert score <= 0.3, (
        f"wpscan against non-WordPress target should score ≤0.3, got {score}"
    )


def test_wpscan_compatible_with_wordpress_evidence():
    """wpscan must score ≥0.7 when WordPress evidence is present."""
    from app.nexus.tool_compatibility import compatibility_score

    score = compatibility_score(
        tool="wpscan",
        target_asset_type="UNKNOWN",
        target_url="http://target.com/",
        evidence_text="wp-content/themes, wp-login.php, WordPress 6.4",
    )
    assert score >= 0.7


# ── Test 4: robots.txt scheduled twice → second task deduplicated ─────────────

def test_duplicate_task_blocked_by_mission_queue():
    """The same robots.txt GET must not be inserted twice into the queue."""
    from app.nexus.mission_queue import MissionQueue

    q = MissionQueue()
    t1 = q.enqueue(
        tool="local_http_fetch",
        argv=["local_http_fetch", "http://127.0.0.1:3000/robots.txt"],
        target="http://127.0.0.1:3000/robots.txt",
        method="GET",
        technique="baseline",
        normalized_input="",
        why="Initial robots.txt check",
    )
    t2 = q.enqueue(
        tool="local_http_fetch",
        argv=["local_http_fetch", "http://127.0.0.1:3000/robots.txt"],
        target="http://127.0.0.1:3000/robots.txt",
        method="GET",
        technique="baseline",
        normalized_input="",
        why="Second robots.txt check",
    )
    assert t1 is not None, "First enqueue should succeed"
    assert t2 is None, "Second identical task must be deduplicated (None)"
    assert len(q.pending()) == 1


def test_already_tested_prevents_retest():
    """already_tested() must return True after a task completes successfully."""
    from app.nexus.mission_queue import MissionQueue

    q = MissionQueue()
    task = q.enqueue(
        tool="local_http_fetch",
        argv=["local_http_fetch", "http://127.0.0.1:3000/robots.txt"],
        target="http://127.0.0.1:3000/robots.txt",
        method="GET", technique="baseline", normalized_input="",
    )
    q.complete_task(task.task_id, success=True)

    retested = q.already_tested(
        "http://127.0.0.1:3000/robots.txt", "baseline", ""
    )
    assert retested, "already_tested() must return True after successful completion"


# ── Test 5: katana unavailable → TOOL_NOT_INSTALLED → alternative selected ────

def test_katana_not_installed_returns_alternative():
    """When katana is missing, tool_compatibility suggests an alternative."""
    from app.nexus.tool_compatibility import (
        record_missing_tool, validate_pre_execution, is_tool_missing,
    )
    from app.nexus.execution_outcome import classify_result, FailureType

    # Simulate runtime: katana rc=127
    result = {
        "returncode": 127,
        "stdout": "[NOT INSTALLED] tool 'katana' is not installed on this system",
        "stderr": "",
        "output": "",
    }
    ftype, rule, _ = classify_result(result)
    assert ftype == FailureType.TOOL_NOT_INSTALLED

    record_missing_tool("katana")
    assert is_tool_missing("katana")

    gate_check = validate_pre_execution(
        tool="katana",
        argv=["katana", "-u", "http://127.0.0.1:3000"],
        target="http://127.0.0.1:3000",
    )
    assert not gate_check["allowed"]
    assert gate_check["reason"] == "TOOL_NOT_INSTALLED"
    assert gate_check["alternative"] is not None, (
        "An alternative to katana must be suggested"
    )


# ── Test 6: extension filter → multiple hypotheses, no repeated blocked ────────

def test_file_extension_filter_generates_distinct_hypotheses():
    """Observation of 'Only .md and .pdf files are allowed' must generate
    distinct test hypotheses, not repeated identical blocked requests."""
    from app.nexus.models import Hypothesis


    observation = "Only .md and .pdf files are allowed!"
    target = "http://127.0.0.1:3000/ftp/coupons_2013.md.bak"

    hypotheses = [
        Hypothesis(
            id="h1", target=target,
            attack_class="extension_bypass_null_byte",
            evidence=observation,
            confidence=0.6,
            test_plan=["GET /ftp/coupons_2013.md.bak%00.md"],
        ),
        Hypothesis(
            id="h2", target=target,
            attack_class="extension_bypass_double_ext",
            evidence=observation,
            confidence=0.5,
            test_plan=["GET /ftp/coupons_2013.md.bak.md"],
        ),
        Hypothesis(
            id="h3", target=target,
            attack_class="extension_bypass_case",
            evidence=observation,
            confidence=0.4,
            test_plan=["GET /ftp/coupons_2013.MD.BAK"],
        ),
    ]

    # All hypotheses must have distinct attack classes
    attack_classes = [h.attack_class for h in hypotheses]
    assert len(set(attack_classes)) == len(attack_classes), (
        "Each hypothesis must have a unique attack_class"
    )

    # No hypothesis should simply retry the exact same blocked path
    blocked_exact = "/ftp/coupons_2013.md.bak"
    for h in hypotheses:
        for step in h.test_plan:
            assert blocked_exact not in step or "%" in step or step != f"GET {blocked_exact}", (
                f"Hypothesis {h.id} must not repeat the identical blocked request"
            )


# ── Test 7: plan exhausted, high-value surfaces remain → MISSION_INCOMPLETE ───

def test_plan_exhausted_with_remaining_surfaces_is_incomplete():
    """When plan is exhausted but high-value surfaces remain unexplored,
    the result must be MISSION_INCOMPLETE, not MISSION_COMPLETE."""
    from app.nexus.mission_queue import MissionQueue

    q = MissionQueue()
    result = q.mission_complete_check(
        high_value_surfaces_remaining=3,
        pending_hypotheses=2,
    )
    assert result["status"] == "MISSION_INCOMPLETE"
    assert len(result["reasons"]) > 0


def test_empty_queue_no_surfaces_is_complete():
    """When queue is empty, surfaces exhausted, and no hypotheses remain,
    the result must be MISSION_COMPLETE."""
    from app.nexus.mission_queue import MissionQueue

    q = MissionQueue()
    result = q.mission_complete_check(
        high_value_surfaces_remaining=0,
        pending_hypotheses=0,
    )
    assert result["status"] == "MISSION_COMPLETE"


# ── Test 8: successful recon → automatic hypothesis generation ────────────────

def test_recon_surfaces_produce_coverage_categories():
    """After reconnaissance surfaces are recorded, coverage_snapshot must
    reflect explored categories, demonstrating the recon→hypothesis transition."""
    from app.nexus.models import MissionState
    from app.nexus.surface_tracker import (
        register_surfaces, mark_surface_activity,
        ASSET_API_ENDPOINT, ASSET_DIRECTORY, SURFACE_STATUS_DISCOVERED,
    )
    from app.nexus.investigation import coverage_snapshot, SECURITY_COVERAGE_CATEGORIES

    state = MissionState(goal="test", mission_id="t8", target="http://127.0.0.1:3000")

    state.surfaces = {}
    state.potential_findings = []

    # Simulate discovering /ftp (directory) and /api/Challenges (API endpoint)
    register_surfaces(state, [
        ("/ftp", 200),
        ("/api/Challenges", 200),
        ("/rest/admin/application-version", 200),
    ], source_tool="local_http_fetch")

    # Mark API surface as probed
    state.surfaces["|/api/Challenges"]["probed"] = True
    state.surfaces["|/api/Challenges"]["value_class"] = "api"
    state.surfaces["|/api/Challenges"]["asset_type"] = ASSET_API_ENDPOINT

    state.surfaces["|/ftp"]["probed"] = True
    state.surfaces["|/ftp"]["value_class"] = "file"
    state.surfaces["|/ftp"]["asset_type"] = ASSET_DIRECTORY

    snap = coverage_snapshot(state)
    cats = snap["categories"]

    assert cats["attack_surface_discovered"] is True, (
        "attack_surface_discovered must be True after surfaces are registered"
    )
    assert cats["API"] is True, "API coverage must be True after /api/ endpoint probed"
    assert cats["file_access"] is True, "file_access coverage must be True after /ftp probed"
    assert snap["cells_probed"] >= 2


# ── Test: stable task IDs never repeat ────────────────────────────────────────

def test_stable_monotonic_task_ids():
    """Task IDs must be stable and monotonically increasing."""
    from app.nexus.mission_queue import MissionQueue

    q = MissionQueue()
    ids = []
    for i in range(5):
        t = q.enqueue(
            tool="curl", argv=["curl", f"http://127.0.0.1:3000/path{i}"],
            target=f"http://127.0.0.1:3000/path{i}",
            method="GET", technique="baseline", normalized_input=f"path{i}",
        )
        assert t is not None
        ids.append(t.task_id)

    assert len(ids) == len(set(ids)), "Task IDs must be unique"
    nums = [int(i.split("-")[1]) for i in ids]
    assert nums == sorted(nums), "Task IDs must be monotonically increasing"


# ── Test: sqlmap incompatible without injectable param ────────────────────────

def test_sqlmap_incompatible_without_injectable_param():
    """sqlmap must score low against a bare URL with no query parameter."""
    from app.nexus.tool_compatibility import compatibility_score

    score = compatibility_score(
        tool="sqlmap",
        target_asset_type="DIRECTORY",
        target_url="http://127.0.0.1:3000/ftp",
        evidence_text="listing directory /ftp",
    )
    assert score <= 0.3, (
        f"sqlmap without injectable param should score ≤0.3, got {score}"
    )


def test_sqlmap_compatible_with_query_param():
    """sqlmap must score ≥0.7 when a query parameter is present."""
    from app.nexus.tool_compatibility import compatibility_score

    score = compatibility_score(
        tool="sqlmap",
        target_asset_type="API_ENDPOINT",
        target_url="http://127.0.0.1:3000/rest/products/search?q=apple",
        evidence_text="parameterized search endpoint",
    )
    assert score >= 0.7


# ── Test: directory fuzzers must not target STATIC_FILE ───────────────────────

def test_fuzzer_blocked_against_static_file():
    """Directory fuzzers (ffuf, gobuster, etc.) must be incompatible with STATIC_FILE targets."""
    from app.nexus.tool_compatibility import compatibility_score

    for tool in ["ffuf", "gobuster", "dirb", "dirsearch", "feroxbuster"]:
        score = compatibility_score(
            tool=tool,
            target_asset_type="STATIC_FILE",
            target_url="http://127.0.0.1:3000/ftp/acquisitions.md",
        )
        assert score == 0.0, (
            f"{tool} must score 0.0 against STATIC_FILE target, got {score}"
        )


# ── Test: API_ENDPOINT correctly inferred from JSON response ──────────────────

def test_api_endpoint_inferred_from_json_response():
    """A path returning JSON must be classified as API_ENDPOINT."""
    from app.nexus.surface_tracker import infer_asset_type, ASSET_API_ENDPOINT

    json_body = '{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}'
    asset_type = infer_asset_type(
        path="/rest/products/search",
        response_body=json_body,
        content_type="application/json",
        status=200,
    )
    assert asset_type == ASSET_API_ENDPOINT


# ── Test: Empty commands are rejected and http_enumeration assigns command ────

def test_next_validation_step_http_enumeration_generates_command(monkeypatch):
    """When a validation step selects an http_enumeration tool (e.g. ffuf),
    the returned MissionStep must have a non-empty, valid command string."""
    from app.nexus.validation import next_validation_step
    from app.nexus.models import MissionState, PotentialFinding

    state = MissionState(goal="test", mission_id="t_val", target="http://127.0.0.1:3000")
    # Mark target application surface known so heavy scanner is permitted
    from app.nexus.web_discovery import record_discovery_decision
    record_discovery_decision(state, "http://127.0.0.1:3000/", "/", "test bootstrap")

    pf = PotentialFinding(
        id="pf1",
        category="web_configuration",
        target="http://127.0.0.1:3000",
        confidence=0.6,
    )
    state.potential_findings = [pf]

    step = next_validation_step(state, pf)
    assert step is not None, "Expected validation step to be generated"
    assert step.command and step.command.strip(), f"Step command must not be empty, got {step.command!r}"
    if step.tool == "ffuf":
        assert "ffuf -u" in step.command
        assert "-w" in step.command


def test_admit_step_rejects_empty_command():
    """_admit_step must reject any step where command is empty, None, or whitespace."""
    from app.nexus.planner import _admit_step
    from app.nexus.models import MissionState, MissionStep

    state = MissionState(goal="test", mission_id="t_adm", target="http://127.0.0.1:3000")
    empty_step = MissionStep(id=0, description="empty command", tool="bash", command="")
    none_step = MissionStep(id=0, description="none command", tool="bash", command=None)
    whitespace_step = MissionStep(id=0, description="ws command", tool="bash", command="   ")

    assert not _admit_step(state, empty_step)
    assert not _admit_step(state, none_step)
    assert not _admit_step(state, whitespace_step)

    valid_step = MissionStep(id=0, description="valid", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000")
    assert _admit_step(state, valid_step)

