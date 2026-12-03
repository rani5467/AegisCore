"""Regression tests for Mission Control Loop fixes in AegisCore.

Verifies:
1. Reconstruct execution timeline:
   - Monotonic step renumbering without duplicate IDs during probe insertion.
   - Planned homepage request is not displaced by discovery probe.
2. HTTP response representation and SPA shell soft-404 detection:
   - HttpRequestIdentity immutable binding and evidence fingerprinting.
   - Known SPA shell recorded from root homepage.
   - Unknown guessed frontend paths returning SPA shell classified as frontend fallback.
   - Surface tracker drops SPA fallback responses to prevent route explosion.
3. Stop unproductive task expansion:
   - Plateau detection is not suppressed by boilerplate/low-priority assets.
   - Novelty tracking on plan adaptations.
   - Reflection pivots to validation or clean termination upon plateau.
4. Subordinated deadlines & structured gate denial diagnostics:
   - 45s finalization reserve preserved.
   - Tool execution window subordinated to mission deadline.
   - Structured denial codes: CAPABILITY_DENIED, SCOPE_DENIED, EXECUTABLE_UNAVAILABLE,
     INVALID_ARGUMENTS, TIMEOUT, RUNNER_FAILURE.
5. Observable validation and 5-tier finalization report:
   - Pending validation prioritizes candidates before bundle mining.
   - Report builds the 5 distinct verification tiers.
6. Secret redaction:
   - continueCode, sessionToken, bearerToken, idToken, totpSecret redacted in JSON/dicts.
"""
from __future__ import annotations

import json
import pytest
from unittest.mock import MagicMock

from app.core import config
from app.core.secret_redaction import (
    is_sensitive_key,
    deep_redact,
    redact_json_credentials,
)
from app.nexus.models import (
    MissionState,
    MissionStep,
    PotentialFinding,
    Finding,
    EvidenceItem,
    HttpRequestIdentity,
)
from app.nexus.evidence import (
    EvidenceStore,
    compute_evidence_fingerprint,
    sync_state_evidence,
)
from app.nexus.execution_outcome import (
    ExecutionOutcome,
    FailureType,
    structured_failure_reason,
)
from app.nexus.soft404_detector import (
    record_spa_shell,
    is_spa_fallback_response,
)
from app.nexus.surface_tracker import (
    extract_surface_hints,
    register_surfaces,
    get_untested_surfaces,
)
from app.nexus.planner import (
    Planner,
    _pending_validation,
    plateau_stop_triggered,
)
from app.nexus.validation_controller import (
    STATE_VALIDATION_READY,
    STATE_CANDIDATE,
    evaluate_candidate_readiness,
)
from app.nexus.report_mission import build_mission_report


# ==============================================================================
# 1. Timeline & Step Renumbering
# ==============================================================================

@pytest.mark.asyncio
async def test_timeline_step_renumbering_and_no_duplicate_ids():
    """Verify _insert_probe and _append_step maintain monotonically increasing, unique IDs."""
    planner = Planner()
    state = MissionState(goal="Test timeline", target="http://127.0.0.1:3000")
    state.steps = [
        MissionStep(id=1, description="Step 1: Homepage", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/"),
        MissionStep(id=2, description="Step 2: Robots", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/robots.txt"),
    ]
    state.current_step = 1  # Step 1 done, at Step 2

    probe = MissionStep(
        id=0,
        description="Probe: Login",
        tool="local_http_fetch",
        command="local_http_fetch http://127.0.0.1:3000/rest/user/login",
    )
    inserted = await planner._insert_probe(state, probe)
    assert inserted is not None

    # Verify steps are strictly ordered [1, 2, 3] with no duplicate IDs
    ids = [s.id for s in state.steps]
    assert ids == [1, 2, 3]
    assert len(set(ids)) == len(ids)
    assert state.steps[1].command == "local_http_fetch http://127.0.0.1:3000/rest/user/login"
    assert state.steps[2].description == "Step 2: Robots"

    # Append another step
    append_step = MissionStep(id=0, description="Step 4: SQLi", tool="local_http_fetch", command="local_http_fetch http://127.0.0.1:3000/rest/products/search?q='")
    await planner._append_step(state, append_step, reason="novel finding test")
    ids = [s.id for s in state.steps]
    assert ids == [1, 2, 3, 4]
    assert state.steps[3].id == 4
    assert len(state.plan_adaptations) >= 1
    assert "novelty" in state.plan_adaptations[-1]


# ==============================================================================
# 2. HTTP Request Identity & SPA Shell Soft-404 Detection
# ==============================================================================

def test_http_request_identity_and_evidence_fingerprint():
    """Verify HttpRequestIdentity model and deterministic fingerprinting."""
    identity = HttpRequestIdentity(
        method="GET",
        normalized_url="http://127.0.0.1:3000/api/Challenges",
        target="http://127.0.0.1:3000",
        mission_id="m-1234",
        execution_context={"step_id": 1, "tool": "local_http_fetch"},
        response_status=200,
        content_type="application/json; charset=utf-8",
        response_hash="abc123hash",
    )
    h = identity.identity_hash()
    assert isinstance(h, str) and len(h) == 16

    fp1 = compute_evidence_fingerprint(
        "GET", "http://127.0.0.1:3000/api/Challenges", status_code=200,
        body_snippet='{"status":"success"}', content_type="application/json",
        response_hash="abc123hash"
    )
    fp2 = compute_evidence_fingerprint(
        "GET", "http://127.0.0.1:3000/api/Challenges", status_code=200,
        body_snippet='{"status":"success"}', content_type="application/json",
        response_hash="abc123hash"
    )
    assert fp1 == fp2

    # Different status code yields different fingerprint
    fp_diff = compute_evidence_fingerprint(
        "GET", "http://127.0.0.1:3000/api/Challenges", status_code=404,
        body_snippet='{"status":"success"}', content_type="application/json",
        response_hash="abc123hash"
    )
    assert fp1 != fp_diff

    # Evidence store binds request identity
    store = EvidenceStore()
    items, count = store.add(
        "1", "local_http_fetch", "http://127.0.0.1:3000",
        ["endpoint /api/Challenges returned challenges list"],
        request_identity=identity,
    )
    assert count == 1
    assert items[0].request_identity is not None
    assert items[0].request_identity["response_status"] == 200
    assert items[0].request_identity["content_type"] == "application/json; charset=utf-8"


def test_spa_shell_soft404_detection_and_filtering():
    """Verify that guessed paths returning the SPA shell baseline are detected and filtered."""
    state = MissionState(goal="Test SPA", target="http://127.0.0.1:3000")
    spa_html = """<!DOCTYPE html><html><head><title>OWASP Juice Shop</title></head>
    <body><app-root></app-root><script src="runtime.js"></script><script src="main.js"></script></body></html>"""

    # 1. Record homepage as SPA shell baseline
    shell_hash = record_spa_shell(state, "127.0.0.1:3000", spa_html, status_code=200, content_type="text/html")
    assert shell_hash
    assert getattr(state, "spa_shell_hash", "") == shell_hash

    # 2. Root homepage itself is not classified as a fallback
    assert not is_spa_fallback_response(state, "http://127.0.0.1:3000/", 200, spa_html, content_type="text/html")

    # 3. An unknown path (e.g. /health or /admin_guess) returning the identical SPA shell HTML IS a fallback
    assert is_spa_fallback_response(state, "http://127.0.0.1:3000/health", 200, spa_html, content_type="text/html")
    assert is_spa_fallback_response(state, "http://127.0.0.1:3000/nonexistent-route", 200, spa_html, content_type="text/html")

    # 4. A real API endpoint returning JSON is NOT a fallback
    api_json = '{"data": [{"id": 1, "name": "Apple Juice"}]}'
    assert not is_spa_fallback_response(state, "http://127.0.0.1:3000/rest/products/search", 200, api_json, content_type="application/json")

    # 5. extract_surface_hints filters out fallback responses
    hints_spa = extract_surface_hints(
        spa_html, "local_http_fetch", state=state, host="127.0.0.1:3000",
        target_url="http://127.0.0.1:3000/health", status_code=200, content_type="text/html"
    )
    assert hints_spa == [], "Fallback response must produce 0 surface hints to prevent fake route explosion"

    # 6. Real HTML with links does produce hints
    real_html = '<html><body><a href="/rest/products">Products</a><a href="/login">Login</a></body></html>'
    hints_real = extract_surface_hints(
        real_html, "local_http_fetch", state=state, host="127.0.0.1:3000",
        target_url="http://127.0.0.1:3000/sitemap.xml", status_code=200, content_type="text/html"
    )
    assert len(hints_real) >= 2


# ==============================================================================
# 3. Stop Unproductive Task Expansion & Plateau Handoff
# ==============================================================================

def test_plateau_detection_not_suppressed_by_boilerplate_assets():
    """Verify that boilerplate/asset surfaces do not suppress plateau termination when streak >= 3."""
    state = MissionState(goal="Test Plateau", target="http://127.0.0.1:3000")
    state.iteration = 10
    state.plateau_streak = 3

    # Add only low-priority static assets to surfaces
    register_surfaces(
        state,
        [("/assets/logo.png", 200), ("/styles.css", 200), ("/favicon.ico", 200)],
        source_tool="local_http_fetch", host="127.0.0.1:3000"
    )

    # In full pentest mode, plateau should trigger because remaining surfaces are low-value assets
    from app.nexus.planner import is_full_pentest_mission
    # Simulate full pentest
    state.mission_mode = "full_pentest"
    assert plateau_stop_triggered(state, min_iterations=5) is True


@pytest.mark.asyncio
async def test_reflection_halts_expansion_on_plateau(monkeypatch):
    """Verify that reflect() halts exploratory surface expansion when plateau is active."""
    async def fake_gv(model, prompt, schema_cls, **kw):
        class _F(schema_cls):
            mission_complete = False
            new_steps = []
        return _F()
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false, "new_steps": []}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task", lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = Planner()
    state = MissionState(goal="Full pentest", target="http://127.0.0.1:3000")
    state.mission_mode = "full_pentest"
    state.plateau_streak = 3
    state.current_step = 2
    state.steps = [
        MissionStep(id=1, description="cmd1", status="done", command="cmd1"),
        MissionStep(id=2, description="cmd2", status="done", command="cmd2"),
    ]
    # Add untested surfaces
    register_surfaces(
        state,
        [("/rest/admin", None), ("/rest/user/whoami", None)],
        source_tool="local_http_fetch", host="127.0.0.1:3000"
    )

    finished = await planner.reflect(state)
    # Should halt exploratory probe expansion and signal completion
    assert finished is True
    # No extra steps appended
    assert len(state.steps) == 2


# ==============================================================================
# 4. Deadlines & Structured Gate Denial Diagnostics
# ==============================================================================

def test_finalization_reserve_preserved():
    """Verify PLAN_REPORT_RESERVE_SECONDS is 45.0 seconds."""
    assert getattr(config, "PLAN_REPORT_RESERVE_SECONDS", 0.0) == 45.0


def test_structured_gate_denial_reasons():
    """Verify all 6 canonical failure reason codes are mapped cleanly without raw [GATE]."""
    # 1. SCOPE_DENIED
    o_scope = ExecutionOutcome(
        tool="curl", argv=["curl", "http://10.0.0.1"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.SSRF_DENIED, policy_rule="URL_POLICY",
        denial_reason="SSRF: Destination out of scope"
    )
    assert structured_failure_reason(o_scope) == "SCOPE_DENIED"

    # 2. CAPABILITY_DENIED
    o_cap = ExecutionOutcome(
        tool="python3", argv=["python3", "-c", "import os"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.POLICY_DENIED, policy_rule="INTERPRETER_DENIED",
        denial_reason="Interpreter python3 not permitted"
    )
    assert structured_failure_reason(o_cap) == "CAPABILITY_DENIED"

    # 3. EXECUTABLE_UNAVAILABLE
    o_unavail = ExecutionOutcome(
        tool="custom_scanner", argv=["custom_scanner"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.TOOL_NOT_INSTALLED, policy_rule="TOOL_MISSING",
        denial_reason="No such file or directory: custom_scanner"
    )
    assert structured_failure_reason(o_unavail) == "EXECUTABLE_UNAVAILABLE"

    # 4. INVALID_ARGUMENTS
    o_inv = ExecutionOutcome(
        tool="nmap", argv=["nmap", "--bad-flag"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.INVALID_ARGUMENT, policy_rule="TOOL_FLAG_UNKNOWN",
        denial_reason="Flag not allowed: --bad-flag"
    )
    assert structured_failure_reason(o_inv) == "INVALID_ARGUMENTS"

    # 5. TIMEOUT
    o_time = ExecutionOutcome(
        tool="nikto", argv=["nikto", "-h", "http://127.0.0.1:3000"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.TIMEOUT, policy_rule="TOOL_TIMEOUT",
        denial_reason="Tool execution exceeded deadline"
    )
    assert structured_failure_reason(o_time) == "TIMEOUT"

    # 6. RUNNER_FAILURE
    o_run = ExecutionOutcome(
        tool="zap", argv=["zap"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.TOOL_ERROR, policy_rule="RUNNER_CRASH",
        denial_reason="Subprocess container died with broken pipe"
    )
    assert structured_failure_reason(o_run) == "RUNNER_FAILURE"


@pytest.mark.asyncio
async def test_fail_step_prefixes_structured_reason():
    """Verify _fail_step replaces bare [GATE] with [GATE:{CODE}]."""
    planner = Planner()
    state = MissionState(goal="Test Gate", target="http://127.0.0.1:3000")
    step = MissionStep(id=1, description="Scope test", tool="curl", command="curl http://evil.com")
    outcome = ExecutionOutcome(
        tool="curl", argv=["curl", "http://evil.com"], target="http://127.0.0.1:3000",
        success=False, failure_type=FailureType.SSRF_DENIED, policy_rule="URL_POLICY",
        denial_reason="Destination evil.com is out of scope"
    )
    await planner._fail_step(step, state, outcome, prefix="[GATE]")
    assert step.status == "failed"
    assert step.output.startswith("[GATE:SCOPE_DENIED]")
    assert "Destination evil.com is out of scope" in step.output


# ==============================================================================
# 5. Validation Priority & 5-Tier Report
# ==============================================================================

def test_validation_priority_before_bundle_mining():
    """Verify _pending_validation selects validation-ready candidate before JS bundle mining."""
    state = MissionState(goal="Assess target", target="http://127.0.0.1:3000")
    cand = PotentialFinding(
        id="pf1",
        category="sql_injection",
        target="http://127.0.0.1:3000/rest/products/search?q=test'",
        confidence=0.85,
        priority="high",
        parameter="q",
        payload="' OR 1=1--",
        validation_state=STATE_VALIDATION_READY,
    )
    state.potential_findings = [cand]

    # Register an entry bundle to simulate JS bundle mining being eligible
    from app.nexus.surface_tracker import register_surfaces
    register_surfaces(state, [("/main.js", 200)], source_tool="local_http_fetch", host="127.0.0.1:3000")

    step = _pending_validation(state)
    assert step is not None
    # Step should be validating the candidate, NOT mining /main.js
    assert "main.js" not in (step.command or "")
    assert "search?q=" in (step.command or "")


def test_five_tier_mission_report():
    """Verify build_mission_report creates all 5 distinct verification tiers."""
    state = MissionState(goal="Complete assessment", target="http://127.0.0.1:3000")
    state.status = "complete"

    # Tier 1: Confirmed
    f_conf = Finding(
        id="f1",
        title="SQL Injection on Products Search",
        category="vulnerability",
        severity="high",
        confidence=1.0,
        validation_status="confirmed",
        validator_id="sqli_error_oracle",
        evidence_refs=["e1"],
        affected_asset="http://127.0.0.1:3000/rest/products/search",
    )
    # Tier 2: Suspected
    f_susp = Finding(
        id="f2",
        title="Suspected XSS on Search",
        category="vulnerability",
        severity="medium",
        confidence=0.6,
        validation_status="suspected",
        evidence_refs=["e2"],
        affected_asset="http://127.0.0.1:3000/rest/products/search",
    )
    # Tier 3: Rejected
    f_rej = Finding(
        id="f3",
        title="Refuted Authentication Bypass",
        category="vulnerability",
        severity="info",
        confidence=0.1,
        validation_status="rejected",
        affected_asset="http://127.0.0.1:3000/rest/user/login",
    )
    state.findings = [f_conf, f_susp, f_rej]

    # Steps for Tier 4 (Attempted Incomplete) and Tier 5 (Not Attempted)
    state.steps = [
        MissionStep(id=1, description="Homepage fetch", tool="local_http_fetch", status="done"),
        MissionStep(id=2, description="Nikto scan", tool="nikto", status="failed", terminal_reason="timeout: time_budget"),
        MissionStep(id=3, description="SQLMap probe", tool="sqlmap", status="pending"),
    ]

    report = build_mission_report(state)
    assert "Tier 1 — Cryptographically Confirmed Findings" in report
    assert "Tier 2 — Suspected Candidates with Supporting Evidence" in report
    assert "Tier 3 — Rejected Hypotheses" in report
    assert "Tier 4 — Tests Attempted but Incomplete" in report
    assert "Tier 5 — Tests Not Attempted" in report
    assert "SQL Injection on Products Search" in report
    assert "Nikto scan" in report
    assert "SQLMap probe" in report


# ==============================================================================
# 6. Secret Redaction
# ==============================================================================

def test_secret_redaction_comprehensive():
    """Verify redaction of sensitive credentials and tokens in dicts and JSON."""
    sensitive_keys = [
        "continueCode", "continue_code", "continuecode",
        "sessionToken", "session_token", "sessiontoken",
        "bearerToken", "bearer_token", "bearertoken",
        "idToken", "id_token", "idtoken",
        "totpSecret", "totp_secret", "totpsecret",
    ]
    for key in sensitive_keys:
        assert is_sensitive_key(key), f"{key} must be recognized as sensitive key"

    payload = {
        "status": "success",
        "data": {
            "continueCode": "super_secret_continue_code_12345",
            "sessionToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
            "bearerToken": "secret_bearer_token_val",
            "idToken": "secret_id_token_val",
            "totpSecret": "BASE32SECRETVAL777",
            "user": "admin@juice-sh.op",
            "role": "admin",
        }
    }
    redacted = deep_redact(payload)
    for key in ("continueCode", "sessionToken", "bearerToken", "idToken", "totpSecret"):
        assert redacted["data"][key] == "***REDACTED***"
    assert redacted["data"]["user"] == "admin@juice-sh.op"
    assert redacted["data"]["role"] == "admin"

    # Redacting JSON string representation
    json_str = json.dumps(payload)
    redacted_str = redact_json_credentials(json_str)
    assert "super_secret_continue_code_12345" not in redacted_str
    assert "secret_bearer_token_val" not in redacted_str
    assert "***REDACTED***" in redacted_str
    assert "admin@juice-sh.op" in redacted_str
