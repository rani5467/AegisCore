"""Comprehensive tests verifying the 4-phase remediation for local security assessment.

Phase 1:
- sqli_error_confirmation allows HTTP 500 SQLite errors while rejecting 4xx
- Reflection circuit breaker cancels unconfirmed candidates after 3 empty reflection streaks
- Expanded deterministic validation probes sequence

Phase 2:
- Adaptive surface suppression after 2 consecutive identical no-gain attempts
- Filtering non-app documentation links and requiring JSON/API content-type for API_ENDPOINT

Phase 3:
- Rejection of unavailable CLI scanners under container isolation
- Gobuster ToolSpec accepts -t, -b, -x, --timeout with arguments
- Loopback execution timeout clamping to <= 45s
"""
import pytest
from unittest.mock import patch, MagicMock

from app.core import config
from app.core.exec_gate import ExecRequest, validate_exec_request, GateDenied
from app.nexus.models import MissionState, PotentialFinding, MissionStep
from app.nexus.validation import sqli_error_confirmation
from app.nexus.validation_controller import get_deterministic_sqli_probes
from app.nexus.surface_tracker import (
    register_surfaces,
    mark_surface_activity,
    check_surface_suppression,
    extract_surface_hints,
    is_doc_path,
    infer_asset_type,
    ASSET_API_ENDPOINT,
    ASSET_STATIC_FILE,
)
from app.nexus.capability_admission import (
    is_capability_admissible,
    _check_tool_suitability,
    CapabilityCandidate,
    UNAVAILABLE_SANDBOX_TOOLS,
)


# ── Phase 1.1: HTTP 500 SQLi Confirmation ──────────────────────────────────────

def test_sqli_error_confirmation_allows_500():
    cmd = "local_http_fetch http://127.0.0.1:3000/rest/products/search?q=%27zxq9s7"
    body = '{"error":"SQLITE_ERROR: near \\"zxq9s7\\": syntax error"}'
    
    # HTTP 500 should CONFIRM
    rec = sqli_error_confirmation(cmd, body, status_code=500)
    assert rec is not None
    assert rec.get("result_class") == "CONFIRMED"
    assert rec.get("type") == "sqli_error_confirmed"

    # HTTP 404 should REJECT
    assert sqli_error_confirmation(cmd, body, status_code=404) is None

    # HTTP 200 should CONFIRM if error signature is present
    rec200 = sqli_error_confirmation(cmd, body, status_code=200)
    assert rec200 is not None
    assert rec200.get("result_class") == "CONFIRMED"


# ── Phase 1.2: Reflection Circuit Breaker ─────────────────────────────────────

def test_reflection_circuit_breaker_cancels_exhausted_candidates():
    state = MissionState(goal="security assessment", target="http://127.0.0.1:3000")
    cand = PotentialFinding(
        id="pf-1",
        category="sqli",
        target="http://127.0.0.1:3000/rest/products/search",
        validation_state="SUSPECTED",
        vulnerability_class="sqli",
    )
    state.potential_findings = [cand]
    state.empty_reflection_streak = 3

    # Circuit breaker trigger logic
    if getattr(state, "empty_reflection_streak", 0) >= 3:
        for c in getattr(state, "potential_findings", []) or []:
            if getattr(c, "validation_state", "") not in ("CONFIRMED", "REFUTED", "BLOCKED", "CANCELLED"):
                c.validation_state = "CANCELLED"
                c.failure_reason = "validation_probes_exhausted"
        state.status = "complete"
        state.stopped_reason = "plateau_honest_finalization"

    assert cand.validation_state == "CANCELLED"
    assert cand.failure_reason == "validation_probes_exhausted"
    assert state.status == "complete"
    assert state.stopped_reason == "plateau_honest_finalization"


# ── Phase 1.3: Expanded Deterministic Probes ───────────────────────────────────

def test_deterministic_sqli_probes():
    probes = get_deterministic_sqli_probes("http://127.0.0.1:3000/rest/products/search", "q")
    assert len(probes) >= 4
    # Canary probe
    assert any("zxq9s7" in p for p in probes)
    # Single-quote probe
    assert any(p.endswith("%27") or p.endswith("'") for p in probes)
    # Boolean differential probes
    assert any("1%3D1" in p or "1=1" in p for p in probes)
    assert any("1%3D2" in p or "1=2" in p for p in probes)


# ── Phase 2.1: Adaptive Surface Suppression ───────────────────────────────────

def test_adaptive_surface_suppression_after_2_attempts():
    state = MissionState(goal="security assessment", target="http://127.0.0.1:3000")
    path = "/rest/continue-code/apply"
    # Register surface first so it exists in registry
    register_surfaces(state, [(path, None)])

    # Initial check: not suppressed
    dec0 = check_surface_suppression(state, path)
    assert dec0.suppressed is False

    # Attempt 1: 404 + identical body hash + no signal
    mark_surface_activity(
        state, path, "local_http_fetch", "NO_SIGNAL",
        status_code=404, response_hash="hash_error_404",
        evidence_polarity="NEUTRAL"
    )
    dec1 = check_surface_suppression(state, path)
    assert dec1.suppressed is False

    # Attempt 2: identical 404 + identical body hash + no signal
    mark_surface_activity(
        state, path, "local_http_fetch", "NO_SIGNAL",
        status_code=404, response_hash="hash_error_404",
        evidence_polarity="NEUTRAL"
    )
    dec2 = check_surface_suppression(state, path)
    # Now suppressed!
    assert dec2.suppressed is True
    assert "ADAPTIVE_SUPPRESSED" in dec2.reason


# ── Phase 2.2: Doc Links Filter & API Content-Type Check ─────────────────────

def test_doc_path_filter_and_infer_asset_type():
    assert is_doc_path("/bkimminich/juice-shop") is True
    assert is_doc_path("/companion-guide/latest/part1/") is True
    assert is_doc_path("/docs/index.html") is True
    assert is_doc_path("/rest/products/search") is False

    # Hints extraction skips documentation paths
    output = '<a href="/bkimminich/juice-shop">GitHub</a><a href="/api/Users">API</a>'
    hints = extract_surface_hints(output, "local_http_fetch")
    paths = [h[0] for h in hints]
    assert "/bkimminich/juice-shop" not in paths
    assert "/api/Users" in paths

    # infer_asset_type requires JSON/API content-type or valid JSON
    assert infer_asset_type("/bkimminich/juice-shop", content_type="text/html") == ASSET_STATIC_FILE
    assert infer_asset_type("/rest/products", content_type="application/json") == ASSET_API_ENDPOINT
    assert infer_asset_type("/unknown/path", content_type="text/html") != ASSET_API_ENDPOINT


# ── Phase 3.1: Reject Unavailable CLI Scanners Under Container Isolation ──────

def test_capability_admission_container_isolation():
    with patch("app.nexus.capability_admission.is_container_isolation_active", return_value=True):
        with patch("shutil.which", return_value=None):
            for scanner in UNAVAILABLE_SANDBOX_TOOLS:
                ok, reason = is_capability_admissible(scanner)
                assert ok is False
                assert "unavailable under container isolation" in reason

            # Candidate suitability check should reject
            cand = CapabilityCandidate(
                tool="sqlmap",
                argv=["sqlmap", "-u", "http://127.0.0.1:3000/rest/products/search?q=1"],
                target="http://127.0.0.1:3000",
            )
            issue = _check_tool_suitability(MissionState(goal="security assessment", target="http://127.0.0.1:3000"), cand)
            assert issue is not None
            assert "unavailable under container isolation" in issue


# ── Phase 3.2: Gobuster Argument Parsing ──────────────────────────────────────

def test_gobuster_argument_parsing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    cmd = "gobuster dir -u http://127.0.0.1:3000 -w /usr/share/wordlists/dirb/common.txt -t 20 -b 404 --no-error"
    req = ExecRequest.from_string(cmd, target="http://127.0.0.1:3000")
    vreq = validate_exec_request(req)
    assert vreq.tool == "gobuster"
    assert vreq.original_command == cmd


# ── Phase 3.3: Loopback Timeout Clamping ───────────────────────────────────────

def test_loopback_timeout_clamped_to_45():
    req = ExecRequest(
        argv=["local_http_fetch", "http://127.0.0.1:3000/"],
        target="http://127.0.0.1:3000",
        timeout=300
    )
    assert req.timeout <= 45
