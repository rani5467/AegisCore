"""P55: Server-Side Request & Network Defense Engine Tests.

Verifies:
1. Open redirect probe generation for outdated and bypassed allowlists.
2. SSRF loopback image fetch probe generation.
3. CSRF cross-origin state modification probe generation.
4. Deterministic evaluator logic for redirect, SSRF, and CSRF vulnerabilities.
5. Registration of csrf_probe in validation registry.
6. BugBountyScheduler integration with Priority 6 network defense steps.
"""
import pytest

from app.nexus.network_defense_engine import (
    NetworkDefenseProbe,
    NetworkDefenseResult,
    generate_all_network_defense_probes,
    generate_csrf_probes,
    generate_open_redirect_probes,
    generate_ssrf_probes,
    evaluate_network_defense_result,
)
from app.nexus.validation import VALIDATOR_REGISTRY, CATEGORY_TO_VALIDATOR_MAP


# ── Test 1: Open Redirect Probes ─────────────────────────────────────────────

def test_generate_open_redirect_probes():
    """Verify outdated allowlist and filter bypass probes are generated."""
    probes = generate_open_redirect_probes("http://127.0.0.1:3000")
    assert len(probes) >= 4

    outdated = [p for p in probes if p.challenge_name == "outdatedAllowlistChallenge"]
    bypass = [p for p in probes if p.challenge_name == "allowlistBypassChallenge"]
    assert len(outdated) >= 3
    assert len(bypass) >= 1

    for p in probes:
        assert p.category == "unvalidated_redirect"
        assert "/redirect?to=" in p.endpoint
        assert p.validator_id == "redirect_probe"
        assert p.remediation_guide


# ── Test 2: SSRF Probes ──────────────────────────────────────────────────────

def test_generate_ssrf_probes():
    """Verify SSRF loopback challenge retrieval probe is generated."""
    probes = generate_ssrf_probes("http://127.0.0.1:3000")
    assert len(probes) >= 1
    p = probes[0]
    assert p.challenge_name == "ssrfChallenge"
    assert p.category == "ssrf"
    assert p.method == "POST"
    assert "/profile/image/url" in p.endpoint
    assert p.payload and "imageUrl" in p.payload
    assert "solve/challenges/server-side" in p.payload["imageUrl"]
    assert p.validator_id == "ssrf_self_reference"


# ── Test 3: CSRF Probes ──────────────────────────────────────────────────────

def test_generate_csrf_probes():
    """Verify cross-origin state modification probe is generated."""
    probes = generate_csrf_probes("http://127.0.0.1:3000")
    assert len(probes) >= 1
    p = probes[0]
    assert p.challenge_name == "csrfChallenge"
    assert p.category == "csrf"
    assert p.method == "POST"
    assert "/profile" in p.endpoint
    assert p.headers and "Origin" in p.headers
    assert "htmledit.squarefree.com" in p.headers["Origin"]
    assert p.validator_id == "csrf_probe"


# ── Test 4: Combined Probe Matrix ────────────────────────────────────────────

def test_generate_all_network_defense_probes():
    """Verify all probe types are returned by the combined generator."""
    probes = generate_all_network_defense_probes("http://127.0.0.1:3000")
    categories = {p.category for p in probes}
    assert "unvalidated_redirect" in categories
    assert "ssrf" in categories
    assert "csrf" in categories


# ── Test 5: Evaluation — Open Redirect ───────────────────────────────────────

def test_evaluate_open_redirect_confirmed():
    """Evaluator confirms open redirect when 302 + Location matches target."""
    probe = generate_open_redirect_probes("http://127.0.0.1:3000")[0]
    headers = {"Location": probe.expected_indicator}
    res = evaluate_network_defense_result(probe, "", 302, headers)
    assert res.confirmed is True
    assert "Location:" in res.evidence
    assert res.remediation_patch


def test_evaluate_open_redirect_rejected():
    """Evaluator rejects open redirect on 200 without redirect Location header."""
    probe = generate_open_redirect_probes("http://127.0.0.1:3000")[0]
    res = evaluate_network_defense_result(probe, "No redirect", 200, {})
    assert res.confirmed is False


# ── Test 6: Evaluation — SSRF ────────────────────────────────────────────────

def test_evaluate_ssrf_confirmed():
    """Evaluator confirms SSRF when profile image upload redirects successfully."""
    probe = generate_ssrf_probes("http://127.0.0.1:3000")[0]
    headers = {"Location": "/profile"}
    res = evaluate_network_defense_result(probe, "Found. Redirecting to /profile", 302, headers)
    assert res.confirmed is True
    assert "SSRF confirmed" in res.evidence


def test_evaluate_ssrf_rejected():
    """Evaluator rejects SSRF when request is blocked with 403/500."""
    probe = generate_ssrf_probes("http://127.0.0.1:3000")[0]
    res = evaluate_network_defense_result(probe, "Blocked loopback address", 403, {})
    assert res.confirmed is False


# ── Test 7: Evaluation — CSRF ────────────────────────────────────────────────

def test_evaluate_csrf_confirmed():
    """Evaluator confirms CSRF when state modification succeeds from untrusted origin."""
    probe = generate_csrf_probes("http://127.0.0.1:3000")[0]
    headers = {"Location": "/profile"}
    res = evaluate_network_defense_result(probe, "Redirecting to /profile", 302, headers)
    assert res.confirmed is True
    assert "CSRF confirmed" in res.evidence


# ── Test 8: Validator Registry Verification ──────────────────────────────────

def test_validator_registry_csrf_probe():
    """Verify csrf_probe is properly registered in registry and category map."""
    assert "csrf_probe" in VALIDATOR_REGISTRY
    assert VALIDATOR_REGISTRY["csrf_probe"]["kind"] == "validation"
    assert CATEGORY_TO_VALIDATOR_MAP.get("csrf") == "csrf_probe"
    assert CATEGORY_TO_VALIDATOR_MAP.get("cross_site_request_forgery") == "csrf_probe"


# ── Test 9: BugBountyScheduler Integration ───────────────────────────────────

def test_recon_scheduler_priority6_network_defense():
    """Verify BugBountyScheduler emits Priority 6 steps (redirect, CSRF, SSRF)."""
    from app.nexus.models import MissionState
    from app.nexus.recon_scheduler import BugBountyScheduler

    state = MissionState(goal="Full pentest", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    commands = []
    for _ in range(50):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        commands.append(step.command)
        state.steps.append(step)

    # Check for Priority 6 commands
    assert any("/redirect" in c for c in commands), "Expected redirect probe in scheduler"
    assert any("htmledit.squarefree.com" in c for c in commands), "Expected CSRF probe in scheduler"
    assert any("solve/challenges/server-side" in c for c in commands), "Expected SSRF probe in scheduler"
