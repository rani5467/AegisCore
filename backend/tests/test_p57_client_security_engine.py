"""P57: Client-Side Security & XSS Audit Engine Tests.

Verifies:
1. Reflected XSS probe generation and parameter encoding.
2. HTTP-Header XSS probe generation with True-Client-IP injection.
3. Persisted XSS probe generation across user registration, feedback bypass, and product APIs.
4. CSP bypass probe generation and header validation.
5. DOM XSS and socket canary event generation (search, bonus payload, SVG injection, multi-notification).
6. Deterministic evaluation logic for browser canaries, reflections, and CSP directives.
7. Validation fact extraction for all client-side XSS finding types.
8. BugBountyScheduler Priority 8 integration for autonomous client-side security audits.
"""
import json
from unittest.mock import MagicMock, patch
import pytest

from app.nexus.client_security_engine import (
    CANONICAL_XSS_CANARY,
    BONUS_XSS_PAYLOAD,
    BROWSER_OBSERVED_MARKER,
    BROWSER_CONSOLE_CANARY,
    XSSVulnerabilityType,
    ClientSecurityFinding,
    ClientSecurityProbe,
    ClientSecurityResult,
    generate_reflected_xss_probes,
    generate_header_xss_probes,
    generate_persisted_xss_probes,
    generate_csp_bypass_probes,
    generate_dom_xss_probes,
    generate_all_client_security_probes,
    evaluate_client_security_result,
    dispatch_socket_canary_event,
)
from app.nexus.validation import (
    VALIDATOR_REGISTRY,
    CATEGORY_TO_VALIDATOR_MAP,
    validation_result_facts,
)
from app.nexus.models import MissionState, MissionStep
from app.nexus.recon_scheduler import BugBountyScheduler


# ── Test 1: Reflected XSS Probes ─────────────────────────────────────────────

def test_generate_reflected_xss_probes():
    """Verify reflected XSS probes target track-order with encoded canary."""
    probes = generate_reflected_xss_probes("http://127.0.0.1:3000")
    assert len(probes) == 1
    p = probes[0]
    assert p.challenge_name == "reflectedXssChallenge"
    assert p.probe_type == XSSVulnerabilityType.REFLECTED_XSS
    assert p.method == "GET"
    assert "/rest/track-order/" in p.endpoint
    assert p.expected_canary == CANONICAL_XSS_CANARY
    assert p.validator_id == "xss_reflection"
    assert p.remediation_guide


# ── Test 2: HTTP-Header XSS Probes ───────────────────────────────────────────

def test_generate_header_xss_probes():
    """Verify header XSS probes inject True-Client-IP and include Authorization."""
    probes = generate_header_xss_probes("http://127.0.0.1:3000", auth_token="mock_token_123")
    assert len(probes) == 1
    p = probes[0]
    assert p.challenge_name == "httpHeaderXssChallenge"
    assert p.probe_type == XSSVulnerabilityType.HEADER_XSS
    assert "/rest/saveLoginIp" in p.endpoint
    assert p.headers.get("True-Client-IP") == CANONICAL_XSS_CANARY
    assert p.headers.get("Authorization") == "Bearer mock_token_123"
    assert p.validator_id == "xss_reflection"


# ── Test 3: Persisted XSS Probes ─────────────────────────────────────────────

def test_generate_persisted_xss_probes():
    """Verify persisted XSS probes cover user registration, feedback bypass, and products."""
    probes = generate_persisted_xss_probes("http://127.0.0.1:3000", auth_token="admin_jwt")
    assert len(probes) >= 3

    ch_map = {p.challenge_name: p for p in probes}
    assert "persistedXssUserChallenge" in ch_map
    assert "persistedXssFeedbackChallenge" in ch_map
    assert "restfulXssChallenge" in ch_map

    user_probe = ch_map["persistedXssUserChallenge"]
    assert "/api/Users" in user_probe.endpoint
    assert user_probe.method == "POST"
    assert CANONICAL_XSS_CANARY in user_probe.payload["email"]

    fb_probe = ch_map["persistedXssFeedbackChallenge"]
    assert "/api/Feedbacks" in fb_probe.endpoint
    assert "iframe" in fb_probe.payload["comment"]

    prod_probe = ch_map["restfulXssChallenge"]
    assert "/api/Products" in prod_probe.endpoint
    assert prod_probe.headers.get("Authorization") == "Bearer admin_jwt"


# ── Test 4: CSP Bypass Probes ────────────────────────────────────────────────

def test_generate_csp_bypass_probes():
    """Verify CSP bypass probes target profile with authorization headers."""
    probes = generate_csp_bypass_probes("http://127.0.0.1:3000", auth_token="auth_jwt")
    assert len(probes) == 1
    p = probes[0]
    assert p.challenge_name == "usernameXssChallenge"
    assert p.probe_type == XSSVulnerabilityType.CSP_BYPASS
    assert "/profile" in p.endpoint
    assert p.headers.get("Authorization") == "Bearer auth_jwt"
    assert p.expected_canary == "'unsafe-inline'"


# ── Test 5: DOM XSS & Socket Probes ──────────────────────────────────────────

def test_generate_dom_xss_probes():
    """Verify DOM XSS probes cover hash search, bonus payload, and socket events."""
    probes = generate_dom_xss_probes("http://127.0.0.1:3000")
    assert len(probes) == 4

    ch_map = {p.challenge_name: p for p in probes}
    assert "localXssChallenge" in ch_map
    assert "xssBonusChallenge" in ch_map
    assert "svgInjectionChallenge" in ch_map
    assert "closeNotificationsChallenge" in ch_map

    local_p = ch_map["localXssChallenge"]
    assert local_p.socket_event == "verifyLocalXssChallenge"
    assert local_p.socket_data == CANONICAL_XSS_CANARY

    bonus_p = ch_map["xssBonusChallenge"]
    assert bonus_p.socket_event == "verifyLocalXssChallenge"
    assert bonus_p.socket_data == BONUS_XSS_PAYLOAD

    svg_p = ch_map["svgInjectionChallenge"]
    assert svg_p.socket_event == "verifySvgInjectionChallenge"
    assert "redirect?to=" in svg_p.socket_data

    notif_p = ch_map["closeNotificationsChallenge"]
    assert notif_p.socket_event == "verifyCloseNotificationsChallenge"
    assert isinstance(notif_p.socket_data, list)


def test_generate_all_client_security_probes():
    """Verify combined generator returns all client-side audit probes."""
    probes = generate_all_client_security_probes("http://127.0.0.1:3000", auth_token="tok")
    assert len(probes) >= 10


# ── Test 6: Deterministic Evaluator Logic ────────────────────────────────────

def test_evaluate_client_security_result_browser_canary():
    """Verify browser canary execution confirms DOM XSS."""
    probe = ClientSecurityProbe(
        probe_id="dom_test",
        challenge_name="localXssChallenge",
        probe_type=XSSVulnerabilityType.DOM_XSS,
        endpoint="http://127.0.0.1:3000/#/search",
    )
    res = evaluate_client_security_result(
        probe,
        response_body="<html>search</html>",
        status_code=200,
        browser_output=f"Navigated to page\n{BROWSER_OBSERVED_MARKER}\nDone",
    )
    assert res.confirmed is True
    assert res.canary_executed is True
    assert len(res.findings) == 1
    assert res.findings[0].vulnerability_type == XSSVulnerabilityType.DOM_XSS


def test_evaluate_client_security_result_reflected_confirmed():
    """Verify reflected canary parameter in response confirms reflected XSS."""
    probe = ClientSecurityProbe(
        probe_id="refl_test",
        challenge_name="reflectedXssChallenge",
        probe_type=XSSVulnerabilityType.REFLECTED_XSS,
        endpoint="http://127.0.0.1:3000/rest/track-order/xss",
    )
    body = '{"status":"success","data":[{"orderId":"<iframe src=\\"javascript:alert(`xss`)\\">"}]}'
    res = evaluate_client_security_result(probe, body, 200)
    assert res.confirmed is True
    assert res.reflection_detected is True
    assert len(res.findings) == 1


def test_evaluate_client_security_result_header_confirmed():
    """Verify client IP reflected in user record confirms HTTP Header XSS."""
    probe = ClientSecurityProbe(
        probe_id="hdr_test",
        challenge_name="httpHeaderXssChallenge",
        probe_type=XSSVulnerabilityType.HEADER_XSS,
        endpoint="http://127.0.0.1:3000/rest/saveLoginIp",
    )
    body = '{"id":1,"lastLoginIp":"<iframe src=\\"javascript:alert(`xss`)\\">"}'
    res = evaluate_client_security_result(probe, body, 200)
    assert res.confirmed is True
    assert res.reflection_detected is True


def test_evaluate_client_security_result_csp_bypass_confirmed():
    """Verify unsafe-inline directive in CSP header confirms CSP bypass."""
    probe = ClientSecurityProbe(
        probe_id="csp_test",
        challenge_name="usernameXssChallenge",
        probe_type=XSSVulnerabilityType.CSP_BYPASS,
        endpoint="http://127.0.0.1:3000/profile",
    )
    headers = {"Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
    res = evaluate_client_security_result(probe, "<html>profile</html>", 200, response_headers=headers)
    assert res.confirmed is True
    assert res.reflection_detected is True
    assert "unsafe-inline" in res.evidence


def test_evaluate_client_security_result_failure():
    """Verify secure / sanitized response returns confirmed=False."""
    probe = ClientSecurityProbe(
        probe_id="fail_test",
        challenge_name="reflectedXssChallenge",
        probe_type=XSSVulnerabilityType.REFLECTED_XSS,
        endpoint="http://127.0.0.1:3000/rest/track-order/clean",
    )
    res = evaluate_client_security_result(probe, "Not Found", 404)
    assert res.confirmed is False
    assert len(res.findings) == 0


# ── Test 7: Validation Facts Extraction ──────────────────────────────────────

def test_validation_result_facts_reflected_xss():
    """Verify validation_result_facts extracts reflected_xss_confirmed."""
    facts = validation_result_facts(
        output='{"status":"success","data":[{"orderId":"<iframe src=\\"javascript:alert(`xss`)\\">"}]}',
        tool="local_http_fetch",
        evidence_ref="step-10",
        command="local_http_fetch http://127.0.0.1:3000/rest/track-order/%3Ciframe%20src=%22javascript:alert(%60xss%60)%22%3E",
        target_url="http://127.0.0.1:3000/rest/track-order/%3Ciframe%20src=%22javascript:alert(%60xss%60)%22%3E",
        http_status=200,
    )
    xss_facts = [f for f in facts if f.get("type") == "reflected_xss_confirmed"]
    assert len(xss_facts) == 1
    assert xss_facts[0]["validator_id"] == "xss_reflection"
    assert xss_facts[0]["result_class"] == "CONFIRMED"


def test_validation_result_facts_header_xss():
    """Verify validation_result_facts extracts header_xss_confirmed."""
    facts = validation_result_facts(
        output='{"id":1,"lastLoginIp":"<iframe src=\\"javascript:alert(`xss`)\\">"}',
        tool="local_http_fetch",
        evidence_ref="step-11",
        command="local_http_fetch --headers '{\"True-Client-IP\": \"<iframe src=\\\"javascript:alert(`xss`)\\\">\"}' http://127.0.0.1:3000/rest/saveLoginIp",
        target_url="http://127.0.0.1:3000/rest/saveLoginIp",
        http_status=200,
    )
    xss_facts = [f for f in facts if f.get("type") == "header_xss_confirmed"]
    assert len(xss_facts) == 1
    assert xss_facts[0]["validator_id"] == "xss_reflection"


def test_validation_result_facts_csp_bypass():
    """Verify validation_result_facts extracts csp_bypass_confirmed."""
    facts = validation_result_facts(
        output="<html><body>profile with unsafe-inline</body></html>",
        tool="local_http_fetch",
        evidence_ref="step-12",
        command="local_http_fetch http://127.0.0.1:3000/profile",
        target_url="http://127.0.0.1:3000/profile",
        http_status=200,
        response_headers={"content-security-policy": "script-src 'self' 'unsafe-inline'"},
    )
    csp_facts = [f for f in facts if f.get("type") == "csp_bypass_confirmed"]
    assert len(csp_facts) == 1
    assert csp_facts[0]["validator_id"] == "xss_reflection"


# ── Test 8: BugBountyScheduler Priority 8 Integration ────────────────────────

def test_recon_scheduler_priority_8_xss_audit():
    """Verify BugBountyScheduler emits Priority 8 client-side and XSS audit steps."""
    state = MissionState(goal="Full pentest", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    commands = []
    found_priority_8 = False
    for _ in range(120):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        commands.append(step.command)
        state.steps.append(step)

        if "Autonomous XSS Audit" in step.description or "track-order" in step.command:
            found_priority_8 = True
            break

    assert found_priority_8 is True, "Expected Priority 8 XSS audit step in scheduler"


# ── Test 9: Safe Socket Canary Dispatcher ────────────────────────────────────

def test_dispatch_socket_canary_event_mocked():
    """Verify dispatch_socket_canary_event connects and emits event cleanly."""
    with patch("socketio.Client") as mock_client_cls:
        mock_instance = MagicMock()
        mock_client_cls.return_value = mock_instance

        success = dispatch_socket_canary_event(
            base_url="http://127.0.0.1:3000",
            event_name="verifyLocalXssChallenge",
            payload="<iframe src=\"javascript:alert(`xss`)\">",
        )
        assert success is True
        mock_instance.connect.assert_called_once()
        mock_instance.emit.assert_called_once_with(
            "verifyLocalXssChallenge",
            "<iframe src=\"javascript:alert(`xss`)\">",
        )
        mock_instance.disconnect.assert_called_once()
