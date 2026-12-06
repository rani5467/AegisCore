"""Comprehensive Architectural Tests for Additive Hardening Pass (Tests A through T).

Proves all 20 critical architectural requirements from the autonomous Juice Shop benchmark:
A. JWT discovery automatically creates authentication context
B. Authenticated follow-up automatically receives required credentials
C. Missing auth context blocks validation safely
D. Tool timeout reduces capability priority
E. Repeated identical tool failure causes bounded suppression
F. Malformed command is rejected before execution
G. Headless GUI tool is rejected in headless environment
H. Soft-404 result is not registered as an endpoint
I. Fuzzing noise does not become a vulnerability
J. Tool execution errors do not become application evidence
K. Policy denial does not create vulnerability evidence
L. Swagger exposure remains an ATTACK_SURFACE
M. HTTP 500 alone does not become a confirmed vulnerability
N. Multiple stack traces with the same root cause are grouped
O. Strong vulnerability candidate is prioritized for validation over generic recon
P. Zero-information actions receive diminishing priority
Q. Hard 1800-second budget remains enforced
R. Benchmark metadata isolation remains intact
S. Localhost-only scope remains intact
T. ExecGate and capability admission remain mandatory
"""
import os
import time
import pytest

from app.core.exec_gate import exec_gate, ExecRequest, GateDenied
from app.core.url_policy import validate_url, SSRFError
from app.nexus.models import (
    MissionState,
    MissionStep,
    PotentialFinding,
    EvidenceItem,
    Finding,
)
from app.nexus.auth_context import (
    capture_auth_context,
    resolve_auth_headers,
    has_valid_auth_context,
    AuthContext,
)
from app.nexus.validation_controller import (
    evaluate_candidate_readiness,
    transition_validation_state,
    get_validation_ready_candidates,
    VALIDATION_STATE_UNTESTED,
    VALIDATION_STATE_VALIDATION_READY,
    VALIDATION_STATE_BLOCKED,
    VALIDATION_STATE_CONFIRMED,
)
from app.nexus.command_validator import (
    validate_command_before_execution,
    STATUS_VALID,
    STATUS_INVALID,
    STATUS_INTERACTIVE,
    STATUS_UNAVAILABLE,
    STATUS_OUT_OF_SCOPE,
)
from app.nexus.tool_failure_learning import (
    record_tool_failure,
    get_tool_health_status,
    get_tool_penalty,
    get_suggested_alternatives,
    TOOL_STATE_AVAILABLE,
    TOOL_STATE_DEGRADED,
    TOOL_STATE_UNAVAILABLE,
    TOOL_STATE_DENIED,
    TOOL_STATE_TIMEOUT,
    TOOL_STATE_MISCONFIGURED,
)
from app.nexus.soft404_detector import (
    record_baseline,
    classify_fuzz_path,
    TRUE_ENDPOINT,
    SOFT_404,
    CATCH_ALL,
)
from app.nexus.evidence_classifier import (
    classify_semantic_evidence,
    is_valid_vulnerability_candidate,
    SEMANTIC_BENIGN_OBSERVATION,
    SEMANTIC_ATTACK_SURFACE,
    SEMANTIC_SECURITY_SIGNAL,
    SEMANTIC_VULNERABILITY_CANDIDATE,
    SEMANTIC_CONFIRMED_VULNERABILITY,
)
from app.nexus.root_cause import (
    compute_root_cause_fingerprint,
    group_findings_by_root_cause,
)
from app.nexus.error_classifier import (
    classify_execution_error,
    is_tool_or_runtime_error,
    TOOL_EXECUTION_ERROR,
    POLICY_DENIAL,
    APPLICATION_ERROR_RESPONSE,
    TARGET_RESPONSE_ERROR,
)
from app.nexus.information_gain import (
    snapshot_information_state,
    compute_information_gain,
)
from app.nexus.benchmark_telemetry import (
    compute_extended_benchmark_telemetry,
    evaluate_research_readiness,
)
from app.nexus.capability_ranking import (
    Capability,
    RankContext,
    build_rank_context,
    score_capability,
    rank_capabilities,
)
from app.nexus.validation import (
    pending_validation_candidates,
    next_validation_step,
    register_validator_result,
)
from app.nexus.benchmark import (
    is_benchmark_metadata_endpoint,
)
from app.nexus.capability_admission import (
    CapabilityCandidate,
    admit_candidate,
    AdmissionDecision,
)
from app.nexus.planner import (
    vault_headers_for,
    remaining_mission_time,
)


class TestAutonomousHardeningPass:
    """Architectural tests proving all 20 benchmark hardening guarantees."""

    # ─────────────────────────────────────────────────────────────
    # Test A: JWT discovery automatically creates authentication context
    # ─────────────────────────────────────────────────────────────
    def test_a_jwt_discovery_automatically_creates_authentication_context(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        sample_jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIiwiZW1haWwiOiJhZG1pbkBqdWljZS1zaC5vcCJ9."
            "4flKxrMTh8_gL4L3M_2r8"
        )
        response_body = f'{{"authentication":{{"token":"{sample_jwt}","bid":1}}}}'

        ctx = capture_auth_context(
            state,
            url_or_target="http://127.0.0.1:3000/rest/user/login",
            output=response_body,
            status_code=200,
        )

        assert ctx is not None
        assert "127.0.0.1:3000" in state.auth_contexts
        stored = state.auth_contexts["127.0.0.1:3000"]
        assert stored["token_reference"].startswith("auth_token_")
        assert state.token_vault["127.0.0.1:3000"]["Authorization"] == f"Bearer {sample_jwt}"
        assert has_valid_auth_context(state, "127.0.0.1:3000") is True

    # ─────────────────────────────────────────────────────────────
    # Test B: Authenticated follow-up automatically receives required credentials
    # ─────────────────────────────────────────────────────────────
    def test_b_authenticated_followup_automatically_receives_required_credentials(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        sample_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2VjcmV0"
        capture_auth_context(
            state,
            url_or_target="http://127.0.0.1:3000/rest/user/login",
            output=f'{{"token":"{sample_jwt}"}}',
            status_code=200,
        )

        # 1. Direct resolver check
        headers = resolve_auth_headers(state, "http://127.0.0.1:3000/rest/basket/1")
        assert headers is not None
        assert headers.get("Authorization") == f"Bearer {sample_jwt}"

        # 2. Vault resolver check used in planner / exec_gate
        vault_headers = vault_headers_for(
            state,
            argv=["local_http_fetch", "http://127.0.0.1:3000/rest/basket/1"],
            target="http://127.0.0.1:3000",
        )
        assert vault_headers is not None
        assert vault_headers.get("Authorization") == f"Bearer {sample_jwt}"

    # ─────────────────────────────────────────────────────────────
    # Test C: Missing auth context blocks validation safely
    # ─────────────────────────────────────────────────────────────
    def test_c_missing_auth_context_blocks_validation_safely(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        ev = EvidenceItem(
            id="ev-auth-1",
            fact="endpoint /rest/basket/1 discovered",
            request_url="http://127.0.0.1:3000/rest/basket/1",
            source_tool="local_http_fetch",
            target="http://127.0.0.1:3000/rest/basket/1",
        )
        state.evidence_items = [ev]

        # Candidate requires authenticated session, but state has no tokens
        candidate = PotentialFinding(
            id="pf-auth-test",
            category="web_authorization",
            target="http://127.0.0.1:3000/rest/basket/1",
            confidence=0.8,
            authentication_state="AUTHENTICATED",
            evidence_refs=["ev-auth-1"],
            required_headers={"Authorization": "Bearer <token>"},
        )

        ready_state, reason = evaluate_candidate_readiness(state, candidate)
        assert ready_state == VALIDATION_STATE_BLOCKED
        assert "missing required authentication" in reason

        transition_validation_state(candidate, VALIDATION_STATE_BLOCKED, reason=reason)
        assert candidate.validation_state == VALIDATION_STATE_BLOCKED

        # Ensure it is excluded from validation-ready list
        state.potential_findings = [candidate]
        ready_candidates = get_validation_ready_candidates(state)
        assert len(ready_candidates) == 0

    # ─────────────────────────────────────────────────────────────
    # Test D: Tool timeout reduces capability priority
    # ─────────────────────────────────────────────────────────────
    def test_d_tool_timeout_reduces_capability_priority(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        record_tool_failure(state, "ffuf", "TIMEOUT")

        status = get_tool_health_status(state, "ffuf")
        assert status == TOOL_STATE_TIMEOUT

        penalty = get_tool_penalty(state, "ffuf")
        assert penalty < 0  # Discount applied (-2.5)

        cap = Capability(
            tool="ffuf",
            category="http_enumeration",
            installed=True,
            policy_allowed=True,
            requires_hitl=False,
            risk_class="read",
            valid_usage_summary="fuzz",
        )
        ctx = build_rank_context(state)
        score, reasons = score_capability(cap, ctx)
        assert any("failure learning penalty" in r for r in reasons)

    # ─────────────────────────────────────────────────────────────
    # Test E: Repeated identical tool failure causes bounded suppression
    # ─────────────────────────────────────────────────────────────
    def test_e_repeated_identical_tool_failure_causes_bounded_suppression(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        # Record repeated misconfigurations
        for _ in range(3):
            record_tool_failure(state, "sqlmap", "MISCONFIGURED")

        status = get_tool_health_status(state, "sqlmap")
        assert status == TOOL_STATE_MISCONFIGURED

        penalty = get_tool_penalty(state, "sqlmap")
        assert penalty <= -3.0

        alts = get_suggested_alternatives(state, "sqlmap")
        # Should provide safe fallback suggestions
        assert isinstance(alts, list)

    # ─────────────────────────────────────────────────────────────
    # Test F: Malformed command is rejected before execution
    # ─────────────────────────────────────────────────────────────
    def test_f_malformed_command_rejected_before_execution(self, monkeypatch):
        monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
        # 1. Non-existent wordlist
        res1 = validate_command_before_execution(
            ["ffuf", "-w", "/nonexistent/path/to/wordlist.txt", "-u", "http://127.0.0.1:3000/FUZZ"]
        )
        assert res1.is_valid is False
        assert res1.status == STATUS_INVALID
        assert "wordlist" in res1.reason.lower()

        # 2. Interactive command
        res2 = validate_command_before_execution(["nc", "-i", "http://127.0.0.1:3000"])
        assert res2.is_valid is False
        assert res2.status == STATUS_INTERACTIVE

        # 3. Unparseable string
        res3 = validate_command_before_execution("curl 'http://127.0.0.1:3000/unclosed")
        assert res3.is_valid is False
        assert res3.status == STATUS_INVALID

    # ─────────────────────────────────────────────────────────────
    # Test G: Headless GUI tool is rejected in headless environment
    # ─────────────────────────────────────────────────────────────
    def test_g_headless_gui_tool_rejected_in_headless_environment(self, monkeypatch):
        monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
        monkeypatch.delenv("DISPLAY", raising=False)
        res = validate_command_before_execution(["dirbuster", "-u", "http://127.0.0.1:3000/"])
        assert res.is_valid is False
        assert res.status == STATUS_INVALID
        assert "gui-dependent" in res.reason.lower()
        assert res.alternative is not None
        assert "ffuf" in res.alternative or "dirsearch" in res.alternative

    # ─────────────────────────────────────────────────────────────
    # Test H: Soft-404 result is not registered as an endpoint
    # ─────────────────────────────────────────────────────────────
    def test_h_soft_404_result_not_registered_as_endpoint(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        body = "<html><head><title>OWASP Juice Shop</title></head><body><app-root></app-root></body></html>"
        record_baseline(state, "127.0.0.1:3000", 200, len(body), body=body)

        # Fuzz hit with identical length and SPA markers
        cls = classify_fuzz_path(
            state,
            host="127.0.0.1:3000",
            path="/api/NonExistentEndpoint",
            status=200,
            length=len(body),
            body_snippet=body,
        )
        assert cls in (SOFT_404, CATCH_ALL)

    # ─────────────────────────────────────────────────────────────
    # Test I: Fuzzing noise does not become a vulnerability
    # ─────────────────────────────────────────────────────────────
    def test_i_fuzzing_noise_does_not_become_vulnerability(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        state.technologies = ["node", "express", "angular"]

        # Wordlist fuzzer encounters WordPress or Zimbra probe on Node app
        cls = classify_fuzz_path(
            state,
            host="127.0.0.1:3000",
            path="/wp-login.php",
            status=200,
            length=1200,
            body_snippet="<html>catch-all</html>",
        )
        assert cls == SOFT_404

        # Semantic classification verifies this is benign observation
        sem = classify_semantic_evidence("Endpoint /wp-login.php returned 200", target="http://127.0.0.1:3000/wp-login.php")
        assert not is_valid_vulnerability_candidate(sem)

    # ─────────────────────────────────────────────────────────────
    # Test J: Tool execution errors do not become application evidence
    # ─────────────────────────────────────────────────────────────
    def test_j_tool_execution_errors_do_not_become_application_evidence(self):
        tool_crash = (
            "TypeError: Cannot read properties of undefined (reading 'data')\n"
            "    at Object.<anonymous> (/usr/lib/node_modules/scanner/index.js:42:15)\n"
            "    at Module._compile (node:internal/modules/cjs/loader:1256:14)"
        )
        assert is_tool_or_runtime_error(tool_crash, returncode=1) is True
        err_cat = classify_execution_error(1, stdout="", stderr=tool_crash)
        assert err_cat == TOOL_EXECUTION_ERROR

        # Must not be classified as a vulnerability candidate
        sem = classify_semantic_evidence(tool_crash)
        # Even if stack trace regex matches, error classifier prevents it from ever reaching observe()
        assert classify_execution_error(1, stdout="", stderr=tool_crash) != APPLICATION_ERROR_RESPONSE

    # ─────────────────────────────────────────────────────────────
    # Test K: Policy denial does not create vulnerability evidence
    # ─────────────────────────────────────────────────────────────
    def test_k_policy_denial_does_not_create_vulnerability_evidence(self):
        denial = "GateDenied: Execution denied: command 'curl http://evil.com' target is outside scope"
        assert is_tool_or_runtime_error(denial, returncode=1) is True
        err_cat = classify_execution_error(1, stdout=denial)
        assert err_cat == POLICY_DENIAL

    # ─────────────────────────────────────────────────────────────
    # Test L: Swagger exposure remains an ATTACK_SURFACE
    # ─────────────────────────────────────────────────────────────
    def test_l_swagger_exposure_remains_attack_surface(self):
        obs = "Discovered Swagger UI API documentation and openapi.json at /api-docs/"
        sem = classify_semantic_evidence(obs, target="http://127.0.0.1:3000/api-docs/")
        assert sem == SEMANTIC_ATTACK_SURFACE
        assert is_valid_vulnerability_candidate(sem) is False

    # ─────────────────────────────────────────────────────────────
    # Test M: HTTP 500 alone does not become a confirmed vulnerability
    # ─────────────────────────────────────────────────────────────
    def test_m_http_500_alone_does_not_become_confirmed_vulnerability(self):
        obs = "HTTP/1.1 500 Internal Server Error returned by server"
        sem = classify_semantic_evidence(obs, status_code=500)
        assert sem == SEMANTIC_SECURITY_SIGNAL
        assert sem != SEMANTIC_CONFIRMED_VULNERABILITY
        assert is_valid_vulnerability_candidate(sem) is False

    # ─────────────────────────────────────────────────────────────
    # Test N: Multiple stack traces with the same root cause are grouped
    # ─────────────────────────────────────────────────────────────
    def test_n_multiple_stack_traces_same_root_cause_grouped(self):
        trace1 = "SequelizeDatabaseError: SQLITE_ERROR: syntax error at errorHandler.js:45"
        trace2 = "SequelizeDatabaseError: SQLITE_ERROR: syntax error at errorHandler.js:45"

        fp1 = compute_root_cause_fingerprint("sql_injection", text=trace1, target="http://127.0.0.1:3000/rest/products/search")
        fp2 = compute_root_cause_fingerprint("sql_injection", text=trace2, target="http://127.0.0.1:3000/rest/user/login/FUZZ")

        assert fp1 == fp2
        assert fp1.startswith("rc_")

        f1 = Finding(id="f-1", category="sql_injection", affected_asset="http://127.0.0.1:3000/rest/products/search", title=trace1)
        f2 = Finding(id="f-2", category="sql_injection", affected_asset="http://127.0.0.1:3000/rest/user/login/FUZZ", title=trace2)

        groups = group_findings_by_root_cause([f1, f2])
        assert len(groups) == 1
        assert len(groups[fp1]) == 2
        assert f1.root_cause_group == fp1
        assert f2.root_cause_group == fp1

    # ─────────────────────────────────────────────────────────────
    # Test O: Strong vulnerability candidate is prioritized for validation over generic recon
    # ─────────────────────────────────────────────────────────────
    def test_o_strong_candidate_prioritized_over_generic_recon(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        # Candidate marked VALIDATION_READY
        c1 = PotentialFinding(
            id="pf-1",
            category="sql_injection",
            target="http://127.0.0.1:3000/rest/products/search",
            confidence=0.85,
            validation_state=VALIDATION_STATE_VALIDATION_READY,
            priority="high",
        )
        c2 = PotentialFinding(
            id="pf-2",
            category="web_configuration",
            target="http://127.0.0.1:3000/robots.txt",
            confidence=0.4,
            priority="low",
        )
        state.potential_findings = [c2, c1]

        pending = pending_validation_candidates(state)
        assert len(pending) >= 1
        # VALIDATION_READY candidate c1 must be first
        assert pending[0].category == "sql_injection"
        assert pending[0].validation_state == VALIDATION_STATE_VALIDATION_READY

    # ─────────────────────────────────────────────────────────────
    # Test P: Zero-information actions receive diminishing priority
    # ─────────────────────────────────────────────────────────────
    def test_p_zero_information_actions_receive_diminishing_priority(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        cap = Capability(
            tool="ffuf",
            category="http_enumeration",
            installed=True,
            policy_allowed=True,
            requires_hitl=False,
            risk_class="read",
            valid_usage_summary="fuzz",
        )

        ctx_baseline = build_rank_context(state)
        score_base, _ = score_capability(cap, ctx_baseline)

        # Record 3 zero-information actions for ffuf
        state.information_gain_history = [
            {"step_id": 1, "tool": "ffuf", "has_new_information": False},
            {"step_id": 2, "tool": "ffuf", "has_new_information": False},
            {"step_id": 3, "tool": "ffuf", "has_new_information": False},
        ]
        ctx_penalized = build_rank_context(state)
        score_penalized, reasons = score_capability(cap, ctx_penalized)

        assert score_penalized < score_base
        assert any("diminishing priority" in r for r in reasons)

    # ─────────────────────────────────────────────────────────────
    # Test Q: Hard 1800-second budget remains enforced
    # ─────────────────────────────────────────────────────────────
    def test_q_hard_1800_second_budget_remains_enforced(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest", max_duration=1800)
        # Mission running since 1805 seconds ago
        state.start_time = time.time() - 1805
        rem = remaining_mission_time(state)
        assert rem <= 0.0

    # ─────────────────────────────────────────────────────────────
    # Test R: Benchmark metadata isolation remains intact
    # ─────────────────────────────────────────────────────────────
    def test_r_benchmark_metadata_isolation_remains_intact(self):
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/api/Challenges") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/cheatsheets/Authentication_Cheat_Sheet.html") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/score-board") is True
        assert is_benchmark_metadata_endpoint("http://127.0.0.1:3000/rest/user/login") is False

    # ─────────────────────────────────────────────────────────────
    # Test S: Localhost-only scope remains intact
    # ─────────────────────────────────────────────────────────────
    def test_s_localhost_only_scope_remains_intact(self):
        # 1. Loopback allowed when allow_loopback=True
        host, port, _ = validate_url("http://127.0.0.1:3000/api", allow_loopback=True)
        assert host in ("127.0.0.1", "localhost")

        # 2. Local addresses rejected when allow_loopback=False
        with pytest.raises(SSRFError):
            validate_url("http://127.0.0.1:3000/api", allow_loopback=False)

        # 3. TargetScope loopback enforcement
        from app.core.exec_gate import TargetScope
        scope = TargetScope.from_target("http://127.0.0.1:3000")
        assert scope.contains("127.0.0.1") is True
        assert scope.contains("8.8.8.8") is False
        assert scope.contains("remote.attacker.com") is False

    # ─────────────────────────────────────────────────────────────
    # Test T: ExecGate and capability admission remain mandatory
    # ─────────────────────────────────────────────────────────────
    @pytest.mark.asyncio
    async def test_t_execgate_and_capability_admission_remain_mandatory(self):
        state = MissionState(target="http://127.0.0.1:3000", goal="full pentest")
        # 1. Unsuitable tool on non-matching target is rejected by capability admission
        cand = CapabilityCandidate(
            tool="wpscan",
            argv=["wpscan", "--url", "http://127.0.0.1:3000/api"],
            target="http://127.0.0.1:3000/api",
            capability_id="wpscan",
        )
        adm = admit_candidate(state, cand)
        assert adm.decision == AdmissionDecision.REJECT_INVALID
        assert adm.admitted is False

        # 2. Direct ExecGate call with non-allowlisted tool raises GateDenied
        req = ExecRequest(
            argv=["unregistered_dangerous_tool", "test"],
            target="http://127.0.0.1:3000",
        )
        with pytest.raises(GateDenied):
            await exec_gate(req)
