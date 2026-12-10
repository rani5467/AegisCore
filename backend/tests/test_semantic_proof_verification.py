"""Security Audit Tests — Semantic Proof Verification (AegisCore).

Verifies that registered validators establish actual vulnerability behavior,
not merely successful execution, matching text, reflected input, or ambiguous responses.
"""
import base64
import hashlib
import hmac
import json

import pytest
from app.nexus.models import MissionState, MissionStep, EvidenceItem, PotentialFinding, Finding
from app.nexus.validation import (
    is_authentic_flag,
    verify_auth_bypass_behavior,
    validation_result_facts,
    register_validator_result,
    resolve_verified_execution,
    sign_validator_record,
    fact_contains_flag,
    fact_is_proof_grade,
)
from app.nexus.synthesis import synthesize_findings


def _signed_hs256_token(payload, secret):
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()
    signature = base64.urlsafe_b64encode(hmac.new(secret.encode(), f"{header}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{header}.{body}.{signature}"


# ── Test 1: Flag Authenticity ────────────────────────────────────────────────

class TestFlagAuthenticity:
    def test_flag_in_reflected_command_input_rejected(self):
        """A flag present in the input command must not be confirmed as authentic."""
        cmd = "local_http_fetch http://127.0.0.1:3000/search?q=FLAG{reflected_canary_123}"
        output = "<html><body>Search Results: FLAG{reflected_canary_123}</body></html>"
        is_ok, reason = is_authentic_flag(
            "FLAG{reflected_canary_123}",
            output=output,
            command=cmd,
            target="http://127.0.0.1:3000/search",
        )
        assert not is_ok
        assert "reflected from input command" in reason

    def test_flag_in_urlencoded_command_rejected(self):
        """A URL-encoded flag in the input command must be detected and rejected."""
        cmd = "local_http_fetch http://127.0.0.1:3000/search?q=FLAG%7Burl_encoded_flag%7D"
        output = "Search Results: FLAG{url_encoded_flag}"
        is_ok, reason = is_authentic_flag(
            "FLAG{url_encoded_flag}",
            output=output,
            command=cmd,
            target="http://127.0.0.1:3000/search",
        )
        assert not is_ok
        assert "reflected from input command" in reason

    def test_flag_in_reflected_output_context_rejected(self):
        """A flag appearing in reflection patterns (search query, input value, textarea) is rejected."""
        # 1. Search results context
        out1 = "<div>Search Results for 'FLAG{reflected_in_results}' (0 items)</div>"
        is_ok1, reason1 = is_authentic_flag("FLAG{reflected_in_results}", output=out1)
        assert not is_ok1
        assert "reflected input context" in reason1

        # 2. Input value attribute
        out2 = '<input type="text" name="query" value="FLAG{reflected_input_val}">'
        is_ok2, reason2 = is_authentic_flag("FLAG{reflected_input_val}", output=out2)
        assert not is_ok2
        assert "reflected input context" in reason2

        # 3. Textarea echo
        out3 = "<textarea name='comment'>FLAG{reflected_in_textarea}</textarea>"
        is_ok3, reason3 = is_authentic_flag("FLAG{reflected_in_textarea}", output=out3)
        assert not is_ok3
        assert "reflected input context" in reason3

    def test_flag_in_quoted_documentation_rejected(self):
        """A flag in documentation, example text, or HTML comments is rejected."""
        out1 = "Documentation: Example flag format is FLAG{format_token_1234}."
        is_ok1, reason1 = is_authentic_flag("FLAG{format_token_1234}", output=out1)
        assert not is_ok1
        assert "quoted documentation or comment" in reason1

        out2 = "<!-- Sample flag: FLAG{comment_flag} for testing -->"
        is_ok2, reason2 = is_authentic_flag("FLAG{comment_flag}", output=out2)
        assert not is_ok2
        assert any(m in reason2 for m in ("sample/documentation comment", "quoted documentation or comment"))

    def test_flag_in_placeholder_rejected(self):
        """A placeholder or sample flag token is rejected regardless of output."""
        is_ok, reason = is_authentic_flag("FLAG{sample_solution_dummy}")
        assert not is_ok
        assert "placeholder/sample token" in reason

    def test_flag_in_benign_404_error_page_rejected(self):
        """A flag in an error page or 404 response must not confirm a finding."""
        out = "HTTP/1.1 404 Not Found\nCannot GET /FLAG{fake_in_404_path}"
        is_ok, reason = is_authentic_flag("FLAG{fake_in_404_path}", output=out, http_status=404)
        assert not is_ok
        assert "404" in reason

        # Also when http_status is inferred from output
        is_ok_inferred, reason_inferred = is_authentic_flag("FLAG{fake_in_404_path}", output=out)
        assert not is_ok_inferred
        assert "404" in reason_inferred

    def test_flag_in_500_error_page_rejected(self):
        """A flag returned with HTTP 500 error status is rejected."""
        out = "500 Internal Server Error\nError processing request with token FLAG{fake_in_500}"
        is_ok, reason = is_authentic_flag("FLAG{fake_in_500}", output=out, http_status=500)
        assert not is_ok
        assert "500" in reason

    def test_flag_in_unrelated_static_paths_rejected(self):
        """Flags on unrelated static paths (/robots.txt, /swagger.json, etc.) are rejected."""
        for path in ("/robots.txt", "/swagger.json", "/.well-known/security.txt", "/favicon.ico"):
            tgt = f"http://127.0.0.1:3000{path}"
            is_ok, reason = is_authentic_flag(
                "FLAG{static_file_token}",
                output=f"FLAG{{static_file_token}} in {path}",
                target=tgt,
            )
            assert not is_ok
            assert "unrelated documentation or static content" in reason

    def test_flag_outside_authorized_target_scope_rejected(self):
        """A flag retrieved from an unauthorized host/target is rejected."""
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        is_ok, reason = is_authentic_flag(
            "FLAG{valid_flag_wrong_target}",
            output="FLAG{valid_flag_wrong_target}",
            target="http://attacker-owned-domain.com/flag",
            state=state,
        )
        assert not is_ok
        assert "not in authorized mission scope" in reason

    def test_genuine_flag_from_challenge_location_accepted(self):
        """An authentic flag retrieved from challenge endpoint on authorized target is accepted."""
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        cmd = "local_http_fetch http://127.0.0.1:3000/rest/admin/flag"
        output = 'HTTP/1.1 200 OK\n\n{"status": "success", "flag": "FLAG{c7f_auth3nt1c_r3tr13v3d_fl4g_8812}"}'
        target = "http://127.0.0.1:3000/rest/admin/flag"
        is_ok, reason = is_authentic_flag(
            "FLAG{c7f_auth3nt1c_r3tr13v3d_fl4g_8812}",
            output=output,
            command=cmd,
            http_status=200,
            target=target,
            state=state,
        )
        assert is_ok
        assert reason == "authentic retrieved flag"


# ── Test 2: Authentication-Bypass Verification ───────────────────────────────

class TestAuthenticationBypassVerification:
    def test_auth_bypass_missing_http_status_rejected(self):
        """Authentication bypass must be rejected if HTTP status is missing."""
        out = '{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef"}'
        is_ok, reason, token = verify_auth_bypass_behavior(output=out, http_status=None)
        assert not is_ok
        assert "missing HTTP status" in reason
        assert token is None

    def test_auth_bypass_non_200_status_rejected(self):
        """A non-200 HTTP status (e.g. 403 or 500) cannot confirm bypass."""
        out = 'HTTP/1.1 403 Forbidden\n{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef"}'
        is_ok, reason, token = verify_auth_bypass_behavior(output=out, http_status=403)
        assert not is_ok
        assert "not HTTP 200" in reason

    def test_auth_bypass_missing_baseline_rejection_rejected(self):
        """A 200 response with token is rejected if baseline rejection was not demonstrated."""
        out = 'HTTP/1.1 200 OK\n{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef"}'
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000/api/login")
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/api/login",
        )
        assert not is_ok
        assert "missing baseline data" in reason
        assert token is None

    def test_auth_bypass_baseline_not_rejected_rejected(self):
        """If baseline request was not rejected (returned 200), bypass must be rejected."""
        out = 'HTTP/1.1 200 OK\n{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef"}'
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            baseline_status=200,
            baseline_rejected=False,
        )
        assert not is_ok
        assert "baseline request was not rejected" in reason

    def test_auth_bypass_null_or_empty_or_false_token_rejected(self):
        """Responses with token=null, token='', or authentication=false must be rejected."""
        cases = [
            'HTTP/1.1 200 OK\n{"status": "ok", "token": null}',
            'HTTP/1.1 200 OK\n{"access_token": ""}',
            'HTTP/1.1 200 OK\n{"authentication": false}',
        ]
        for c in cases:
            is_ok, reason, token = verify_auth_bypass_behavior(
                output=c,
                http_status=200,
                baseline_status=401,
            )
            assert not is_ok
            assert any(m in reason for m in ("null, empty, or false", "insufficient proof"))
            assert token is None

    def test_auth_bypass_csrf_token_only_rejected(self):
        """A response returning only a CSRF token is rejected."""
        out = 'HTTP/1.1 200 OK\n{"csrf_token": "csrf_token_abcdef1234567890"}'
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            baseline_status=401,
        )
        assert not is_ok
        assert "CSRF" in reason

    def test_auth_bypass_ambiguous_error_response_rejected(self):
        """Responses with ambiguous error indicators are rejected despite HTTP 200."""
        cases = [
            'HTTP/1.1 200 OK\n{"status": "error", "error": "Invalid username or password"}',
            'HTTP/1.1 200 OK\n{"success": false, "message": "Login failed"}',
            'HTTP/1.1 200 OK\n{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef", "error": "authentication failed"}',
        ]
        for c in cases:
            is_ok, reason, token = verify_auth_bypass_behavior(
                output=c,
                http_status=200,
                baseline_status=401,
            )
            assert not is_ok
            assert "ambiguous or error response" in reason

    def test_auth_bypass_contradictory_verdict_rejected(self):
        """Responses containing contradictory negative assertions are rejected."""
        out = (
            'HTTP/1.1 200 OK\n'
            '{"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abcdef"}\n'
            'Bypass was not demonstrated, unauthorized access attempt logged.'
        )
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            baseline_status=401,
        )
        assert not is_ok
        assert "contradictory observations" in reason

    def test_genuine_auth_bypass_jwt_accepted(self):
        """A genuine authentication bypass returning a valid JWT with baseline rejection is accepted."""
        secret = "semantic_proof_trusted_auth_secret_32bytes"
        token = _signed_hs256_token({"userId": 1, "email": "admin@juice-sh.op"}, secret)
        out = (
            'HTTP/1.1 200 OK\n\n'
            f'{{"authentication": {{"token": "{token}"}}}}'
        )
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            baseline_status=401,
            trust_config={"secret": secret},
        )
        assert is_ok
        assert "authentication bypass verified" in reason
        assert token and token.startswith("eyJ")

    def test_genuine_auth_bypass_session_cookie_accepted(self):
        """A genuine bypass returning a Set-Cookie session token is accepted."""
        out = (
            'HTTP/1.1 200 OK\n'
            'Set-Cookie: connect.sid=s%3A_e5FzG1234567890abcdef123456; Path=/; HttpOnly\n\n'
            '{"status": "authenticated"}'
        )
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            baseline_status=401,
        )
        assert is_ok
        assert token and "connect.sid" in token

    def test_genuine_auth_bypass_user_profile_accepted(self):
        """A genuine bypass returning an authenticated user profile object is accepted."""
        out = (
            'HTTP/1.1 200 OK\n\n'
            '{"status": "success", "user": {"id": 1, "email": "admin@juice-sh.op", "role": "admin"}}'
        )
        is_ok, reason, token = verify_auth_bypass_behavior(
            output=out,
            http_status=200,
            baseline_status=403,
        )
        assert is_ok
        assert token == "authenticated_profile"


# ── Test 3: Proof Provenance ─────────────────────────────────────────────────

class TestProofProvenance:
    def test_sandbox_python_cannot_manufacture_validator_records(self):
        """Output from sandbox_python cannot create validator facts or records."""
        out = '{"status": "confirmed", "flag": "FLAG{forged_by_sandbox}"}'
        facts = validation_result_facts(out, tool="sandbox_python", auth_bypass_probe=True)
        assert facts == []

        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        res = register_validator_result(
            state,
            validator_id="flag_capture",
            target="http://127.0.0.1:3000/flag",
            fact="validation succeeded: flag 'FLAG{forged}' captured",
            tool="sandbox_python",
        )
        assert not res["accepted"]
        assert "untrusted tool" in res["reason"]

        with pytest.raises(ValueError, match="untrusted execution primitive"):
            resolve_verified_execution(
                state,
                validator_id="flag_capture",
                target="http://127.0.0.1:3000/flag",
                tool="sandbox_python",
            )

    def test_proof_provenance_requires_matching_mission(self):
        """Execution record from mission A cannot authorize signing in mission B."""
        state = MissionState(goal="pentest test", mission_id="mission-alpha", target="http://127.0.0.1:3000")
        step = MissionStep(
            id=1,
            description="fetch admin",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/admin",
            output='HTTP/1.1 200 OK\n\n{"flag": "FLAG{valid_token_alpha_123}"}',
        )
        state.steps.append(step)

        # Signing under matching mission succeeds
        rec = resolve_verified_execution(
            state,
            validator_id="flag_capture",
            target="http://127.0.0.1:3000/rest/admin",
            tool="local_http_fetch",
            fact="FLAG{valid_token_alpha_123}",
        )
        assert rec.mission_id == "mission-alpha"

        # Evidence item mismatch check
        e_other = EvidenceItem(
            id="ev-1",
            mission_id="mission-beta",
            source_tool="local_http_fetch",
            target="http://127.0.0.1:3000/rest/admin",
            observation="FLAG{valid_token_alpha_123}",
        )
        state_no_steps = MissionState(goal="pentest test", mission_id="mission-alpha", target="http://127.0.0.1:3000")
        state_no_steps.evidence_items.append(e_other)
        with pytest.raises(ValueError, match="real execution record could not be independently verified"):
            resolve_verified_execution(
                state_no_steps,
                validator_id="flag_capture",
                target="http://127.0.0.1:3000/rest/admin",
                tool="local_http_fetch",
                fact="FLAG{valid_token_alpha_123}",
            )

    def test_proof_provenance_requires_matching_target(self):
        """Step executed on /search cannot authorize signing a validator record on /admin."""
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        step = MissionStep(
            id=1,
            description="search query",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/search",
            output='HTTP/1.1 200 OK\n\n{"flag": "FLAG{token_search_123}"}',
        )
        state.steps.append(step)

        with pytest.raises(ValueError, match="real execution record could not be independently verified"):
            resolve_verified_execution(
                state,
                validator_id="flag_capture",
                target="http://127.0.0.1:3000/admin",
                tool="local_http_fetch",
                fact="FLAG{token_search_123}",
            )

    def test_synthesis_demotes_unverified_findings(self):
        """Findings marked confirmed without verified validator records are demoted to suspected."""
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        cand = PotentialFinding(
            id="cand_1",
            target="http://127.0.0.1:3000/rest/user/login",
            category="web_authentication",
            confidence=0.9,
            validation_candidates=["auth_bypass_probe"],
            validation_state="VALIDATED",
        )
        state.potential_findings.append(cand)

        # Finding claims confirmation without a matching verified validator record
        f = Finding(
            id="f_cand_1",
            candidate_id="cand_1",
            title="Auth bypass finding",
            affected_asset="http://127.0.0.1:3000/rest/user/login",
            validation_status="confirmed",
            finding_status="confirmed",
            validator_id="auth_bypass_probe",
        )
        state.findings = [f]

        synthesized = synthesize_findings(state)
        assert len(synthesized) == 1
        assert synthesized[0].validation_status == "suspected"
        assert synthesized[0].finding_status == "suspected"
        assert synthesized[0].validator_id == ""


# ── Test 4: Positive and Negative Regressions ────────────────────────────────

class TestPositiveAndNegativeRegressions:
    def test_reflected_flag_pipeline_regression(self):
        """Reflected flag in command does not produce confirmed validator record or finding."""
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        step = MissionStep(
            id=1,
            description="search probe",
            tool="local_http_fetch",
            status="done",
            command="local_http_fetch http://127.0.0.1:3000/search?q=FLAG{reflected_canary_99}",
            target_asset="http://127.0.0.1:3000/search",
            output="Search results: FLAG{reflected_canary_99}",
        )
        state.steps.append(step)

        facts = validation_result_facts(
            step.output,
            tool="local_http_fetch",
            evidence_ref=str(step.id),
            target_url="http://127.0.0.1:3000/search",
            command=step.command,
            state=state,
        )
        assert facts == []

        # Attempt to register fails execution verification
        res = register_validator_result(
            state,
            validator_id="flag_capture",
            target="http://127.0.0.1:3000/search",
            fact="FLAG{reflected_canary_99}",
            tool="local_http_fetch",
        )
        assert not res["accepted"]

    def test_auth_null_token_pipeline_regression(self):
        """Auth probe returning 200 with null token does not produce confirmed record."""
        state = MissionState(goal="pentest test", target="http://127.0.0.1:3000")
        baseline_step = MissionStep(
            id=1,
            description="baseline probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 401},
            output="HTTP/1.1 401 Unauthorized",
        )
        probe_step = MissionStep(
            id=2,
            description="login bypass probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 200},
            output='HTTP/1.1 200 OK\n{"status": "ok", "token": null}',
        )
        state.steps.extend([baseline_step, probe_step])

        facts = validation_result_facts(
            probe_step.output,
            tool="local_http_fetch",
            evidence_ref=str(probe_step.id),
            auth_bypass_probe=True,
            target_url="http://127.0.0.1:3000/rest/user/login",
            http_status=200,
            state=state,
        )
        assert facts == []

        res = register_validator_result(
            state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            fact="authentication bypass confirmed",
            tool="local_http_fetch",
            evidence_refs=["step-2"],
        )
        assert not res["accepted"]
        assert "No execution provenance found" in res["reason"]

    def test_genuine_flag_capture_end_to_end_confirmed(self):
        """A genuine flag capture flows successfully through registration and signing."""
        state = MissionState(goal="pentest test", mission_id="m-real-1", run_id="r-real-1", target="http://127.0.0.1:3000")
        step = MissionStep(
            id=10,
            description="fetch flag challenge",
            tool="local_http_fetch",
            status="done",
            command="local_http_fetch http://127.0.0.1:3000/rest/admin/secret_flag",
            target_asset="http://127.0.0.1:3000/rest/admin/secret_flag",
            outcome={"http_status": 200, "returncode": 0},
            output='HTTP/1.1 200 OK\n\n{"flag": "FLAG{c7f_auth3nt1c_s3cr3t_fl4g_v4l1d}"}',
        )
        state.steps.append(step)

        # 1. Validation result facts creates authentic flag fact
        facts = validation_result_facts(
            step.output,
            tool="local_http_fetch",
            evidence_ref=str(step.id),
            target_url="http://127.0.0.1:3000/rest/admin/secret_flag",
            http_status=200,
            command=step.command,
            state=state,
        )
        assert len(facts) == 1
        assert facts[0]["type"] == "flag_captured"

        # 2. Register validator result succeeds
        res = register_validator_result(
            state,
            validator_id="flag_capture",
            target="http://127.0.0.1:3000/rest/admin/secret_flag",
            fact=facts[0]["fact"],
            tool="local_http_fetch",
            evidence_refs=["step-10"],
        )
        assert res["accepted"]
        assert res["record"]["outcome"] == "CONFIRMED"
        assert res["record"]["signature"] != ""

    def test_genuine_auth_bypass_end_to_end_confirmed(self):
        """A genuine auth bypass with baseline rejection flows through registration and signing."""
        state = MissionState(goal="pentest test", mission_id="m-auth-1", run_id="r-auth-1", target="http://127.0.0.1:3000")
        baseline_step = MissionStep(
            id=1,
            description="anonymous baseline probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized\nInvalid credentials",
        )
        probe_step = MissionStep(
            id=2,
            description="sqli auth bypass probe",
            tool="local_http_fetch",
            status="done",
            command="local_http_fetch -m POST --data \"' or 1=1--\" http://127.0.0.1:3000/rest/user/login",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 200, "returncode": 0},
            output=(
                'HTTP/1.1 200 OK\n\n'
                '{"authentication": {"token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjEsInJvbGUiOiJhZG1pbiJ9.real_jwt_signature_xyz"}}'
            ),
        )
        state.steps.extend([baseline_step, probe_step])
        secret = "semantic_proof_end_to_end_secret_32bytes"
        token = _signed_hs256_token({"userId": 1, "role": "admin"}, secret)
        probe_step.output = (
            'HTTP/1.1 200 OK\n\n'
            f'{{"authentication": {{"token": "{token}"}}}}'
        )
        state.target_trust_config = {
            "http://127.0.0.1:3000/rest/user/login": {"secret": secret}
        }

        # 1. Validation result facts creates confirmed auth fact
        facts = validation_result_facts(
            probe_step.output,
            tool="local_http_fetch",
            evidence_ref=str(probe_step.id),
            auth_bypass_probe=True,
            target_url="http://127.0.0.1:3000/rest/user/login",
            http_status=200,
            command=probe_step.command,
            state=state,
        )
        assert len(facts) == 1
        assert facts[0]["type"] == "auth_bypass_confirmed"

        # 2. Register validator result succeeds and is signed
        res = register_validator_result(
            state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            fact=facts[0]["fact"],
            tool="local_http_fetch",
            evidence_refs=["step-2"],
        )
        assert res["accepted"]
        assert res["record"]["outcome"] == "CONFIRMED"
        assert res["record"]["signature"] != ""
