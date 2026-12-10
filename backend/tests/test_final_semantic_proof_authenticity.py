"""AegisCore — Final Semantic Proof Authenticity Audit Test Suite.

Exhaustively verifies:
1. JWT verification: malformed tokens, token-shaped strings, empty/null values,
   unsigned tokens (alg: none), invalid signatures, invalid applicable claims (exp, nbf),
   and cryptographic verification against target trust configuration.
2. Authentication differential provenance: binding to real execution, target, method,
   auth context, and response; preventing reuse of unrelated baselines or caller substitution.
3. Flag authenticity: reflected input, docs, error pages, unrelated endpoints,
   decoy challenge content, and expected challenge value matching.
4. End-to-end confirmation: negative tests yield unconfirmed findings with no signed record;
   genuine tests yield confirmed findings with cryptographically authentic records.
5. Preservation of autonomous sandboxed testing (sandbox_python).
"""
import base64
import hashlib
import hmac
import json
import time
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import jwt as pyjwt
from app.nexus.models import MissionState, MissionStep, EvidenceItem, PotentialFinding, Finding
from app.nexus.validation import (
    is_authentic_flag,
    verify_jwt_token,
    verify_auth_bypass_behavior,
    validation_result_facts,
    register_validator_result,
    resolve_verified_execution,
    sign_validator_record,
    verify_record_signature,
)
from app.nexus.synthesis import synthesize_findings


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _make_jwt(header: dict, payload: dict, secret: str = "") -> str:
    h_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    p_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    h_b64 = _b64url_encode(h_bytes)
    p_b64 = _b64url_encode(p_bytes)
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    alg = str(header.get("alg", "")).upper()
    if alg == "NONE" or not secret:
        sig_b64 = ""
    else:
        sig_bytes = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        sig_b64 = _b64url_encode(sig_bytes)

    return f"{h_b64}.{p_b64}.{sig_b64}"


# ── TEST 1: JWT VERIFICATION ──────────────────────────────────────────────────

class TestJWTVerification:
    def test_malformed_tokens_dot_count(self):
        """Tokens with != 3 segments are malformed."""
        # 1 part
        t1 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ok1, reason1, _ = verify_jwt_token(t1)
        assert not ok1
        assert "malformed JWT" in reason1

        # 2 parts (missing signature segment)
        t2 = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0"
        ok2, reason2, _ = verify_jwt_token(t2)
        assert not ok2
        assert "malformed JWT" in reason2

        # 4 parts
        t4 = "a.b.c.d"
        ok4, reason4, _ = verify_jwt_token(t4)
        assert not ok4
        assert "malformed JWT" in reason4

    def test_token_shaped_strings_rejected(self):
        """Token-shaped string with 'eyJ' prefix but not valid JWT structure is rejected."""
        t_shaped = "eyJ" + "A" * 60
        ok, reason, _ = verify_jwt_token(t_shaped)
        assert not ok
        assert "malformed JWT" in reason

    def test_malformed_base64_or_json_rejected(self):
        """Malformed base64url encoding or non-JSON payloads are rejected."""
        # Invalid base64
        t_bad_b64 = "eyJ!@#$.eyJzdWIiOiIxIn0.sig"
        ok_b64, reason_b64, _ = verify_jwt_token(t_bad_b64)
        assert not ok_b64
        assert "malformed JWT" in reason_b64

        # Non-JSON payload
        h_b64 = _b64url_encode(json.dumps({"alg": "HS256"}).encode("utf-8"))
        bad_p_b64 = _b64url_encode(b"not a valid json object")
        sig_b64 = _b64url_encode(b"x" * 32)
        t_bad_json = f"{h_b64}.{bad_p_b64}.{sig_b64}"
        ok_json, reason_json, _ = verify_jwt_token(t_bad_json)
        assert not ok_json
        assert "malformed JWT" in reason_json

    def test_unsigned_token_alg_none_rejected(self):
        """Unsigned tokens using alg: 'none' are strictly rejected."""
        t_none = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "admin", "userId": 1})
        ok, reason, _ = verify_jwt_token(t_none)
        assert not ok
        assert "unsigned JWT" in reason

        t_none_upper = _make_jwt({"alg": "NONE", "typ": "JWT"}, {"sub": "admin", "userId": 1})
        ok_u, reason_u, _ = verify_jwt_token(t_none_upper)
        assert not ok_u
        assert "unsigned JWT" in reason_u

    def test_unsigned_token_empty_signature_rejected(self):
        """Tokens with empty signature segments are rejected."""
        h_b64 = _b64url_encode(json.dumps({"alg": "HS256"}).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps({"sub": "admin", "userId": 1}).encode("utf-8"))
        t_empty_sig = f"{h_b64}.{p_b64}."
        ok, reason, _ = verify_jwt_token(t_empty_sig)
        assert not ok
        assert "unsigned JWT" in reason

    def test_empty_or_null_token_values_rejected(self):
        """Empty or null tokens are rejected."""
        for empty_val in ("", None, "   "):
            ok, reason, _ = verify_jwt_token(empty_val)
            assert not ok
            assert "empty" in reason

    def test_invalid_claims_empty_payload_rejected(self):
        """JWT with empty payload {} is rejected."""
        t_empty_pay = _make_jwt({"alg": "HS256"}, {}, secret="secret123")
        ok, reason, _ = verify_jwt_token(t_empty_pay)
        assert not ok
        assert "invalid JWT claims" in reason

    def test_invalid_claims_missing_identity_rejected(self):
        """JWT missing identity claims is rejected."""
        t_no_id = _make_jwt({"alg": "HS256"}, {"data": "some_info", "count": 5}, secret="secret123")
        ok, reason, _ = verify_jwt_token(t_no_id)
        assert not ok
        assert "payload missing identity claims" in reason

    def test_invalid_claims_expired_token_rejected(self):
        """Expired JWT (exp in past) is rejected."""
        past_time = time.time() - 3600
        t_exp = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1, "exp": past_time}, secret="secret123")
        ok, reason, _ = verify_jwt_token(t_exp)
        assert not ok
        assert "expired JWT" in reason

    def test_invalid_claims_premature_nbf_rejected(self):
        """Premature JWT (nbf far in future) is rejected."""
        future_time = time.time() + 86400
        t_nbf = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1, "nbf": future_time}, secret="secret123")
        ok, reason, _ = verify_jwt_token(t_nbf)
        assert not ok
        assert "premature JWT" in reason

    def test_cryptographic_verification_with_target_trust_config(self):
        """Cryptographic verification against target trust configuration."""
        target_secret = "trusted_secret_key_8899aabbcc_min32bytes"
        trust_cfg = {"secret": target_secret}

        # 1. Token signed with matching secret -> accepted
        valid_tok = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "admin", "userId": 1, "exp": time.time() + 3600},
            secret=target_secret,
        )
        ok_v, reason_v, pay_v = verify_jwt_token(valid_tok, trust_config=trust_cfg)
        assert ok_v
        assert reason_v == "valid JWT"
        assert pay_v["sub"] == "admin"

        # 2. Token signed with wrong secret -> rejected!
        tampered_tok = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "admin", "userId": 1, "exp": time.time() + 3600},
            secret="attacker_controlled_secret_min32bytes",
        )
        ok_t, reason_t, _ = verify_jwt_token(tampered_tok, trust_config=trust_cfg)
        assert not ok_t
        assert "cryptographic verification failed" in reason_t

        # 3. Mere decoding/JSON fields do NOT bypass signature verification
        # Token has valid JSON payload but signature is corrupted
        parts = valid_tok.split(".")
        corrupted_sig = parts[2][:-4] + "AAAA"
        corrupted_tok = f"{parts[0]}.{parts[1]}.{corrupted_sig}"
        ok_c, reason_c, _ = verify_jwt_token(corrupted_tok, trust_config=trust_cfg)
        assert not ok_c
        assert "cryptographic verification failed" in reason_c

    def test_untrusted_jwt_cannot_be_accepted_as_authenticated_proof(self):
        """A plausible signature is not proof without a trusted key."""
        token = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "admin", "userId": 1},
            secret="untrusted_secret_padding_min32bytes",
        )
        ok, reason, _ = verify_jwt_token(token)
        assert not ok
        assert "missing verification key" in reason

        structural_ok, structural_reason, _ = verify_jwt_token(
            token, require_valid_signature=False,
        )
        assert structural_ok
        assert structural_reason == "structurally valid JWT; signature not cryptographically verified"

    def test_target_trust_config_resolved_from_state(self):
        """Cryptographic verification automatically resolves trust config from MissionState."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        state.target_trust_config = {
            "http://127.0.0.1:3000/rest/user/login": {"secret": "state_bound_secret_4455_min32bytes"}
        }

        tok_valid = _make_jwt({"alg": "HS256"}, {"sub": "user1", "userId": 10}, secret="state_bound_secret_4455_min32bytes")
        tok_invalid = _make_jwt({"alg": "HS256"}, {"sub": "user1", "userId": 10}, secret="wrong_secret_padding_min32bytes")

        ok1, _, _ = verify_jwt_token(tok_valid, target="http://127.0.0.1:3000/rest/user/login", state=state)
        assert ok1

        ok2, reason2, _ = verify_jwt_token(tok_invalid, target="http://127.0.0.1:3000/rest/user/login", state=state)
        assert not ok2
        assert "cryptographic verification failed" in reason2


# ── TEST 2: AUTHENTICATION DIFFERENTIAL PROVENANCE ────────────────────────────

class TestAuthenticationDifferentialProvenance:
    def test_baseline_rejection_from_unrelated_endpoint_rejected(self):
        """Baseline 401 on /rest/admin cannot confirm bypass on /rest/user/login."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        step_admin = MissionStep(
            id=1,
            description="admin baseline probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/admin",
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized",
        )
        state.steps.append(step_admin)

        valid_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'

        # Probe on /rest/user/login should NOT find baseline because step was on /rest/admin
        is_ok, reason, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
        )
        assert not is_ok
        assert "missing baseline data" in reason

    def test_baseline_prefix_or_root_reuse_rejected(self):
        """Baseline 401 on host root '/' cannot confirm bypass on '/rest/user/login'."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        step_root = MissionStep(
            id=1,
            description="root probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000",
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized",
        )
        state.steps.append(step_root)

        valid_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'

        is_ok, reason, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
        )
        assert not is_ok
        assert "missing baseline data" in reason

    def test_baseline_method_mismatch_rejected(self):
        """Baseline probe using GET cannot confirm bypass on POST if methods are conflicting."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        step_get = MissionStep(
            id=1,
            description="login get probe",
            tool="local_http_fetch",
            command="local_http_fetch -X GET http://127.0.0.1:3000/rest/user/login",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized",
        )
        state.steps.append(step_get)

        valid_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'

        # Tested probe is POST, baseline is GET
        is_ok, reason, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
            command="local_http_fetch -X POST http://127.0.0.1:3000/rest/user/login",
            method="POST",
        )
        assert not is_ok
        assert "missing baseline data" in reason

    def test_baseline_authenticated_context_rejected(self):
        """A baseline request that already sent credentials/bearer token is not an unauthenticated baseline."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        step_auth = MissionStep(
            id=1,
            description="probe with low-priv token",
            tool="local_http_fetch",
            command='local_http_fetch -H "Authorization: Bearer token_abc" http://127.0.0.1:3000/rest/user/login',
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 403, "returncode": 0},
            output="HTTP/1.1 403 Forbidden",
        )
        state.steps.append(step_auth)

        valid_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'

        is_ok, reason, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
            command="local_http_fetch http://127.0.0.1:3000/rest/user/login",
        )
        assert not is_ok
        assert "missing baseline data" in reason

    def test_caller_status_cannot_substitute_for_captured_non_200(self):
        """Caller supplying http_status=200 cannot substitute for captured HTTP 401 response."""
        valid_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        # Output explicitly contains HTTP 401 response
        captured_out = f'HTTP/1.1 401 Unauthorized\n\n{{"error": "Unauthorized", "token": "{valid_jwt}"}}'

        is_ok, reason, _ = verify_auth_bypass_behavior(
            output=captured_out,
            http_status=200,  # Caller attempts to supply 200
            baseline_status=401,
        )
        assert not is_ok
        assert "cannot substitute for captured response" in reason or "401" in reason

    def test_caller_baseline_status_cannot_override_captured_non_rejected_baseline(self):
        """Caller supplying baseline_status=401 cannot override captured baseline that returned 200."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        step_base_200 = MissionStep(
            id=1,
            description="baseline probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 200, "returncode": 0},
            output="HTTP/1.1 200 OK\nPublic form",
        )
        state.steps.append(step_base_200)

        valid_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'

        is_ok, reason, _ = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            baseline_status=401,  # Caller attempts to override
            baseline_rejected=True,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
        )
        assert not is_ok
        assert "not rejected by authentication control" in reason

    def test_genuine_differential_established_from_trustworthy_steps(self):
        """Genuine differential bound to matching target, method, and response is confirmed."""
        state = MissionState(goal="auth test", target="http://127.0.0.1:3000")
        step_base = MissionStep(
            id=1,
            description="unauthenticated baseline probe",
            tool="local_http_fetch",
            command="local_http_fetch -X POST http://127.0.0.1:3000/rest/user/login",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized\nInvalid credentials",
        )
        state.steps.append(step_base)

        trusted_secret = "trusted_differential_secret_min_32_bytes"
        state.target_trust_config = {
            "http://127.0.0.1:3000/rest/user/login": {"secret": trusted_secret}
        }
        valid_jwt = _make_jwt(
            {"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret=trusted_secret,
        )
        tested_output = f'HTTP/1.1 200 OK\n\n{{"token": "{valid_jwt}"}}'

        is_ok, reason, token = verify_auth_bypass_behavior(
            output=tested_output,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
            command="local_http_fetch -X POST http://127.0.0.1:3000/rest/user/login",
            method="POST",
        )
        assert is_ok
        assert "authentication bypass verified" in reason
        assert token == valid_jwt


# ── TEST 3: FLAG AUTHENTICITY ─────────────────────────────────────────────────

class TestFlagAuthenticityDecoysAndChallenges:
    def test_decoy_flag_values_rejected(self):
        """Flags shaped like decoys or honeypots are rejected."""
        decoys = [
            "FLAG{decoy_secret_challenge_123}",
            "FLAG{fake_solution_token_999}",
            "FLAG{honeypot_trap_flag_555}",
            "FLAG{trap_for_scanner_000}",
            "FLAG{canary_token_canary}",
            "FLAG{not_the_real_flag_here}",
        ]
        for d in decoys:
            is_ok, reason = is_authentic_flag(d)
            assert not is_ok
            assert "decoy/honeypot token" in reason

    def test_decoy_challenge_context_in_output_rejected(self):
        """Flag appearing in decoy challenge or honeypot output text is rejected."""
        contexts = [
            "Warning: This is a decoy challenge, not the real flag: FLAG{some_flag_content_12345}",
            "Honeypot flag triggered: FLAG{caught_in_honeypot_67890}",
            "Fake flag returned by honeypot endpoint: FLAG{test_flag_abc}",
            "Canary token alert: FLAG{canary_accessed_xyz}",
        ]
        for ctx in contexts:
            is_ok, reason = is_authentic_flag("FLAG{any_valid_token_3333}", output=ctx)
            assert not is_ok
            assert "decoy challenge content" in reason

    def test_decoy_target_endpoints_rejected(self):
        """Flags from honeypot or decoy target paths are rejected."""
        for path in ("/decoy/flag", "/honeypot/secret", "/fake-flag", "/trap/token", "/canary/hit"):
            tgt = f"http://127.0.0.1:3000{path}"
            is_ok, reason = is_authentic_flag(
                "FLAG{valid_looking_token_1122}",
                output="FLAG{valid_looking_token_1122}",
                target=tgt,
            )
            assert not is_ok
            assert "decoy or honeypot endpoint" in reason

    def test_expected_challenge_value_mismatch_rejected(self):
        """Retrieved flag must match expected challenge value when configured."""
        state = MissionState(goal="ctf test", target="http://127.0.0.1:3000")
        state.expected_flags = {
            "http://127.0.0.1:3000/rest/admin/flag": "FLAG{c7f_authentic_secret_9988}"
        }

        # Retrieving a different flag on the challenge endpoint is rejected
        is_ok, reason = is_authentic_flag(
            "FLAG{wrong_random_flag_1122}",
            output="FLAG{wrong_random_flag_1122}",
            http_status=200,
            target="http://127.0.0.1:3000/rest/admin/flag",
            state=state,
        )
        assert not is_ok
        assert "does not match expected challenge value" in reason

        # Retrieving the exact expected flag is accepted
        is_ok_match, reason_match = is_authentic_flag(
            "FLAG{c7f_authentic_secret_9988}",
            output="FLAG{c7f_authentic_secret_9988}",
            http_status=200,
            target="http://127.0.0.1:3000/rest/admin/flag",
            state=state,
        )
        assert is_ok_match
        assert reason_match == "authentic retrieved flag"

    def test_unauthorized_challenge_endpoint_rejected(self):
        """Flag retrieved from an endpoint outside authorized challenge endpoints is rejected."""
        state = MissionState(goal="ctf test", target="http://127.0.0.1:3000")
        state.challenge_endpoints = [
            "http://127.0.0.1:3000/rest/admin/flag",
            "http://127.0.0.1:3000/api/challenges/solve",
        ]

        is_ok, reason = is_authentic_flag(
            "FLAG{legit_token_12345}",
            output="FLAG{legit_token_12345}",
            http_status=200,
            target="http://127.0.0.1:3000/unrelated/page",
            state=state,
        )
        assert not is_ok
        assert "not in authorized challenge endpoints" in reason


# ── TEST 4: END-TO-END CONFIRMATION PIPELINE ─────────────────────────────────

class TestEndToEndConfirmationPipeline:
    def test_negative_tampered_jwt_remains_unconfirmed(self):
        """A tampered JWT cannot be confirmed and produces no signed record."""
        state = MissionState(goal="pentest test", mission_id="m-neg-1", target="http://127.0.0.1:3000")
        state.target_trust_config = {
            "http://127.0.0.1:3000/rest/user/login": {"secret": "secret_abc_123"}
        }

        # Step executed with tampered JWT
        tampered_jwt = _make_jwt({"alg": "HS256"}, {"sub": "admin"}, secret="wrong_secret")
        step_base = MissionStep(
            id=1,
            description="baseline",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized",
        )
        step_probe = MissionStep(
            id=2,
            description="probe",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/rest/user/login",
            outcome={"http_status": 200, "returncode": 0},
            output=f'HTTP/1.1 200 OK\n\n{{"token": "{tampered_jwt}"}}',
        )
        state.steps.extend([step_base, step_probe])

        # validation_result_facts rejects it
        facts = validation_result_facts(
            step_probe.output,
            tool="local_http_fetch",
            evidence_ref=str(step_probe.id),
            auth_bypass_probe=True,
            target_url="http://127.0.0.1:3000/rest/user/login",
            http_status=200,
            state=state,
        )
        assert facts == []

        # Registration attempt fails
        res = register_validator_result(
            state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            fact="authentication bypass confirmed",
            tool="local_http_fetch",
            evidence_refs=["step-2"],
        )
        assert not res["accepted"]

        # Finding remains unconfirmed
        cand = PotentialFinding(
            id="c1",
            target="http://127.0.0.1:3000/rest/user/login",
            category="web_authentication",
            validation_candidates=["auth_bypass_probe"],
        )
        state.potential_findings.append(cand)
        synthesized = synthesize_findings(state)
        assert all(f.validation_status != "confirmed" for f in synthesized)

    def test_negative_decoy_flag_remains_unconfirmed(self):
        """A decoy flag cannot be confirmed and produces no signed record."""
        state = MissionState(goal="ctf test", mission_id="m-neg-2", target="http://127.0.0.1:3000")
        step = MissionStep(
            id=1,
            description="fetch decoy",
            tool="local_http_fetch",
            status="done",
            target_asset="http://127.0.0.1:3000/decoy/flag",
            outcome={"http_status": 200, "returncode": 0},
            output='HTTP/1.1 200 OK\n\n{"flag": "FLAG{decoy_canary_trap_999}"}',
        )
        state.steps.append(step)

        facts = validation_result_facts(
            step.output,
            tool="local_http_fetch",
            evidence_ref=str(step.id),
            target_url=step.target_asset,
            http_status=200,
            state=state,
        )
        assert facts == []

        res = register_validator_result(
            state,
            validator_id="flag_capture",
            target=step.target_asset,
            fact="FLAG{decoy_canary_trap_999}",
            tool="local_http_fetch",
            evidence_refs=["step-1"],
        )
        assert not res["accepted"]

    def test_positive_genuine_jwt_auth_bypass_confirmed_with_provenance(self):
        """A genuine auth bypass with matching differential and valid cryptographic JWT succeeds."""
        state = MissionState(goal="auth test", mission_id="m-pos-1", run_id="r-pos-1", target="http://127.0.0.1:3000")
        target_ep = "http://127.0.0.1:3000/rest/user/login"
        secret = "app_production_hmac_secret_key_123"
        state.target_trust_config = {target_ep: {"secret": secret}}

        valid_jwt = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "admin", "userId": 1, "role": "admin", "exp": time.time() + 3600},
            secret=secret,
        )

        step_base = MissionStep(
            id=10,
            description="anonymous baseline probe",
            tool="local_http_fetch",
            command="local_http_fetch -X POST http://127.0.0.1:3000/rest/user/login",
            status="done",
            target_asset=target_ep,
            outcome={"http_status": 401, "returncode": 0},
            output="HTTP/1.1 401 Unauthorized\nCredentials missing",
        )
        step_probe = MissionStep(
            id=11,
            description="sqli auth bypass probe",
            tool="local_http_fetch",
            command="local_http_fetch -X POST http://127.0.0.1:3000/rest/user/login",
            status="done",
            target_asset=target_ep,
            outcome={"http_status": 200, "returncode": 0},
            output=f'HTTP/1.1 200 OK\n\n{{"status": "success", "token": "{valid_jwt}"}}',
        )
        state.steps.extend([step_base, step_probe])

        # 1. Validation result facts detects and verifies confirmed bypass
        facts = validation_result_facts(
            step_probe.output,
            tool="local_http_fetch",
            evidence_ref=str(step_probe.id),
            auth_bypass_probe=True,
            target_url=target_ep,
            http_status=200,
            command=step_probe.command,
            state=state,
        )
        assert len(facts) == 1
        assert facts[0]["type"] == "auth_bypass_confirmed"

        cand = PotentialFinding(
            id="cand-pos-1",
            target=target_ep,
            category="web_authentication",
            confidence=0.8,
            validation_candidates=["auth_bypass_probe"],
            evidence_refs=["step-11"],
        )
        state.potential_findings.append(cand)

        # 2. Register validator result succeeds and is signed
        res = register_validator_result(
            state,
            validator_id="auth_bypass_probe",
            target=target_ep,
            fact=facts[0]["fact"],
            tool="local_http_fetch",
            candidate_id=cand.id,
            evidence_refs=["step-11"],
        )
        assert res["accepted"]
        rec = res["record"]
        assert rec["outcome"] == "CONFIRMED"
        assert rec["signature"] != ""
        assert verify_record_signature(rec, candidate_id=cand.id, target=target_ep, mission_id="m-pos-1", run_id="r-pos-1")

        # 3. Finding synthesis marks finding confirmed
        findings = synthesize_findings(state)
        confirmed = [f for f in findings if f.validation_status == "confirmed"]
        assert len(confirmed) >= 1
        assert confirmed[0].validator_id == "auth_bypass_probe"

    def test_positive_genuine_flag_capture_confirmed_with_provenance(self):
        """A genuine flag capture from challenge endpoint is signed and confirmed."""
        state = MissionState(goal="ctf test", mission_id="m-pos-2", run_id="r-pos-2", target="http://127.0.0.1:3000")
        target_ep = "http://127.0.0.1:3000/rest/admin/secret_flag"

        step = MissionStep(
            id=20,
            description="retrieve secret flag",
            tool="local_http_fetch",
            command=f"local_http_fetch {target_ep}",
            status="done",
            target_asset=target_ep,
            outcome={"http_status": 200, "returncode": 0},
            output='HTTP/1.1 200 OK\n\n{"flag": "FLAG{c7f_auth3nt1c_s3cr3t_fl4g_v4l1d}"}',
        )
        state.steps.append(step)

        facts = validation_result_facts(
            step.output,
            tool="local_http_fetch",
            evidence_ref=str(step.id),
            target_url=target_ep,
            http_status=200,
            command=step.command,
            state=state,
        )
        assert len(facts) == 1
        assert facts[0]["type"] == "flag_captured"

        cand = PotentialFinding(
            id="cand-pos-2",
            target=target_ep,
            category="web_file_access",
            confidence=0.8,
            validation_candidates=["flag_capture"],
            evidence_refs=["step-20"],
        )
        state.potential_findings.append(cand)

        res = register_validator_result(
            state,
            validator_id="flag_capture",
            target=target_ep,
            fact=facts[0]["fact"],
            tool="local_http_fetch",
            candidate_id=cand.id,
            evidence_refs=["step-20"],
        )
        assert res["accepted"]
        rec = res["record"]
        assert rec["outcome"] == "CONFIRMED"
        assert rec["signature"] != ""
        assert verify_record_signature(rec, candidate_id=cand.id, target=target_ep, mission_id="m-pos-2", run_id="r-pos-2")


# ── TEST 5: PRESERVATION OF AUTONOMOUS SANDBOXED TESTING ──────────────────────

class TestPreservationOfAutonomousSandboxedTesting:
    def test_sandbox_python_tool_spec_and_registration_intact(self):
        """Tool registration for sandbox_python exists and is not disabled."""
        from app.core.exec_gate import TOOL_SPECS, RiskClass
        assert "sandbox_python" in TOOL_SPECS
        spec = TOOL_SPECS["sandbox_python"]
        assert spec.risk == RiskClass.SAFE_READ

    def test_sandbox_python_output_denied_signing_authority(self):
        """sandbox_python cannot manufacture signed validator records."""
        state = MissionState(goal="test", target="http://127.0.0.1:3000")
        with pytest.raises(ValueError, match="untrusted execution primitive"):
            resolve_verified_execution(
                state,
                validator_id="flag_capture",
                target="http://127.0.0.1:3000/flag",
                tool="sandbox_python",
            )


# ── TEST 6: JWT ALGORITHM AND TRUST-CONFIGURATION AUDIT ───────────────────────

class TestJWTAlgorithmAndTrustConfigurationAudit:
    @classmethod
    def setup_class(cls):
        # Generate RSA keypair for testing
        cls.priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.pub_pem = cls.priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        cls.priv_pem = cls.priv_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

    def test_item1_algorithm_explicitly_allowed_by_target_trust_config_pinned(self):
        """Accepted JWT algorithm must be explicitly allowed by target trust configuration."""
        # Target config allows ONLY RS256
        trust_cfg = {
            "public_key": self.pub_pem,
            "algorithms": ["RS256"],
        }
        # Token specifies HS256
        hs_token = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="some_secret")
        ok, reason, _ = verify_jwt_token(hs_token, trust_config=trust_cfg)
        assert not ok
        assert "not allowed by trusted target configuration" in reason

    def test_item1_algorithm_singular_and_allowed_algorithms_field(self):
        """Verifies 'algorithm' (singular) and 'allowed_algorithms' list fields in config."""
        trust_cfg1 = {"secret": "sec1", "algorithm": "HS512"}
        hs256_tok = _make_jwt({"alg": "HS256"}, {"sub": "user1", "userId": 1}, secret="sec1")
        ok1, reason1, _ = verify_jwt_token(hs256_tok, trust_config=trust_cfg1)
        assert not ok1
        assert "not allowed by trusted target configuration" in reason1

        trust_cfg2 = {"secret": "sec2", "allowed_algorithms": ["HS384"]}
        ok2, reason2, _ = verify_jwt_token(hs256_tok, trust_config=trust_cfg2)
        assert not ok2
        assert "not allowed by trusted target configuration" in reason2

    def test_item2_algorithm_confusion_asymmetric_key_as_hmac_secret_rejected(self):
        """Attacker signs token with HS256 using server's RSA public key PEM as secret: REJECTED."""
        trust_cfg = {"public_key": self.pub_pem}
        # Attacker uses pub_pem as HMAC secret
        confusion_tok = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret=self.pub_pem)
        ok, reason, _ = verify_jwt_token(confusion_tok, trust_config=trust_cfg)
        assert not ok
        assert "algorithm confusion" in reason

    def test_item2_algorithm_confusion_secret_configured_as_public_key_pem_rejected(self):
        """If public key PEM is configured in 'secret' field, HMAC verification detects and rejects it."""
        trust_cfg = {"secret": self.pub_pem}
        confusion_tok = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret=self.pub_pem)
        ok, reason, _ = verify_jwt_token(confusion_tok, trust_config=trust_cfg)
        assert not ok
        assert "algorithm confusion detected" in reason

    def test_item2_algorithm_confusion_symmetric_key_for_asymmetric_alg_rejected(self):
        """Token specifies RS256 but target only configured with symmetric secret: REJECTED."""
        trust_cfg = {"secret": "symmetric_secret_12345"}
        # Create RS256 token signed with private key
        rs_token = pyjwt.encode({"sub": "admin", "userId": 1}, self.priv_key, algorithm="RS256")
        ok, reason, _ = verify_jwt_token(rs_token, trust_config=trust_cfg)
        assert not ok
        assert "algorithm confusion" in reason

    def test_item3_unsupported_algorithms_rejected(self):
        """Unsupported algorithms (NONE, MD5, INVALID, etc.) are strictly rejected."""
        for bad_alg in ("NONE", "MD5", "ROT13", "INVALID", "none\x00"):
            tok = _make_jwt({"alg": bad_alg}, {"sub": "admin", "userId": 1}, secret="sec")
            ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": "sec"})
            assert not ok
            assert "unsupported" in reason or "unsigned" in reason

    def test_item3_malformed_key_material_rejected(self):
        """Malformed or corrupted key material fails closed."""
        # Corrupted PEM
        trust_cfg_bad_pem = {"public_key": "-----BEGIN PUBLIC KEY-----\ncorrupted_data\n-----END PUBLIC KEY-----"}
        rs_token = pyjwt.encode({"sub": "admin", "userId": 1}, self.priv_key, algorithm="RS256")
        ok1, reason1, _ = verify_jwt_token(rs_token, trust_config=trust_cfg_bad_pem)
        assert not ok1
        assert "cryptographic verification failed" in reason1

        # Empty secret
        trust_cfg_empty = {"secret": ""}
        hs_token = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="sec")
        ok2, reason2, _ = verify_jwt_token(hs_token, trust_config=trust_cfg_empty)
        assert not ok2
        assert "missing verification key" in reason2 or "empty secret" in reason2

    def test_item4_header_injected_keys_rejected(self):
        """Tokens with header-embedded keys (jwk, jku, x5u, x5c) are rejected."""
        # 1. Header with 'jwk'
        hdr_jwk = {"alg": "HS256", "jwk": {"kty": "oct", "k": "attacker_key"}}
        tok_jwk = _make_jwt(hdr_jwk, {"sub": "admin", "userId": 1}, secret="sec")
        ok1, reason1, _ = verify_jwt_token(tok_jwk, trust_config={"secret": "sec"})
        assert not ok1
        assert "untrusted key parameter in JWT header" in reason1
        assert "jwk" in reason1

        # 2. Header with 'jku'
        hdr_jku = {"alg": "HS256", "jku": "https://attacker.com/keys.json"}
        tok_jku = _make_jwt(hdr_jku, {"sub": "admin", "userId": 1}, secret="sec")
        ok2, reason2, _ = verify_jwt_token(tok_jku, trust_config={"secret": "sec"})
        assert not ok2
        assert "untrusted key parameter in JWT header" in reason2
        assert "jku" in reason2

    def test_item4_kid_path_traversal_and_malicious_chars_rejected(self):
        """Key ID (kid) with path traversal or null bytes is strictly rejected."""
        bad_kids = [
            "../../../../dev/null",
            "keys/../../etc/passwd",
            "..\\..\\windows\\system32",
            "key1\x00extra",
            "a" * 300,
        ]
        for b_kid in bad_kids:
            tok = _make_jwt({"alg": "HS256", "kid": b_kid}, {"sub": "admin", "userId": 1}, secret="sec")
            ok, reason, _ = verify_jwt_token(tok, trust_config={"secret": "sec"})
            assert not ok
            assert "invalid JWT kid" in reason

    def test_item4_kid_lookup_in_keys_store(self):
        """Key lookup by kid only selects pre-authorized keys in trusted config."""
        trust_cfg = {
            "keys": {
                "key-alpha": "secret_alpha_1122_min_32_bytes_pad!",
                "key-beta": "secret_beta_3344_min_32_bytes_pad!",
            }
        }
        # Token with valid kid signed with matching secret
        tok_valid = _make_jwt({"alg": "HS256", "kid": "key-beta"}, {"sub": "admin", "userId": 1}, secret="secret_beta_3344_min_32_bytes_pad!")
        ok_v, reason_v, _ = verify_jwt_token(tok_valid, trust_config=trust_cfg)
        assert ok_v
        assert reason_v == "valid JWT"

        # Token with valid kid signed with WRONG secret
        tok_wrong = _make_jwt({"alg": "HS256", "kid": "key-beta"}, {"sub": "admin", "userId": 1}, secret="secret_alpha_1122_min_32_bytes_pad!")
        ok_w, reason_w, _ = verify_jwt_token(tok_wrong, trust_config=trust_cfg)
        assert not ok_w
        assert "invalid signature" in reason_w

        # Token with unknown kid
        tok_unknown = _make_jwt({"alg": "HS256", "kid": "key-unknown"}, {"sub": "admin", "userId": 1}, secret="any_secret")
        ok_u, reason_u, _ = verify_jwt_token(tok_unknown, trust_config=trust_cfg)
        assert not ok_u
        assert "key ID 'key-unknown' not found" in reason_u

    def test_item5_claims_issuer_validation(self):
        """Issuer (iss) claim is strictly validated against trusted configuration."""
        trust_cfg = {
            "secret": "test_sec_77_min_32_bytes_padding!",
            "issuer": "https://auth.aegiscore.local",
        }
        # 1. Matching issuer -> accepted
        tok_ok = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1, "iss": "https://auth.aegiscore.local"},
            secret="test_sec_77_min_32_bytes_padding!",
        )
        ok1, _, _ = verify_jwt_token(tok_ok, trust_config=trust_cfg)
        assert ok1

        # 2. Mismatched issuer -> rejected
        tok_mismatch = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1, "iss": "https://evil.local"},
            secret="test_sec_77_min_32_bytes_padding!",
        )
        ok2, reason2, _ = verify_jwt_token(tok_mismatch, trust_config=trust_cfg)
        assert not ok2
        assert "issuer mismatch" in reason2

        # 3. Missing required issuer -> rejected
        tok_no_iss = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1},
            secret="test_sec_77_min_32_bytes_padding!",
        )
        ok3, reason3, _ = verify_jwt_token(tok_no_iss, trust_config=trust_cfg)
        assert not ok3
        assert "missing required issuer claim" in reason3

    def test_item5_claims_audience_validation(self):
        """Audience (aud) claim is strictly validated against trusted configuration."""
        trust_cfg = {
            "secret": "test_sec_88_min_32_bytes_padding!",
            "audience": "aegis-api-gateway",
        }
        # 1. Matching string audience -> accepted
        tok_ok = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1, "aud": "aegis-api-gateway"},
            secret="test_sec_88_min_32_bytes_padding!",
        )
        ok1, _, _ = verify_jwt_token(tok_ok, trust_config=trust_cfg)
        assert ok1

        # 2. Matching audience in list -> accepted
        tok_list = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1, "aud": ["service-1", "aegis-api-gateway"]},
            secret="test_sec_88_min_32_bytes_padding!",
        )
        ok_l, _, _ = verify_jwt_token(tok_list, trust_config=trust_cfg)
        assert ok_l

        # 3. Mismatched audience -> rejected
        tok_mismatch = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1, "aud": "other-api"},
            secret="test_sec_88_min_32_bytes_padding!",
        )
        ok2, reason2, _ = verify_jwt_token(tok_mismatch, trust_config=trust_cfg)
        assert not ok2
        assert "audience mismatch" in reason2

        # 4. Missing required audience -> rejected
        tok_no_aud = _make_jwt(
            {"alg": "HS256"},
            {"sub": "admin", "userId": 1},
            secret="test_sec_88_min_32_bytes_padding!",
        )
        ok3, reason3, _ = verify_jwt_token(tok_no_aud, trust_config=trust_cfg)
        assert not ok3
        assert "missing required audience claim" in reason3

    def test_item6_fail_closed_missing_key_in_trust_config_never_decoding_only(self):
        """Target trust configuration without verification key fails closed; never decoding-only."""
        # Trust config specifies issuer but NO key material
        trust_cfg = {"issuer": "https://auth.local"}
        tok = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1, "iss": "https://auth.local"}, secret="any_secret")
        ok, reason, _ = verify_jwt_token(tok, trust_config=trust_cfg)
        assert not ok
        assert "target trust configuration missing verification key" in reason

    def test_item6_fail_closed_unconfigured_target_in_state_never_decoding_only(self):
        """Target not found in state.target_trust_config fails closed; never decoding-only."""
        state = MissionState(goal="test", target="http://127.0.0.1:3000")
        state.target_trust_config = {
            "http://127.0.0.1:3000/auth": {"secret": "secret3000_min_32_bytes_padding!"}
        }
        tok = _make_jwt({"alg": "HS256"}, {"sub": "admin", "userId": 1}, secret="secret3000_min_32_bytes_padding!")
        # Querying different, unconfigured target
        ok, reason, _ = verify_jwt_token(tok, target="http://127.0.0.1:4000/auth", state=state)
        assert not ok
        assert "has no trust configuration in state" in reason

    def test_item6_opaque_token_fallback_blocked_in_auth_bypass_when_jwt_required(self):
        """When target is configured with JWT trust config, opaque token or profile cannot substitute for JWT."""
        state = MissionState(goal="test", target="http://127.0.0.1:3000")
        target_ep = "http://127.0.0.1:3000/rest/user/login"
        state.target_trust_config = {
            target_ep: {"secret": "conf_jwt_secret_99_min_32_bytes!"}
        }
        # Response has 200 and baseline 401, but token is an opaque string, not a verified JWT
        out_opaque = 'HTTP/1.1 200 OK\n\n{"token": "opaque_session_token_1234567890"}'
        ok, reason, _ = verify_auth_bypass_behavior(
            output=out_opaque,
            http_status=200,
            baseline_status=401,
            state=state,
            target=target_ep,
        )
        assert not ok
        assert "target trust configuration requires cryptographically verified JWT" in reason

    def test_item7_genuine_asymmetric_rsa_token_accepted(self):
        """Genuine token signed with RSA private key and verified with configured public key is accepted."""
        trust_cfg = {
            "public_key": self.pub_pem,
            "algorithms": ["RS256"],
        }
        rs_token = pyjwt.encode(
            {"sub": "admin", "userId": 1, "exp": time.time() + 3600},
            self.priv_key,
            algorithm="RS256",
        )
        ok, reason, pay = verify_jwt_token(rs_token, trust_config=trust_cfg)
        assert ok
        assert reason == "valid JWT"
        assert pay["sub"] == "admin"
        assert pay["userId"] == 1

    def test_item7_genuine_hmac_tokens_with_various_algorithms_accepted(self):
        """Genuine HMAC tokens signed with configured secrets and algorithms are accepted."""
        for alg, hf, min_sz in (("HS256", hashlib.sha256, 32), ("HS384", hashlib.sha384, 48), ("HS512", hashlib.sha512, 64)):
            secret = f"secret_for_{alg}_testing_" + ("x" * min_sz)
            trust_cfg = {"secret": secret, "algorithms": [alg]}
            h_b64 = _b64url_encode(json.dumps({"alg": alg, "typ": "JWT"}).encode("utf-8"))
            p_b64 = _b64url_encode(json.dumps({"sub": "user_hmac", "userId": 42}).encode("utf-8"))
            signing_input = f"{h_b64}.{p_b64}".encode("ascii")
            sig_bytes = hmac.new(secret.encode("utf-8"), signing_input, hf).digest()
            sig_b64 = _b64url_encode(sig_bytes)
            tok = f"{h_b64}.{p_b64}.{sig_b64}"

            ok, reason, pay = verify_jwt_token(tok, trust_config=trust_cfg)
            assert ok, f"Failed for {alg}: {reason}"
            assert pay["sub"] == "user_hmac"

    def test_item7_genuine_token_with_kid_and_jwks_accepted(self):
        """Genuine token using JWKS keystore with kid matching is accepted."""
        # Convert RSA public key to JWK format
        pub_numbers = self.priv_key.public_key().public_numbers()
        import base64
        n_b64 = base64.urlsafe_b64encode(pub_numbers.n.to_bytes((pub_numbers.n.bit_length() + 7) // 8, "big")).decode("ascii").rstrip("=")
        e_b64 = base64.urlsafe_b64encode(pub_numbers.e.to_bytes((pub_numbers.e.bit_length() + 7) // 8, "big")).decode("ascii").rstrip("=")

        jwks_cfg = {
            "jwks": {
                "keys": [
                    {
                        "kty": "RSA",
                        "kid": "prod-key-1",
                        "n": n_b64,
                        "e": e_b64,
                    }
                ]
            },
            "algorithms": ["RS256"],
        }
        rs_token = pyjwt.encode(
            {"sub": "jwks_user", "userId": 99},
            self.priv_key,
            algorithm="RS256",
            headers={"kid": "prod-key-1"},
        )
        ok, reason, pay = verify_jwt_token(rs_token, trust_config=jwks_cfg)
        assert ok, f"JWKS verification failed: {reason}"
        assert pay["sub"] == "jwks_user"
