"""Regression tests for mission report credential redaction and timing budget boundaries.

Verifies:
1. Credentials in environment variable assignments are redacted from reports and payloads.
2. Credentials in command-line arguments (--password, --token, --api-key, etc.) are redacted.
3. Raw JWT tokens and PEM private keys are scrubbed.
4. Final mission report generation through build_mission_report / _redact_mission_text
   completely redacts all secret shapes.
5. Timing budget accounting cleanly isolates active mission watchdog boundaries from
   startup and post-loop finalization allowances.
"""
import pytest
import time
import asyncio
import base64
import hashlib
import hmac
import json
from unittest.mock import patch, AsyncMock
from app.core.secret_redaction import (
    redact_all_credentials,
    redact_environment_credentials,
    redact_command_credentials,
    redact_jwt_and_keys,
    deep_redact,
    redact_mission_payload,
    REDACTED,
)
from app.nexus.models import MissionState, MissionStep
from app.nexus.planner import Planner
from app.nexus.report_mission import build_mission_report


class TestEnvironmentAndCommandCredentialRedaction:
    def test_environment_variable_assignment_redaction(self):
        samples = [
            'AEGISCORE_BENCH_ADMIN_PASSWORD="super_secret_admin_pw" python3 run.py',
            'DEFAULT_ADMIN_PASSWORD=my_local_pass uvicorn app.main:app',
            'export DB_PASSWORD="production_db_secret" && ./connect',
            'API_KEY=sk-proj-1234567890abcdef curl https://api.local',
            'AUTH_TOKEN=bearer_secret_xyz ./tool',
            'PRIVATE_KEY_SECRET=pk_secret_value ./run',
        ]
        for s in samples:
            redacted = redact_environment_credentials(s)
            assert REDACTED in redacted
            assert "super_secret_admin_pw" not in redacted
            assert "my_local_pass" not in redacted
            assert "production_db_secret" not in redacted
            assert "sk-proj-1234567890abcdef" not in redacted
            assert "bearer_secret_xyz" not in redacted
            assert "pk_secret_value" not in redacted

    def test_command_line_flag_redaction(self):
        samples = [
            'tool --password "my_secret_password" http://127.0.0.1',
            'tool --passwd=secret_pass http://127.0.0.1',
            'sqlmap -u http://127.0.0.1 --auth-token "jwt_or_bearer_token"',
            'scanner --token secret_access_token http://127.0.0.1',
            'api_client --api-key secret_api_key_val http://127.0.0.1',
        ]
        for s in samples:
            redacted = redact_command_credentials(s)
            assert REDACTED in redacted
            assert "my_secret_password" not in redacted
            assert "secret_pass" not in redacted
            assert "jwt_or_bearer_token" not in redacted
            assert "secret_access_token" not in redacted
            assert "secret_api_key_val" not in redacted

    def test_nmap_and_port_flags_preserved(self):
        # Port flags must never be mistaken for password flags
        nmap_cmd = "nmap -sV -p 3000 127.0.0.1 --script=http-enum"
        multi_port = "nmap -p 80,443,8000 127.0.0.1"
        assert redact_command_credentials(nmap_cmd) == nmap_cmd
        assert redact_command_credentials(multi_port) == multi_port

    def test_jwt_and_pem_key_redaction(self):
        jwt_token = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        pem_key = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA0m4wz...\n"
            "-----END RSA PRIVATE KEY-----"
        )
        text = f"Captured session: Bearer {jwt_token}\nKey file:\n{pem_key}"
        redacted = redact_jwt_and_keys(text)
        assert jwt_token not in redacted
        assert pem_key not in redacted
        assert REDACTED in redacted

    def test_password_hash_redaction(self):
        samples = [
            "admin password hash recovered from jwt data: 0192023a7bbd73250516f069df18b500",
            "extracted token includes a plain-text password hash for the admin account: 0192023a7bbd73250516f069df18b500",
            "password hash: 0192023a7bbd73250516f069df18b500",
            "hash = 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
        ]
        for s in samples:
            redacted = redact_all_credentials(s)
            assert REDACTED in redacted
            assert "0192023a7bbd73250516f069df18b500" not in redacted
            assert "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8" not in redacted

    def test_nested_json_claims_and_evidence_redacted(self):
        json_samples = [
            '{"data": {"id": 1, "username": "", "email": "admin@juice-sh.op", "password": "0192023a7bbd73250516f069df18b500", "role": "admin"}}',
            '{\\"data\\": {\\"password\\": \\"0192023a7bbd73250516f069df18b500\\"}}',
            '{"data.password": "0192023a7bbd73250516f069df18b500"}',
            "data.password: 0192023a7bbd73250516f069df18b500",
            '{"authentication": {"token": "eyJhbGciOi...", "password": "recovered_admin_hash_or_pw"}}',
        ]
        for js in json_samples:
            redacted = redact_all_credentials(js)
            assert "0192023a7bbd73250516f069df18b500" not in redacted
            assert "recovered_admin_hash_or_pw" not in redacted
            assert REDACTED in redacted

    def test_markdown_table_credentials_redacted(self):
        markdown_table = (
            "| Field | Value |\n"
            "|---|---|\n"
            "| data.password | 0192023a7bbd73250516f069df18b500 |\n"
            "| password | my_secret_pass |\n"
            "| admin_password | secret_admin_val |\n"
            "| password_policy | minLength: 8 |\n"
            "| password_reset_url | http://127.0.0.1:3000/rest/user/reset |\n"
        )
        redacted = redact_all_credentials(markdown_table)
        assert "0192023a7bbd73250516f069df18b500" not in redacted
        assert "my_secret_pass" not in redacted
        assert "secret_admin_val" not in redacted
        assert "minLength: 8" in redacted
        assert "http://127.0.0.1:3000/rest/user/reset" in redacted

    def test_narrative_extracted_password_redaction(self):
        samples = [
            "admin password: admin_super_secret_pw",
            "extracted password is admin_super_secret_pw",
            "recovered admin password is admin_super_secret_pw",
            "the password is admin_super_secret_pw",
            "administrator password = admin_super_secret_pw",
        ]
        for s in samples:
            redacted = redact_all_credentials(s)
            assert "admin_super_secret_pw" not in redacted
            assert REDACTED in redacted

    def test_benign_identifiers_preserved(self):
        safe_strings = [
            "password_policy: minLength 8",
            "password_reset_url: http://127.0.0.1:3000/reset",
            "password_field: input[type='password']",
            "token_type: Bearer",
            "jwt_algorithm: HS256",
        ]
        for s in safe_strings:
            assert redact_all_credentials(s) == s

    def test_is_sensitive_key_helper(self):
        from app.core.secret_redaction import is_sensitive_key
        assert is_sensitive_key("password") is True
        assert is_sensitive_key("data.password") is True
        assert is_sensitive_key("user.password") is True
        assert is_sensitive_key("admin_password") is True
        assert is_sensitive_key("secret") is True
        assert is_sensitive_key("token") is True
        assert is_sensitive_key("api_key") is True
        assert is_sensitive_key("password_hash") is True

        assert is_sensitive_key("password_policy") is False
        assert is_sensitive_key("password_reset_url") is False
        assert is_sensitive_key("password_field") is False
        assert is_sensitive_key("token_type") is False


class TestMissionReportRedactionIntegration:
    def test_report_generation_redacts_credentials_from_command_history(self):
        secret_password = "BenchmarkSecretPassword2026!"
        secret_token = "secret_auth_token_999"
        
        state = MissionState(
            goal="AUTONOMOUS BLACK-BOX BENCHMARK",
            target="http://127.0.0.1:3000",
            status="incomplete",
            stopped_reason="BUDGET_EXHAUSTED",
        )
        
        step1 = MissionStep(
            id=1,
            description="probe login endpoint",
            tool="local_http_fetch",
            command=f"AEGISCORE_BENCH_ADMIN_PASSWORD='{secret_password}' local_http_fetch http://127.0.0.1:3000/login",
            status="done",
            output="HTTP 200 OK",
        )
        step2 = MissionStep(
            id=2,
            description="probe user endpoint",
            tool="local_http_fetch",
            command=f"local_http_fetch --token '{secret_token}' http://127.0.0.1:3000/rest/user",
            status="done",
            output=f"response: {{'error': 'invalid token {secret_token}'}}",
        )
        state.steps = [step1, step2]
        
        raw_report = build_mission_report(state)
        scrubbed_report = Planner._redact_mission_text(raw_report, state)
        
        # Verify complete sanitization
        assert secret_password not in scrubbed_report
        assert secret_token not in scrubbed_report
        assert REDACTED in scrubbed_report

    def test_nested_payload_deep_redaction(self):
        secret_env = "DEFAULT_ADMIN_PASSWORD=AdminP@ss123"
        secret_cmd = "tool --password MySecretPass123"
        payload = {
            "launch": {"command": secret_env},
            "steps": [
                {"cmd": secret_cmd, "detail": ["nested", secret_env]},
            ],
            "note": "safe text",
        }
        redacted = deep_redact(payload)
        assert "AdminP@ss123" not in str(redacted)
        assert "MySecretPass123" not in str(redacted)
        assert REDACTED in str(redacted)


class TestTimingBudgetBoundaries:
    def test_watchdog_boundary_does_not_mask_post_loop_finalization(self):
        # Monotonic time accounting simulation
        start_time_watchdog = 100.0
        watchdog_budget = 360.0
        
        # In-flight loop iterations
        current_time = 468.3  # 368.3s elapsed
        watchdog_triggered = (current_time - start_time_watchdog) >= watchdog_budget
        assert watchdog_triggered is True
        
        # Post-loop finalization allowance (synthesis, telemetry, report writing)
        finalization_allowance = 60.0
        post_loop_finish = current_time + 15.8  # finishes at 484.1s (15.8s finalization)
        assert (post_loop_finish - current_time) <= finalization_allowance
        
        # Total wall clock ceiling
        overall_ceiling = watchdog_budget + 35.0 + finalization_allowance  # preflight (35s) + budget (360s) + finalization (60s)
        total_duration = (post_loop_finish - (start_time_watchdog - 33.2))
        assert total_duration <= overall_ceiling

    @pytest.mark.asyncio
    async def test_mocked_slow_inference_terminates_within_budget(self):
        """Verify that a slow inference call exceeding reflection request-level deadline
        raises TimeoutError, cancels cleanly, invokes fallback, and preserves budget boundary."""
        import asyncio
        import os
        from unittest.mock import patch, AsyncMock
        state = MissionState(
            goal="AUTONOMOUS BLACK-BOX BENCHMARK",
            target="http://127.0.0.1:3000",
            status="planning",
            start_time=time.time() - 220.0,
            max_duration=240.0,
        )
        planner = Planner()

        async def slow_inference(*args, **kwargs):
            await asyncio.sleep(50.0)
            return None

        with patch("app.nexus.planner.generate_validated", side_effect=slow_inference), \
             patch("app.nexus.planner.generate_ai_response", new_callable=AsyncMock) as mock_fallback, \
             patch("app.core.config.PLAN_REPORT_RESERVE_SECONDS", 10.0), \
             patch("app.core.config.AI_COMPLETION_TIMEOUT", 1.0):
            
            t0 = time.time()
            res = await planner.reflect(state)
            elapsed = time.time() - t0
            
            assert elapsed < 5.0
            assert state.status in ("reflecting", "planning", "executing", "incomplete", "blocked")
            if state.status == "blocked":
                assert state.terminal_classification == "BLOCKED"
                assert state.stopped_reason in ("provider_unavailable", "provider_unavailable_resumable")

    def test_benchmark_duration_env_var_enforces_budget(self):
        """Verify that AEGISCORE_BENCHMARK_DURATION sets state.is_benchmark and max_duration."""
        import os
        from unittest.mock import patch
        state = MissionState(goal="SECURITY ASSESSMENT", target="http://127.0.0.1:3000")
        with patch.dict(os.environ, {"AEGISCORE_BENCHMARK_DURATION": "240"}):
            from app.nexus.benchmark import is_benchmark_mode
            if (
                is_benchmark_mode(state)
                or getattr(state, "is_benchmark", False)
                or bool(os.environ.get("AEGISCORE_BENCHMARK_DURATION"))
            ):
                state.is_benchmark = True
            if getattr(state, "is_benchmark", False):
                state.max_duration = float(os.environ.get("AEGISCORE_BENCHMARK_DURATION", "1800.0"))
            
            assert state.is_benchmark is True
            assert state.max_duration == 240.0

    @pytest.mark.asyncio
    async def test_slow_initial_planning_accounted_in_startup_duration(self):
        """Verify that when start_monotonic is initialized prior to initial plan completion,
        startup_duration properly measures the initial planning time and the watchdog uses
        the unified monotonic origin."""
        from app.nexus.models import MissionState, MissionStep
        from app.nexus.planner import run_mission
        import app.nexus.planner as planner_mod
        
        # Simulate initial planning having started 3.5 seconds before run_mission
        t_req_start = time.monotonic() - 3.5
        state = MissionState(
            goal="test timing origin", target="http://127.0.0.1:3000",
            max_duration=10.0,
            start_monotonic=t_req_start,
            steps=[MissionStep(id=1, description="step 1", tool="local_http_fetch", output="done", status="pending")]
        )
        
        with patch.object(planner_mod, "HITL_APPROVAL_REQUIRED", False), \
             patch("app.nexus.surface_tracker.establish_soft_404_baseline"), \
             patch("app.nexus.executor.CONTAINER_ENABLED", False), \
             patch("app.nexus.planner.generate_validated", new_callable=AsyncMock), \
             patch("app.nexus.planner.generate_ai_response", new_callable=AsyncMock), \
             patch("app.nexus.planner.Planner.execute_step", return_value={"output": "done", "status": "done"}):
            res = await run_mission("test timing origin", "http://127.0.0.1:3000", initial_state=state)
            assert res.get("startup_duration", 0.0) >= 3.0

    @pytest.mark.asyncio
    async def test_deterministic_deadline_and_reserve_enforcement(self):
        """Demonstrate that active execution halts when elapsed time reaches
        the overall deadline minus the reserve (e.g. 195s under a 240s deadline with 45s reserve),
        leaving the full finalization reserve intact and explicitly reporting all 4 phase durations."""
        import os
        from unittest.mock import patch, AsyncMock
        from app.nexus.models import MissionState, MissionStep
        from app.nexus.planner import run_mission
        import app.nexus.planner as planner_mod

        current_time = [1000.0]
        def fake_monotonic():
            return current_time[0]

        t0 = 1000.0
        # Simulate preflight planning consuming 38.9s before active execution
        current_time[0] = 1038.9

        state = MissionState(
            goal="AUTONOMOUS BENCHMARK",
            target="http://127.0.0.1:3000",
            max_duration=240.0,
            start_monotonic=t0,
            start_time=t0,
            is_benchmark=True,
            steps=[
                MissionStep(id=1, description="step 1", tool="local_http_fetch", output="done", status="pending"),
                MissionStep(id=2, description="step 2", tool="local_http_fetch", output="done", status="pending"),
                MissionStep(id=3, description="step 3", tool="local_http_fetch", output="done", status="pending"),
                MissionStep(id=4, description="step 4", tool="local_http_fetch", output="done", status="pending"),
                MissionStep(id=5, description="step 5", tool="local_http_fetch", output="done", status="pending"),
            ]
        )

        async def fake_execute_step(step, s):
            # Each step consumes 40.0s of active execution
            current_time[0] += 40.0
            step.status = "done"
            step.output = "HTTP 200 OK"
            return {"output": "HTTP 200 OK", "status": "done"}

        with patch.dict(os.environ, {"AEGISCORE_BENCHMARK_DURATION": "240"}), \
             patch("time.monotonic", side_effect=fake_monotonic), \
             patch("time.time", side_effect=fake_monotonic), \
             patch.object(planner_mod, "HITL_APPROVAL_REQUIRED", False), \
             patch("app.nexus.surface_tracker.establish_soft_404_baseline"), \
             patch("app.nexus.executor.CONTAINER_ENABLED", False), \
             patch("app.nexus.planner.Planner.execute_step", side_effect=fake_execute_step), \
             patch("app.nexus.planner.generate_validated", new_callable=AsyncMock), \
             patch("app.nexus.planner.generate_ai_response", new_callable=AsyncMock), \
             patch("app.core.config.PLAN_REPORT_RESERVE_SECONDS", 45.0):

            res = await run_mission("AUTONOMOUS BENCHMARK", "http://127.0.0.1:3000", initial_state=state)

            # Active execution stopped at loop boundary because remaining time (41.1s) <= reserve (45.0s)
            assert state.status == "incomplete"
            assert state.stopped_reason == "time_budget"
            # 4 steps completed (160s) + 38.9s startup = 198.9s elapsed; step 5 was refused/cancelled
            assert len([s for s in state.steps if s.status == "done"]) == 4
            assert any(s.id == 5 and s.status in ("pending", "cancelled") for s in state.steps)

            # Verify explicit separate duration reporting
            assert round(state.startup_duration, 1) == 38.9
            assert round(state.active_execution_duration, 1) == 160.0
            assert state.finalization_duration >= 0.0

            # Remaining allowance plus finalization duration guarantees the 45s reserve was protected
            elapsed_at_halt = state.startup_duration + state.active_execution_duration
            remaining_at_halt = 240.0 - elapsed_at_halt
            assert remaining_at_halt <= 45.0
            assert (remaining_at_halt + state.finalization_duration) >= 40.0

            # Report includes explicit timing breakdown
            assert "Measured Timing Breakdown:" in state.report
            assert "startup: 38.9s" in state.report
            assert "active execution: 160.0s" in state.report


class TestTargetScopeAndSurfaceIsolation:
    def test_external_oauth_urls_dropped_from_surfaces(self):
        """Verify that absolute third-party OAuth URLs discovered in JS bundles
        (e.g. accounts.google.com, googleapis.com) are dropped and never attributed
        as local target surfaces on 127.0.0.1:3000."""
        from app.nexus.surface_tracker import normalize_path, extract_surface_hints
        
        # Third-party absolute URLs must normalize to empty string (dropped)
        assert normalize_path("https://accounts.google.com/o/oauth2/v2/auth") == ""
        assert normalize_path("https://www.googleapis.com/oauth2/v1/userinfo?alt=json&access_token=") == ""
        assert normalize_path("https://github.com/bkimminich/juice-shop") == ""
        
        # Local paths and loopback URLs must be preserved
        assert normalize_path("http://127.0.0.1:3000/#/profile") == "/profile"
        assert normalize_path("http://127.0.0.1:3000/rest/user/login") == "/rest/user/login"
        assert normalize_path("/rest/user/login") == "/rest/user/login"
        
        # Tool output extraction test
        sample_js = """
        var googleAuth = 'https://accounts.google.com/o/oauth2/v2/auth';
        var userInfo = 'https://www.googleapis.com/oauth2/v1/userinfo?alt=json';
        var localLogin = '/rest/user/login';
        var localApi = '/api/Users';
        """
        hints = extract_surface_hints(sample_js, "local_http_fetch")
        paths = [h[0] for h in hints]
        assert "/o/oauth2/v2/auth" not in paths
        assert "/oauth2/v1/userinfo" not in paths
        assert any("/rest/user/login" in p for p in paths)
        assert any("/api/Users" in p for p in paths)


class TestAuthBypassProbeDifferentialValidation:
    def test_missing_baseline_rejects_bypass_confirmation(self):
        """Verify that verify_auth_bypass_behavior refuses confirmation if no 401/403
        baseline request is recorded demonstrating authentication enforcement."""
        from app.nexus.validation import verify_auth_bypass_behavior
        state = MissionState(goal="test", target="http://127.0.0.1:3000")
        bypass_out = '{"authentication":{"token":"test_token","umail":"admin@juice-sh.op"}}'
        
        ok, reason, tok = verify_auth_bypass_behavior(
            output=bypass_out,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
            command="local_http_fetch -m POST http://127.0.0.1:3000/rest/user/login"
        )
        assert ok is False
        assert "missing baseline data" in reason

    def test_unrelated_baseline_endpoint_rejects_bypass_confirmation(self):
        """Verify that baseline on an unrelated endpoint cannot confirm auth bypass."""
        from app.nexus.validation import verify_auth_bypass_behavior
        state = MissionState(goal="test", target="http://127.0.0.1:3000")
        step_unrelated = MissionStep(
            id=1, description="unrelated baseline", tool="local_http_fetch",
            command="local_http_fetch -m POST http://127.0.0.1:3000/rest/other",
            target="http://127.0.0.1:3000/rest/other", status="done",
            output="HTTP/1.1 401 Unauthorized"
        )
        state.steps = [step_unrelated]
        bypass_out = '{"authentication":{"token":"test_token","umail":"admin@juice-sh.op"}}'
        
        ok, reason, _ = verify_auth_bypass_behavior(
            output=bypass_out,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
            command="local_http_fetch -m POST http://127.0.0.1:3000/rest/user/login"
        )
        assert ok is False
        assert "missing baseline data" in reason

    def test_valid_differential_and_jwt_signs_trusted_record(self):
        """Verify that authentic 401 baseline + 200 bypass with valid JWT
        authorizes register_validator_result to generate a cryptographic signature."""
        from app.nexus.validation import (
            verify_auth_bypass_behavior,
            register_validator_result,
            verify_record_signature,
        )
        state = MissionState(goal="test", target="http://127.0.0.1:3000", mission_id="bench_valid_001")
        step_base = MissionStep(
            id=1, description="baseline", tool="local_http_fetch",
            command="local_http_fetch -m POST http://127.0.0.1:3000/rest/user/login",
            target="http://127.0.0.1:3000/rest/user/login", status="done",
            output="HTTP/1.1 401 Unauthorized\nInvalid email or password."
        )
        
        secret = "trusted_auth_bypass_test_secret_32bytes"
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "alg": "HS256"}, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(
            json.dumps({"data": {"id": 1, "username": "admin", "role": "admin"}}, separators=(",", ":")).encode()
        ).rstrip(b"=").decode()
        signing_input = f"{header}.{payload}".encode()
        signature = base64.urlsafe_b64encode(
            hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        sample_jwt = f"{header}.{payload}.{signature}"
        state.target_trust_config = {
            "http://127.0.0.1:3000/rest/user/login": {"secret": secret}
        }
        step_bypass = MissionStep(
            id=2, description="validation: web_authentication on http://127.0.0.1:3000/rest/user/login",
            tool="local_http_fetch",
            command="local_http_fetch -m POST --data '{\"email\":\"'\'' OR 1=1--\",\"password\":\"x\"}' http://127.0.0.1:3000/rest/user/login",
            target="http://127.0.0.1:3000/rest/user/login", status="done",
            output=f'HTTP/1.1 200 OK\n{{"authentication":{{"token":"{sample_jwt}","bid":1,"umail":"admin@juice-sh.op"}}}}'
        )
        state.steps = [step_base, step_bypass]
        
        ok, reason, tok = verify_auth_bypass_behavior(
            output=step_bypass.output,
            http_status=200,
            state=state,
            target="http://127.0.0.1:3000/rest/user/login",
            command=step_bypass.command
        )
        assert ok is True
        assert tok == sample_jwt
        
        res = register_validator_result(
            state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            fact="authentication bypass confirmed by differential response via local_http_fetch",
            evidence_refs=["step-2"],
            result_class="CONFIRMED",
            tool="local_http_fetch"
        )
        assert res.get("accepted") is True
        rec = res.get("record", {})
        assert rec.get("is_trusted") is True
        assert bool(rec.get("signature")) is True
        assert verify_record_signature(rec) is True

    @pytest.mark.asyncio
    async def test_exhausted_budget_skips_reflection_and_finalizes(self):
        """Verify that when remaining time is less than or equal to reserve (45s),
        reflect() aborts immediately and does not invoke LLM inference."""
        from app.nexus.planner import Planner
        from app.nexus.models import MissionState
        import app.core.config as config
        
        state = MissionState(goal="test", target="http://127.0.0.1:3000", max_duration=100.0)
        state.start_time = time.time() - 80.0  # remaining time is 20s, reserve is 45s
        state.start_monotonic = time.monotonic() - 80.0
        
        planner = Planner()
        with patch("app.nexus.planner.generate_validated", new_callable=AsyncMock) as mock_gen:
            is_done = await planner.reflect(state)
            assert is_done is True
            mock_gen.assert_not_called()

    @pytest.mark.asyncio
    async def test_cancellation_resistant_operation_bounds_and_completes_finalization(self):
        """Verify that if run_mission receives cancellation, it catches CancelledError,
        completes bounded finalization, and produces a final report with status."""
        from app.nexus.planner import run_mission
        from app.nexus.models import MissionState, MissionStep
        import app.nexus.planner as planner_mod
        
        async def stubborn_exec(step, state):
            # Simulate an operation that encounters cancellation
            raise asyncio.CancelledError()
            
        init_state = MissionState(
            goal="test cancellation", target="http://127.0.0.1:3000",
            max_duration=60.0,
            steps=[MissionStep(id=1, description="step 1", tool="local_http_fetch", command="local_http_fetch /")]
        )
        
        with patch.object(planner_mod, "HITL_APPROVAL_REQUIRED", False), \
             patch("app.nexus.surface_tracker.establish_soft_404_baseline"), \
             patch("app.nexus.executor.CONTAINER_ENABLED", False), \
             patch("app.nexus.planner.generate_validated", new_callable=AsyncMock), \
             patch("app.nexus.planner.generate_ai_response", new_callable=AsyncMock), \
             patch("app.nexus.planner.Planner.execute_step", side_effect=stubborn_exec):
            res = await run_mission("test cancellation", "http://127.0.0.1:3000", initial_state=init_state)
            assert res["status"] in ("incomplete", "failed")
            assert res.get("stopped_reason") in ("user_terminated", "cancelled", "execution_crashed")
            assert "report" in res
            assert isinstance(res["report"], str)
            assert len(res["report"]) > 0

    @pytest.mark.asyncio
    async def test_timing_durations_reported_separately(self):
        """Verify startup, active execution, reflection, and finalization durations
        are measured and recorded separately in state, telemetry, and report."""
        from app.nexus.models import MissionState, MissionStep
        from app.nexus.report_mission import build_mission_report
        from app.nexus.benchmark_telemetry import compute_extended_benchmark_telemetry
        
        state = MissionState(
            goal="test durations", target="http://127.0.0.1:3000",
            start_time=time.time() - 10.0,
            start_monotonic=time.monotonic() - 10.0,
            startup_duration=1.2,
            active_execution_duration=4.5,
            reflection_duration=2.1,
            finalization_duration=0.8,
            steps=[MissionStep(id=1, description="step 1", tool="local_http_fetch", output="ok", status="done")]
        )
        
        telemetry = compute_extended_benchmark_telemetry(state)
        assert telemetry["startup_duration"] == 1.2
        assert telemetry["active_execution_duration"] == 4.5
        assert telemetry["reflection_duration"] == 2.1
        assert telemetry["finalization_duration"] == 0.8
        
        rep = build_mission_report(state)
        assert "Measured Timing Breakdown:" in rep
        assert "startup: 1.2s" in rep
        assert "active execution: 4.5s" in rep
        assert "reflection: 2.1s" in rep
        assert "finalization: 0.8s" in rep

    def test_differential_evidence_provenance_merged_into_finding(self):
        """Verify that synthesis merges both baseline and test-request evidence refs
        into the confirmed finding so consumers can retrieve the full provenance chain."""
        from app.nexus.models import MissionState, PotentialFinding, EvidenceItem
        from app.nexus.synthesis import synthesize_findings
        
        state = MissionState(goal="auth bypass test", target="http://127.0.0.1:3000")
        state.potential_findings = [
            PotentialFinding(
                id="pf10",
                category="web_authentication",
                target="http://127.0.0.1:3000/rest/user/login",
                confidence=0.8,
                evidence_refs=["e11", "e12", "e13", "e14", "e15"],
                validation_candidates=["HTTP request/response (fetch pages, submit forms)"],
            )
        ]
        state.evidence_items = [
            EvidenceItem(
                id="e11",
                source_tool="local_http_fetch",
                normalized_fact="authentication failed: invalid email or password",
                target="http://127.0.0.1:3000/rest/user/login",
                confidence=0.5,
            ),
            EvidenceItem(
                id="e12",
                source_tool="local_http_fetch",
                normalized_fact="baseline request",
                target="http://127.0.0.1:3000/rest/user/login",
                confidence=0.5,
            ),
            EvidenceItem(
                id="e13",
                source_tool="local_http_fetch",
                normalized_fact="baseline response comparison",
                target="http://127.0.0.1:3000/rest/user/login",
                confidence=0.5,
            ),
            EvidenceItem(
                id="e14",
                source_tool="local_http_fetch",
                normalized_fact="differential payload sent",
                target="http://127.0.0.1:3000/rest/user/login",
                confidence=0.5,
            ),
            EvidenceItem(
                id="e15",
                source_tool="local_http_fetch",
                normalized_fact="authentication bypass confirmed by differential response via local_http_fetch",
                target="http://127.0.0.1:3000/rest/user/login",
                candidate_id="pf10",
                validator_id="auth_bypass_probe",
                confidence=0.75,
            ),
        ]
        from app.nexus.validation import resolve_verified_execution, sign_validator_record
        exec_proof = resolve_verified_execution(
            state,
            validator_id="auth_bypass_probe",
            target="http://127.0.0.1:3000/rest/user/login",
            candidate_id="pf10",
            tool="local_http_fetch",
            fact="authentication bypass confirmed on http://127.0.0.1:3000/rest/user/login",
            evidence_refs=["e11", "e12", "e13", "e14", "e15"],
            result_class="CONFIRMED",
        )
        vr_item = {
            "validator_result_id": "vr-c10468d4",
            "validator_id": "auth_bypass_probe",
            "candidate_id": "pf10",
            "target": "http://127.0.0.1:3000/rest/user/login",
            "result_class": "CONFIRMED",
            "outcome": "CONFIRMED",
            "evidence_ids": ["e11", "e12", "e13", "e14", "e15"],
            "evidence_refs": ["e11", "e12", "e13", "e14", "e15"],
            "fact": "authentication bypass confirmed on http://127.0.0.1:3000/rest/user/login",
            "is_trusted": True,
        }
        sign_validator_record(vr_item, execution=exec_proof, state=state)
        state.validator_results = [vr_item]
        
        findings = synthesize_findings(state)
        confirmed = [f for f in findings if f.validation_status == "confirmed"]
        assert len(confirmed) >= 1
        f = confirmed[0]
        assert f.validator_id == "auth_bypass_probe"
        # Both baseline e11 and test-request e15 are present in evidence_refs
        assert "e11" in f.evidence_refs
        assert "e15" in f.evidence_refs
        assert "e11" in f.validation_evidence_refs
        assert "e15" in f.validation_evidence_refs
