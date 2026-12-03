"""P52: Autonomous Bug Bounty Recon & Pipeline Scheduler Tests.

Verifies:
1. Stage 1: Auth Acquisition probe scheduling when unauthenticated.
2. Stage 2: JWT Security probe scheduling with unsigned / forged tokens.
3. Stage 3: Dual-role IDOR differential matrix step generation for object endpoints.
4. Stage 4: SQL injection and path traversal multi-domain coverage.
5. Deduplication: no redundant steps are scheduled.
6. Planner integration: _pending_validation yields BugBountyScheduler steps in pentest mode.
"""
import pytest

from app.nexus.models import MissionState, MissionStep
from app.nexus.recon_scheduler import BugBountyScheduler
from app.nexus.planner import _pending_validation


def test_stage1_auth_acquisition_scheduling():
    """Verify scheduler prioritizes authentication acquisition when unauthenticated."""
    state = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    step = BugBountyScheduler.schedule_next_step(state)

    assert step is not None
    assert step.tool == "local_http_fetch"
    assert "/rest/user/login" in step.command
    assert "OR true--" in step.command


def test_stage2_jwt_security_probe_scheduling():
    """Verify scheduler dispatches JWT security probes once authenticated."""
    state = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    # Simulate authenticated state
    test_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    # Record login step as already executed
    state.steps.append(MissionStep(
        id=1,
        description="Login",
        tool="local_http_fetch",
        command="local_http_fetch -m POST --data '{\"email\":\"'\'' OR true--\",\"password\":\"x\"}' http://127.0.0.1:3000/rest/user/login",
    ))

    step = BugBountyScheduler.schedule_next_step(state)
    assert step is not None
    assert step.tool == "local_http_fetch"
    assert "JWT" in step.description or "admin" in step.command
    assert "--headers" in step.command
    assert "Bearer eyJ" in step.command


def test_stage3_idor_differential_scheduling():
    """Verify scheduler generates IDOR baseline and alternate ID swap checks."""
    state = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIiwiZGF0YSI6eyJpZCI6MX19.sig"

    # Step 1: Login (when unauthenticated)
    s_login = BugBountyScheduler.schedule_next_step(state)
    assert s_login is not None and "/rest/user/login" in s_login.command
    state.steps.append(s_login)

    # Simulate token acquired
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    # Step 2: JWT probe
    s_jwt = BugBountyScheduler.schedule_next_step(state)
    assert s_jwt is not None and "admin" in s_jwt.command
    state.steps.append(s_jwt)

    # Step 3: IDOR baseline
    step_baseline = BugBountyScheduler.schedule_next_step(state)
    assert step_baseline is not None
    assert "/rest/basket/1" in step_baseline.command
    state.steps.append(step_baseline)

    # Step 4: IDOR alternate ID test
    step_idor = BugBountyScheduler.schedule_next_step(state)
    assert step_idor is not None
    assert "/rest/basket/2" in step_idor.command


def test_stage4_injection_and_traversal_coverage():
    """Verify scheduler sweeps through SQLi search, traversal, and security misconfigurations."""
    state = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    test_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImlkIjoxfX0.sig"

    # Step 1: Login
    s_login = BugBountyScheduler.schedule_next_step(state)
    state.steps.append(s_login)
    state.token_vault = {"127.0.0.1:3000": {"Authorization": f"Bearer {test_jwt}"}}

    # Step 2: JWT probe
    s_jwt = BugBountyScheduler.schedule_next_step(state)
    state.steps.append(s_jwt)

    # Step 3: IDOR baseline
    s_base = BugBountyScheduler.schedule_next_step(state)
    state.steps.append(s_base)

    # Step 4: IDOR alt
    s_alt = BugBountyScheduler.schedule_next_step(state)
    state.steps.append(s_alt)

    # Step 5: IDOR unauth
    s_unauth = BugBountyScheduler.schedule_next_step(state)
    state.steps.append(s_unauth)

    # Step 6: SQLi search
    step_sqli = BugBountyScheduler.schedule_next_step(state)
    assert step_sqli is not None
    assert "/rest/products/search" in step_sqli.command
    state.steps.append(step_sqli)

    # Step 7: Path Traversal poison null-byte
    step_pt = BugBountyScheduler.schedule_next_step(state)
    assert step_pt is not None
    assert "package.json.bak%2500.md" in step_pt.command
    state.steps.append(step_pt)

    # Step 8: Security Misconfiguration on root
    step_sec = BugBountyScheduler.schedule_next_step(state)
    assert step_sec is not None
    assert step_sec.command == "local_http_fetch http://127.0.0.1:3000/"
    state.steps.append(step_sec)


def test_scheduler_deduplication_and_termination():
    """Verify scheduler terminates cleanly when all high-value steps have executed."""
    state = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    # Simulate execution of all steps
    for _ in range(150):
        step = BugBountyScheduler.schedule_next_step(state)
        if step is None:
            break
        state.steps.append(step)

    # After full sweep, next step must be None
    assert BugBountyScheduler.schedule_next_step(state) is None


def test_planner_integration_with_recon_scheduler():
    """Verify _pending_validation delegates to BugBountyScheduler in full pentest mode."""
    state = MissionState(goal="Full penetration test", target="127.0.0.1:3000", full_pentest_mode=True)
    step = _pending_validation(state)
    assert step is not None
    assert step.tool == "local_http_fetch"
    assert "/rest/user/login" in step.command
