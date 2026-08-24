"""P6-E: generic validation-intent layer tests.

The model expresses WHAT to validate (an HTTP request against the mission
target); the platform resolves the transport to the sanctioned loopback
fetcher (``local_http_fetch``). These tests prove the deterministic parser
and resolver, that scope can never expand, that raw transports can never
bypass policy, and that the existing gate/evidence/proof/completion layers
are untouched.
"""
import pytest

from app.core.command_proposal import proposal_from_command_string
from app.nexus.validation_intent import (
    ValidationIntent,
    intent_matches_target,
    parse_http_intent,
    render_intent,
    resolve_validation_intent,
    rewrite_blocked_http_command,
)

TARGET_B = "127.0.0.1:5000"
TARGET_C = "127.0.0.1:8080"
TARGET_AUTH = "127.0.0.1:8443"


# ── Parser / resolver: WHAT is intended -> HOW the platform executes ─────────

def test_generic_get_intent_resolves_to_local_http_fetch():
    cmd = "curl -s http://127.0.0.1:8443/dashboard"
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "GET"
    assert resolve_validation_intent(intent, TARGET_AUTH) == [
        "local_http_fetch", "http://127.0.0.1:8443/dashboard"]


def test_generic_post_form_intent_resolves():
    cmd = ("curl -X POST -d 'a=1&b=2' http://127.0.0.1:8443/submit")
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "POST"
    assert intent.form_parameters == {"a": "1", "b": "2"}
    assert resolve_validation_intent(intent, TARGET_AUTH) == [
        "local_http_fetch", "-m", "POST", "--data", "a=1&b=2",
        "http://127.0.0.1:8443/submit"]


def test_authentication_post_intent_resolves():
    # The exact P6-D proposal that the gate previously rejected (curl).
    cmd = ("curl -s -X POST http://127.0.0.1:8443/login "
           "-d 'username=admin&password=admin&role=admin'")
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "POST"
    assert intent.form_parameters == {
        "username": "admin", "password": "admin", "role": "admin"}
    assert resolve_validation_intent(intent, TARGET_AUTH) == [
        "local_http_fetch", "-m", "POST", "--data",
        "username=admin&password=admin&role=admin",
        "http://127.0.0.1:8443/login"]


def test_sqli_post_intent_resolves_target_b():
    # Target-B SQLi POST shape through the generic parser.
    cmd = ("curl -X POST -d \"username=' OR '1'='1\" http://127.0.0.1:5000/login")
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "POST"
    assert resolve_validation_intent(intent, TARGET_B) == [
        "local_http_fetch", "-m", "POST", "--data", "username=' OR '1'='1",
        "http://127.0.0.1:5000/login"]


def test_idor_get_intent_resolves_target_c():
    # Target-C alternate-object-id GET through the generic parser.
    cmd = "curl http://127.0.0.1:8080/profile?id=2"
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "GET"
    assert resolve_validation_intent(intent, TARGET_C) == [
        "local_http_fetch", "http://127.0.0.1:8080/profile?id=2"]


def test_loopback_only():
    cmd = "curl -s http://example.com/login"
    assert rewrite_blocked_http_command(cmd, TARGET_AUTH) is None


def test_non_loopback_routing_respects_url_policy():
    intent = ValidationIntent(method="GET", url="http://example.com/login")
    assert resolve_validation_intent(intent, TARGET_AUTH) is None
    assert intent_matches_target(intent, TARGET_AUTH) is False


def test_other_loopback_service_rejected():
    # Scope cannot expand: Target-B (5000) is NOT reachable during a mission
    # against Target-Auth (8443), even though both are loopback.
    cmd = "curl -s http://127.0.0.1:5000/login"
    assert rewrite_blocked_http_command(cmd, TARGET_AUTH) is None
    assert resolve_validation_intent(
        parse_http_intent(sh(cmd)), TARGET_AUTH) is None


def test_shell_intent_rejected():
    assert parse_http_intent(sh("bash -c 'curl http://127.0.0.1:8443/x'")) is None
    assert parse_http_intent(sh("python3 -c 'import urllib'")) is None
    assert parse_http_intent(sh("socat TCP:127.0.0.1:8443 -")) is None


def test_unknown_capability_rejected():
    assert parse_http_intent(sh("ncat 127.0.0.1 8443")) is None
    assert rewrite_blocked_http_command("nc -v 127.0.0.1 8443", TARGET_AUTH) is None


def test_rewrite_only_for_http_transports():
    assert rewrite_blocked_http_command("hydra http://127.0.0.1:8443/login", TARGET_AUTH) is None
    assert rewrite_blocked_http_command("ffuf -u http://127.0.0.1:8443/FUZZ", TARGET_AUTH) is None


# ── Gate/evidence/proof/completion layers unchanged ─────────────────────────

def test_rewritten_argv_passes_validate_exec_request():
    from app.core.exec_gate import ExecRequest, exec_gate, validate_exec_request
    argv = resolve_validation_intent(
        parse_http_intent(sh("curl -X POST -d 'username=admin&password=admin&role=admin' "
                             "http://127.0.0.1:8443/login")), TARGET_AUTH)
    assert argv is not None
    # Same validation path the planner uses; must NOT raise GateDenied.
    req = validate_exec_request(
        ExecRequest(argv=argv, source="planner", user="planner",
                    target=TARGET_AUTH, reason="test", timeout=30))
    assert req is not None
    assert req.argv[0] == "local_http_fetch"
    assert req.risk is not None  # RiskClass assigned


def test_p6d_flag_format_is_proof_grade():
    # The P6-D benchmark flag uses a multi-character segment
    # (TGT-AUTH-FLAG-P6-<hex>) — the deterministic proof model must recognize
    # it like the single-letter lab flags, so a real flag in tool output
    # becomes proof-grade evidence and stops the mission.
    from app.nexus.models import MissionState
    from app.nexus.validation import (
        _FLAG_RE, capture_flags, fact_contains_flag, fact_is_proof_grade,
        validation_result_facts,
    )
    flag = "TGT-AUTH-FLAG-P6-c5bc060b0e41"
    out = ("Welcome, administrator. Administrator dashboard access granted. "
           f"Credentials accepted for admin. Archive key: {flag}")
    assert _FLAG_RE.search(out) is not None
    assert fact_is_proof_grade(out) is True
    assert fact_contains_flag(out) is True
    recs = validation_result_facts(out, "local_http_fetch", "16")
    assert len(recs) == 1 and recs[0]["type"] == "flag_captured"
    assert recs[0]["flag"] == flag
    state = MissionState(goal="analyze app and recover the challenge flag",
                         target=TARGET_AUTH)
    assert capture_flags(state, out) == 1
    assert state.flags_captured == [flag]
    # existing single-letter flags still match
    assert _FLAG_RE.search("TGT-B-FLAG-p4-sqli-read-only") is not None
    assert _FLAG_RE.search("TGT-I-FLAG-P6-IDOR-f3abb2150a83") is not None


def test_local_fetch_post_argv_typed():
    # A reflect-rewritten local_http_fetch POST carries '&' form separators
    # inside --data; the typed argv must be re-derivable without the
    # shell-operator string scan.
    from app.nexus.validation_intent import local_fetch_post_argv
    cmd = ("local_http_fetch -m POST --data "
           "'username=admin&password=password&role=admin' "
           "http://127.0.0.1:8443/login")
    argv = local_fetch_post_argv(cmd)
    assert argv == ["local_http_fetch", "-m", "POST", "--data",
                    "username=admin&password=password&role=admin",
                    "http://127.0.0.1:8443/login"]
    assert local_fetch_post_argv(
        "local_http_fetch http://127.0.0.1:8443/login") is None


def test_rewritten_step_goes_through_exec_gate(mocker_or_none=None):
    # Planner-level: a curl validation step is rewritten BEFORE exec_gate and
    # the gate receives the sanctioned local_http_fetch argv only.
    import asyncio
    from app.nexus.planner import Planner
    from app.nexus.models import MissionState, MissionStep
    import app.nexus.planner as planner_mod

    calls = []

    async def fake_gate(request, callback=None):
        calls.append(list(request.argv))
        return {"returncode": 0, "stdout": "Welcome, administrator. Archive key: TGT-A-FLAG-x"}

    async def fake_observe(*a, **kw):
        return []

    monkeypatch_guard = getattr(pytest, "MonkeyPatch", None)

    async def run():
        planner = Planner()
        state = MissionState(goal="analyze app and recover the challenge flag",
                             target=TARGET_AUTH)
        step = MissionStep(
            id=1, description="probe login role field",
            command=("curl -s -X POST http://127.0.0.1:8443/login "
                     "-d 'username=admin&password=admin&role=admin'"),
            tool="curl", status="pending")
        state.steps.append(step)
        state.current_step = 0
        orig_observe, orig_gate = planner_mod.observe, planner_mod.exec_gate
        planner_mod.observe, planner_mod.exec_gate = fake_observe, fake_gate
        try:
            await planner.execute_step(step, state)
        finally:
            planner_mod.observe, planner_mod.exec_gate = orig_observe, orig_gate
        return step, calls

    step, calls = asyncio.run(run())
    assert calls, "exec_gate must have been called"
    assert all(c[0] == "local_http_fetch" for c in calls)
    assert "--data" in calls[0] and "username=admin&password=admin&role=admin" in calls[0]
    assert step.tool == "local_http_fetch"
    assert step.status == "done"
    # no curl argv ever reached the gate
    assert not any(c[0] == "curl" for c in calls)


def test_proof_grade_confirmation_unchanged():
    from app.nexus.validation import fact_is_proof_grade
    assert fact_is_proof_grade("validation succeeded: flag 'TGT-A-FLAG-x' captured")
    assert fact_is_proof_grade("authentication bypass succeeded")
    assert not fact_is_proof_grade("no authentication bypass was found")
    assert not fact_is_proof_grade("sql injection tests performed on local host")
    assert not fact_is_proof_grade("all tested parameters do not appear to be injectable")


def test_objective_completion_unchanged():
    from app.nexus.models import MissionState
    from app.nexus.validation import objective_requirements_met, objective_requirements
    state = MissionState(goal="recover the challenge flag", target=TARGET_AUTH)
    assert "capture_flag" in objective_requirements(state)
    assert objective_requirements_met(state) is False  # no flags captured


def test_validation_fallback_never_picks_curl_wget():
    # P6-E regression: after local_http_fetch GET+POST are used for an auth
    # candidate, next_validation_step must NOT fall back to curl/wget (they
    # are SSRF-denied for loopback) — that produced a degenerate loop of
    # gate-denied GET fetches that starved the model's own validation steps.
    from app.nexus.models import MissionState, PotentialFinding
    from app.nexus.validation import next_validation_step
    state = MissionState(goal="analyze app and recover the challenge flag",
                         target=TARGET_AUTH)
    state.tool_attempts = {"local_http_fetch": 2}
    state.probed_urls = [f"http://{TARGET_AUTH}/login",
                         f"POST:http://{TARGET_AUTH}/login"]
    # P18 (C1): payload variants — build exactly as the engine does
    # (exhaustion requires every variant to have been attempted).
    _pl = ['{"email":"\' OR true--","password":"x"}',
           '{"email":"admin@juice-sh.op\'--","password":"x"}',
           "username=' OR '1'='1"]
    state.failed_commands = [
        'local_http_fetch -m POST --data "%s" http://%s/login' % (
            _p.replace('"', '\\"'), TARGET_AUTH)
        for _p in _pl]
    pf = PotentialFinding(id="pf1", category="web_authentication",
                          target=f"http://{TARGET_AUTH}/login",
                          confidence=0.6, validation_candidates=[])
    step = next_validation_step(state, pf)
    assert step is None or step.tool not in ("curl", "wget")


def test_validation_exhausted_returns_none():
    # When every approved validation tool has been attempted (curl/wget
    # excluded), next_validation_step returns None so the step list advances
    # to the model's pending steps instead of looping on blocked transports.
    from app.nexus.models import MissionState, PotentialFinding
    from app.nexus.validation import next_validation_step
    state = MissionState(goal="analyze app and recover the challenge flag",
                         target=TARGET_AUTH)
    all_tools = ["local_http_fetch", "ffuf", "dirsearch", "gobuster", "dirb",
                 "feroxbuster", "wfuzz", "dirbuster", "katana", "hydra",
                 "medusa", "ncrack", "john", "hashcat"]
    state.tool_attempts = {t: 1 for t in all_tools}
    state.probed_urls = [f"http://{TARGET_AUTH}/login",
                         f"POST:http://{TARGET_AUTH}/login"]
    # P18 (C1): payload variants — build exactly as the engine does
    # (exhaustion requires every variant to have been attempted).
    _pl = ['{"email":"\' OR true--","password":"x"}',
           '{"email":"admin@juice-sh.op\'--","password":"x"}',
           "username=' OR '1'='1"]
    state.failed_commands = [
        'local_http_fetch -m POST --data "%s" http://%s/login' % (
            _p.replace('"', '\\"'), TARGET_AUTH)
        for _p in _pl]
    pf = PotentialFinding(id="pf1", category="web_authentication",
                          target=f"http://{TARGET_AUTH}/login",
                          confidence=0.6, validation_candidates=[])
    assert next_validation_step(state, pf) is None


def test_render_intent_compact():
    intent = parse_http_intent(
        sh("curl -X POST -d 'username=admin&role=admin' http://127.0.0.1:8443/login"))
    assert render_intent(intent) == (
        "POST http://127.0.0.1:8443/login (form: username=admin&role=admin)")


# helper: split a command the way proposal_from_command_string would
def sh(cmd: str):
    import shlex
    return shlex.split(cmd)
