"""P6-G: external HTTP validation capability tests.

The model expresses WHAT to validate (an HTTP request against an authorized
NON-LOOPBACK mission target); the platform resolves the transport to the new
gate-routed ``http_request`` capability, which executes ONLY through the
existing SSRF-safe ``url_policy.fetch_with_policy`` (no subprocess, no shell,
no curl/wget involvement).

These tests prove: the resolver's external branch, default-port origin
matching, loopback behavior unchanged, SSRF/flagtext/method rejections,
HITL/audit preservation, and that no benchmark-specific strings exist.
All network behavior is mocked.
"""
import asyncio
import inspect

import pytest

from app.nexus.validation_intent import (
    ValidationIntent,
    _target_origin,
    intent_matches_target,
    parse_http_intent,
    resolve_validation_intent,
    rewrite_blocked_http_command,
)

EXTERNAL = "http://challenge01.root-me.org/web-client/ch9/"
LOOP = "127.0.0.1:8443"


def sh(cmd: str):
    import shlex
    return shlex.split(cmd)


# ── Resolver: external targets → http_request ────────────────────────────────

def test_external_get_intent_resolves_to_http_request():
    cmd = "curl -s http://challenge01.root-me.org/web-client/ch9/"
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "GET"
    assert resolve_validation_intent(intent, EXTERNAL) == [
        "http_request", "http://challenge01.root-me.org/web-client/ch9/"]


def test_external_multi_field_post_intent_resolves():
    # The exact Root-Me validation shape that curl -d could never express
    # ('&' is not in the curl plain-value charset). The intent carries the
    # multi-field form and resolves to a typed http_request argv.
    cmd = ("curl -X POST -d 'pseudo=4dm1n&password=sh.org' "
           "http://challenge01.root-me.org/web-client/ch9/")
    intent = parse_http_intent(sh(cmd))
    assert intent is not None and intent.method == "POST"
    assert intent.form_parameters == {"pseudo": "4dm1n", "password": "sh.org"}
    assert resolve_validation_intent(intent, EXTERNAL) == [
        "http_request", "-m", "POST", "--data", "pseudo=4dm1n&password=sh.org",
        "http://challenge01.root-me.org/web-client/ch9/"]


def test_loopback_intent_still_resolves_to_local_http_fetch():
    # P6-E behavior unchanged: loopback mission targets keep the sandboxed
    # loopback fetcher, never http_request.
    cmd = ("curl -s -X POST http://127.0.0.1:8443/login "
           "-d 'username=admin&password=admin&role=admin'")
    argv = resolve_validation_intent(parse_http_intent(sh(cmd)), LOOP)
    assert argv is not None and argv[0] == "local_http_fetch"
    assert argv[1] == "-m" and argv[3] == "--data"


def test_bare_host_target_matches_external_url():
    argv = resolve_validation_intent(
        parse_http_intent(sh("curl http://challenge01.root-me.org/ch9/")),
        "challenge01.root-me.org")
    assert argv == ["http_request", "http://challenge01.root-me.org/ch9/"]


def test_cross_origin_intent_not_rewritten():
    # Scope cannot expand: a different host (or another loopback service) is
    # never rewritten — the proposal keeps its normal gate handling.
    assert rewrite_blocked_http_command("curl http://example.com/login", EXTERNAL) is None
    assert rewrite_blocked_http_command("curl http://127.0.0.1:3000/login", EXTERNAL) is None
    assert rewrite_blocked_http_command(
        "curl http://challenge01.root-me.org:8443/login", EXTERNAL) is None


def test_default_port_origin_matching():
    assert _target_origin(EXTERNAL) == "challenge01.root-me.org:80"
    assert _target_origin("https://challenge01.root-me.org/ch9/") == "challenge01.root-me.org:443"
    assert _target_origin("127.0.0.1:3000") == "127.0.0.1:3000"
    assert _target_origin("localhost:3000") == "127.0.0.1:3000"
    assert _target_origin("127.0.0.1") == "127.0.0.1:80"
    # same-origin matching now works for default-port URLs
    assert intent_matches_target(
        parse_http_intent(sh("curl http://challenge01.root-me.org/ch9/")), EXTERNAL) is True
    assert intent_matches_target(
        parse_http_intent(sh("curl https://challenge01.root-me.org/ch9/")),
        "https://challenge01.root-me.org/ch9/") is True
    assert intent_matches_target(
        parse_http_intent(sh("curl https://challenge01.root-me.org:443/ch9/")),
        "https://challenge01.root-me.org/ch9/") is True


def test_malformed_and_unknown_intents_not_rewritten():
    assert resolve_validation_intent(None, EXTERNAL) is None
    assert resolve_validation_intent(ValidationIntent(method="GET", url=""),
                                     EXTERNAL) is None
    assert rewrite_blocked_http_command("bash -c 'curl http://example.com'", EXTERNAL) is None
    assert rewrite_blocked_http_command("ncat example.com 80", EXTERNAL) is None


# ── Gate: ToolSpec, SSRF, value rules, HITL ──────────────────────────────────

def test_http_request_toolspec_network_hitl():
    from app.core.exec_gate import TOOL_SPECS, RiskClass, HITL_RISK_CLASSES
    spec = TOOL_SPECS["http_request"]
    assert spec.risk == RiskClass.NETWORK
    assert spec.risk in HITL_RISK_CLASSES
    assert spec.positional and spec.positional[0].kind == "url"


def test_loopback_url_rejected_by_http_request_gate():
    from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
    req = ExecRequest(argv=["http_request", "http://127.0.0.1:8000/x"],
                      source="planner", user="planner", target=EXTERNAL, reason="t")
    with pytest.raises(GateDenied) as e:
        validate_exec_request(req)
    assert "URL policy" in str(e.value) or "Local" in str(e.value)


def test_rfc1918_url_rejected_by_http_request_gate():
    from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
    for u in ("http://10.0.0.1/x", "http://192.168.1.1/x", "http://172.16.0.1/x"):
        req = ExecRequest(argv=["http_request", u], source="planner",
                          user="planner", target=EXTERNAL, reason="t")
        with pytest.raises(GateDenied):
            validate_exec_request(req)


def test_external_url_passes_gate_and_requires_hitl(monkeypatch):
    import app.core.url_policy as up
    from app.core.exec_gate import ExecRequest, validate_exec_request

    def fake_validate(url, *, resolve=True):
        return "example.com", 80, "93.184.216.34"
    monkeypatch.setattr(up, "validate_url", fake_validate)

    v = validate_exec_request(
        ExecRequest(argv=["http_request", "http://example.com/"],
                    source="planner", user="planner", target=EXTERNAL, reason="t"))
    assert v.tool == "http_request"
    assert v.risk.value == "NETWORK"
    assert v.hitl_required is True


def test_multi_field_data_passes_flagtext_rule(monkeypatch):
    import app.core.url_policy as up
    from app.core.exec_gate import ExecRequest, validate_exec_request

    def fake_validate(url, *, resolve=True):
        return "example.com", 80, "93.184.216.34"
    monkeypatch.setattr(up, "validate_url", fake_validate)

    v = validate_exec_request(
        ExecRequest(argv=["http_request", "-m", "POST", "--data", "a=1&b=2",
                          "http://example.com/x"],
                    source="planner", user="planner", target=EXTERNAL, reason="t"))
    assert v.tool == "http_request"


def test_dangerous_data_rejected_by_flagtext_rule():
    from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
    for bad in ("a=1;rm -rf /", "a=1|id", "a=1\nb=2"):
        req = ExecRequest(argv=["http_request", "-m", "POST", "--data", bad,
                                "http://example.com/x"],
                          source="planner", user="planner", target=EXTERNAL, reason="t")
        with pytest.raises(GateDenied):
            validate_exec_request(req)


def test_curl_wget_specs_unchanged():
    from app.core.exec_gate import TOOL_SPECS
    # curl -d/--data still use the plain rule (no '&' multi-field bodies);
    # wget has no form-submission path at all.
    assert TOOL_SPECS["curl"].flags["-d"].value_rule.kind == "plain"
    assert TOOL_SPECS["curl"].flags["--data"].value_rule.kind == "plain"
    assert "--post-data" not in TOOL_SPECS["wget"].flags


# ── Executor: server-side fetch_with_policy only, no subprocess ──────────────

def test_executor_get_calls_fetch_with_policy(monkeypatch):
    from app.core.http_request import run_http_request

    captured = {}

    async def fake_fetch(url, *, method="GET", headers=None, body=None,
                         timeout=15.0, max_bytes=1_000_000):
        captured["url"], captured["method"], captured["body"] = url, method, body
        return {"status": 200, "headers": {"x": "1"}, "body": "<html>ok</html>",
                "final_url": url}

    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", fake_fetch)
    result = asyncio.run(run_http_request(["http_request", "http://example.com/"]))
    assert result["returncode"] == 0
    assert captured["method"] == "GET" and captured["body"] is None
    assert "HTTP 200" in result["stdout"] and "<html>ok</html>" in result["stdout"]


def test_executor_post_passes_multi_field_body(monkeypatch):
    from app.core.http_request import run_http_request

    captured = {}

    async def fake_fetch(url, *, method="GET", headers=None, body=None,
                         timeout=15.0, max_bytes=1_000_000):
        captured["method"], captured["body"] = method, body
        return {"status": 200, "headers": {}, "body": "done", "final_url": url}

    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", fake_fetch)
    result = asyncio.run(run_http_request(
        ["http_request", "-m", "POST", "--data", "pseudo=4dm1n&password=sh.org",
         "http://example.com/login"]))
    assert result["returncode"] == 0
    assert captured["method"] == "POST"
    assert captured["body"] == "pseudo=4dm1n&password=sh.org"


def test_executor_invalid_method_rejected():
    from app.core.exec_gate import GateDenied
    from app.core.http_request import run_http_request
    with pytest.raises(GateDenied) as e:
        asyncio.run(run_http_request(["http_request", "-m", "PUT", "http://example.com/"]))
    assert "only GET/HEAD/POST" in str(e.value)


def test_executor_redirect_to_private_rejected(monkeypatch):
    from app.core.http_request import run_http_request
    from app.core.url_policy import SSRFError

    async def fake_fetch(url, *, method="GET", headers=None, body=None,
                         timeout=15.0, max_bytes=1_000_000):
        raise SSRFError("Redirect target not allowed: IP address 10.0.0.1")

    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", fake_fetch)
    result = asyncio.run(run_http_request(["http_request", "http://example.com/"]))
    assert result["returncode"] == 1
    assert "http_request:" in result["stderr"]


def test_executor_dns_rebinding_rejected(monkeypatch):
    from app.core.http_request import run_http_request
    from app.core.url_policy import SSRFError

    async def fake_fetch(url, *, method="GET", headers=None, body=None,
                         timeout=15.0, max_bytes=1_000_000):
        raise SSRFError("DNS rebinding detected")

    monkeypatch.setattr("app.core.url_policy.fetch_with_policy", fake_fetch)
    result = asyncio.run(run_http_request(["http_request", "http://example.com/"]))
    assert result["returncode"] == 1
    assert "rebinding" in result["stderr"]


# ── Full gate chain: HITL + audit + evidence ─────────────────────────────────

def test_exec_gate_gated_risk_and_audit(monkeypatch):
    import app.core.url_policy as up
    import app.services.audit as audit_mod
    from app.core.exec_gate import ExecRequest, exec_gate, validate_exec_request

    def fake_validate(url, *, resolve=True):
        return "example.com", 80, "93.184.216.34"
    monkeypatch.setattr(up, "validate_url", fake_validate)

    async def fake_fetch(url, *, method="GET", headers=None, body=None,
                         timeout=15.0, max_bytes=1_000_000):
        return {"status": 200, "headers": {}, "body": "ok", "final_url": url}
    monkeypatch.setattr(up, "fetch_with_policy", fake_fetch)

    audits = []
    monkeypatch.setattr(audit_mod, "audit_event", lambda *a, **k: audits.append(a))

    result = asyncio.run(exec_gate(
        ExecRequest(argv=["http_request", "http://example.com/"],
                    source="planner", user="planner", target=EXTERNAL, reason="test"),
        skip_hitl=True))
    assert result["gated"] is True
    assert result["risk_class"] == "NETWORK"
    # audit events for validate + allow reference the http_request tool
    assert any("exec:planner:http_request" in str(a) for a in audits)
    # HITL is mandatory for this risk class
    v = validate_exec_request(
        ExecRequest(argv=["http_request", "http://example.com/"],
                    source="planner", user="planner", target=EXTERNAL, reason="test"))
    assert v.hitl_required is True


def test_http_request_post_argv_typed_rederivation():
    # A reflection-emitted http_request POST command string carries '&' form
    # separators inside --data; the typed argv must be re-derivable without
    # the shell-operator string scan (mirror of local_fetch_post_argv).
    from app.nexus.validation_intent import http_request_post_argv
    cmd = ("http_request -m POST --data "
           "'pseudo=4dm1n&password=sh.org' "
           "http://challenge01.root-me.org/web-client/ch9/")
    argv = http_request_post_argv(cmd)
    assert argv == ["http_request", "-m", "POST", "--data",
                    "pseudo=4dm1n&password=sh.org",
                    "http://challenge01.root-me.org/web-client/ch9/"]
    # GET shape and other tools are not re-derived
    assert http_request_post_argv(
        "http_request http://challenge01.root-me.org/ch9/") is None
    assert http_request_post_argv(
        "local_http_fetch http://127.0.0.1:3000/x") is None


def test_planner_http_request_post_string_reaches_gate_typed():
    # Planner-level: a reflection-emitted http_request POST string (with '&'
    # inside --data) must reach exec_gate as TYPED argv — never through the
    # shell-operator string scan.
    from app.nexus.planner import Planner
    from app.nexus.models import MissionState, MissionStep
    import app.nexus.planner as planner_mod

    calls = []

    async def fake_gate(request, callback=None):
        calls.append(list(request.argv))
        return {"returncode": 0, "stdout": "ok"}

    async def fake_observe(*a, **kw):
        return []

    async def run():
        planner = Planner()
        state = MissionState(goal="analyze the web challenge and validate any weakness",
                             target=EXTERNAL)
        step = MissionStep(
            id=1, description="submit discovered form values",
            command=("http_request -m POST --data "
                     "'pseudo=4dm1n&password=sh.org' "
                     "http://challenge01.root-me.org/web-client/ch9/"),
            tool="http_request", status="pending")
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
    assert all(c[0] == "http_request" for c in calls)
    assert "--data" in calls[0] and "pseudo=4dm1n&password=sh.org" in calls[0]
    assert step.status == "done"


def test_planner_rewrites_external_curl_post_to_http_request():
    # Planner-level: a blocked curl POST against an external mission target is
    # rewritten BEFORE exec_gate; the gate receives http_request argv only,
    # and curl/wget never reach the executor.
    from app.nexus.planner import Planner
    from app.nexus.models import MissionState, MissionStep
    import app.nexus.planner as planner_mod

    calls = []

    async def fake_gate(request, callback=None):
        calls.append(list(request.argv))
        return {"returncode": 0, "stdout": "ok"}

    async def fake_observe(*a, **kw):
        return []

    async def run():
        planner = Planner()
        state = MissionState(goal="analyze the web challenge and validate any weakness",
                             target=EXTERNAL)
        step = MissionStep(
            id=1, description="submit discovered form values",
            command=("curl -X POST -d 'pseudo=4dm1n&password=sh.org' "
                     "http://challenge01.root-me.org/web-client/ch9/"),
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
    assert all(c[0] == "http_request" for c in calls)
    assert "--data" in calls[0] and "pseudo=4dm1n&password=sh.org" in calls[0]
    assert step.tool == "http_request"
    assert step.status == "done"
    assert not any(c[0] in ("curl", "wget") for c in calls)


# ── Registry + anti-overfitting ──────────────────────────────────────────────

def test_http_request_registered_as_builtin():
    from app.nexus.capabilities import BUILTIN_TOOLS, TOOL_CATEGORIES, build_capabilities
    assert "http_request" in BUILTIN_TOOLS
    assert TOOL_CATEGORIES["http_request"] == "http_request"
    caps = build_capabilities(scope_localhost=False)
    c = caps["http_request"]
    assert c.installed is True
    assert c.policy_allowed is True
    assert c.risk_class == "NETWORK"
    assert c.requires_hitl is True


def test_no_benchmark_specific_strings():
    # No endpoint-name / credential / vulnerability / benchmark identity may
    # appear in the resolution or execution code (the resolver operates on
    # structure — host/port/parameters — never on benchmark identity).
    from app.core import http_request as hr_mod
    from app.nexus import validation_intent as vi_mod
    src = inspect.getsource(hr_mod) + "\n" + inspect.getsource(vi_mod)
    for s in ("root-me", "4dm1n", "sh.org", "login.js", "pseudo"):
        assert s.lower() not in src.lower(), f"benchmark-specific string leaked: {s}"


def test_existing_p6e_behavior_unchanged():
    # Loopback-only routing from P6-E must be intact.
    cmd = "curl -s http://127.0.0.1:8080/profile?id=2"
    argv = resolve_validation_intent(parse_http_intent(sh(cmd)), "127.0.0.1:8080")
    assert argv == ["local_http_fetch", "http://127.0.0.1:8080/profile?id=2"]
    # Scope cannot expand across loopback services.
    assert rewrite_blocked_http_command(
        "curl http://127.0.0.1:5000/login", "127.0.0.1:8080") is None
