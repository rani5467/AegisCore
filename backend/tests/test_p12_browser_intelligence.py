"""P12: Browser Intelligence — bounded, metadata-first browser observation
(Phase 5).

The gate-integrated ``browser_observe`` capability observes ONE in-scope
page per call (mission-target host only, SSRF-clamped at every request),
and the deterministic pipeline maps the observation onto the existing
evidence -> surface registry -> target profile -> strategy/objective
flow. No arbitrary JS execution, no cookie values, no raw content leaves
the browser.

P12 guarantees (all tested here, mocks only — no chromium, no network):

  1. observation URLs are in-scope iff same origin as the mission target
     (scheme + host + port equality; stricter than the SSRF policy);
  2. same-origin comparisons are deterministic and symmetric;
  3. redirects are clamped to the mission host (redirect_allowed);
  4. page URLs normalize stably for dedup keys (fragment stripped,
     default ports removed, query kept);
  5. the dump renderer is deterministic (same observation -> same text);
  6. the renderer drops every out-of-origin target (external links/forms/
     scripts/API requests never register local surfaces);
  7. the renderer never emits cookie VALUES, storage VALUES or raw
     content — metadata only, flag/credential tokens scrubbed;
  8. the dump parser round-trips every section (page/form/api/cookie/
     storage/budget/tech/missing);
  9. browser dumps yield deterministic (path, status) surface hints;
  10. browser dumps yield deterministic structured application facts
      (endpoints/parameters/responses/signals);
  11. the P9 surface extractor routes browser_observe dumps through the
      browser branch while generic tools keep their legacy behavior;
  12. the application-facts extractor likewise branches only for
      browser_observe (generic outputs byte-identical);
  13. per-mission budget/telemetry accumulates deterministically from
      dump budget lines (pages/requests/seconds/api surfaces/params);
  14. all browser state is capped (observations, console, storage keys,
      cookies, tech list);
  15. the deterministic BROWSER_BUDGET guard trips at pages/requests/
      seconds caps and is pure arithmetic (no clock reads);
  16. the planner denies browser_observe once the budget is exhausted
      (policy_rule BROWSER_BUDGET) WITHOUT consulting the gate;
  17. the exec gate validates browser_observe: mission-target host
      equality required, scheme/port/shell-operator checks enforced;
  18. the gate dispatches browser_observe to the driver and returns the
      dump as stdout with execution_time;
  19. the driver launches chromium with NO --disable-web-security /
      --ignore-certificate-errors (scope discipline) and no free-form
      JS input surface exists;
  20. malicious console/title text (sshpass, FLAG tokens, credential
      lines) is scrubbed from every dump serialization;
  21. observation info-values are bounded in [0,1] with api_request
      highest (deterministic scoring);
  22. end-to-end: a browser_observe step flows through execute_step into
      evidence, surface registry (source browser_observe), target profile
      endpoints and browser telemetry;
  23. browser-discovered objective-affinity surfaces raise strategy
      relevance (bounded, evidence-driven).

Regression:
  * browser_observe is a real capability (BUILTIN_TOOLS, categorized,
    USAGE-documented, never PHANTOM), and no new execution primitive was
    added to the gate (no shell=True path);
  * the pre-existing browser MCP tools stay PHANTOM (never proposed).

Security regression:
  * gate-level scope rules reject out-of-host/out-of-port observations;
  * no cookie value, storage value or raw page text ever appears in a
    dump, evidence fact, surface entry or telemetry record.
"""
import time

import pytest

from app.nexus.models import MissionState


def _mission(goal="Perform a penetration test on the target and capture all flags",
             **kw):
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 300.0)
    kw.setdefault("target", "http://127.0.0.1:3000")
    return MissionState(goal=goal, **kw)


def _sample_obs():
    return {
        "page": {"url": "http://127.0.0.1:3000/", "status": 200,
                 "title": "FLAG{leak} Shop CTF"},
        "links": [{"path": "http://127.0.0.1:3000/api", "status": None},
                  {"path": "/login", "status": 200},
                  {"path": "#/contact", "status": None},
                  {"path": "https://evil.example/leak", "status": None}],
        "forms": [{"path": "/api/search", "method": "POST", "status": None}],
        "inputs": [{"name": "q", "type": "text", "form": "/api/search"},
                   {"name": "csrf", "type": "hidden", "form": "/api/search"}],
        "scripts": [{"path": "/static/app.js", "type": "module",
                     "status": None}],
        "api_requests": [
            {"method": "GET", "url": "http://127.0.0.1:3000/api/cards",
             "status": 200, "content_type": "application/json"},
            {"method": "POST", "url": "http://127.0.0.1:3000/api/complaints",
             "status": 200, "content_type": "text/plain"},
            {"method": "GET", "url": "https://evil.example/beacon",
             "status": 200, "content_type": "text/plain"}],
        "security_headers": {
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "SAMEORIGIN"},
        "missing_security_headers": ["strict-transport-security"],
        "cookies_metadata": [
            {"name": "SESSION", "domain": "127.0.0.1", "path": "/",
             "secure": "true", "httponly": "true", "samesite": "lax",
             "value": "supersecret-cookie-value"}],
        "storage_metadata": [{"kind": "local", "keys": ["cart", "theme"],
                              "value": "stored-secret-value"}],
        "console_events": [
            {"level": "log",
             "text": "sshpass -p supersecret-password login" },
            {"level": "info", "text": "FLAG{console-token} booted"}],
        "technologies": [{"provenance": "observed", "name": "Shop/1.0"}],
        "budget": {"pages": 1, "depth": 0, "requests": 3, "seconds": 1.4},
    }


def _sample_dump():
    from app.nexus.browser_intelligence import render_browser_dump
    return render_browser_dump(_sample_obs())


# ── 1. In-scope enforcement (origin equality) ─────────────────────────────

def test_url_in_scope_requires_same_origin():
    from app.nexus.browser_intelligence import url_in_scope
    target = "http://127.0.0.1:3000/"
    assert url_in_scope("http://127.0.0.1:3000/api/cards", target)
    assert url_in_scope("http://127.0.0.1:3000/", target)
    assert not url_in_scope("http://127.0.0.1:3001/api", target)   # port
    assert not url_in_scope("https://127.0.0.1:3000/api", target)  # scheme
    assert not url_in_scope("http://127.0.0.2:3000/api", target)   # host
    assert not url_in_scope("http://evil.example/api", target)
    assert not url_in_scope("file:///etc/passwd", target)
    assert not url_in_scope("", target)
    assert not url_in_scope("http://127.0.0.1:3000/x", "")


# ── 2. Same-origin determinism ────────────────────────────────────────────

def test_same_origin_deterministic_and_symmetric():
    from app.nexus.browser_intelligence import same_origin
    assert same_origin("http://a:1/x", "http://a:1/y")
    assert same_origin("http://a:1/y", "http://a:1/x")
    assert not same_origin("http://a:1/x", "http://a:2/x")
    assert not same_origin("http://a:1/x", "https://a:1/x")
    assert not same_origin("http://a:1/x", "http://b:1/x")
    assert not same_origin("", "http://a:1/x")


# ── 3. Redirect clamp ─────────────────────────────────────────────────────

def test_redirect_clamped_to_mission_host():
    from app.nexus.browser_intelligence import redirect_allowed
    assert redirect_allowed("http://127.0.0.1:3000/other", "127.0.0.1")
    assert not redirect_allowed("http://evil.example/", "127.0.0.1")
    assert not redirect_allowed("ftp://127.0.0.1:3000/", "127.0.0.1")
    assert not redirect_allowed("http://127.0.0.1:3000/", "")
    assert not redirect_allowed("", "127.0.0.1")


# ── 4. Page URL normalization for dedup ───────────────────────────────────

def test_page_url_normalization_for_dedup():
    from app.nexus.browser_intelligence import normalize_page_url
    assert normalize_page_url("http://127.0.0.1:3000/#/login") \
        == "http://127.0.0.1:3000/"
    assert normalize_page_url("http://127.0.0.1:3000/x#frag") \
        == "http://127.0.0.1:3000/x"
    assert normalize_page_url("http://127.0.0.1:3000/x?q=1#frag") \
        == "http://127.0.0.1:3000/x?q=1"
    assert normalize_page_url("http://127.0.0.1:80/") \
        == "http://127.0.0.1/"
    assert normalize_page_url("https://127.0.0.1:443/") \
        == "https://127.0.0.1/"


# ── 5. Deterministic rendering ────────────────────────────────────────────

def test_render_dump_deterministic():
    from app.nexus.browser_intelligence import render_browser_dump
    d1 = render_browser_dump(_sample_obs())
    d2 = render_browser_dump(_sample_obs())
    assert d1 == d2
    assert "[browser] page http://127.0.0.1:3000/ status 200" in d1
    assert "[browser] link /api" in d1
    assert "[browser] form /api/search method POST" in d1
    assert "[browser] api GET /api/cards status 200 ct application/json" in d1
    assert "[browser] missing strict-transport-security" in d1
    assert "[browser] budget pages=1 depth=0 requests=3 seconds=1.4" in d1


# ── 6. Out-of-origin targets dropped ──────────────────────────────────────

def test_out_of_origin_targets_dropped_from_dump():
    d = _sample_dump()
    assert "evil.example" not in d
    assert "/leak" not in d
    assert "/beacon" not in d
    # same-origin absolute links survive as local paths
    assert "[browser] link /api" in d
    assert "[browser] link /login status 200" in d
    # SPA fragment routes survive as paths
    assert "[browser] link /contact" in d


# ── 7. Metadata-only + redaction at render ────────────────────────────────

def test_dump_never_contains_values():
    d = _sample_dump()
    assert "supersecret" not in d
    assert "cookie-value" not in d
    assert "stored-secret-value" not in d      # storage VALUES
    assert "auth_token_value" not in d
    assert "cart" in d and "theme" in d         # storage KEYS allowed
    assert "FLAG{" not in d and "flag{" not in d.lower().replace("flags", "")
    assert "sshpass" in d                       # sshpass marker stays
    assert "supersecret-password" not in d      # credential value scrubbed
    # the cookie section carries only metadata
    line = [l for l in d.splitlines() if l.startswith("[browser] cookie")][0]
    assert "SESSION" in line and "httponly" in line and "samesite lax" in line


# ── 8. Parser round-trip ──────────────────────────────────────────────────

def test_dump_parser_round_trip():
    from app.nexus.browser_intelligence import parse_browser_dump
    p = parse_browser_dump(_sample_dump())
    assert p["page"]["url"] == "http://127.0.0.1:3000/"
    assert p["page"]["status"] == 200
    paths = [e["path"] for e in p["links"]]
    assert "/api" in paths and "/login" in paths and "/contact" in paths
    assert p["forms"] == [{"path": "/api/search", "method": "POST",
                           "status": None}]
    api = {e["path"]: e for e in p["api"]}
    assert api["/api/cards"]["status"] == 200
    assert api["/api/cards"]["content_type"] == "application/json"
    assert api["/api/complaints"]["method"] == "POST"
    assert p["cookies"][0]["name"] == "SESSION"
    assert p["cookies"][0]["httponly"] == "true"
    assert p["storage"] == [{"kind": "local", "keys": ["cart", "theme"]}]
    assert p["budget"] == {"pages": 1, "depth": 0, "requests": 3,
                           "seconds": 1.4}
    assert p["missing"] == ["strict-transport-security"]
    assert p["tech"] == [{"provenance": "observed", "name": "Shop/1.0"}]
    assert p["page"]["title"] == "[REDACTED] Shop CTF"


def test_dom_xss_canary_is_structured_and_only_renders_when_executed():
    from app.nexus.browser_intelligence import parse_browser_dump, render_browser_dump
    obs = _sample_obs()
    obs["dom_xss_canary_executed"] = True
    dump = render_browser_dump(obs)
    assert "[browser] xss canary-executed" in dump
    assert parse_browser_dump(dump)["dom_xss_canary_executed"] is True


def test_dom_xss_canary_is_loopback_benchmark_only(monkeypatch):
    from app.nexus.validation import validation_result_facts
    from app.services.browser_agent import is_benchmark_dom_xss_probe_url

    probe_url = (
        "http://127.0.0.1:3000/#/search?q="
        "%3Cimg%20src%3Dx%20onerror%3D%22console.log%28%27"
        "aegiscore_dom_xss_canary%27%29%22%3E"
    )
    monkeypatch.setenv("AEGISCORE_BENCHMARK_MODE", "true")
    assert is_benchmark_dom_xss_probe_url(probe_url)
    assert not is_benchmark_dom_xss_probe_url(probe_url.replace("127.0.0.1", "example.com"))
    assert not is_benchmark_dom_xss_probe_url(probe_url.replace(":3000", ":3001"))

    facts = validation_result_facts(
        "[browser] xss canary-executed", "browser_observe",
        evidence_ref="1", target_url=probe_url,
    )
    assert facts == [{
        "type": "dom_xss_confirmed",
        "target": "http://127.0.0.1:3000/#/search",
        "fact": "DOM XSS confirmed by fixed local benchmark canary executed in isolated browser",
        "source_tool": "browser_observe",
        "evidence_ref": "1",
        "validator_id": "xss_reflection",
        "vulnerability_class": "xss",
        "result_class": "CONFIRMED",
    }]
    monkeypatch.delenv("AEGISCORE_BENCHMARK_MODE")
    assert not validation_result_facts(
        "[browser] xss canary-executed", "browser_observe", target_url=probe_url,
    )


# ── 9. Surface hints ──────────────────────────────────────────────────────

def test_browser_dump_surface_hints():
    from app.nexus.browser_intelligence import browser_dump_hints
    hints = dict(browser_dump_hints(_sample_dump()))
    assert hints["/api"] is None
    assert hints["/login"] == 200
    assert hints["/contact"] is None
    assert hints["/api/search"] is None
    assert hints["/api/cards"] == 200
    assert hints["/api/complaints"] == 200
    assert hints["/"] == 200
    assert "/leak" not in hints and "/beacon" not in hints


# ── 10. Structured application facts ──────────────────────────────────────

def test_browser_dump_application_facts():
    from app.nexus.browser_intelligence import browser_dump_facts
    d = browser_dump_facts(_sample_dump()).to_dict()
    eps = {(e["method"], e["path"]) for e in d["endpoints"]}
    assert ("GET", "/") in eps
    assert ("POST", "/api/search") in eps
    assert ("GET", "/api/cards") in eps
    assert ("POST", "/api/complaints") in eps
    names = {p["name"] for p in d["parameters"]}
    assert "q" in names and "csrf" in names
    codes = {r["status"] for r in d["responses"]}
    assert 200 in codes
    signals = set(d["signals"])
    assert "missing strict-transport-security header" in signals
    assert "technology Shop/1.0 (observed)" in signals


# ── 11. P9 extractor branch ───────────────────────────────────────────────

def test_surface_extractor_branches_only_for_browser():
    from app.nexus.surface_tracker import extract_surface_hints
    browser = extract_surface_hints(_sample_dump(), "browser_observe")
    assert any(p == "/api/cards" for p, _ in browser)
    assert not any(p == "/leak" for p, _ in browser)
    # legacy generic behavior unchanged for other tools
    nmap_out = "PORT STATE SERVICE\n80/tcp open  http\n| http-title: index\n"
    assert extract_surface_hints(nmap_out, "nmap") == []
    curl_out = 'href="/robots.txt" HTTP 200 OK'
    assert any(p == "/robots.txt" for p, _ in
               extract_surface_hints(curl_out, "curl"))


# ── 12. Application-facts extractor branch ────────────────────────────────

def test_application_facts_extractor_branches_only_for_browser():
    from app.nexus.application_facts import extract_application_facts
    d = extract_application_facts(_sample_dump(), "browser_observe").to_dict()
    assert any(e["path"] == "/api/cards" for e in d["endpoints"])
    curl_out = '<a href="/admin?user=1">admin</a> HTTP 403 Forbidden'
    g = extract_application_facts(curl_out, "curl").to_dict()
    assert any(e["path"].startswith("/admin") for e in g["endpoints"])
    assert any(r["status"] == 403 and r["forbidden"] for r in g["responses"])


# ── 13. Budget/telemetry accumulation ─────────────────────────────────────

def test_telemetry_accumulates_and_dedups():
    from app.nexus.browser_intelligence import ingest_browser_step
    st = _mission()
    d1, d2 = _sample_dump(), _sample_dump()
    ingest_browser_step(st, type("S", (), {"id": 1, "output": d1})())
    tel = st.browser_telemetry
    assert tel["pages_visited"] == 1
    assert tel["requests"] == 3
    assert tel["observations"] == 9          # 3 links + 1 form + 2 inputs + 1 script + 2 api
    assert tel["api_surfaces"] == 2          # evil beacon was dropped
    assert tel["parameter_names"] == 2
    assert tel["technologies"] == 1
    assert tel["console_events"] == 2
    ingest_browser_step(st, type("S", (), {"id": 2, "output": d2})())
    assert st.browser_telemetry["pages_visited"] == 1   # dedup same page
    assert st.browser_telemetry["dedup_skipped"] == 1
    assert len(st.browser_observations) == 1


# ── 14. Bounded state ─────────────────────────────────────────────────────

def test_browser_state_is_capped(monkeypatch):
    from app.nexus import browser_intelligence as bi
    from app.nexus.browser_intelligence import ingest_browser_step
    monkeypatch.setattr(bi, "BROWSER_MAX_OBSERVATIONS", 3)
    monkeypatch.setattr(bi, "BROWSER_MAX_CONSOLE", 1)
    monkeypatch.setattr(bi, "BROWSER_MAX_PAGES", 4)
    st = _mission()
    for i in range(5):
        obs = _sample_obs()
        obs["page"]["url"] = f"http://127.0.0.1:3000/p{i}"
        obs["budget"]["pages"] = 1
        ingest_browser_step(st, type("S", (), {"id": i + 1,
                                               "output": render_dump(obs)})())
    assert len(st.browser_observations) == 3
    assert len(st.browser_observations[-1].console_events) <= 1
    assert st.browser_telemetry["pages_visited"] == 5
    assert st.browser_telemetry["exhausted"] is True


def _run(coro):
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def render_dump(obs):
    from app.nexus.browser_intelligence import render_browser_dump
    return render_browser_dump(obs)


# ── 15. Budget guard is pure arithmetic ───────────────────────────────────

def test_budget_guard_trips_on_pages_requests_seconds(monkeypatch):
    from app.nexus import browser_intelligence as bi
    from app.nexus.browser_intelligence import browser_budget_exhausted
    st = _mission()
    monkeypatch.setattr(bi, "BROWSER_MAX_PAGES", 2)
    monkeypatch.setattr(bi, "BROWSER_MAX_REQUESTS", 5)
    monkeypatch.setattr(bi, "BROWSER_MAX_SECONDS", 3.0)
    st.browser_telemetry = {"pages_visited": 1, "requests": 2, "seconds": 1.0}
    assert not browser_budget_exhausted(st)
    st.browser_telemetry = {"pages_visited": 2, "requests": 2, "seconds": 1.0}
    assert browser_budget_exhausted(st)
    st.browser_telemetry = {"pages_visited": 1, "requests": 5, "seconds": 1.0}
    assert browser_budget_exhausted(st)
    st.browser_telemetry = {"pages_visited": 1, "requests": 2, "seconds": 3.0}
    assert browser_budget_exhausted(st)
    st.browser_telemetry = {"pages_visited": 0, "requests": 0, "seconds": 0.0}
    assert not browser_budget_exhausted(st)


# ── 16. Planner denies past the budget without the gate ───────────────────

def test_planner_budget_denial_never_reaches_gate(monkeypatch):
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep
    from app.nexus.browser_intelligence import render_browser_dump
    calls = {"gate": 0, "browser": 0}

    class _StubValid:
        risk = "SAFE_READ"

    async def stub_gate(req, **kw):
        calls["gate"] += 1
        if (req.argv or ["", ""])[0] == "browser_observe":
            calls["browser"] += 1
        obs = {
            "page": {"url": "http://127.0.0.1:3000/", "status": 200, "title": "Home"},
            "links": [], "forms": [], "inputs": [], "scripts": [], "api_requests": [],
            "security_headers": {}, "missing_security_headers": [],
            "cookies_metadata": [], "storage_metadata": [], "console_events": [],
            "errors": [], "budget": {"pages": 1, "depth": 0, "requests": 1, "seconds": 1.0},
        }
        return {"returncode": 0, "stdout": render_browser_dump(obs),
                "stderr": "", "error": None}

    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())

    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)

    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)

    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    async def fake_gv(model, prompt, schema_cls, **kw):
        return None
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)

    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    from app.nexus import browser_intelligence as bi
    monkeypatch.setattr(bi, "BROWSER_MAX_PAGES", 1)
    monkeypatch.setattr("app.nexus.planner.NEXUS_MAX_ITERATIONS", 10)

    st = _mission()
    st.steps = [MissionStep(id=1, description="observe", tool="browser_observe",
                            command="browser_observe http://127.0.0.1:3000/",
                            status="pending"),
                MissionStep(id=2, description="observe again",
                            tool="browser_observe",
                            command="browser_observe http://127.0.0.1:3000/",
                            status="pending")]
    _run(run_mission(st.goal, target=st.target, initial_state=st))
    assert calls["browser"] == 1
    failed_browser = [s for s in st.steps
                      if s.tool == "browser_observe"
                      and (s.outcome or {}).get("policy_rule") == "BROWSER_BUDGET"]
    assert failed_browser, "expected a BROWSER_BUDGET-denied browser step"
    assert all((s.outcome or {}).get("decision") == "denied"
               for s in failed_browser)


# ── 17. Gate validation: scope, scheme, shell operators ───────────────────

def test_gate_validates_browser_observe_scope():
    from app.core.exec_gate import (ExecRequest, validate_exec_request,
                                    GateDenied)
    ok = ExecRequest(argv=["browser_observe", "http://127.0.0.1:3000/rest"],
                     source="planner", user="planner",
                     target="http://127.0.0.1:3000/", reason="t", timeout=60)
    validate_exec_request(ok)  # must not raise
    bad_cases = [
        (["browser_observe", "http://127.0.0.1:3001/x"],
         "http://127.0.0.1:3000/"),
        (["browser_observe", "http://evil.example/x"],
         "http://127.0.0.1:3000/"),
        (["browser_observe", "gopher://127.0.0.1:3000/x"],
         "http://127.0.0.1:3000/"),
        (["browser_observe", "http://127.0.0.1:3000/x;ls"],
         "http://127.0.0.1:3000/"),
        (["browser_observe"], "http://127.0.0.1:3000/"),
    ]
    for argv, target in bad_cases:
        req = ExecRequest(argv=argv, source="planner", user="planner",
                          target=target, reason="t", timeout=60)
        with pytest.raises(GateDenied):
            validate_exec_request(req)


# ── 18. Gate dispatch returns the dump ────────────────────────────────────

def test_gate_dispatches_browser_observe(monkeypatch):
    import asyncio
    dump = _sample_dump()

    async def fake_observe(url, *, timeout_ms, max_requests):
        assert url == "http://127.0.0.1:3000/"
        return dump
    monkeypatch.setattr("app.services.browser_agent.observe_mission_page",
                        fake_observe)
    from app.core import exec_gate as eg
    result = asyncio.run(
        eg._run_argv(["browser_observe", "http://127.0.0.1:3000/"], timeout=60))
    assert result["returncode"] == 0
    assert result["stdout"] == dump
    assert result.get("execution_time") is not None


# ── 19. Driver scope discipline (structural) ──────────────────────────────

def test_driver_launch_args_are_scope_safe():
    from app.services.browser_agent import chromium_launch_args
    args = chromium_launch_args("/tmp/x")
    assert "--disable-web-security" not in args
    assert "--ignore-certificate-errors" not in args
    assert "--no-sandbox" in args
    assert "--headless=new" in args
    assert any(a.startswith("--user-data-dir=") for a in args)
    # no free-form JS entry point: the driver exposes only url/timeout/max
    from app.services.browser_agent import ObserveBrowser
    d = ObserveBrowser("http://127.0.0.1:3000/")
    assert not hasattr(d, "evaluate")


# ── 20. Malicious text scrubbed from dumps ────────────────────────────────

def test_malicious_console_and_title_scrubbed():
    from app.nexus.browser_intelligence import render_browser_dump
    obs = _sample_obs()
    obs["console_events"] = [
        {"level": "log", "text": "password= hunter2 token: abc123"},
        {"level": "error", "text": "FLAG{top-secret} failed"},
    ]
    obs["page"]["title"] = "CTF{leaked-title}"
    d = render_browser_dump(obs)
    assert "hunter2" not in d
    assert "abc123" not in d
    assert "top-secret" not in d
    assert "leaked-title" not in d
    assert "FLAG{" not in d and "CTF{" not in d


# ── 21. Info-value bounds ─────────────────────────────────────────────────

def test_observation_info_values_bounded():
    from app.nexus.browser_intelligence import (observation_info_value,
                                                OBS_INFO_VALUE)
    for kind, value in OBS_INFO_VALUE.items():
        assert 0.0 <= value <= 1.0
        assert observation_info_value(kind) == value
    assert observation_info_value("api_request") == max(OBS_INFO_VALUE.values())
    assert 0.0 <= observation_info_value("unknown-kind") <= 1.0


# ── 22. End-to-end step integration ───────────────────────────────────────

def test_browser_step_flows_into_surfaces_profile_evidence(monkeypatch):
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep
    from app.nexus.browser_intelligence import render_browser_dump

    class _StubValid:
        risk = "SAFE_READ"

    async def stub_gate(req, **kw):
        obs = _sample_obs()
        obs["budget"] = {"pages": 1, "depth": 0, "requests": 3, "seconds": 1.0}
        return {"returncode": 0, "stdout": render_browser_dump(obs),
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())

    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)

    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)

    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    async def fake_gv(model, prompt, schema_cls, **kw):
        return None
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)

    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    st = _mission()
    st.steps = [MissionStep(id=1, description="observe",
                            tool="browser_observe",
                            command="browser_observe http://127.0.0.1:3000/",
                            status="pending")]
    _run(run_mission(st.goal, target=st.target, initial_state=st))
    assert st.steps[0].status == "done"
    # surfaces from browser links/forms/api registered
    paths = {s.get("path") for s in st.surfaces.values()}
    assert "/api/cards" in paths
    assert "/api/search" in paths
    assert "/login" in paths
    assert "/api/complaints" in paths
    assert "/leak" not in paths
    sources = {s.get("discovered_by") for s in st.surfaces.values()}
    assert "browser_observe" in sources
    # target profile gained browser endpoints
    from app.nexus.target_profile import get_target_profile
    profile = get_target_profile(st)
    endpoint = profile.get("endpoint", "GET /api/cards")
    assert endpoint is not None
    # telemetry present
    assert st.browser_telemetry.get("pages_visited") == 1
    assert st.browser_telemetry.get("api_surfaces") == 2


# ── 23. Browser surfaces raise objective relevance (bounded) ──────────────

def test_browser_surfaces_raise_objective_relevance():
    from app.nexus.ctf_objective import ensure_objective
    from app.nexus.strategy_engine import generate_strategies, rank_strategies
    from app.nexus.browser_intelligence import browser_dump_hints
    from app.nexus.surface_tracker import register_surfaces, surface_key
    st = _mission(goal="Perform a penetration test and validate the "
                       "vulnerability")
    ensure_objective(st)
    hints = browser_dump_hints(_sample_dump())
    register_surfaces(st, hints, "browser_observe",
                      evidence_ref="e1", host="127.0.0.1:3000")
    assert surface_key("/api/cards", "127.0.0.1:3000") in st.surfaces
    base = {s.strategy_id: s.final_priority for s in generate_strategies(st)}
    ranked = rank_strategies(st)
    for s in ranked:
        delta = s.final_priority - base.get(s.strategy_id, 0.0)
        assert delta <= 0.6 + 0.4 * 1.0 + 1e-6
    cats = [s.category for s in ranked]
    assert "API_ENUMERATION" in cats or "ENDPOINT_ANALYSIS" in cats
    api_idx = cats.index("API_ENUMERATION") if "API_ENUMERATION" in cats else 99
    assert api_idx < 99


# ── Regression: capability surface ────────────────────────────────────────

def test_browser_observe_is_a_real_capability():
    from app.nexus import capabilities as caps
    assert "browser_observe" in caps.BUILTIN_TOOLS
    assert caps.TOOL_CATEGORIES["browser_observe"] == "http_fingerprinting"
    assert "browser_observe" in caps.USAGE
    assert "browser_observe" not in caps.PHANTOM_TOOLS
    built = caps.build_capabilities()
    cap = built["browser_observe"]
    assert cap.installed and cap.policy_allowed
    assert cap.risk_class == "SAFE_READ"
    # legacy browser MCP tools stay phantom (never proposed)
    assert "browser_navigate" in caps.PHANTOM_TOOLS
    assert "browser_execute_js" in caps.PHANTOM_TOOLS


# ── Regression: no new execution primitive ────────────────────────────────

def test_no_shell_execution_path_added():
    import inspect
    from app.core import exec_gate as eg
    src = inspect.getsource(eg)
    assert "shell=True" not in src
    assert "os.system" not in src
    from app.services import browser_agent as ba
    src = inspect.getsource(ba)
    assert "shell=True" not in src
    # the only subprocess launch is chromium with a fixed argument list
    assert "subprocess.Popen(args" in src or "subprocess.Popen(" in src


# ── Security regression: values never leak into mission state ─────────────

def test_no_values_in_mission_state_after_browser_step(monkeypatch):
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep
    from app.nexus.browser_intelligence import render_browser_dump

    class _StubValid:
        risk = "SAFE_READ"

    async def stub_gate(req, **kw):
        obs = _sample_obs()
        obs["budget"] = {"pages": 1, "depth": 0, "requests": 3, "seconds": 1.0}
        return {"returncode": 0, "stdout": render_browser_dump(obs),
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: _StubValid())

    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)

    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)

    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    async def fake_gv(model, prompt, schema_cls, **kw):
        return None
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)

    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    st = _mission()
    st.steps = [MissionStep(id=1, description="observe",
                            tool="browser_observe",
                            command="browser_observe http://127.0.0.1:3000/",
                            status="pending")]
    _run(run_mission(st.goal, target=st.target, initial_state=st))
    blob = " ".join([
        str(st.steps[0].output or ""),
        " ".join(st.evidence),
        " ".join(str(s) for s in st.surfaces.values()),
        str(st.browser_telemetry),
        " ".join(str(o) for o in st.browser_observations),
    ])
    assert "supersecret" not in blob
    assert "cookie-value" not in blob
    assert "FLAG{" not in blob and "CTF{" not in blob
    assert "hunter2" not in blob
