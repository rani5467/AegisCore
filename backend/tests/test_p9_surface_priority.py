"""P9: Generic surface-aware exploration regressions.

Fixes the Shop CTF exploration gap: the planner never reached the REST API
surface, /ftp, or /api because candidate generation only fired for a tiny
keyword whitelist and nothing tracked discovered vs tested vs untested
surfaces — so the model re-probed the root and ran stale scanners while
relevant high-value surfaces stayed unexplored.

P9 guarantees (all tested here, mocks only — no network, no tool execution):

  1. every discovered surface (links, forms, robots.txt directives, header
     hints, scanner result lines) registers in the surface registry;
  2. a discovered surface whose path the keyword whitelist does not know
     (e.g. "/rest/products/search", "/ftp") still becomes a candidate,
     classified GENERICALLY by surface value class (api/file/auth/data/
     config/regular) — never by target name or expected flag;
  3. an untested high-value surface outranks a stale low-confidence
     candidate (the planner rule), deterministically;
  4. previously tested surfaces are penalized;
  5. remaining mission time influences priority (cheap-first under
     scarcity; scanners are refused near the end of the budget);
  6. abandoned candidates still do not monopolize planning;
  7. every surface-driven step still passes validate_exec_request + gate +
     HITL (no bypass — exec_gate.py is untouched by P9);
  8. the P8 validation-control invariants hold alongside the new surface
     mechanism.
"""
import asyncio
import time

import pytest

from app.nexus.execution_outcome import MissionContext


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _StubValid:
    risk = "SAFE_READ"


def _mission(goal="Find and validate the intentionally vulnerable component",
             target="127.0.0.1:3000", **kw):
    from app.nexus.models import MissionState
    kw.setdefault("mission_context", MissionContext.from_target(target).to_dict())
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 300.0)
    return MissionState(goal=goal, target=target, **kw)


def _state_with_evidence(facts_tool_tuples, **kw):
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    st = _mission(**kw)
    store = EvidenceStore()
    for i, (tool, fact) in enumerate(facts_tool_tuples, start=1):
        store.add(str(i), tool, st.target or "127.0.0.1", [fact])
    sync_state_evidence(st, store)
    return st


# ── 1. Surface extraction (deterministic, generic) ───────────────────────────

def test_robots_txt_directives_extracted():
    from app.nexus.surface_tracker import extract_surface_hints
    out = "User-agent: *\nDisallow: /ftp\nDisallow: /api\nAllow: /public\n"
    hints = {p for p, _ in extract_surface_hints(out, "local_http_fetch")}
    assert "/ftp" in hints
    assert "/api" in hints
    assert "/public" in hints


def test_header_hint_extracted():
    from app.nexus.surface_tracker import extract_surface_hints
    out = "HTTP/1.1 200 OK\nx-recruiting: apply via /#/jobs\nContent-Type: text/html\n"
    hints = {p for p, _ in extract_surface_hints(out, "curl")}
    assert "/jobs" in hints


def test_scanner_result_lines_extracted():
    from app.nexus.surface_tracker import extract_surface_hints
    out = ("gobuster: /admin (Status: 200)\n"
           "/backup [Status: 301, Size: 0]\n"
           "[13:00:00] 200 - 5KB - /config/\n")
    hints = dict(extract_surface_hints(out, "gobuster"))
    assert hints.get("/admin") == 200
    assert hints.get("/backup") == 301
    assert hints.get("/config") == 200


def test_links_and_absolute_urls_extracted():
    from app.nexus.surface_tracker import extract_surface_hints
    out = ('<a href="/login">login</a> <form action="/rest/products/search">'
           '<script src="http://127.0.0.1:3000/api/health"></script>')
    hints = {p for p, _ in extract_surface_hints(out, "local_http_fetch")}
    assert "/login" in hints
    assert "/rest/products/search" in hints
    assert "/api/health" in hints


def test_surface_value_classification_is_generic():
    from app.nexus.surface_tracker import classify_surface
    assert classify_surface("/rest/products/search")[0] == "api"
    assert classify_surface("/ftp")[0] == "file"
    assert classify_surface("/administration")[0] == "auth"
    assert classify_surface("/robots.txt")[0] == "config"
    assert classify_surface("/config")[0] == "config"
    assert classify_surface("/index.html")[0] == "regular"
    assert classify_surface("/api")[0] == "api"


def test_spa_fragment_route_becomes_surface():
    from app.nexus.surface_tracker import normalize_path
    assert normalize_path("/#/jobs") == "/jobs"
    assert normalize_path("http://127.0.0.1:3000/#/profile") == "/profile"


def test_no_corrupt_multiline_surface_from_fingerprint_output():
    """nmap fingerprint-strings contain a truncated href=\"htt followed by
    multi-line content and escaped quotes; extraction must never capture a
    multi-line 'path' spanning the rest of the output."""
    from app.nexus.surface_tracker import extract_surface_hints
    out = ("| fingerprint-strings: \n"
           "|   GetRequest: \n"
           "|     HTTP/1.1 200 OK\n"
           '|     <link rel="preconnect" href="htt\n'
           "|   HTTPOptions, RTSPRequest: \n"
           "|     HTTP/1.1 204 No Content\n"
           "|   Help, NCP, RPCCheck: \n"
           '|_    HTTP/1.1 400 Bad Request\n'
           'SF:tRequest,2668,"HTTP/1\\.1\\x20200\\x20OK"\n')
    hints = extract_surface_hints(out, "nmap")
    for p, _ in hints:
        assert "\n" not in p, f"path must be single-line, got {p!r}"
        assert len(p) < 200, f"path must be bounded, got {p!r}"


def test_root_endpoint_never_doubles_the_scheme():
    """Regression: a root endpoint (path '/') must build
    http://host/ — never http://http://host/ — even when the host lookup
    fell back to a scheme-bearing target string."""
    from app.nexus.validation import _surface_candidate
    from app.nexus.surface_tracker import extract_surface_hints
    st = _mission()
    st.target = "http://127.0.0.1:3000"   # scheme-bearing fallback
    counter = [0]
    cand = _surface_candidate(st, "http://127.0.0.1:3000", "/",
                              "endpoint '/' found", "e1", "local_http_fetch",
                              1, counter)
    assert cand.target == "http://127.0.0.1:3000/", cand.target
    assert "http://http://" not in cand.target
    # full-URL endpoint path handled too
    c2 = _surface_candidate(st, "127.0.0.1:3000", "http://127.0.0.1:3000/api",
                            "endpoint '/api' found", "e2", "local_http_fetch",
                            1, counter)
    assert c2.target == "http://127.0.0.1:3000/api", c2.target


# ── 2. Surface-bound candidate generation ─────────────────────────────────────

def test_surface_candidate_for_unknown_whitelist_path():
    """/rest (api surface) must become a candidate even though the keyword
    whitelist (_ENDPOINT_RE) does not know the path — the exploration gap
    the trace showed (no /rest, /ftp, /api candidates ever generated)."""
    from app.nexus.validation import generate_validation_candidates, \
        update_potential_findings
    from app.nexus.surface_tracker import register_surfaces, \
        extract_surface_hints
    st = _state_with_evidence([
        ("local_http_fetch", "endpoint '/rest' found in local_http_fetch output"),
    ])
    register_surfaces(st, extract_surface_hints(
        "x-api: /rest", "local_http_fetch"), "local_http_fetch", "1",
        host="127.0.0.1:3000")
    update_potential_findings(st)
    targets = {c.target for c in st.potential_findings}
    assert any("http://127.0.0.1:3000/rest" == t for t in targets), targets
    cand = next(c for c in st.potential_findings
                if c.target == "http://127.0.0.1:3000/rest")
    assert cand.category == "web_configuration"


def test_surface_candidate_category_follows_value_class():
    from app.nexus.validation import _surface_candidate
    st = _mission()
    counter = [0]
    auth = _surface_candidate(st, "127.0.0.1:3000", "/login", "endpoint '/login' found", "e1", "local_http_fetch", 1, counter)
    assert auth.category == "web_authentication"
    file_c = _surface_candidate(st, "127.0.0.1:3000", "/ftp", "endpoint '/ftp' found", "e2", "local_http_fetch", 1, counter)
    assert file_c.category == "web_file_access"
    data = _surface_candidate(st, "127.0.0.1:3000", "/search?q=x", "endpoint '/search' found", "e3", "local_http_fetch", 1, counter)
    # Stage 2 fix (reasoning study §10/§12): a bare parameterized data
    # surface is NO LONGER auto-labeled sql_injection — that heuristic
    # produced the misattributed SQLi cluster in every black-box run. It
    # stays web_configuration unless injection wording or a numeric
    # identifier corroborates the class.
    assert data.category == "web_configuration"
    numeric = _surface_candidate(st, "127.0.0.1:3000", "/search?q=3",
                                 "endpoint '/search?q=3' found", "e3b",
                                 "local_http_fetch", 1, counter)
    assert numeric.category == "sql_injection"
    api = _surface_candidate(st, "127.0.0.1:3000", "/rest/products", "endpoint '/rest/products' found", "e5", "local_http_fetch", 1, counter)
    assert api.category == "web_configuration"
    reg = _surface_candidate(st, "127.0.0.1:3000", "/zimbra", "endpoint '/zimbra' found", "e4", "local_http_fetch", 1, counter)
    assert reg.category == "web_configuration"


def test_untested_surface_novelty_raises_confidence():
    from app.nexus.validation import _surface_candidate
    from app.nexus.surface_tracker import register_surfaces, \
        mark_surface_activity
    st = _mission()
    register_surfaces(st, [("/ftp", 200)], "local_http_fetch", "e1",
                      host="127.0.0.1:3000")
    counter = [0]
    untested = _surface_candidate(st, "127.0.0.1:3000", "/ftp", "endpoint '/ftp' found", "e1", "local_http_fetch", 1, counter)
    mark_surface_activity(st, "/ftp", "local_http_fetch", "NO_SIGNAL",
                          host="127.0.0.1:3000")
    tested = _surface_candidate(st, "127.0.0.1:3000", "/ftp", "endpoint '/ftp' found", "e2", "local_http_fetch", 1, counter)
    assert untested.confidence > tested.confidence


# ── 3. Planner rule: untested high-value surface outranks stale candidate ────

def _surface_record(path, value_class="api", value_score=0.9, probed=False,
                    failed=0, negative=0, informative=0):
    """Build a registry surface record registered under the correct key."""
    return {"path": path, "host": "127.0.0.1:3000", "value_class": value_class,
            "value_score": value_score, "probed": probed,
            "failed_tests": failed, "negative_verdicts": negative,
            "informative_tests": informative, "evidence_refs": [],
            "test_history": [], "discovered_by": "ffuf", "decoy_hits": 0,
            "first_seen": 0.0, "last_tested": 0.0}


def _register_surface(st, path, **kw):
    from app.nexus.surface_tracker import registry, surface_key
    registry(st)[surface_key(path, "127.0.0.1:3000")] = \
        _surface_record(path, **kw)


def test_untested_high_value_surface_outranks_stale_candidate():
    """The P9 planner rule, deterministically: an untested /rest (api)
    surface candidate outranks a stale low-confidence root candidate whose
    surface is already tested and failed."""
    from app.nexus.validation import pending_validation_candidates
    from app.nexus.models import PotentialFinding
    st = _mission()
    stale = PotentialFinding(id="pf1", category="web_configuration",
                             target="http://127.0.0.1:3000", confidence=0.55)
    fresh = PotentialFinding(id="pf2", category="web_configuration",
                             target="http://127.0.0.1:3000/rest", confidence=0.50)
    _register_surface(st, "/", probed=True, failed=2)
    _register_surface(st, "/rest", probed=False)
    st.potential_findings = [stale, fresh]
    st.objective_phase = "VALIDATION"
    pending = pending_validation_candidates(st)
    assert [p.target for p in pending] == [
        "http://127.0.0.1:3000/rest",
        "http://127.0.0.1:3000"], pending


def test_cheap_probe_prefers_unexplored_high_value_surface():
    """Planner rule in the probe path: when an untested high-value surface
    exists WITHOUT a candidate, cheap_validation_probe targets the surface
    instead of the stale candidate that is consuming attention."""
    from app.nexus.validation import cheap_validation_probe
    from app.nexus.models import PotentialFinding
    st = _mission()
    stale = PotentialFinding(id="pf1", category="web_configuration",
                             target="http://127.0.0.1:3000", confidence=0.55)
    _register_surface(st, "/", probed=True, failed=2)
    _register_surface(st, "/rest", probed=False)
    st.potential_findings = [stale]
    step = cheap_validation_probe(st)
    assert step is not None
    assert "http://127.0.0.1:3000/rest" in step.command


def test_cheap_probe_returns_none_when_surface_probe_consumed():
    from app.nexus.validation import cheap_validation_probe
    from app.nexus.models import PotentialFinding
    st = _mission()
    stale = PotentialFinding(id="pf1", category="web_configuration",
                             target="http://127.0.0.1:3000", confidence=0.55)
    _register_surface(st, "/", probed=True, failed=2)
    _register_surface(st, "/rest", probed=False)
    st.potential_findings = [stale]
    st.probed_urls = ["http://127.0.0.1:3000/rest", "http://127.0.0.1:3000"]
    assert cheap_validation_probe(st) is None


# ── 4. Tested surfaces penalized ─────────────────────────────────────────────

def test_tested_surfaces_are_penalized_in_ordering():
    """Same value class: an untested surface outranks a tested (failed)
    surface of equal value."""
    from app.nexus.validation import pending_validation_candidates
    from app.nexus.models import PotentialFinding
    st = _mission()
    tested = PotentialFinding(id="pf1", category="web_configuration",
                              target="http://127.0.0.1:3000/v1", confidence=0.5)
    untested = PotentialFinding(id="pf2", category="web_configuration",
                                target="http://127.0.0.1:3000/rest", confidence=0.5)
    _register_surface(st, "/v1", probed=True, failed=3, negative=1)
    _register_surface(st, "/rest", probed=False)
    st.potential_findings = [tested, untested]
    st.objective_phase = "VALIDATION"
    pending = pending_validation_candidates(st)
    assert [p.target for p in pending] == [
        "http://127.0.0.1:3000/rest",
        "http://127.0.0.1:3000/v1"], pending


# ── 5. Time remaining influences priority ────────────────────────────────────

def test_scanners_refused_near_time_budget_but_cheap_probe_allowed():
    """Under the scarcity floor, next_validation_step refuses a long-running
    scanner but still allows the cheap local_http_fetch probe."""
    from app.nexus.validation import next_validation_step
    from app.nexus.models import PotentialFinding
    from app.core.config import VALIDATION_TIME_SCARCITY_FLOOR
    st = _mission(max_duration=300.0)
    st.start_time = time.time() - (300.0 - (VALIDATION_TIME_SCARCITY_FLOOR - 5.0))
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.6,
                          validation_candidates=[])
    st.probed_urls = ["http://127.0.0.1:3000"]   # http_request probe consumed
    st.failed_commands.append("local_http_fetch http://127.0.0.1:3000")
    st.tool_attempts = {"local_http_fetch": 1}
    assert next_validation_step(st, pf) is None, \
        "scanner must be refused under the scarcity floor"
    pf2 = PotentialFinding(id="pf2", category="web_authentication",
                           target="http://127.0.0.1:3000/login", confidence=0.6)
    step = next_validation_step(st, pf2)
    assert step is not None and step.tool == "local_http_fetch", \
        "the cheap probe must still be allowed near the end of the budget"


# ── 6. Abandoned candidates do not monopolize planning ───────────────────────

def test_abandoned_candidate_does_not_block_surface_exploration(monkeypatch):
    """Mission-level: after the web_configuration candidate is abandoned, the
    mission keeps running and explores a discovered untested surface instead
    of re-validating the abandoned candidate."""
    from app.nexus.planner import run_mission
    rec = _chain_mocks(monkeypatch)
    st = _web_configuration_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:3000",
                     initial_state=st))
    # the abandoned candidate was resolved and the surface was probed
    decisions = [d["decision"] for d in rec["decisions"]]
    assert decisions and decisions[-1] == "ABANDON", decisions
    t = st.candidate_validation.get(
        "web_configuration|http://127.0.0.1:3000/backup")
    assert t and t.get("abandoned") is True
    assert any("127.0.0.1:3000/rest" in c for c in rec["gate"]), \
        "surface probes must run (planner rule) instead of re-probing the stale candidate"


# ── 7. No gate bypass for surface-driven steps ───────────────────────────────

def test_surface_probes_still_gate_validated(monkeypatch):
    from app.nexus.planner import run_mission
    rec = _chain_mocks(monkeypatch)
    st = _web_configuration_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:3000",
                     initial_state=st))
    assert rec["approvals"] >= 1, "HITL approval must be requested"
    assert rec["validated"], "every step must pass validate_exec_request"
    assert rec["gate"], "every step must reach exec_gate"
    for cmd in rec["gate"]:
        argv = cmd.split()
        assert argv, cmd
        assert any(v and v[0] == argv[0] for v in rec["validated"]), \
            f"executed tool {argv[0]} was not gate-validated"


# ── 8. P8 invariants still hold alongside surfaces ───────────────────────────

def test_p8_control_invariants_hold_with_surfaces():
    """Abandoned candidates still drop out of pending validation, probes, and
    candidate generation even when surface candidates exist. P47 update: with
    no application surface, the generic web-discovery bootstrap now fires
    instead of returning None — the probe is the FIRST cheap discovery action
    for a fresh host. Once an application surface is registered, the original
    behaviour (no probe when no pending candidate) resumes."""
    from app.nexus.validation import pending_validation_candidates, \
        cheap_validation_probe, generate_validation_candidates
    from app.nexus.validation_control import apply_validation_control
    from app.nexus.models import PotentialFinding
    st = _mission()
    dead = PotentialFinding(id="pf1", category="web_configuration",
                            target="http://127.0.0.1:3000", confidence=0.6)
    apply_validation_control(st, dead, "ffuf", True, 0, "port open")
    apply_validation_control(st, dead, "dirsearch", True, 0, "port open")
    st.potential_findings = [dead]
    st.objective_phase = "VALIDATION"
    assert pending_validation_candidates(st) == []
    assert generate_validation_candidates(st) == []
    # P47: the discovery bootstrap now fires on a fresh host. Pin the
    # target-agnostic generic URL.
    probe = cheap_validation_probe(st)
    assert probe is not None, (
        "P47: discovery bootstrap must fire on a fresh host with no "
        "application surface")
    assert probe.tool == "local_http_fetch"
    assert probe.command.startswith("local_http_fetch http://127.0.0.1:3000")
    # Once a surface is registered AND tested the bootstrap must yield
    # to the original "no candidate -> no probe" behaviour. We mark
    # the surface as probed so the untested-high-value probe path
    # (P9) is not triggered.
    from app.nexus.surface_tracker import register_surfaces
    register_surfaces(
        st,
        [("/rest", None)],
        source_tool="nmap", evidence_ref="seed", host="127.0.0.1:3000")
    from app.nexus.surface_tracker import mark_surface_activity
    mark_surface_activity(st, "/rest", "nmap", "INFORMATIVE",
                          host="127.0.0.1:3000")
    assert cheap_validation_probe(st) is None


# ── mocks / fixtures ─────────────────────────────────────────────────────────

def _chain_mocks(monkeypatch):
    """Deterministic mission mocks; recorder: gate (argv), validated (argv),
    decisions (validation_decision events), approvals."""
    rec = {"gate": [], "validated": [], "approvals": 0, "decisions": []}

    async def stub_gate(req, **kw):
        cmd = " ".join(req.argv) if req.argv else ""
        rec["gate"].append(cmd)
        return {"returncode": 0, "stdout": "port 3000 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: rec["validated"].append(req.argv) or _StubValid())

    async def fake_approve(*a, **kw):
        rec["approvals"] += 1
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        # re-emit the enumeration facts so the seeded evidence persists
        # (planner's own EvidenceStore wipes seeded state evidence on the
        # first execute_step — the observer must reproduce it).
        return ["gobuster found backup path /backup status: 200",
                "endpoint '/backup' found in gobuster output"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False, reasoning="keep validating", new_steps=[],
            decision="continue", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")
    monkeypatch.setattr("app.nexus.memory.store_technique", lambda **kw: None)

    async def fake_emit(self, event, payload):
        if event == "validation_decision":
            rec["decisions"].append(payload)
    monkeypatch.setattr("app.nexus.planner.Planner._emit", fake_emit)
    return rec


def _web_configuration_mission():
    """MissionState mid-validation: a web_configuration candidate on the
    root (evidence-seeded, like the benchmark trace) plus a discovered
    untested api surface (/rest) registered in the surface registry."""
    from app.nexus.models import MissionStep
    from app.nexus.validation import update_potential_findings, \
        update_objective_phase
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.surface_tracker import register_surfaces, \
        extract_surface_hints
    st = _mission()
    store = EvidenceStore()
    store.add("e1", "gobuster", st.target or "127.0.0.1",
              ["gobuster found backup path /backup status: 200",
               "endpoint '/backup' found in gobuster output"])
    sync_state_evidence(st, store)
    register_surfaces(st, extract_surface_hints(
        "x-rest: /rest", "gobuster"), "gobuster",
        evidence_ref="e1", host="127.0.0.1:3000")
    update_potential_findings(st)
    update_objective_phase(st)
    st.steps = [MissionStep(id=1, description="scan", tool="dirsearch",
                            command="dirsearch -u http://127.0.0.1:3000 -w /tmp/aegiscore-benchmark/wordlists/common.txt")]
    return st