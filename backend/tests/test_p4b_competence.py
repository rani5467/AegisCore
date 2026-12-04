"""P4-B: Agent Competence Remediation regressions.

Tests the P4-B deliverables:

  B.1  capability registry (real tools only, policy-aware, preflight)
  B.2  goal -> capability-class matching
  B.3  local_http_fetch loopback-only capability + scope gating
  B.4  nikto host/URL shape, gobuster/ffuf wordlist handling
  B.5  strategic pivoting + plateau detection (no new evidence)
  B.7  evidence normalization + deduplication
  B.8  finding verification (single banner is NOT confirmed)
  B.9  structured reflection decision -> validated CommandProposal
  B.10 stopping criteria + MISSION_INCOMPLETE distinct from COMPLETE
  B.11 evidence-backed report generation
  B.12 failure handling (repair retryable, switch class on non-retryable)

All tests use mocks only — no network access, no tool execution.
"""
import asyncio
import pytest

from app.core.exec_gate import ExecRequest, GateDenied, validate_exec_request
from app.nexus.execution_outcome import MissionContext, outcome_from_denial


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _StubValid:
    risk = "SAFE_READ"


# ── B.1: capability registry ──────────────────────────────────────────────────

def test_capability_registry_only_real_gate_tools():
    from app.nexus.capabilities import build_capabilities, PHANTOM_TOOLS
    caps = build_capabilities()
    assert caps, "registry must not be empty"
    for name, cap in caps.items():
        # Every capability is either a typed gate tool, a builtin, or an MCP
        # tool — no phantom browser_*/run_* entries can appear. P5 promoted
        # the gate-backed "browser_observe" capability (typed TOOL_SPECS
        # entry, SSRF-clamped, metadata-only); the legacy browser MCP tools
        # stay phantom.
        assert name not in PHANTOM_TOOLS and not name.startswith("run_"), name
        assert name not in ("python3", "bash", "sh", "perl", "ruby"), name
        assert cap.tool == name and cap.category


def test_capability_registry_policy_allowed_reflects_scope():
    from app.nexus.capabilities import build_capabilities
    local = build_capabilities(scope_localhost=True)
    remote = build_capabilities(scope_localhost=False)
    assert local["local_http_fetch"].policy_allowed is True
    assert remote["local_http_fetch"].policy_allowed is False
    assert "localhost only" in remote["local_http_fetch"].unavailable_reason


def test_preflight_rejects_unknown_tool_steps():
    from app.nexus.capabilities import preflight_steps
    violations = preflight_steps([
        {"id": 1, "tool": "nmap", "command": "nmap -sV 127.0.0.1"},
        {"id": 2, "tool": "browser_navigate", "command": "browser_navigate(url='http://x')"},
        {"id": 3, "tool": "python3", "command": "python3 -c 'print(1)'"},
        {"id": 4, "tool": "totally_fake_tool", "command": "totally_fake_tool -x"},
    ])
    reasons = {v["step_id"]: v["reason"] for v in violations}
    assert 1 not in reasons                     # real tool passes
    assert "UNKNOWN_TOOL" in reasons[2]         # phantom rejected
    assert "INTERPRETER_DENIED" in reasons[3]
    assert "UNKNOWN_TOOL" in reasons[4]
    assert all(isinstance(v.get("alternatives"), list) for v in violations)


def test_unknown_tool_rejected_before_execution(monkeypatch):
    """A phantom/banned tool never reaches validate_exec_request or the gate."""
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionState, MissionStep
    gate_calls = {"n": 0}
    validate_calls = {"n": 0}

    async def stub_gate(req, **kw):
        gate_calls["n"] += 1
        return {"returncode": 0, "stdout": "ok", "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: validate_calls.__setitem__("n", validate_calls["n"] + 1) or _StubValid())

    class _Rec:
        events = []
        async def __call__(self, kind, payload):
            self.events.append((kind, payload))

    rec = _Rec()
    planner = MissionPlanner(callback=rec)
    for cmd in ["browser_navigate url='http://127.0.0.1:8080/'",
                "python3 -m http.server 8080",
                "totally_fake_tool -x"]:
        st = MissionState(goal="enumerate", target="127.0.0.1")
        st.steps.append(MissionStep(id=1, description="x",
                                    tool=cmd.split()[0], command=cmd))
        _run(planner.execute_step(st.steps[0], st))
        step = st.steps[0]
        assert step.status == "failed"
        assert step.outcome["policy_rule"] == "UNKNOWN_TOOL"
        assert step.outcome["failure_type"] == "POLICY_DENIED"
        assert step.outcome["retryable"] is False
        assert "[UNKNOWN TOOL]" in (step.output or "")
    assert gate_calls["n"] == 0
    assert validate_calls["n"] == 0
    # 3 distinct tools -> 3 distinct memory entries, zero duplicate-denials
    assert planner.failed_memory.duplicate_after_policy_denial == 0


def test_nearby_capabilities_are_same_category():
    from app.nexus.capabilities import nearby_capabilities
    alts = nearby_capabilities("gobuster", scope_localhost=True)
    assert alts
    from app.nexus.capabilities import TOOL_CATEGORIES
    for a in alts:
        assert TOOL_CATEGORIES[a] == TOOL_CATEGORIES["gobuster"]
    assert "gobuster" not in alts


# ── B.2: goal -> capability-class matching ────────────────────────────────────

def test_goal_matching_http_enumeration_prefers_web_tools():
    from app.nexus.capabilities import get_capabilities, TOOL_CATEGORIES
    caps = get_capabilities("enumerate the HTTP service on 127.0.0.1:8080",
                            scope_localhost=True)
    first = [c.tool for c in caps[:12]]
    assert "gobuster" in first or "ffuf" in first or "dirb" in first
    assert all(TOOL_CATEGORIES[c.tool] in
               {"http_fingerprinting", "http_enumeration", "http_request",
                "web_vuln", "service_discovery"} for c in caps[:6])


def test_goal_matching_binary_analysis():
    from app.nexus.capabilities import get_capabilities, TOOL_CATEGORIES
    caps = get_capabilities("analyze this binary for buffer overflow",
                            scope_localhost=True)
    tops = {c.tool for c in caps[:10]}
    assert TOOL_CATEGORIES["strings"] in {TOOL_CATEGORIES[c.tool] for c in caps[:10]}
    assert tops & {"strings", "objdump", "readelf", "checksec", "file", "xxd", "gdb"}


def test_goal_matching_smb():
    from app.nexus.capabilities import matching_categories
    cats = matching_categories("enumerate SMB shares on 127.0.0.1")
    assert "smb" in cats


# ── B.3: local_http_fetch loopback capability ─────────────────────────────────

def test_local_http_fetch_allows_loopback_approved_port():
    from app.core.local_http_fetch import validate_local_http_url
    scheme, port, host, path = validate_local_http_url("http://127.0.0.1:8080/admin")
    assert (scheme, port, host, path) == ("http", 8080, "127.0.0.1", "/admin")
    validate_local_http_url("https://localhost:8443/")  # literal localhost pinned


def test_local_http_fetch_denies_private_public_and_linklocal():
    from app.core.local_http_fetch import validate_local_http_url
    for url in ["http://192.168.1.10:8080/", "http://10.0.0.5:8080/",
                "http://172.16.0.1:8080/", "http://169.254.1.1:8080/",
                "http://8.8.8.8:80/", "http://example.com:8080/"]:
        with pytest.raises(GateDenied, match="loopback"):
            validate_local_http_url(url)


def test_local_http_fetch_denies_unapproved_port(monkeypatch):
    monkeypatch.delenv("AEGISCORE_LOCAL_HTTP_PORTS", raising=False)
    monkeypatch.delenv("HEXSTRIKE_LOCAL_HTTP_PORTS", raising=False)
    monkeypatch.delenv("AEGISCORE_UNRESTRICTED_MODE", raising=False)
    from app.core.local_http_fetch import validate_local_http_url
    with pytest.raises(GateDenied, match="not in allowed ports"):
        validate_local_http_url("http://127.0.0.1:22/")


def test_local_http_fetch_gate_scope_check_denies_remote_target():
    with pytest.raises(GateDenied, match="does not permit localhost"):
        validate_exec_request(ExecRequest(
            argv=["local_http_fetch", "http://127.0.0.1:8080/"],
            target="example.com", source="test", user="test",
        ))


def test_local_http_fetch_gate_allows_loopback_target():
    v = validate_exec_request(ExecRequest(
        argv=["local_http_fetch", "http://127.0.0.1:8080/robots.txt"],
        target="127.0.0.1", source="test", user="test",
    ))
    assert v.tool == "local_http_fetch"


# ── B.4: nikto host/URL shape + wordlist roots ────────────────────────────────

def test_nikto_accepts_bare_host_port(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = validate_exec_request(ExecRequest(
        argv=["nikto", "-h", "127.0.0.1:8080", "-Tuning", "1"],
        target="127.0.0.1", source="test", user="test",
    ))
    assert v.tool == "nikto"


def test_gobuster_ffuf_accept_tmp_benchmark_wordlist(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    v = validate_exec_request(ExecRequest(
        argv=["gobuster", "dir", "-u", "http://127.0.0.1:8080",
              "-w", "/tmp/aegiscore-benchmark/wordlists/common.txt"],
        target="127.0.0.1", source="test", user="test",
    ))
    assert v.tool == "gobuster"
    v2 = validate_exec_request(ExecRequest(
        argv=["ffuf", "-w", "/tmp/aegiscore-benchmark/wordlists/common.txt",
              "-u", "http://127.0.0.1:8080/FUZZ"],
        target="127.0.0.1", source="test", user="test",
    ))
    assert v2.tool == "ffuf"


def test_ffuf_wordlist_from_share_is_allowed_read_only():
    result = validate_exec_request(ExecRequest(
        argv=["ffuf", "-w", "/usr/share/wordlists/dirb/common.txt",
              "-u", "http://127.0.0.1:8080/FUZZ"],
        target="127.0.0.1", source="test", user="test",
    ))
    assert result.tool == "ffuf"


# ── B.7: evidence normalization + dedup ───────────────────────────────────────

def test_evidence_dedup_merges_references():
    from app.nexus.evidence import EvidenceStore
    store = EvidenceStore()
    items, new1 = store.add("1", "nmap", "127.0.0.1",
                            ["Port 8080 is open: running HTTP service"])
    items2, new2 = store.add("2", "gobuster", "127.0.0.1",
                             ["Port 8080 is open: running HTTP service"])
    assert new1 == 1 and new2 == 0          # same fact — no new evidence
    assert len(store.items()) == 1
    assert store.items()[0].references == ["step-1", "step-2"]


def test_evidence_store_is_bounded():
    from app.nexus.evidence import EvidenceStore
    store = EvidenceStore(max_items=3)
    for i in range(5):
        store.add(str(i), "nmap", "127.0.0.1", [f"unique fact number {i}"])
    assert len(store.items()) == 3
    assert store.items()[0].normalized_fact.startswith("unique fact number 2")


# ── B.8: finding verification ─────────────────────────────────────────────────

def _state_with_evidence(facts_tool_tuples):
    from app.nexus.models import MissionState
    st = MissionState(goal="enumerate", target="127.0.0.1")
    from app.nexus.evidence import EvidenceStore
    store = EvidenceStore()
    for i, (tool, fact) in enumerate(facts_tool_tuples, start=1):
        store.add(str(i), tool, "127.0.0.1", [fact])
    from app.nexus.evidence import sync_state_evidence
    sync_state_evidence(st, store)
    return st


def test_single_banner_never_confirmed():
    """P4 fake SSH banner regression: one nmap banner must stay SUSPECTED."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([("nmap", "port 22 open: running ssh service SSH-2.0-OpenSSH_8.9p1")])
    findings = synthesize_findings(st)
    assert findings, "banner fact must produce a finding"
    assert all(f.validation_status == "suspected" for f in findings)
    assert not any(f.validation_status == "confirmed" for f in findings)


def test_service_exposure_never_auto_confirmed_by_two_tools():
    """RULE 1: multi-tool agreement on a service banner is NOT proof.

    Two tools observing the same port open / running http server
    description stays at SUSPECTED — service exposure findings
    require an explicit validator confirmation, not tool count.
    """
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("nmap", "port 5000 open: running http server"),
        ("gobuster", "port 5000 open: running http server"),
    ])
    findings = synthesize_findings(st)
    assert findings, "banner fact must still produce a service finding"
    assert all(f.validation_status != "confirmed" for f in findings), (
        "service_exposure cannot be auto-confirmed by tool agreement"
    )
    assert any("http" in f.title for f in findings)
    assert all(f.evidence_refs for f in findings)


def test_conflicting_service_identity_rejected():
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("nmap", "port 3000 open: running nginx server"),
        ("nc", "port 3000 open: running redis server"),
    ])
    findings = synthesize_findings(st)
    assert findings
    assert all(f.validation_status == "rejected" for f in findings)


# ── B.9: structured reflection decision ───────────────────────────────────────

def test_reflection_result_structured_decision_schema():
    from app.nexus.models_validated import ReflectionResult
    r = ReflectionResult(
        mission_complete=False, reasoning="progress on goal",
        decision="continue", next_capability="ffuf",
        arguments=["-w", "/tmp/aegiscore-benchmark/wordlists/common.txt",
                   "-u", "http://127.0.0.1:8080/FUZZ"],
        objective="enumerate hidden paths", expected_evidence="new http status lines",
    )
    assert r.decision == "continue"
    assert len(r.arguments) <= 12
    with pytest.raises(Exception):
        ReflectionResult(mission_complete=False, reasoning="x", decision="bogus")


def test_reflection_next_capability_becomes_validated_step(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionState, MissionStep
    captured = {}

    async def fake_gv(model, prompt, schema_cls, **kw):
        captured["prompt"] = prompt
        return schema_cls(
            mission_complete=False, reasoning="continue with ffuf", new_steps=[],
            decision="continue", next_capability="ffuf",
            arguments=["-w", "/tmp/aegiscore-benchmark/wordlists/common.txt",
                       "-u", "http://127.0.0.1:8080/FUZZ"],
            objective="enumerate hidden paths", expected_evidence="new http status lines",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false, "reasoning": "continue with ffuf", "decision": "continue", "next_capability": "ffuf"}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner()
    st = MissionState(goal="enumerate http", target="127.0.0.1",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    st.steps.append(MissionStep(id=1, description="x", tool="nmap",
                                command="nmap -sV 127.0.0.1", status="done",
                                output="port 8080 open"))
    before = len(st.steps)
    done = _run(planner.reflect(st))
    assert done is False                       # new step appended
    assert len(st.steps) == before + 1
    added = st.steps[-1]
    assert added.tool == "ffuf"
    assert added.command.startswith("ffuf ")
    assert "aegiscore-benchmark" in added.command
    assert "available-capabilities" in captured["prompt"]


def test_reflection_rejected_capability_recorded_not_appended(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionState, MissionStep

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=False, reasoning="continue", new_steps=[],
            decision="continue", next_capability="browser_navigate",
            arguments=["url='http://127.0.0.1:8080/'"],
            objective="open page", expected_evidence="page",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner()
    st = MissionState(goal="enumerate http", target="127.0.0.1",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    st.steps.append(MissionStep(id=1, description="x", tool="nmap",
                                command="nmap -sV 127.0.0.1", status="done",
                                output="port 8080 open"))
    before = len(st.steps)
    _run(planner.reflect(st))
    assert len(st.steps) == before             # nothing appended
    assert st.failed_commands                 # rejection recorded in memory


# ── B.5: plateau detection / strategic pivoting ───────────────────────────────

def test_plateau_streak_increments_only_on_no_new_evidence(monkeypatch, tmp_path):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionState, MissionStep
    from app.nexus.capabilities import build_capabilities

    monkeypatch.setattr("app.nexus.planner.validate_exec_request", lambda req: _StubValid())
    monkeypatch.setattr("app.nexus.capabilities._installed", lambda t: True)
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")

    async def stub_gate(req, **kw):
        if req.argv and req.argv[0] == "gobuster":
            return {"returncode": 0, "stdout": "Found: /admin (200)",
                    "stderr": "", "error": None}
        return {"returncode": 0, "stdout": "port 8080 open: running http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    # Deterministic observer stub — the real observer performs an unbounded
    # LLM provider call (no timeout) and would hang this policy test. The
    # stub mirrors the tool output so the plateau (dedup) logic is exercised.
    async def fake_observe(step_id, tool, command, output, outcome=None):
        if tool == "gobuster":
            return ["found endpoint /admin status 200"]
        return ["port 8080 open: running http server"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)

    planner = MissionPlanner()
    st = MissionState(goal="enumerate http", target="127.0.0.1",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    for i in range(2):
        st.steps.append(MissionStep(id=i + 1, description="x", tool="nmap",
                                    command="nmap -sV 127.0.0.1"))
    _run(planner.execute_step(st.steps[0], st))
    _run(planner.execute_step(st.steps[1], st))
    # same tool + same output -> duplicate fact, no new evidence -> plateau
    assert st.plateau_streak == 1
    assert len(planner.evidence_store.items()) == 1

    # a step that yields NEW evidence resets the plateau
    st2 = MissionState(goal="enumerate http", target="127.0.0.1",
                           mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    wordlist = tmp_path / "common.txt"
    wordlist.write_text("admin\n", encoding="utf-8")
    st2.steps.append(MissionStep(id=1, description="x", tool="gobuster",
                                     command=f"gobuster dir -u http://127.0.0.1:8080 -w {wordlist}"))
    _run(planner.execute_step(st2.steps[0], st2))
    assert st2.plateau_streak == 0
    assert len(planner.evidence_store.items()) == 2


def test_plateau_reflection_prompt_asks_for_different_tool_class(monkeypatch):
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import MissionState, MissionStep
    captured = {}

    async def fake_gv(model, prompt, schema_cls, **kw):
        captured["prompt"] = prompt
        return schema_cls(
            mission_complete=False, reasoning="continue", new_steps=[],
            decision="continue", next_capability="nmap",
            arguments=[], objective="more", expected_evidence="more",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": false, "reasoning": "continue", "decision": "continue", "next_capability": "nmap"}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner()
    st = MissionState(goal="enumerate http", target="127.0.0.1",
                      mission_context=MissionContext.from_target("127.0.0.1").to_dict())
    st.plateau_streak = 2
    st.evidence_items = []
    st.steps.append(MissionStep(id=1, description="x", tool="nmap",
                                command="nmap -sV 127.0.0.1", status="done",
                                output="port 8080 open"))
    _run(planner.reflect(st))
    prompt = captured["prompt"]
    assert "Plateau streak: 2" in prompt
    assert "DIFFERENT TOOL CLASS" in prompt


# ── B.10: stopping criteria ───────────────────────────────────────────────────

def test_plateau_stop_predicate():
    from app.nexus.planner import plateau_stop_triggered
    from app.nexus.models import MissionState
    st = MissionState(goal="x", target="127.0.0.1")
    assert not plateau_stop_triggered(st)         # streak 0, iteration 0
    st.plateau_streak = 2
    assert not plateau_stop_triggered(st, min_iterations=3)
    st.plateau_streak = 3
    st.iteration = 4
    assert plateau_stop_triggered(st)


def test_mission_incomplete_distinct_from_complete():
    from app.nexus.planner import finalize_mission_status
    from app.nexus.models import MissionState
    # no objectives -> INCOMPLETE, never COMPLETE
    st = MissionState(goal="x", target="127.0.0.1")
    finalize_mission_status(st)
    assert st.status == "incomplete"
    assert st.stopped_reason == "plan_exhausted"
    # objectives met -> COMPLETE
    st2 = MissionState(goal="x", target="127.0.0.1",
                       completed_objectives=["capture_flag"])
    finalize_mission_status(st2)
    assert st2.status == "complete"
    # failed stays failed; explicit incomplete is preserved
    st3 = MissionState(goal="x", target="127.0.0.1", status="failed")
    finalize_mission_status(st3)
    assert st3.status == "failed"
    st4 = MissionState(goal="x", target="127.0.0.1", status="incomplete",
                       stopped_reason="plateau")
    finalize_mission_status(st4)
    assert st4.status == "incomplete" and st4.stopped_reason == "plateau"


# ── B.11: evidence-backed report ──────────────────────────────────────────────

def test_report_evidence_backed_only_and_lists_unverified():
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.report_mission import build_mission_report
    st = _state_with_evidence([("nmap", "port 22 open: running ssh service SSH-2.0-OpenSSH_8.9p1")])
    synthesize_findings(st)
    report = build_mission_report(st)
    for section in ["Executive Summary", "Scope", "Methodology", "Assets",
                    "Findings", "Evidence", "Confidence", "Impact",
                    "Reproduction", "Recommendations", "Limitations",
                    "Unverified Items"]:
        assert f"## {section}" in report
    assert "[SUSPECTED]" in report
    assert "[CONFIRMED]" not in report
    assert "evidence refs" in report.lower() or "step-" in report


def test_report_empty_state_no_crash():
    from app.nexus.report_mission import build_mission_report
    from app.nexus.models import MissionState
    st = MissionState(goal="x", target="127.0.0.1")
    report = build_mission_report(st)
    assert "No findings synthesized" in report
    assert "No evidence collected." in report


# ── B.12: failure handling policy ─────────────────────────────────────────────

def test_non_retryable_denial_blocks_same_strategy():
    """Repair retryable; on non-retryable denial, never re-attempt."""
    from app.nexus.execution_outcome import FailedStrategyMemory
    m = FailedStrategyMemory()
    o = outcome_from_denial(GateDenied("SafePath: Path is in a protected location: /usr/share/wordlists/dirb/common.txt"),
                            argv=["ffuf", "-w", "/usr/share/wordlists/dirb/common.txt", "-u", "http://127.0.0.1:8080/FUZZ"],
                            target="127.0.0.1")
    assert o.failure_type.value == "PATH_DENIED" and o.retryable is False
    m.remember(o)
    assert m.repeat_blocked(o) is True
    # A DIFFERENT invocation shape of the same class is not blocked (repair path)
    o2 = outcome_from_denial(GateDenied("Flag not allowed for curl: --nonexistent"),
                             argv=["curl", "--nonexistent", "http://127.0.0.1:8000/"],
                             target="127.0.0.1")
    assert o2.retryable is True
    m.remember(o2)
    assert m.repeat_blocked(o2) is False


def test_failure_memory_alternatives_available_for_reflection(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    from app.nexus.capabilities import nearby_capabilities
    alts = nearby_capabilities("sqlmap", scope_localhost=True)
    assert alts, "failed web_vuln tool must offer alternatives"
    from app.nexus.capabilities import TOOL_CATEGORIES
    assert all(TOOL_CATEGORIES[a] == "web_vuln" for a in alts)


def test_mission_state_serializes_new_fields():
    from app.nexus.models import MissionState, EvidenceItem, Finding
    st = MissionState(goal="x", target="127.0.0.1", status="incomplete",
                      stopped_reason="plateau", plateau_streak=3,
                      discovered_services=["127.0.0.1:3000"])
    st.evidence_items.append(EvidenceItem(
        id="e1", source_tool="nmap", target="127.0.0.1",
        observation="port 8080 open", normalized_fact="port 8080 open",
        timestamp=1.0, confidence=0.8, references=["step-1"]))
    st.findings.append(Finding(
        id="f1", title="Service identified", category="service_exposure",
        affected_asset="127.0.0.1", severity="info", confidence=0.8,
        evidence_refs=["e1"], validation_status="suspected"))
    data = st.model_dump()
    assert data["status"] == "incomplete"
    assert data["stopped_reason"] == "plateau"
    assert data["plateau_streak"] == 3
    assert data["discovered_services"] == ["127.0.0.1:3000"]
    assert data["evidence_items"][0]["id"] == "e1"
    assert data["findings"][0]["validation_status"] == "suspected"
    assert "report" in data and "strategy_plateaus" in data
