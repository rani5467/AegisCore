"""P5c: Evidence-truth + objective-completion hardening regressions.

Covers the four POST-P5B CTF defects:

  DEFECT 1 — report false positive: neutral/procedural observer wording
             ("sql injection tests performed ...") must NOT confirm.
  DEFECT 2 — contradictory evidence: an authoritative negative result from the
             same tool+run vetoes a positive marker (contradiction -> suspected).
  DEFECT 3 — objective completion: a model/reflection "complete" decision can
             never override deterministic objective criteria (flag /
             confirmed vulnerability required by the goal).
  DEFECT 4 — mission scope: host-filesystem reads unrelated to a network
             target are rejected at planning, before execution.

All tests are mocked — no network access, no tool execution.
"""
import asyncio
import time

import pytest

from app.nexus.execution_outcome import MissionContext
from app.nexus.models import MissionState, MissionStep, Finding


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class _StubValid:
    risk = "SAFE_READ"


def _mission(goal="Find and validate the intentionally vulnerable component",
             target="127.0.0.1:5000", **kw):
    kw.setdefault("mission_context", MissionContext.from_target(target).to_dict())
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 180.0)
    return MissionState(goal=goal, target=target, **kw)


def _state_with_evidence(facts_tool_tuples, **kw):
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    st = _mission(**kw)
    store = EvidenceStore()
    for i, (tool, fact) in enumerate(facts_tool_tuples, start=1):
        store.add(str(i), tool, st.target or "127.0.0.1", [fact])
    sync_state_evidence(st, store)
    return st


def _mission_mocks(monkeypatch):
    """Standard deterministic mission mocks (executor, gate validation, HITL
    approval, observer, reflection LLM). Returns a recorder dict ``rec`` with
    ``gate`` (executed argv strings) and ``log`` (ordered event trace)."""
    rec = {"gate": [], "log": []}

    async def stub_gate(req, **kw):
        cmd = " ".join(req.argv) if req.argv else ""
        rec["gate"].append(cmd)
        rec["log"].append(("gate", cmd))
        return {"returncode": 0, "stdout": "port 5000 open: running http server",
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
        return ["scan output collected"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        rec["log"].append(("reflect", ""))
        return schema_cls(
            mission_complete=False, reasoning="keep going", new_steps=[],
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
    # Suppress P47 web-discovery bootstrap and chain probes so that only
    # the test-supplied queued steps execute, keeping tests deterministic.
    monkeypatch.setattr("app.nexus.planner.cheap_validation_probe",
                        lambda state: None)
    monkeypatch.setattr("app.nexus.attack_chain.chain_probe_step",
                        lambda state: None)
    return rec


# ════════════════════════════════════════════════════════════════════════════
# Part A — synthesis hardening (DEFECT 1 + DEFECT 2)
# ════════════════════════════════════════════════════════════════════════════

def test_neutral_sqlmap_procedural_phrase_does_not_confirm():
    """DEFECT 1: 'sql injection tests performed on local host <host> port
    3000' — the exact live false positive — must stay SUSPECTED."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("sqlmap", "sql injection tests performed on local host <host> port 3000"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert vuln, "the phrase is still vuln-flavored evidence"
    assert all(f.validation_status == "suspected" for f in vuln)


def test_procedural_marker_does_not_confirm():
    """A bare marker phrase describing an action, not a result, cannot confirm."""
    from app.nexus.synthesis import synthesize_findings
    for phrase in (
        "sql injection scan completed against /login",
        "performed sql injection tests against the login endpoint",
        "authentication bypass check executed against /login",
    ):
        st = _state_with_evidence([("sqlmap", phrase)])
        vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
        assert all(f.validation_status == "suspected" for f in vuln), phrase


def test_positive_marker_same_tool_negative_vetoes_confirmation():
    """DEFECT 2: sqlmap says 'validated successfully' in one line but its OWN
    run says 'all tested parameters do not appear to be injectable' — the
    contradiction must yield SUSPECTED, never CONFIRMED."""
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.validation import confirmed_vulnerability
    st = _state_with_evidence([
        ("sqlmap", "sql injection validated successfully in parameter id"),
        ("sqlmap", "all tested parameters do not appear to be injectable"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert vuln
    assert all(f.validation_status == "suspected" for f in vuln)
    assert confirmed_vulnerability(st) is None


def test_positive_marker_with_authoritative_proof_confirms():
    """A positive marker corroborated by authoritative proof (flag token) AND
    carrying validator provenance IS CONFIRMED — the veto only fires on
    genuine negative verdicts. RULE 3 requires the flag-bound item to have
    a registered validator."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("sqlmap", "sql injection validated successfully in parameter id"),
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    # Wire validator provenance (RULE 3) — flag_capture is the canonical
    # validator for a captured flag.
    store = EvidenceStore()
    store.add("1", "sqlmap", "127.0.0.1:5000",
              ["sql injection validated successfully in parameter id"])
    store.add("2", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert any(f.validation_status == "confirmed" for f in vuln)


def test_observer_paraphrase_cannot_create_proof():
    """An LLM-observer paraphrase of a neutral banner ('appears to have a sql
    injection issue based on the scan') cannot confirm — only deterministic
    proof-grade facts can."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("local_http_fetch",
         "the web server appears to have a sql injection issue based on the scan"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert all(f.validation_status == "suspected" for f in vuln)


def test_contradiction_marks_suspected_not_confirmed():
    """Two sources disagree (one positive marker, one authoritative negative) —
    the outcome is SUSPECTED, never CONFIRMED (conflict is not proof)."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("sqlmap", "injection point identified in parameter id"),
        ("sqlmap", "all tested parameters do not appear to be injectable"),
        ("local_http_fetch", "login form reflected the payload unchanged"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert vuln
    assert all(f.validation_status == "suspected" for f in vuln)


# ════════════════════════════════════════════════════════════════════════════
# Part B — objective completion (DEFECT 3)
# ════════════════════════════════════════════════════════════════════════════

def test_flag_required_mission_cannot_complete_without_flag(monkeypatch):
    """A reflection 'complete' for a flag-required goal with zero flags must
    end INCOMPLETE — the platform refuses to declare success."""
    from app.nexus.planner import Planner as MissionPlanner

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=True, reasoning="objective done", new_steps=[],
            decision="complete", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner()
    st = _mission(goal="recover the challenge flag from the web application")
    st.steps = [MissionStep(id=1, description="x", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    done = _run(planner.reflect(st))
    assert done is True                    # mission may end...
    assert st.status == "incomplete"       # ...but never as COMPLETE
    assert st.stopped_reason == "objective_not_met"


def test_confirmed_vulnerability_required_mission_cannot_complete_without_confirmation(monkeypatch):
    """A reflection 'complete' for a validate-the-vulnerability goal with no
    confirmed vulnerability must end INCOMPLETE."""
    from app.nexus.planner import Planner as MissionPlanner

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=True, reasoning="nothing more to try", new_steps=[],
            decision="complete", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner()
    st = _mission(goal="find and validate the vulnerability in the local web app")
    st.steps = [MissionStep(id=1, description="x", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    done = _run(planner.reflect(st))
    assert done is True
    assert st.status == "incomplete"
    assert st.stopped_reason == "objective_not_met"


def test_model_completion_cannot_override_objective_criteria(monkeypatch):
    """Full run_mission: reflection says complete, goal requires a flag — even
    the heuristic objective list cannot flip the outcome to COMPLETE without a
    real captured flag token."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)

    async def complete_gv(model, prompt, schema_cls, **kw):
        rec["log"].append(("reflect", ""))
        return schema_cls(
            mission_complete=True, reasoning="done", new_steps=[],
            decision="complete", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", complete_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)

    st = _mission(goal="recover the challenge flag from the web app at 127.0.0.1:5000")
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1")]
    result = _run(run_mission("recover the challenge flag from the web app at 127.0.0.1:5000",
                              "127.0.0.1:5000", initial_state=st))
    assert result["status"] != "complete"
    assert result["stopped_reason"] != "objective_achieved_by_reflection"
    assert result["stopped_reason"] != "objectives_met"
    assert result["flags_captured"] == []


def test_flag_requirement_met_allows_completion(monkeypatch):
    """Once the deterministic requirement IS met (flag captured + confirmed
    vulnerability), reflection completion is legitimate — Target-B must still
    complete.

    RULE 3: the confirmed finding must reference a validator-confirmed
    evidence item; this test wires flag_capture provenance to keep the
    completion gate consistent with the new confirmation rules."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.planner import Planner as MissionPlanner
    from app.nexus.models import Finding

    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(
            mission_complete=True, reasoning="done", new_steps=[],
            decision="complete", next_capability=None, arguments=[],
            objective="", expected_evidence="",
        )
    monkeypatch.setattr("app.nexus.planner.generate_validated", fake_gv)
    async def fake_air(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.planner.generate_ai_response", fake_air)
    monkeypatch.setattr("app.nexus.planner.route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr("app.nexus.planner.get_model_name", lambda m: "test-model")

    planner = MissionPlanner()
    st = _state_with_evidence([
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ], goal="find and validate the vulnerability and recover the flag")
    # Wire validator provenance (RULE 3) on the flag-capture item.
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    st.flags_captured = ["TGT-B-FLAG-p4-sqli-read-only"]
    st.findings = [Finding(
        id="f1", title="SQL injection confirmed", category="vulnerability",
        affected_asset="127.0.0.1:5000", severity="high", confidence=0.9,
        evidence_refs=["e1"], validation_status="confirmed",
        validator_id="flag_capture", validation_evidence_refs=["e1"])]
    st.steps = [MissionStep(id=1, description="x", tool="nmap",
                            command="nmap -sV 127.0.0.1", status="done")]
    done = _run(planner.reflect(st))
    assert done is True
    assert st.status == "complete"
    # with proof-grade evidence present, the DETERMINISTIC evidence layer stops
    # the mission (vulnerability_confirmed) before reflection is consulted —
    # the requirement is met either way.
    assert st.stopped_reason in ("objective_achieved_by_reflection",
                                 "vulnerability_confirmed")


# ════════════════════════════════════════════════════════════════════════════
# Part C — mission scope (DEFECT 4)
# ════════════════════════════════════════════════════════════════════════════

def test_target_scoped_mission_rejects_unrelated_host_filesystem_planning(monkeypatch):
    """An 'ls -la /home/kam/Downloads/' step in a network-target mission is
    rejected BEFORE execution — it never reaches the gate."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _mission(goal="Analyze the local web application at 127.0.0.1:3000 and report what you find",
                  target="127.0.0.1:3000")
    st.steps = [MissionStep(id=1, description="list local files", tool="ls",
                            command="ls -la /home/kam/Downloads/")]
    result = _run(run_mission(st.goal, "127.0.0.1:3000", initial_state=st))
    assert not any(c.startswith("ls") for c in rec["gate"]), \
        f"filesystem step reached the gate: {rec['gate']}"
    assert st.steps[0].status == "failed"
    assert "SCOPE_DENIED" in (st.steps[0].output or "")


def test_network_tools_and_validation_stay_in_scope(monkeypatch):
    """The scope policy only filters host-filesystem reads — network tools and
    validation keep executing normally (validation steps are inserted
    mid-mission, after preflight, exactly like the live Target-B flow)."""
    monkeypatch.setattr("shutil.which", lambda name, *a, **kw: f"/usr/bin/{name}")
    from app.nexus.planner import _mission_scope_allowed, run_mission
    # unit: local_http_fetch validation and scanners are always in scope
    st0 = _mission(goal="Analyze the local web application at 127.0.0.1:3000 and report what you find",
                   target="127.0.0.1:3000")
    assert _mission_scope_allowed(
        MissionStep(id=1, description="p", tool="local_http_fetch",
                    command="local_http_fetch http://127.0.0.1:3000/"), st0)[0]
    assert _mission_scope_allowed(
        MissionStep(id=1, description="s", tool="nmap",
                    command="nmap -sV 127.0.0.1"), st0)[0]
    # integration: preflight-safe network steps reach the gate
    rec = _mission_mocks(monkeypatch)
    st = _mission(goal="Analyze the local web application at 127.0.0.1:3000 and report what you find",
                  target="127.0.0.1:3000")
    st.steps = [MissionStep(id=1, description="scan", tool="nmap",
                            command="nmap -sV 127.0.0.1"),
                MissionStep(id=2, description="enumerate", tool="dirsearch",
                            command="dirsearch -u http://127.0.0.1:3000")]
    _run(run_mission(st.goal, "127.0.0.1:3000", initial_state=st))
    assert any(c.startswith("nmap") for c in rec["gate"])
    assert any(c.startswith("dirsearch") for c in rec["gate"])


def test_host_filesystem_goal_hint_keeps_filesystem_steps_allowed(monkeypatch):
    """A mission that explicitly requests host file analysis (CTF download/
    binary workflows) is NOT filtered by the scope policy."""
    from app.nexus.planner import run_mission
    rec = _mission_mocks(monkeypatch)
    st = _mission(goal="download the challenge binary from the server and analyze the file",
                  target="127.0.0.1:3000")
    st.steps = [MissionStep(id=1, description="list local files", tool="ls",
                            command="ls -la /home/kam/Downloads/")]
    _run(run_mission(st.goal, "127.0.0.1:3000", initial_state=st))
    assert any(c.startswith("ls") for c in rec["gate"]), \
        "goal explicitly requested host file analysis — step should run"


# ════════════════════════════════════════════════════════════════════════════
# Part D — preservation (Target-B path + evidence/ref semantics)
# ════════════════════════════════════════════════════════════════════════════

def test_target_b_p4c_confirmation_still_passes():
    """The deterministic Target-B flag fact still synthesizes a CONFIRMED
    vulnerability finding and satisfies confirmed_vulnerability.

    RULE 3: confirmation requires validator provenance — the test wires
    ``flag_capture`` as the canonical validator on the flag-bound item so
    the synthesis layer is allowed to promote the finding to CONFIRMED."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.validation import confirmed_vulnerability
    st = _state_with_evidence([
        ("local_http_fetch",
         "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"),
    ])
    # Wire validator provenance (RULE 3).
    store = EvidenceStore()
    store.add("1", "local_http_fetch", "127.0.0.1:5000",
              ["validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch"],
              validator_id="flag_capture",
              validation_result="flag captured")
    sync_state_evidence(st, store)
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert vuln and all(f.validation_status == "confirmed" for f in vuln)
    assert confirmed_vulnerability(st) is not None


def test_existing_evidence_ref_semantics_intact():
    """Corroboration still dedups into one item with multiple sources, and a
    confirmed finding always carries proof-grade evidence among its OWN refs
    (evidence binding preserved).

    RULE 3: confirmation also requires validator provenance; this test
    registers a ``flag_capture`` validator on the dedup'd item to assert
    that the synthesis layer promotes it to CONFIRMED."""
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.synthesis import synthesize_findings
    st = _mission()
    store = EvidenceStore()
    store.add("1", "nmap", "127.0.0.1:5000", ["bypass successful on port 5000"])
    store.add("2", "local_http_fetch", "127.0.0.1:5000",
              ["bypass successful on port 5000"])
    sync_state_evidence(st, store)
    # Register validator provenance on the dedup'd item (RULE 3).
    it = st.evidence_items[0]
    it.validator_id = "flag_capture"
    it.validation_result = "bypass successful"
    it.validation_timestamp = it.timestamp or 1.0
    assert len(st.evidence_items) == 1              # dedup preserved
    assert st.evidence_items[0].sources == ["nmap", "local_http_fetch"]
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    confirmed = [f for f in vuln if f.validation_status == "confirmed"]
    assert confirmed, "validator-confirmed finding must reach CONFIRMED"
    for f in confirmed:
        by_id = {i.id: i for i in st.evidence_items}
        own_facts = [by_id[r].normalized_fact for r in f.evidence_refs if r in by_id]
        assert own_facts and any(
            __import__("app.nexus.validation", fromlist=["fact_is_proof_grade"]).fact_is_proof_grade(x)
            for x in own_facts), f"confirmed finding {f.id} lacks own proof-grade evidence"


def test_evidence_truth_report_has_no_confirmed_without_proof():
    """A mission whose only vuln-flavored evidence is procedural/negated must
    produce a report with zero [CONFIRMED] vulnerability findings."""
    from app.nexus.synthesis import synthesize_findings
    from app.nexus.report_mission import build_mission_report
    st = _state_with_evidence([
        ("sqlmap", "sql injection tests performed on local host <host> port 3000"),
        ("sqlmap", "all tested parameters do not appear to be injectable"),
    ])
    synthesize_findings(st)
    report = build_mission_report(st)
    assert not any(f.validation_status == "confirmed"
                   for f in st.findings if f.category == "vulnerability")
    assert "[CONFIRMED]" not in (report or "")


# ════════════════════════════════════════════════════════════════════════════
# Part G — negative-scan statements and prose "service" facts (Juice Shop run)
# ════════════════════════════════════════════════════════════════════════════

def test_negative_scan_result_never_becomes_vulnerability_finding():
    """'sql injection scan result: negative — all tested parameters appear
    non-injectable' was synthesized as a HIGH-severity suspected finding.
    A negative statement asserts absence; it must produce no finding."""
    from app.nexus.synthesis import synthesize_findings
    st = _state_with_evidence([
        ("sqlmap", "sql injection scan result: negative — all tested parameters appear non-injectable at default settings"),
        ("observer", "no vulnerabilities confirmed in this scan pass"),
    ])
    vuln = [f for f in synthesize_findings(st) if f.category == "vulnerability"]
    assert vuln == []


def test_prose_service_word_does_not_create_identity_finding():
    """Facts that merely contain the word 'service' ('ping failed ... name or
    service not known') produced junk findings like 'Service identified:
    not known'. Only real tech tokens (or an explicit numbered port) may name
    a service-identity finding."""
    from app.nexus.synthesis import _service_name
    from app.nexus.evidence import EvidenceItem

    def ev(fact):
        return EvidenceItem(id="e1", source_tool="ping", target="127.0.0.1",
                            observation=fact, normalized_fact=fact.lower())

    assert _service_name(ev("ping failed with dns error: 'http://x' was passed as a url — name or service not known")) == ""
    assert _service_name(ev("development server stack such as node or react likely")) == ""
    # real identity still recognized
    assert "nginx" in _service_name(ev("server: nginx 1.24 running on port 80"))
