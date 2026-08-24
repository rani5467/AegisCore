"""P8: Bounded validation control regressions.

Fixes the Shop CTF VALIDATION death spiral: a single candidate
(web_configuration on http://127.0.0.1:3000) stayed at/above the VALIDATION
confidence threshold while the deterministic chain cycled through every
distinct TOOL NAME in its approved classes (up to 16 for web_configuration:
ffuf -> dirsearch -> gobuster -> dirb -> feroxbuster -> wfuzz -> dirbuster ->
katana -> sqlmap -> nuclei -> ...). Tool-name dedup cannot see that 8 of
those tools are semantically the same action (directory enumeration).

P8 guarantees (all tested here, mocks only — no network, no tool execution):

  1. tool -> semantic strategy classification (name variants share a class);
  2. result classification (CONFIRMED / REFUTED / INFORMATIVE / NO_SIGNAL /
     ERROR) from outcomes and net-new evidence only;
  3. per-candidate validation budget (attempts + null/error thresholds);
  4. semantic repetition detection (a strategy saturates and is skipped);
  5. escalation decisions: CONTINUE / ESCALATE / ABANDON / CONFIRMED with a
     hard invariant — a candidate can never stay in VALIDATION forever;
  6. EXPLOITATION phase between VALIDATION and CONFIRMATION;
  7. no resurrection: abandoned candidates drop out of pending validation,
     candidate generation, probes, and phase derivation;
  8. time-aware candidate ordering (effective confidence);
  9. chain regression: the web_configuration spiral is bounded to the
     per-candidate budget — the mission does NOT burn 16 scanner steps;
 10. the security gate still guards every validation step (no bypass).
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


# ── 1. Semantic strategy classification ──────────────────────────────────────

def test_strategy_for_maps_each_tool_to_a_class():
    from app.nexus.validation_control import strategy_for
    from app.nexus.capabilities import TOOL_CATEGORIES
    for tool in TOOL_CATEGORIES:
        assert strategy_for(tool), f"{tool} must map to a strategy class"


def test_name_variant_enumeration_tools_share_one_strategy():
    from app.nexus.validation_control import strategy_for
    names = {"ffuf", "dirsearch", "gobuster", "dirb", "feroxbuster",
             "wfuzz", "dirbuster", "katana"}
    classes = {strategy_for(t) for t in names}
    assert classes == {"directory_enumeration"}
    assert len(classes) == 1


# ── 2. Result classification ─────────────────────────────────────────────────

def test_classify_confirmed_on_flag_in_output():
    from app.nexus.validation_control import classify_validation_result
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    out = "TGT-SHOP-FLAG-bench-x captured"
    assert classify_validation_result(st, pf, "sqlmap", True, 0, out) == "CONFIRMED"


def test_classify_refuted_on_negative_verdict():
    from app.nexus.validation_control import classify_validation_result
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    out = "scan complete: no vulnerabilities found, all tested parameters safe"
    assert classify_validation_result(st, pf, "sqlmap", True, 0, out) == "REFUTED"


def test_classify_error_on_failed_execution():
    from app.nexus.validation_control import classify_validation_result
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    assert classify_validation_result(st, pf, "sqlmap", False, 0,
                                      "tool exited non-zero") == "ERROR"


def test_classify_no_signal_on_success_without_new_evidence():
    from app.nexus.validation_control import classify_validation_result
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    assert classify_validation_result(st, pf, "ffuf", True, 0,
                                      "port 3000 open") == "NO_SIGNAL"


def test_classify_informative_on_new_evidence():
    from app.nexus.validation_control import classify_validation_result
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    assert classify_validation_result(st, pf, "ffuf", True, 3,
                                      "ffuf found /admin status: 200") == "INFORMATIVE"


# ── 3. Per-candidate budget + decay ──────────────────────────────────────────

def test_no_signal_decays_confidence():
    from app.nexus.validation_control import apply_validation_control
    from app.core.config import VALIDATION_DECAY_NULL, VALIDATION_ABANDON_CONFIDENCE
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    apply_validation_control(st, pf, "ffuf", True, 0, "port 3000 open", elapsed=1.0)
    expected = max(VALIDATION_ABANDON_CONFIDENCE, round(0.5 - VALIDATION_DECAY_NULL, 3))
    assert pf.confidence == expected
    t = st.candidate_validation["web_configuration|http://127.0.0.1:3000"]
    assert t["null_results"] == 1
    assert t["time_spent"] == 1.0


def test_two_no_signals_abandon_candidate():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    e1 = apply_validation_control(st, pf, "ffuf", True, 0, "port open")
    e2 = apply_validation_control(st, pf, "dirsearch", True, 0, "port open")
    assert e1["decision"] == "CONTINUE"
    assert e2["decision"] == "ABANDON"
    assert e2["reason"]
    t = st.candidate_validation["web_configuration|http://127.0.0.1:3000"]
    assert t["abandoned"] is True
    assert pf.confidence <= 0.35


def test_attempt_budget_exhausted_abandons_without_confidence_boost():
    from app.nexus.validation_control import apply_validation_control
    from app.core.config import VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.6)
    decision = "CONTINUE"
    for i in range(VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE):
        decision = apply_validation_control(
            st, pf, f"tool{i}", True, 0, "port open")["decision"]
    assert decision == "ABANDON"
    t = st.candidate_validation["web_configuration|http://127.0.0.1:3000"]
    assert t["attempts"] == VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE


def test_escalate_when_promising_and_budget_exhausted():
    from app.nexus.validation_control import apply_validation_control
    from app.core.config import VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE, \
        VALIDATION_EXPLOIT_CONFIDENCE
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_authentication",
                          target="http://127.0.0.1:3000/login",
                          confidence=VALIDATION_EXPLOIT_CONFIDENCE)
    decision = "CONTINUE"
    # distinct strategies (directory_enumeration, vuln_scanning,
    # credential_testing) — each run adds net-new evidence
    for i, tool in enumerate(("ffuf", "sqlmap", "hydra")):
        decision = apply_validation_control(
            st, pf, tool, True, 1, f"found endpoint /x{i} status: 200")["decision"]
    # budget-exhausting final attempt: no-signal
    decision = apply_validation_control(st, pf, "whatweb", True, 0, "port open")["decision"]
    assert decision == "ESCALATE"
    t = st.candidate_validation["web_authentication|http://127.0.0.1:3000/login"]
    assert t["escalated"] is True
    assert t["abandoned"] is False


def test_refuted_abandons_immediately():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.6)
    ev = apply_validation_control(st, pf, "sqlmap", True, 0,
                                  "no vulnerabilities found")
    assert ev["decision"] == "ABANDON"
    assert "negative verdict" in ev["reason"]


def test_escalated_candidate_abandons_after_escalation_limit():
    from app.nexus.validation_control import apply_validation_control, \
        apply_escalation_step
    from app.core.config import VALIDATION_ESCALATION_LIMIT
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_authentication",
                          target="http://127.0.0.1:3000/login", confidence=0.75)
    # distinct strategies -> no repetition decay, confidence stays 0.75
    for tool in ("ffuf", "sqlmap", "hydra", "whatweb"):
        apply_validation_control(st, pf, tool, True, 1,
                                 f"found endpoint /x{tool} status: 200")
    t = st.candidate_validation["web_authentication|http://127.0.0.1:3000/login"]
    assert t["escalated"] is True, t
    st.potential_findings = [pf]
    st.objective_phase = "EXPLOITATION"
    for i in range(VALIDATION_ESCALATION_LIMIT - 1):
        assert apply_escalation_step(st) is False
    assert apply_escalation_step(st) is True
    assert t["abandoned"] is True


# ── 4/5/6. Pending list, generation, phase derivation ────────────────────────

def test_pending_validation_candidates_exclude_abandoned_and_escalated():
    from app.nexus.validation import pending_validation_candidates
    from app.nexus.validation_control import apply_validation_control, \
        tracker_for, candidate_key
    st = _mission()
    from app.nexus.models import PotentialFinding
    live = PotentialFinding(id="pf1", category="web_configuration",
                            target="http://127.0.0.1:3000", confidence=0.6)
    dead = PotentialFinding(id="pf2", category="web_authentication",
                            target="http://127.0.0.1:3000/login", confidence=0.6)
    esc = PotentialFinding(id="pf3", category="sql_injection",
                           target="http://127.0.0.1:3000/rest", confidence=0.8)
    apply_validation_control(st, dead, "ffuf", True, 0, "port open")
    apply_validation_control(st, dead, "dirsearch", True, 0, "port open")
    tracker_for(st, candidate_key(esc.category, esc.target))["escalated"] = True
    st.potential_findings = [live, dead, esc]
    st.objective_phase = "VALIDATION"
    pending = pending_validation_candidates(st)
    keys = {f"{p.category}|{p.target}" for p in pending}
    assert f"{live.category}|{live.target}" in keys
    assert f"{dead.category}|{dead.target}" not in keys
    assert f"{esc.category}|{esc.target}" not in keys


def test_generation_never_resurrects_abandoned_candidates():
    from app.nexus.validation import generate_validation_candidates, \
        update_potential_findings
    from app.nexus.validation_control import apply_validation_control
    st = _state_with_evidence([
        ("ffuf", "ffuf found admin path /admin status: 200"),
    ])
    update_potential_findings(st)
    assert st.potential_findings, "candidate must exist before abandonment"
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "ffuf", True, 0, "port open")
    apply_validation_control(st, pf, "dirsearch", True, 0, "port open")
    update_potential_findings(st)          # regeneration with same evidence
    assert st.potential_findings == [], \
        "abandoned candidates must not be resurrected by regeneration"


def test_phase_enters_exploitation_when_candidate_escalated():
    from app.nexus.validation import update_objective_phase
    from app.nexus.validation_control import tracker_for, candidate_key
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_authentication",
                          target="http://127.0.0.1:3000/login", confidence=0.8)
    st.potential_findings = [pf]
    tracker_for(st, candidate_key(pf.category, pf.target))["escalated"] = True
    assert update_objective_phase(st) == "EXPLOITATION"
    assert st.objective_phase == "EXPLOITATION"


def test_time_aware_ordering_prefers_untouched_candidates():
    from app.nexus.validation import pending_validation_candidates
    from app.nexus.validation_control import tracker_for, candidate_key
    st = _mission(max_duration=300.0)
    from app.nexus.models import PotentialFinding
    spent = PotentialFinding(id="pf1", category="web_configuration",
                             target="http://127.0.0.1:3000", confidence=0.9)
    fresh = PotentialFinding(id="pf2", category="web_authentication",
                             target="http://127.0.0.1:3000/login", confidence=0.8)
    st.potential_findings = [spent, fresh]
    t = tracker_for(st, candidate_key(spent.category, spent.target))
    t["time_spent"] = 240.0   # consumed 80% of the mission
    st.objective_phase = "VALIDATION"
    pending = pending_validation_candidates(st)
    assert [p.id for p in pending] == ["pf2", "pf1"], \
        "untouched candidate must outrank the time-consuming one"


# ── 7. next_validation_step: strategy budget + attempts cap ─────────────────

def test_next_validation_step_respects_strategy_budget():
    from app.nexus.validation import next_validation_step
    from app.nexus.validation_control import apply_validation_control
    from app.core.config import VALIDATION_MAX_STRATEGY_REPEATS
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.6,
                          validation_candidates=[])
    # use the directory_enumeration strategy up to the cap
    for i in range(VALIDATION_MAX_STRATEGY_REPEATS):
        apply_validation_control(st, pf, f"enum_tool{i}", True, 0, "port open")
    step = next_validation_step(st, pf)
    assert step is not None
    from app.nexus.validation_control import strategy_for
    assert strategy_for(step.tool) != "directory_enumeration", \
        "a saturated strategy must be skipped"


def test_next_validation_step_returns_none_after_attempts_cap():
    from app.nexus.validation import next_validation_step
    from app.nexus.validation_control import apply_validation_control
    from app.core.config import VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.6,
                          validation_candidates=[])
    for i in range(VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE):
        apply_validation_control(st, pf, f"tool{i}", True, 0, "port open")
    assert next_validation_step(st, pf) is None


# ── 8. cheap probe skips abandoned candidates ────────────────────────────────

def test_cheap_probe_skips_abandoned_candidate():
    from app.nexus.validation import cheap_validation_probe, \
        update_potential_findings
    from app.nexus.validation_control import apply_validation_control
    st = _state_with_evidence([
        ("ffuf", "ffuf found admin path /admin status: 200"),
    ])
    update_potential_findings(st)
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "ffuf", True, 0, "port open")
    apply_validation_control(st, pf, "dirsearch", True, 0, "port open")
    assert cheap_validation_probe(st) is None, \
        "no probe may target an abandoned candidate"


# ── 9. Mission-level regression: the web_configuration spiral ────────────────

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
        # The scanner keeps re-emitting the SAME enumeration facts (evidence
        # store dedups them), so every executed validation attempt after the
        # first yields no net-new evidence -> NO_SIGNAL results. This is the
        # spiral's degenerate case: scanners keep running but nothing changes.
        return ["gobuster found backup path /backup status: 200"]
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
    """MissionState mid-spiral: a high-confidence web_configuration candidate
    on the Juice Shop root (evidence-seeded, like the benchmark trace), with
    a dir-enum scanner queued next."""
    from app.nexus.models import MissionStep
    from app.nexus.validation import update_potential_findings, \
        update_objective_phase
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    st = _mission()
    store = EvidenceStore()
    store.add("e1", "gobuster", st.target or "127.0.0.1",
              ["gobuster found backup path /backup status: 200"])
    sync_state_evidence(st, store)
    update_potential_findings(st)
    update_objective_phase(st)
    st.steps = [MissionStep(id=1, description="scan", tool="dirsearch",
                            command="dirsearch -u http://127.0.0.1:3000 -w /tmp/aegiscore-benchmark/wordlists/common.txt")]
    return st


def test_web_configuration_spiral_is_bounded(monkeypatch):
    """Regression: the 16-tool validation spiral must never happen.

    Before P8, this candidate consumed the whole mission (16 distinct tool
    names across http_request/http_enumeration/web_vuln). After P8 the chain
    stops as soon as the per-candidate budget is exhausted (attempts cap and
    null threshold), the candidate is abandoned, and the mission does NOT
    burn the scanner chain or stop with time_budget.
    """
    from app.nexus.planner import run_mission
    rec = _chain_mocks(monkeypatch)
    st = _web_configuration_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:3000",
                     initial_state=st))

    # 1. the deterministic validation attempts are bounded per candidate
    from app.core.config import VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE
    validation_steps = [c for c in rec["gate"]
                        if c.split()[0] in (
                            "ffuf", "dirsearch", "gobuster", "dirb",
                            "feroxbuster", "wfuzz", "dirbuster", "katana",
                            "sqlmap", "nuclei", "nikto", "dalfox", "wpscan",
                            "hydra", "medusa", "ncrack", "john", "hashcat")]
    assert len(validation_steps) <= VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE + 1, \
        f"validation chain exceeded the per-candidate budget: {validation_steps}"

    # 2. the deep scanner names never ran (no name-variant re-runs)
    for banned in ("katana", "dirbuster", "feroxbuster", "gobuster", "dirb"):
        assert not any(c.startswith(banned) for c in rec["gate"]), \
            f"spiral tool {banned} must not execute"

    # 3. the candidate was resolved by an explicit decision
    decisions = [d["decision"] for d in rec["decisions"]]
    assert decisions, "validation_decision telemetry missing"
    assert decisions[-1] == "ABANDON", f"expected ABANDON, got {decisions[-1]}"
    t = st.candidate_validation["web_configuration|http://127.0.0.1:3000/backup"]
    assert t["abandoned"] is True

    # 4. the mission was not killed by the time budget (it resolved early)
    assert st.stopped_reason != "time_budget", st.stopped_reason
    assert st.status in ("complete", "incomplete", "failed")


def test_validation_steps_still_gated_and_validated(monkeypatch):
    """Every deterministic validation step still flows through
    validate_exec_request (typed argv) + exec_gate + HITL approval — the P8
    control adds no bypass (exec_gate.py is untouched by P8)."""
    from app.nexus.planner import run_mission
    rec = _chain_mocks(monkeypatch)
    st = _web_configuration_mission()
    _run(run_mission("find the vulnerable component", "127.0.0.1:3000",
                     initial_state=st))
    assert rec["approvals"] >= 1, "HITL approval must be requested"
    assert rec["validated"], "validation steps must pass validate_exec_request"
    assert rec["gate"], "validation steps must reach exec_gate"
    for cmd in rec["gate"]:
        argv = cmd.split()
        assert argv, cmd
        assert any(v and v[0] == argv[0] for v in rec["validated"]), \
            f"executed tool {argv[0]} was not gate-validated"


# ── 10. telemetry ────────────────────────────────────────────────────────────

def test_validation_events_recorded_on_state():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    from app.nexus.models import PotentialFinding
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000", confidence=0.5)
    event = apply_validation_control(st, pf, "ffuf", True, 0, "port open",
                                     elapsed=2.0)
    assert st.validation_events == []       # planner appends; pure fn returns
    event["decision"]  # returned payload is the telemetry record
    keys = {"candidate", "category", "target", "phase", "attempt", "strategy",
            "tool", "result_class", "new_evidence", "confidence_before",
            "confidence_after", "repetition_detected", "time_spent",
            "time_remaining", "decision", "reason"}
    assert keys <= set(event)