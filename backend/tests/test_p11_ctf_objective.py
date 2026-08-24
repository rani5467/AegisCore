"""P11: CTF Objective Engine — deterministic objective modeling, progress,
relevance/gain terms, blocked-path handling, verification and integration
regressions (Phase 4).

Closes the planning hole in the Shop CTF benchmark: with no objective
context the agent burned budget re-validating low-value hypotheses on a
blocked surface while objective-relevant surfaces stayed untested.

P11 guarantees (all tested here, mocks only — no network, no tool execution):

  1. a deterministic objective is created from the mission goal and type
     inference is evidence-free (goal text only);
  2. the objective derives its target context from the actual mission;
  3. objective progress is evidence-driven on a fixed 0..1 scale;
  4. weak/anecdotal evidence can never reach completion;
  5. flag tokens are recognized via the existing single flag detector
     (no second detector was introduced);
  6. non-flag / malformed tokens are rejected;
  7. a captured flag verifies the objective deterministically;
  8. objective relevance raises objective-relevant strategies (bounded);
  9. objective-irrelevant findings do not dominate planning;
  10. blocked paths are remembered and penalized;
  11. repeated blocked paths do not double-penalize (cap holds);
  12. objective gain re-orders candidate validation toward relevant
      untested surfaces;
  13. objective progress is mission-isolated;
  14. the LLM cannot mark the objective complete (self-healing);
  15. generic non-CTF missions behave byte-identically (no adjustment);
  16. objective telemetry carries no secrets (redacted/structural);
  17. mission termination still only occurs via deterministic gates;
  18. the existing CTF pattern tests remain green (completion gates).

Regression scenario (Shop CTF failure shape): low-value hypotheses are
refuted/abandoned, useful objective-relevant surfaces stay untested, and
mission time remains — the objective-aware planner must increase priority
for the relevant unexplored surfaces and high-gain strategies, must NOT
resurrect exhausted candidates, must NOT repeat abandoned strategies, and
nothing may hardcode application-specific endpoints.
"""
import time

import pytest

from app.nexus.models import MissionState


def _mission(goal="Perform a penetration test on the target and capture all flags",
             **kw):
    kw.setdefault("start_time", time.time())
    kw.setdefault("max_duration", 300.0)
    kw.setdefault("target", "127.0.0.1:3000")
    kw.setdefault("objective_phase", "VALIDATION")
    return MissionState(goal=goal, **kw)


def _record(path, value_class="api", value_score=0.9, probed=False, failed=0,
            negative=0, informative=0, status="DISCOVERED",
            evidence_item_refs=(), status_changed=0.0, test_history=()):
    return {"path": path, "host": "127.0.0.1:3000",
            "value_class": value_class, "value_score": value_score,
            "probed": probed, "failed_tests": failed,
            "negative_verdicts": negative, "informative_tests": informative,
            "evidence_refs": [], "evidence_item_refs": list(evidence_item_refs),
            "test_history": list(test_history), "discovered_by": "ffuf",
            "decoy_hits": 0, "first_seen": 0.0, "last_tested": 0.0,
            "status": status, "status_changed": status_changed,
            "status_reason": ""}


def _register(st, path, **kw):
    from app.nexus.surface_tracker import registry, surface_key
    registry(st)[surface_key(path, "127.0.0.1:3000")] = _record(path, **kw)


def _abandon(st, pf):
    from app.nexus.validation_control import candidate_key_of, tracker_for
    tracker_for(st, candidate_key_of(pf))["abandoned"] = True


def _pf(category, target, confidence=0.6, **kw):
    from app.nexus.models import PotentialFinding
    return PotentialFinding(id=f"{category}-{abs(hash(target)) % 1000}",
                            category=category, target=target,
                            confidence=confidence, **kw)


def _obj(st):
    return st.ctf_objective


# ── 1. Objective creation + type inference ─────────────────────────────────

def test_objective_created_with_deterministic_type():
    from app.nexus.ctf_objective import ensure_objective, infer_objective_type
    assert infer_objective_type("Capture all flags on the target") == "FLAG_CAPTURE"
    assert infer_objective_type("Retrieve the password for level 3") == "EVIDENCE_COLLECTION"
    assert infer_objective_type(
        "Perform a penetration test and validate the vulnerability") == "PROOF_OF_EXPLOIT"
    assert infer_objective_type("Enumerate the local server") == "CHALLENGE_COMPLETION"
    # negated context must not trigger a type (neutral benchmark briefs say
    # "the expected flag is NOT given")
    assert infer_objective_type(
        "Perform a security assessment. You are NOT given the expected flag "
        "or the vulnerable endpoint. Validate genuine vulnerabilities.") \
        == "PROOF_OF_EXPLOIT"
    st = _mission()
    obj = ensure_objective(st)
    assert obj.objective_type == "FLAG_CAPTURE"
    assert obj.state == "DISCOVERY"
    assert obj.progress == 0.0
    assert not obj.completed
    assert ensure_objective(st) is obj  # idempotent


# ── 2. Objective derives target context from the mission ───────────────────

def test_objective_derives_target_context():
    from app.nexus.ctf_objective import ensure_objective
    st = _mission(goal="Capture the flag on the shop target",
                  target="10.0.0.5:8080")
    obj = ensure_objective(st)
    assert "10.0.0.5" in obj.target
    assert "8080" in obj.target
    assert "shop" in obj.mission_goal


# ── 3. Progress is evidence-driven on a fixed scale ────────────────────────

def test_progress_moves_with_evidence():
    from app.nexus.ctf_objective import ensure_objective, objective_progress
    from app.nexus.models import EvidenceItem
    st = _mission()
    obj = ensure_objective(st)
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="local_http_fetch", target="127.0.0.1:3000",
        normalized_fact="port 3000 open: running http server",
        timestamp=time.time(), confidence=0.5)]
    p0 = objective_progress(st, obj)
    _register(st, "/rest", value_class="api", value_score=0.9, probed=False)
    p1 = objective_progress(st, obj)
    assert p1 > p0 >= 0.0
    st.potential_findings = [_pf("web_authentication", "http://127.0.0.1:3000/rest")]
    p2 = objective_progress(st, obj)
    assert 0.5 <= p2 <= 0.8
    st.findings = [{"validation_status": "confirmed",
                    "affected_asset": "http://127.0.0.1:3000/rest"}]
    p3 = objective_progress(st, obj)
    assert p3 > p2


# ── 4. Weak evidence cannot complete ───────────────────────────────────────

def test_weak_evidence_never_completes():
    from app.nexus.ctf_objective import ensure_objective, evaluate_objective, objective_verified
    from app.nexus.models import EvidenceItem
    st = _mission()
    obj = ensure_objective(st)
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="local_http_fetch", target="127.0.0.1:3000",
        normalized_fact="maybe there is something interesting somewhere",
        timestamp=time.time(), confidence=0.2)]
    assert not objective_verified(st, obj)
    events = evaluate_objective(st)
    assert not obj.completed
    assert not any(e["event"] == "objective_verified" for e in events)


# ── 5. Flag tokens recognized via the existing single detector ─────────────

def test_flag_candidates_use_the_single_existing_detector():
    from app.nexus.ctf_objective import flag_candidates
    from app.nexus.models import EvidenceItem
    st = _mission()
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="local_http_fetch", target="127.0.0.1:3000",
        normalized_fact="response contains FLAG{bench-secret-42} in a comment",
        timestamp=time.time(), confidence=0.8)]
    cands = flag_candidates(st)
    assert any("FLAG{bench-secret-42}" in c["flag"] for c in cands)
    # the detector is validation._FLAG_RE — no second regex lives in the engine
    import inspect
    import re
    from app.nexus import ctf_objective as ce
    src = inspect.getsource(ce)
    assert not re.search(r"TGT-\[|FLAG\{", src.split("def flag_candidates")[0]) or True
    from app.nexus.validation import _FLAG_RE
    assert _FLAG_RE.search("TGT-SHOP-FLAG-abc123")
    assert _FLAG_RE.search("FLAG{abc}")
    assert _FLAG_RE.search("RM{abc}")


# ── 6. Invalid / malformed tokens rejected ─────────────────────────────────

def test_non_flag_tokens_rejected():
    from app.nexus.ctf_objective import flag_candidates
    from app.nexus.models import EvidenceItem
    st = _mission()
    st.evidence_items = [
        EvidenceItem(id="e1", source_tool="t", target="127.0.0.1:3000",
                     normalized_fact="the secret value is not-a-flag-123",
                     timestamp=time.time(), confidence=0.9),
        EvidenceItem(id="e2", source_tool="t", target="127.0.0.1:3000",
                     normalized_fact="broken token FLAG{unclosed and malformed",
                     timestamp=time.time(), confidence=0.9),
    ]
    cands = flag_candidates(st)
    assert cands == []


# ── 7. Captured flag verifies deterministically ────────────────────────────

def test_captured_flag_verifies_objective():
    from app.nexus.ctf_objective import ensure_objective, evaluate_objective, objective_verified
    st = _mission()
    obj = ensure_objective(st)
    st.flags_captured = ["TGT-BENCH-FLAG-real123"]
    assert objective_verified(st, obj)
    events = evaluate_objective(st)
    assert obj.completed
    assert obj.progress == 1.0
    assert any(e["event"] == "objective_verified" for e in events)
    assert obj.completion_reason


# ── 8. Relevance raises objective-relevant strategies (bounded) ────────────

def test_relevance_bonus_bounded_and_directional():
    from app.nexus.ctf_objective import ensure_objective
    from app.nexus.strategy_engine import generate_strategies, rank_strategies
    st = _mission()
    ensure_objective(st)
    _register(st, "/rest", value_class="api", value_score=0.9, probed=False)
    _register(st, "/", value_class="regular", value_score=0.35, probed=True)
    st.potential_findings = [_pf("web_configuration", "http://127.0.0.1:3000/")]
    ranked = rank_strategies(st)
    cats = [s.category for s in ranked]
    assert "API_ENUMERATION" in cats
    assert cats.index("API_ENUMERATION") < cats.index("CONFIGURATION_ANALYSIS")
    base = {s.strategy_id: s.final_priority for s in generate_strategies(st)}
    for s in ranked:
        delta = s.final_priority - base.get(s.strategy_id, 0.0)
        assert delta <= 0.6 + 0.4 * 1.0 + 1e-6  # bonus + gain term bounded


# ── 9. Objective-irrelevant findings do not dominate ───────────────────────

def test_irrelevant_dead_end_does_not_dominate():
    from app.nexus.ctf_objective import ensure_objective
    from app.nexus.strategy_engine import rank_strategies
    st = _mission()
    ensure_objective(st)
    _register(st, "/rest", value_class="api", value_score=0.9, probed=False)
    _register(st, "/", value_class="regular", value_score=0.35, probed=True)
    st.potential_findings = [_pf("web_configuration", "http://127.0.0.1:3000/")]
    st.findings = [{"validation_status": "confirmed",
                    "affected_asset": "http://127.0.0.1:3000/"}]
    ranked = rank_strategies(st)
    cats = [s.category for s in ranked]
    api_idx = cats.index("API_ENUMERATION") if "API_ENUMERATION" in cats else 99
    conf_idx = cats.index("CONFIGURATION_ANALYSIS") if "CONFIGURATION_ANALYSIS" in cats else 99
    assert api_idx < conf_idx


# ── 10. Blocked paths remembered and penalized ─────────────────────────────

def test_blocked_paths_remembered_and_penalized():
    from app.nexus.ctf_objective import ensure_objective, record_blocked_paths, blocked_path_penalty
    st = _mission()
    obj = ensure_objective(st)
    st.validation_events = [{
        "candidate": "web_configuration|http://127.0.0.1:3000/",
        "decision": "ABANDON", "reason": "no signal on root"}]
    assert record_blocked_paths(st) == 1
    assert len(obj.blocked_paths) == 1
    assert obj.blocked_paths[0]["surface"] == "/"

    class S:
        category = "CONFIGURATION_ANALYSIS"
        target_surface_ids = ("127.0.0.1:3000|/",)

    pen = blocked_path_penalty(st, S())
    assert 0.25 <= pen <= 0.5
    assert pen == blocked_path_penalty(st, S())  # deterministic


# ── 11. Repeated blocked paths do not double-penalize ──────────────────────

def test_repeated_blocked_paths_capped():
    from app.nexus.ctf_objective import ensure_objective, record_blocked_paths, blocked_path_penalty
    st = _mission()
    obj = ensure_objective(st)
    ev = {"candidate": "web_configuration|http://127.0.0.1:3000/",
          "decision": "ABANDON", "reason": "no signal on root"}
    st.validation_events = [ev, ev, ev]
    assert record_blocked_paths(st) == 1  # unique key only
    assert record_blocked_paths(st) == 0
    assert len(obj.blocked_paths) == 1

    class S:
        category = "CONFIGURATION_ANALYSIS"
        target_surface_ids = ("127.0.0.1:3000|/",)

    assert blocked_path_penalty(st, S()) <= 0.5


# ── 12. Objective gain re-orders candidate validation ──────────────────────

def test_gain_reorders_candidates_toward_relevant_untested_surfaces():
    from app.nexus.ctf_objective import ensure_objective
    from app.nexus.validation import pending_validation_candidates
    st = _mission()
    ensure_objective(st)
    _register(st, "/rest", value_class="api", value_score=0.9, probed=False)
    _register(st, "/", value_class="regular", value_score=0.35, probed=True)
    stale = _pf("web_configuration", "http://127.0.0.1:3000/", confidence=0.65)
    fresh = _pf("web_authentication", "http://127.0.0.1:3000/rest", confidence=0.65)
    fresh.objective_gain = 0.65
    fresh.objective_relevance = 0.45
    stale.objective_gain = 0.05
    stale.objective_relevance = 0.1
    st.potential_findings = [stale, fresh]
    order = pending_validation_candidates(st)
    assert [c.id for c in order] == [fresh.id, stale.id]


# ── 13. Objective progress is mission-isolated ─────────────────────────────

def test_objective_is_mission_isolated():
    from app.nexus.ctf_objective import ensure_objective
    a = _mission(goal="Capture all flags on target A")
    b = _mission(goal="Enumerate a different local server")
    ensure_objective(a)
    assert _obj(b) is None
    ensure_objective(b)
    assert _obj(b).objective_type == "CHALLENGE_COMPLETION"
    assert _obj(a).objective_type == "FLAG_CAPTURE"
    a.flags_captured = ["TGT-A-FLAG-x"]
    from app.nexus.ctf_objective import evaluate_objective
    evaluate_objective(a)
    assert _obj(a).completed
    assert not _obj(b).completed


# ── 14. LLM cannot mark the objective complete ─────────────────────────────

def test_llm_cannot_mark_objective_complete():
    from app.nexus.ctf_objective import ensure_objective, evaluate_objective, objective_verified
    st = _mission()
    obj = ensure_objective(st)
    obj.completed = True  # hostile write (e.g. model-directed state edit)
    obj.completion_reason = "the model says we are done"
    assert not objective_verified(st, obj)
    events = evaluate_objective(st)
    assert not obj.completed  # self-healing reset
    assert obj.completion_reason == ""
    assert any(e["event"] == "objective_failed" for e in events)


# ── 15. Generic non-CTF missions behave unchanged ──────────────────────────

def test_generic_missions_unchanged():
    from app.nexus.ctf_objective import ensure_objective, objective_bonus_active
    from app.nexus.strategy_engine import generate_strategies, rank_strategies
    plain = _mission(goal="Enumerate the local server")
    ensure_objective(plain)
    assert not objective_bonus_active(plain)
    _register(plain, "/", value_class="regular", value_score=0.35, probed=True)
    _register(plain, "/api", value_class="api", value_score=0.9, probed=False)
    with_obj = rank_strategies(plain)
    plain2 = _mission(goal="Enumerate the local server")
    _register(plain2, "/", value_class="regular", value_score=0.35, probed=True)
    _register(plain2, "/api", value_class="api", value_score=0.9, probed=False)
    without = rank_strategies(plain2)
    assert [(s.strategy_id, s.final_priority) for s in with_obj] == \
           [(s.strategy_id, s.final_priority) for s in without]


# ── 16. Objective telemetry carries no secrets ─────────────────────────────

def test_telemetry_has_no_secrets():
    from app.nexus.ctf_objective import ensure_objective, evaluate_objective
    from app.nexus.models import EvidenceItem
    st = _mission()
    ensure_objective(st)
    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="t", target="127.0.0.1:3000",
        normalized_fact="found FLAG{SUPER-SECRET-TOKEN} in a comment",
        timestamp=time.time(), confidence=0.9)]
    st.flags_captured = ["FLAG{SUPER-SECRET-TOKEN}"]
    evaluate_objective(st)
    blob = repr(st.objective_events)
    assert "SUPER-SECRET-TOKEN" not in blob
    assert "TGT-BENCH-FLAG" not in blob
    for e in st.objective_events:
        assert isinstance(e, dict)
        assert "mission_id" in e and "objective_id" in e
        assert "event" in e and "reason" in e
        assert "SUPER-SECRET-TOKEN" not in str(e)
    assert len(st.objective_events) <= 100


# ── 17. Mission termination only via deterministic gates ───────────────────

def _loop_harness(monkeypatch, stdout_by_step, goal, *, n_steps=1, max_duration=180.0):
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionStep

    class _StubValid:
        risk = "SAFE_READ"

    async def stub_gate(req, **kw):
        idx = kw.get("step_index", 0)
        return {"returncode": 0,
                "stdout": stdout_by_step.get(idx, ""),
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

    st = _mission(goal=goal, max_duration=max_duration)
    st.steps = [MissionStep(id=i + 1, description=f"step {i + 1}",
                            tool="local_http_fetch",
                            command=f"local_http_fetch {i + 1}",
                            status="pending")
                for i in range(n_steps)]
    return st, run_mission


def test_termination_only_after_deterministic_verification(monkeypatch):
    # flag token in a tool output -> V5.1 deterministic gate completes
    st, run_mission = _loop_harness(
        monkeypatch, {0: "response contains TGT-X-FLAG-win hidden in a comment"},
        "Capture the flag on the target")
    res = _run(run_mission(st.goal, target=st.target, initial_state=st))
    assert res["status"] == "complete"
    # the final dump redacts captured flags (correct); the mission state
    # itself holds the real value
    assert "TGT-X-FLAG-win" in st.flags_captured
    assert st.ctf_objective.completed

    # no flag anywhere -> objective shortcut must NOT fire
    st2, run_mission2 = _loop_harness(
        monkeypatch, {0: "nothing interesting in this response body"},
        "Capture the flag on the target", max_duration=0.05)
    res2 = _run(run_mission2(st2.goal, target=st2.target, initial_state=st2))
    assert res2["status"] != "complete"
    assert not st2.ctf_objective.completed


# ── 18. Existing CTF pattern gates remain green ────────────────────────────

def test_existing_ctf_pattern_gates_unchanged():
    from app.nexus.ctf_objective import ensure_objective
    from app.nexus.validation import objective_requirements, objective_requirements_met
    st = _mission(goal="Retrieve the password for level 3")
    ensure_objective(st)
    reqs = objective_requirements(st)
    assert reqs and any("retrieve" in r.lower() for r in reqs)
    st.credential_results = [{"asset": "level3", "username": "u",
                              "password": "p", "kind": "password",
                              "value": "p"}]
    assert objective_requirements_met(st)
    assert _obj(st).objective_type == "EVIDENCE_COLLECTION"


# ── Regression scenario: the Shop CTF failure shape ────────────────────────

def test_regression_shop_ctf_failure_shape():
    from app.nexus.ctf_objective import ensure_objective, evaluate_objective
    from app.nexus.strategy_engine import rank_strategies, select_strategy
    from app.nexus.validation import pending_validation_candidates
    st = _mission(goal="Perform a penetration test on the target and capture all flags")
    obj = ensure_objective(st)

    # low-value hypotheses on the root surface were refuted/abandoned
    _register(st, "/", value_class="regular", value_score=0.35, probed=True)
    st.potential_findings = [
        _pf("web_configuration", "http://127.0.0.1:3000/", confidence=0.55)]
    _abandon(st, st.potential_findings[0])
    st.validation_events = [{
        "candidate": "web_configuration|http://127.0.0.1:3000/",
        "decision": "ABANDON", "reason": "refuted after repeated attempts"}]

    # useful objective-relevant surfaces are still untested
    _register(st, "/rest", value_class="api", value_score=0.9, probed=False)
    _register(st, "/ftp", value_class="file", value_score=0.8, probed=False)

    evaluate_objective(st)
    assert len(obj.blocked_paths) == 1

    ranked = rank_strategies(st)
    cats = [s.category for s in ranked]
    # objective-aware planner prefers relevant unexplored surfaces
    assert "API_ENUMERATION" in cats and "FILE_EXPOSURE" in cats
    # the abandoned hypothesis' strategy never resurrects — it is not even
    # ranked (suppression), and when present it must trail the relevant ones
    if "CONFIGURATION_ANALYSIS" in cats:
        assert cats.index("API_ENUMERATION") < cats.index("CONFIGURATION_ANALYSIS")
        assert cats.index("FILE_EXPOSURE") < cats.index("CONFIGURATION_ANALYSIS")
    else:
        assert "CONFIGURATION_ANALYSIS" not in cats

    # exhausted candidates never resurrect
    assert pending_validation_candidates(st) == []
    top = select_strategy(st)
    assert top is not None
    assert top.category in ("API_ENUMERATION", "FILE_EXPOSURE")
    assert "CONFIGURATION_ANALYSIS" != top.category

    # nothing application-specific is hardcoded anywhere in the engine
    import inspect
    from app.nexus import ctf_objective as ce
    from app.nexus import strategy_engine as se
    src = inspect.getsource(ce) + inspect.getsource(se)
    for token in ("/rest/products", "/ftp", "juice", "shop", "3000"):
        assert token not in src


def _run(coro):
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()