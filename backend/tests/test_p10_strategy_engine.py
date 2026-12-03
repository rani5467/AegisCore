"""P10: StrategyEngine — deterministic strategy generation, ranking and
integration regressions (Phase 3).

Fixes the strategic exploration gap: the old Shop CTF failure re-scanned an
exhausted root surface five times while discovered high-value endpoints
(/api, /rest) stayed unvalidated. The engine ranks GENERIC investigation
strategies deterministically from the surfaces/evidence actually discovered,
so an untested high-value surface ALWAYS outranks a low-confidence exhausted
candidate, and repeated/failed strategies are penalized.

P10 guarantees (all tested here, mocks only — no network, no tool execution):

  1. the category vocabulary is the small generic set (no application
     names, no Juice-Shop-specific categories);
  2. strategies are generated ONLY from actual surfaces/evidence (no
     strategy without a grounded target; WEB_RECON only in the early
     mission while nothing is known);
  3. surface value class maps deterministically to strategy categories;
  4. every candidate with a surface yields its category's strategy, so the
     exhausted-candidate case is explicitly ranked (and loses);
  5. novelty/information-gain/failure/repetition/cost/objective/time terms
     are deterministic and drive the ranking;
  6. the Planner/ValidationController invariant is structural: untested
     high-value surface strategies outrank exhausted-candidate strategies;
  7. abandoned candidates never resurrect (suppressed without new
     evidence); new evidence re-opens them;
  8. the LLM cannot bypass the engine: unsupported categories are never
     generated/ranked/executed;
  9. the engine is pure/secure: no subprocess/os/shell/eval/exec, no
     secrets in telemetry, no execution paths;
  10. telemetry is bounded and redaction-safe;
  11. the deterministic probe honors the strategy ranking (integration with
     the existing cheap_validation_probe planner rule);
  12. the STRATEGY DIRECTIVE block reaches the reflection prompt.
"""
import asyncio
import time

import pytest

from app.nexus.strategy_engine import (
    STRATEGY_CATEGORIES,
    STRATEGY_EVENTS_CAP,
    generate_strategies,
    rank_strategies,
    select_strategy,
    strategy_directive_render,
    supported_categories,
    record_strategy_events,
)


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _mission(goal="Perform a penetration test on the target and capture all flags",
             **kw):
    from app.nexus.models import MissionState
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


def _categories(ranked):
    return [s.category for s in ranked]


# ── 1. Category vocabulary is small and generic ─────────────────────────────

def test_vocabulary_is_the_generic_14():
    expected = {
        "WEB_RECON", "API_ENUMERATION", "ENDPOINT_ANALYSIS",
        "PARAMETER_ANALYSIS", "AUTHENTICATION_ANALYSIS",
        "ACCESS_CONTROL_ANALYSIS", "FILE_EXPOSURE",
        "CONFIGURATION_ANALYSIS", "CLIENT_SIDE_ANALYSIS",
        "INJECTION_ANALYSIS", "SERVICE_ANALYSIS", "TECHNOLOGY_ANALYSIS",
        "BINARY_ANALYSIS", "NETWORK_SERVICE_ANALYSIS",
        "APPLICATION_DISCOVERY",
    }
    assert set(STRATEGY_CATEGORIES) == expected
    # no application-specific / CTF-specific names
    assert not any("juice" in c.lower() or "shop" in c.lower()
                   or "flag" in c.lower() or "ctf" in c.lower()
                   for c in STRATEGY_CATEGORIES)


# ── 2. Grounded generation ──────────────────────────────────────────────────

def test_no_strategies_without_grounding():
    st = _mission()
    st.start_time = time.time() - 150.0      # mid mission: WEB_RECON not justified
    assert generate_strategies(st) == []
    assert rank_strategies(st) == []


def test_web_recon_only_early_mission_with_nothing_known():
    st = _mission()
    st.start_time = time.time()
    st.max_duration = 300.0
    st.evidence_items = []
    ranked = rank_strategies(st)
    # APPLICATION_DISCOVERY should rank higher than WEB_RECON when structure is unknown
    categories = [s.category for s in ranked]
    assert "APPLICATION_DISCOVERY" in categories, ranked
    assert "WEB_RECON" in categories, ranked
    assert categories.index("APPLICATION_DISCOVERY") < categories.index("WEB_RECON")
    assert any(k.endswith("|/") for k in ranked[0].target_surface_ids)


def test_web_recon_not_generated_mid_mission():
    st = _mission()
    st.max_duration = 300.0
    st.start_time = time.time() - 200.0     # ~100s left (ratio ~0.33)
    st.evidence_items = []
    assert all(s.category != "WEB_RECON" for s in rank_strategies(st))
    assert rank_strategies(st) == []


def test_web_recon_not_generated_with_known_surfaces():
    st = _mission()
    _register(st, "/rest")
    _register(st, "/api")
    _register(st, "/")
    assert all(s.category != "WEB_RECON" for s in rank_strategies(st))


# ── 3. Surface value class -> strategy category ─────────────────────────────

def test_surface_class_maps_to_strategy():
    st = _mission()
    _register(st, "/rest", value_class="api")
    _register(st, "/download", value_class="file")
    _register(st, "/login", value_class="auth")
    _register(st, "/metrics", value_class="config")
    _register(st, "/endpoint", value_class="regular")
    cats = set(_categories(rank_strategies(st)))
    assert "API_ENUMERATION" in cats
    assert "FILE_EXPOSURE" in cats
    assert "AUTHENTICATION_ANALYSIS" in cats
    assert "CONFIGURATION_ANALYSIS" in cats
    assert "ENDPOINT_ANALYSIS" in cats


def test_data_surface_with_params_becomes_parameter_analysis():
    st = _mission()
    _register(st, "/profile", value_class="data", evidence_item_refs=["e1"])
    st.application_facts = {"e1": {"parameters": [{"semantic_type": "numeric"}]}}
    ranked = rank_strategies(st)
    param = [s for s in ranked if s.category == "PARAMETER_ANALYSIS"]
    assert param, [s.category for s in ranked]


# ── 4. Candidate-grounded strategy exists (exhausted case stays ranked) ─────

def test_exhausted_candidate_strategy_exists_but_ranks_low():
    from app.nexus.models import PotentialFinding
    st = _mission()
    _register(st, "/rest")
    _register(st, "/", value_class="regular", probed=True, failed=3,
              test_history=[{"tool": "curl", "result_class": "ERROR"}] * 3)
    st.potential_findings = [
        PotentialFinding(id="pf1", category="web_configuration",
                         target="http://127.0.0.1:3000", confidence=0.55)]
    ranked = rank_strategies(st)
    exhausted = [s for s in ranked
                 if s.category == "CONFIGURATION_ANALYSIS"
                 and any(k.endswith("|/") for k in s.target_surface_ids)]
    assert exhausted, [s.category for s in ranked]
    assert exhausted[0].final_priority < ranked[0].final_priority


# ── 5. Deterministic ranking terms ──────────────────────────────────────────

def test_novelty_penalizes_tested_surfaces():
    st = _mission()
    _register(st, "/rest", value_class="api", probed=False)
    _register(st, "/api", value_class="api", probed=True, failed=1,
              status="TESTED")
    ranked = rank_strategies(st)
    api_untested = [s for s in ranked if "|/rest" in ",".join(s.target_surface_ids)]
    api_tested = [s for s in ranked if "|/api" in ",".join(s.target_surface_ids)]
    assert api_untested and api_tested
    assert api_untested[0].novelty > api_tested[0].novelty
    assert api_untested[0].final_priority > api_tested[0].final_priority


def test_failure_penalty_reduces_score():
    st = _mission()
    _register(st, "/rest", value_class="api")
    _register(st, "/api", value_class="api", failed=3, negative=2,
              probed=True, status="TESTED")
    ranked = rank_strategies(st)
    clean = [s for s in ranked if "|/rest" in ",".join(s.target_surface_ids)]
    failed = [s for s in ranked if "|/api" in ",".join(s.target_surface_ids)]
    assert clean and failed
    assert failed[0].previous_failure_penalty > clean[0].previous_failure_penalty
    assert clean[0].final_priority > failed[0].final_priority


def test_repetition_penalty_from_executed_history():
    st = _mission()
    _register(st, "/rest", value_class="api")
    _register(st, "/api", value_class="api",
              test_history=[{"tool": "ffuf", "result_class": "NO_SIGNAL"},
                            {"tool": "nuclei", "result_class": "NO_SIGNAL"},
                            {"tool": "dirsearch", "result_class": "NO_SIGNAL"}])
    ranked = rank_strategies(st)
    fresh = [s for s in ranked if "|/rest" in ",".join(s.target_surface_ids)]
    repeated = [s for s in ranked if "|/api" in ",".join(s.target_surface_ids)]
    assert fresh and repeated
    assert repeated[0].repetition_penalty > fresh[0].repetition_penalty
    assert fresh[0].final_priority > repeated[0].final_priority


def test_information_gain_raised_by_untested_and_params():
    st = _mission()
    _register(st, "/profile", value_class="data", evidence_item_refs=["e1"])
    st.application_facts = {"e1": {"parameters": [{"semantic_type": "numeric"}]}}
    _register(st, "/page", value_class="data")
    ranked = rank_strategies(st)
    param = [s for s in ranked if "|/profile" in ",".join(s.target_surface_ids)]
    plain = [s for s in ranked if "|/page" in ",".join(s.target_surface_ids)]
    assert param and plain
    assert param[0].expected_information_gain > plain[0].expected_information_gain


def test_objective_relevance_keyword_driven():
    pentest = _mission(goal="Perform a penetration test and capture the flag")
    _register(pentest, "/rest")
    admin = _mission(goal="Manage the internal inventory application")
    _register(admin, "/rest")
    rp = rank_strategies(pentest)
    ra = rank_strategies(admin)
    assert rp and ra
    assert rp[0].objective_relevance > ra[0].objective_relevance
    assert rp[0].final_priority > ra[0].final_priority


def test_time_awareness_late_mission_penalizes_costly_tested():
    late = _mission()
    late.max_duration = 300.0
    late.start_time = time.time() - 290.0    # ~10s left (late)
    _register(late, "/metrics", value_class="config", probed=True,
              failed=1, status="TESTED")
    ranked = rank_strategies(late)
    config = [s for s in ranked if s.category == "CONFIGURATION_ANALYSIS"]
    assert config
    assert config[0].time_penalty > 0.0


def test_early_mission_no_time_penalty():
    early = _mission()
    early.max_duration = 300.0
    early.start_time = time.time()
    _register(early, "/metrics", value_class="config", probed=True, failed=1,
              status="TESTED")
    ranked = rank_strategies(early)
    config = [s for s in ranked if s.category == "CONFIGURATION_ANALYSIS"]
    assert config
    assert config[0].time_penalty == 0.0


def test_diversification_no_duplicate_strategy_for_same_surface():
    st = _mission()
    _register(st, "/rest", value_class="api")
    _register(st, "/api", value_class="api")
    ranked = rank_strategies(st)
    seen = set()
    for s in ranked:
        key = (s.category, tuple(sorted(s.target_surface_ids)))
        assert key not in seen, key
        seen.add(key)


# ── 6. The Planner/ValidationController invariant (Shop CTF regression) ─────

def test_untested_high_value_strategy_outranks_exhausted_candidate():
    """The old Shop CTF failure mode: a low-confidence web_configuration
    candidate on a root scanned repeatedly while untested api/file surfaces
    exist. The engine must rank the unexplored-strategy ABOVE the
    exhausted-candidate strategy (not merely suppress it)."""
    from app.nexus.models import PotentialFinding
    st = _mission()
    _register(st, "/rest", value_class="api")
    _register(st, "/ftp", value_class="file")
    _register(st, "/", value_class="regular", probed=True, failed=3,
              test_history=[{"tool": "curl", "result_class": "ERROR"},
                            {"tool": "ffuf", "result_class": "NO_SIGNAL"},
                            {"tool": "dirsearch", "result_class": "NO_SIGNAL"},
                            {"tool": "gobuster", "result_class": "NO_SIGNAL"},
                            {"tool": "nuclei", "result_class": "NO_SIGNAL"}])
    st.potential_findings = [
        PotentialFinding(id="pf1", category="web_configuration",
                         target="http://127.0.0.1:3000", confidence=0.55)]
    ranked = rank_strategies(st)
    top = ranked[0]
    assert top.category in ("API_ENUMERATION", "FILE_EXPOSURE"), top.category
    exhausted = [s for s in ranked
                 if s.category == "CONFIGURATION_ANALYSIS"
                 and any(k.endswith("|/") for k in s.target_surface_ids)]
    assert exhausted
    assert exhausted[0].final_priority < top.final_priority


# ── 7. Abandoned candidates do not resurrect ────────────────────────────────

def test_abandoned_candidate_strategy_suppressed():
    from app.nexus.models import PotentialFinding
    st = _mission()
    _register(st, "/metrics", value_class="config")
    _register(st, "/rest", value_class="api")
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000/metrics",
                          confidence=0.6)
    _abandon(st, pf)
    st.potential_findings = [pf]
    ranked = rank_strategies(st)
    metrics = [s for s in ranked if "|/metrics" in ",".join(s.target_surface_ids)]
    assert metrics == [], metrics
    assert any("|/rest" in ",".join(s.target_surface_ids) for s in ranked)


def test_abandoned_strategy_reopens_with_new_evidence():
    from app.nexus.models import PotentialFinding, EvidenceItem
    st = _mission()
    _register(st, "/metrics", value_class="config",
              evidence_item_refs=["e9"], status_changed=100.0)
    _register(st, "/rest", value_class="api")
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000/metrics",
                          confidence=0.6)
    _abandon(st, pf)
    st.potential_findings = [pf]
    st.evidence_items = [
        EvidenceItem(id="e9", source_tool="nuclei", target="127.0.0.1:3000",
                     normalized_fact="config endpoint exposed settings",
                     timestamp=200.0, confidence=0.7, sources=["nuclei"])]
    ranked = rank_strategies(st)
    metrics = [s for s in ranked if "|/metrics" in ",".join(s.target_surface_ids)]
    assert metrics, [s.category for s in ranked]


# ── 8. LLM cannot bypass the engine ─────────────────────────────────────────

def test_unsupported_category_never_generated():
    st = _mission()
    _register(st, "/rest", value_class="api")
    supported = supported_categories(st)
    assert supported <= set(STRATEGY_CATEGORIES)
    for s in rank_strategies(st):
        assert s.category in supported
    assert "FLAG_HUNTING" not in STRATEGY_CATEGORIES
    assert "FLAG_HUNTING" not in supported


def test_all_strategy_fields_present():
    st = _mission()
    _register(st, "/rest", value_class="api")
    s = select_strategy(st)
    assert s is not None
    for attr in ("strategy_id", "category", "target_surface_ids", "rationale",
                 "priority", "expected_information_gain", "objective_relevance",
                 "surface_relevance", "novelty", "exploitability_signal",
                 "estimated_cost", "previous_failure_penalty",
                 "repetition_penalty", "prerequisites", "final_priority",
                 "selection_reason"):
        assert hasattr(s, attr), attr


# ── 9. Purity / security ────────────────────────────────────────────────────

def test_engine_is_pure_no_execution_primitives():
    import inspect
    import app.nexus.strategy_engine as mod
    src = inspect.getsource(mod)
    for bad in ("import subprocess", "subprocess.", "os.system", "os.popen",
                "shell=True", "eval(", "exec(", "pexpect", "pty.spawn",
                "requests.", "import http", "import socket", "sqlmap", "curl "):
        assert bad not in src, bad
    for name, obj in vars(mod).items():
        if name.startswith("_"):
            continue
        if inspect.isfunction(obj) and "strategy" in name.lower():
            assert "exec" not in name.lower() or name == "select_strategy"


def test_telemetry_contains_no_secrets():
    st = _mission()
    _register(st, "/rest", value_class="api")
    st.evidence_items = [
        type("E", (), {"id": "e1", "normalized_fact":
                       "login admin:secret123 returned FLAG{s3cr3t}",
                       "observation": "", "timestamp": time.time(),
                       "confidence": 0.9, "sources": ["nuclei"]})()]
    recs = record_strategy_events(st, n=5)
    assert recs
    blob = repr(recs)
    assert "secret123" not in blob
    assert "FLAG{" not in blob and "s3cr3t" not in blob
    assert "strategy_id" in recs[0] and "selection_reason" in recs[0]


# ── 10. Telemetry bounded ───────────────────────────────────────────────────

def test_strategy_telemetry_bounded():
    st = _mission()
    _register(st, "/rest", value_class="api")
    for _ in range(40):
        record_strategy_events(st, n=5)
    assert len(st.strategy_events) <= STRATEGY_EVENTS_CAP


# ── 11. Probe honors the strategy ranking (planner integration) ─────────────

def test_cheap_probe_targets_top_strategy_surface():
    from app.nexus.validation import cheap_validation_probe
    from app.nexus.models import PotentialFinding
    st = _mission()
    stale = PotentialFinding(id="pf1", category="web_configuration",
                             target="http://127.0.0.1:3000", confidence=0.55)
    _register(st, "/", value_class="regular", probed=True, failed=2)
    _register(st, "/rest", value_class="api", probed=False)
    st.potential_findings = [stale]
    step = cheap_validation_probe(st)
    assert step is not None
    assert "http://127.0.0.1:3000/rest" in step.command


def test_cheap_probe_none_when_top_surface_already_probed():
    from app.nexus.validation import cheap_validation_probe
    from app.nexus.models import PotentialFinding
    st = _mission()
    stale = PotentialFinding(id="pf1", category="web_configuration",
                             target="http://127.0.0.1:3000", confidence=0.55)
    _register(st, "/", value_class="regular", probed=True, failed=2)
    _register(st, "/rest", value_class="api", probed=True, status="TESTED")
    st.potential_findings = [stale]
    st.probed_urls = ["http://127.0.0.1:3000/rest", "http://127.0.0.1:3000"]
    assert cheap_validation_probe(st) is None


# ── 12. Directive block in the reflection prompt ────────────────────────────

def test_strategy_directive_block_present_and_empty_when_unavailable():
    st = _mission()
    _register(st, "/rest", value_class="api")
    block = strategy_directive_render(st)
    assert "STRATEGY DIRECTIVE" in block
    assert "API_ENUMERATION" in block
    empty = _mission()
    empty.start_time = time.time() - 150.0   # mid mission: nothing grounded
    assert strategy_directive_render(empty) == ""


# ── 13. Full mission: strategy telemetry is recorded without breaking plan ──

def test_mission_records_strategy_telemetry(monkeypatch):
    from app.nexus.planner import run_mission
    from app.nexus.models import MissionState, MissionStep
    from app.nexus.validation import update_potential_findings, \
        update_objective_phase
    from app.nexus.evidence import EvidenceStore, sync_state_evidence
    from app.nexus.surface_tracker import register_surfaces, \
        extract_surface_hints
    from app.nexus.execution_outcome import MissionContext
    rec = {"gate": [], "validated": [], "decisions": []}

    async def stub_gate(req, **kw):
        rec["gate"].append(" ".join(req.argv) if req.argv else "")
        return {"returncode": 0, "stdout": "port 3000 open: http server",
                "stderr": "", "error": None}
    monkeypatch.setattr("app.nexus.planner.exec_gate", stub_gate)
    monkeypatch.setattr("app.nexus.planner.validate_exec_request",
                        lambda req: rec["validated"].append(req.argv)
                        or type("V", (), {"risk": "SAFE_READ"})())
    async def fake_approve(*a, **kw):
        rec["approvals"] = rec.get("approvals", 0) + 1
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)
    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_observe(*a, **kw):
        return ["gobuster found backup path /backup status: 200",
                "endpoint '/backup' found in gobuster output",
                "x-rest: /rest"]
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    async def fake_gv(model, prompt, schema_cls, **kw):
        return schema_cls(mission_complete=False, reasoning="keep going",
                          new_steps=[], decision="continue",
                          next_capability=None, arguments=[],
                          objective="", expected_evidence="")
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

    st = _mission()
    st.max_duration = 60.0
    store = EvidenceStore()
    store.add("e1", "gobuster", st.target or "127.0.0.1",
              ["gobuster found backup path /backup status: 200",
               "endpoint '/backup' found in gobuster output"])
    sync_state_evidence(st, store)
    register_surfaces(st, extract_surface_hints("x-rest: /rest", "gobuster"),
                      "gobuster", evidence_ref="e1", host="127.0.0.1:3000")
    update_potential_findings(st)
    update_objective_phase(st)
    st.steps = [MissionStep(
        id=1, description="scan", tool="dirsearch",
        command="dirsearch -u http://127.0.0.1:3000 -w /tmp/aegiscore-benchmark/wordlists/common.txt")]
    _run(run_mission("find the vulnerable component", "127.0.0.1:3000",
                     initial_state=st))
    assert st.strategy_events, "strategy telemetry must be recorded"
    assert all("category" in e and "final_priority" in e
               for e in st.strategy_events)
    assert any("127.0.0.1:3000/rest" in c for c in rec["gate"]), \
        "the deterministic probe must target the top strategy surface"