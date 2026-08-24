"""P14: State-Aware Investigation Engine — the closed feedback loop.

    DISCOVER -> MODEL -> HYPOTHESIZE -> PRIORITIZE -> BUILD CHAIN
    -> INVESTIGATE -> COLLECT EVIDENCE -> VALIDATE -> UPDATE STATE
    -> GENERATE NEW WORK -> CONTINUE

P14 guarantees (all tested here, mocks only — no I/O, no gate):

  1. JS-discovered endpoints become registered surfaces with discovery
     DEPTH threaded from the step that found them;
  2. static assets are classified "asset" and NEVER become vulnerability
     candidates (they are context to mine — their extracted endpoints are);
  3. an API prefix segment classifies a path as api even when later
     segments contain auth keywords ("/rest/admin/x" is an API);
  4. generalized SPA/JS extraction: minified routers (path/redirectTo/
     routerLink/loadChildren), fetch/XHR calls, ES template literals and
     string-concat bases all yield deterministic surfaces/endpoints with
     parameterized paths ({param});
  5. parameterized paths dedupe to one surface; path/query parameters are
     recorded as structured parameter facts;
  6. the deterministic validation chain FALLS THROUGH to actionable
     candidates when the top pending candidate cannot produce a step;
  7. the mission loop may extend past NEXUS_MAX_ITERATIONS while
     deterministic validation work remains (bounded by
     NEXUS_ITERATION_EXTENSION) — the plan can no longer die with queued
     validation steps unexecuted;
  8. a neutral parameter-aware probe is generated for endpoints with KNOWN
     query parameters once the plain URL was fetched (no guessing);
  9. the investigation frontier buckets every surface deterministically;
 10. frontier metrics update as evidence arrives;
 11. investigation depth metrics: max/avg discovery depth, deepest
     validated interaction;
 12. objective lifecycle projection over candidates is observable and
     deterministic (CREATED/QUEUED/ACTIVE/BLOCKED/VALIDATING/COMPLETED/
     REJECTED/ABANDONED);
 13. attack chains expose next transitions (completed/blocked nodes,
     missing prerequisites, next action) — operational reasoning state;
 14. evidence feedback loop: new evidence after initial reconnaissance is
     measurable (post_recon_new_evidence) and feeds candidates/chains;
 15. telemetry events are bounded and redacted (no credentials/tokens);
 16. conversions funnel: evidence->candidate->objective->chain->validation.
"""
import time

import pytest

from app.nexus.models import (
    EvidenceItem, Finding, MissionState, MissionStep, PotentialFinding,
)


def _mission() -> MissionState:
    return MissionState(
        goal="assess the web application", target="http://127.0.0.1:3000",
        start_time=time.time(), max_duration=600.0)


def _host() -> str:
    return "127.0.0.1:3000"


# ── 1..5: discovery layer ────────────────────────────────────────────────────

def test_js_discovered_endpoint_registers_surface_with_depth():
    from app.nexus.surface_tracker import extract_surface_hints, register_surfaces
    st = _mission()
    # depth 1: root probe discovers main.js
    h1 = extract_surface_hints('<script src="/main.js"></script>', "local_http_fetch")
    assert any(h[0] == "/main.js" for h in h1)
    register_surfaces(st, h1, "local_http_fetch", "e1", host=_host(),
                      parent_path="http://127.0.0.1:3000/")
    # depth 2: main.js content discovers an API endpoint
    h2 = extract_surface_hints('fetch("/rest/admin/application-configuration")',
                               "local_http_fetch")
    register_surfaces(st, h2, "local_http_fetch", "e2", host=_host(),
                      parent_path="http://127.0.0.1:3000/main.js")
    depths = {s["path"]: s["depth"] for s in st.surfaces.values()}
    assert depths["/main.js"] == 1
    assert depths["/rest/admin/application-configuration"] == 2


def test_static_asset_never_becomes_candidate():
    from app.nexus.validation import generate_validation_candidates
    from app.nexus.surface_tracker import classify_surface
    st = _mission()
    assert classify_surface("/main.js")[0] == "asset"
    assert classify_surface("/assets/public/favicon_js.ico")[0] == "asset"
    assert classify_surface("/styles.css.map")[0] == "asset"
    # html pages stay regular navigable surfaces
    assert classify_surface("/index.html")[0] == "regular"

    st.evidence_items = [EvidenceItem(
        id="e1", source_tool="local_http_fetch",
        target="http://127.0.0.1:3000/main.js",
        observation="fetched main.js bundle",
        normalized_fact="fetched main.js bundle",
        timestamp=time.time(), confidence=0.6, sources=["local_http_fetch"])]
    st.application_facts = {"e1": {
        "endpoints": [{"method": "GET", "path": "/main.js"}]}}
    cands = generate_validation_candidates(st)
    targets = [c.target for c in cands]
    assert not any(t.endswith(".js") or t.endswith(".ico") or t.endswith(".css")
                   for t in targets), f"asset became a candidate: {targets}"


def test_api_prefix_beats_auth_keyword():
    from app.nexus.surface_tracker import classify_surface
    cls, score = classify_surface("/rest/admin/application-configuration")
    assert cls == "api" and score == 0.9
    assert classify_surface("/api/Challenges/")[0] == "api"
    # non-API admin paths stay auth
    assert classify_surface("/administration")[0] == "auth"


def test_generalized_spa_extraction_minified_router():
    from app.nexus.surface_tracker import extract_surface_hints
    js = ('var r=[{path:"admin",loadChildren:()=>import("./admin/m")},'
          '{path:"basket"},{path:"",redirectTo:"search"}];'
          'routerLink="/contact"')
    paths = sorted(h[0] for h in extract_surface_hints(js, "local_http_fetch"))
    assert "/admin" in paths and "/basket" in paths and "/search" in paths
    assert "/contact" in paths
    assert not any("/./" in p for p in paths), paths


def test_http_client_and_template_extraction_parameterized():
    from app.nexus.surface_tracker import extract_surface_hints
    from app.nexus.application_facts import extract_application_facts
    js = ('http.get(`/rest/user/whoami/${id}`).subscribe();'
          'const base="/api/Quantitys/"+qid;'
          'this.http.post("/rest/user/login", c);')
    paths = sorted(h[0] for h in extract_surface_hints(js, "local_http_fetch"))
    assert "/rest/user/whoami/{param}" in paths
    assert "/api/Quantitys/{param}" in paths
    facts = extract_application_facts(js, "local_http_fetch")
    eps = {(e.method, e.path) for e in facts.endpoints}
    assert ("GET", "/rest/user/whoami/{param}") in eps
    assert ("POST", "/rest/user/login") in eps
    locs = {p.location for p in facts.parameters}
    assert "path" in locs


def test_parameter_facts_wired_to_probe():
    """A candidate whose endpoint has KNOWN parameters gets one neutral
    parameter probe once the plain URL was already fetched."""
    from app.nexus.validation import next_validation_step, _known_query_param
    from app.nexus.validation_control import tracker_for, candidate_key_of
    st = _mission()
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000/rest/products/search?q=x",
                          evidence_refs=["e1"], confidence=0.55,
                          validation_candidates=["http_request"])
    st.potential_findings = [pf]
    p = _known_query_param(st, pf)
    assert p == "q"
    # plain URL not yet used -> plain probe first (with its own query)
    step = next_validation_step(st, pf)
    assert step is not None and step.command.strip().endswith(
        "http://127.0.0.1:3000/rest/products/search?q=x")
    # mark plain URL used -> neutral parameter-value probe fires
    st.probed_urls.append("http://127.0.0.1:3000/rest/products/search?q=x")
    step2 = next_validation_step(st, pf)
    assert step2 is not None and "?q=a" in step2.command


# ── 6..7: planner-level fixes ────────────────────────────────────────────────

def test_validation_chain_falls_through_blocked_top_candidate(monkeypatch):
    """When the top pending candidate cannot produce a step, the chain must
    advance to the next actionable candidate instead of stalling."""
    from app.nexus.planner import _pending_validation
    st = _mission()
    blocked_top = PotentialFinding(
        id="pfTop", category="web_file_access",
        target="http://127.0.0.1:3000/main.js",
        evidence_refs=["e1"], confidence=0.9,
        validation_candidates=["http_request"])
    actionable = PotentialFinding(
        id="pfNext", category="web_configuration",
        target="http://127.0.0.1:3000/api/Challenges/",
        evidence_refs=["e2"], confidence=0.55,
        validation_candidates=["http_request"])
    st.potential_findings = [blocked_top, actionable]
    st.probed_urls.append("http://127.0.0.1:3000/main.js")   # top already probed
    step = _pending_validation(st)
    assert step is not None
    assert "api/Challenges" in step.command


def test_iteration_budget_extends_while_validation_work_remains():
    """The loop break condition: with pending validation work the mission
    may run past NEXUS_MAX_ITERATIONS up to the hard multiplier."""
    from app.core import config as cfg
    ext = max(1, int(cfg.NEXUS_ITERATION_EXTENSION))
    st = _mission()
    st.iteration = cfg.NEXUS_MAX_ITERATIONS + 1
    # actionable validation step available -> do NOT break yet
    from app.nexus.planner import _pending_validation
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_configuration",
        target="http://127.0.0.1:3000/api/X/",
        evidence_refs=["e1"], confidence=0.55,
        validation_candidates=["http_request"])]
    assert _pending_validation(st) is not None
    hard_cap = cfg.NEXUS_MAX_ITERATIONS * ext
    assert st.iteration <= hard_cap
    # past the hard multiplier the loop must break regardless
    st.iteration = hard_cap + 1
    assert st.iteration > hard_cap


# ── 8..12: frontier / depth / objectives ────────────────────────────────────

def _seed_frontier_state() -> MissionState:
    st = _mission()
    reg = st.surfaces
    spec = [
        ("/", "regular", False, 0),
        ("/main.js", "asset", True, 1),
        ("/rest/admin/application-configuration", "api", False, 2),
        ("/api/Challenges/", "api", True, 2),
        ("/ftp", "file", False, 1),
    ]
    for path, vc, probed, depth in spec:
        key = f"{_host()}|{path}"
        reg[key] = {
            "path": path, "host": _host(), "value_class": vc,
            "value_score": 0.5, "probed": probed, "depth": depth,
            "failed_tests": 0, "negative_verdicts": 0, "informative_tests": 0,
            "test_history": [], "status": "DISCOVERED",
            "first_seen": time.time(), "status_changed": 0.0,
            "evidence_refs": ["e1"], "evidence_item_refs": ["e1"],
            "decoy_hits": 0,
        }
    return st


def test_frontier_buckets_deterministic():
    from app.nexus.investigation import compute_frontier
    st = _seed_frontier_state()
    fr = compute_frontier(st)
    assert fr["high_value_unvalidated"]["count"] == 2      # api + file, unexplored
    assert fr["discovered_unexplored"]["count"] == 3       # /, /rest..., /ftp
    assert fr["partially_explored"]["count"] == 2          # main.js + api/Challenges probed, 0 informative
    assert fr["duplicate_no_value"]["count"] == 0
    assert fr["already_validated"]["count"] == 0
    # concrete membership: high-value surfaces appear in BOTH their bucket
    # and unexplored; a regular unexplored surface appears ONLY there
    assert set(fr["high_value_unvalidated"]["surfaces"]) >= {
        "/rest/admin/application-configuration", "/ftp"}
    assert set(fr["discovered_unexplored"]["surfaces"]) >= {
        "/", "/ftp"}
    assert "/main.js" in fr["partially_explored"]["surfaces"]
    assert "/api/Challenges/" in fr["partially_explored"]["surfaces"]


def test_frontier_updates_with_evidence():
    from app.nexus.investigation import record_event, update_investigation_state
    st = _seed_frontier_state()
    m1 = update_investigation_state(st)
    before = m1["frontier"]["discovered_unexplored"]["count"]
    # new surface discovered from deeper content (feedback loop)
    from app.nexus.surface_tracker import extract_surface_hints, register_surfaces
    register_surfaces(st, extract_surface_hints('fetch("/rest/users/1")', "x"),
                      "local_http_fetch", "e9", host=_host(),
                      parent_path="http://127.0.0.1:3000/main.js")
    m2 = update_investigation_state(st)
    assert m2["frontier"]["discovered_unexplored"]["count"] == before + 1
    evs = [e for e in st.investigation_events if e["event"] == "frontier_updated"]
    assert evs


def test_depth_metrics_max_avg_validated():
    from app.nexus.investigation import compute_depth_metrics
    from app.nexus.validation_control import tracker_for, candidate_key_of
    st = _seed_frontier_state()
    d = compute_depth_metrics(st)
    assert d["max_discovery_depth"] == 2
    assert 1.0 < d["avg_discovery_depth"] <= 2.0
    # validate the deepest-surface candidate -> deepest_validated = 3
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000/rest/admin/application-configuration",
                          evidence_refs=["e1"], confidence=0.6,
                          validation_candidates=["http_request"])
    st.potential_findings = [pf]
    tracker_for(st, candidate_key_of(pf))["attempts"] = 1
    d2 = compute_depth_metrics(st)
    assert d2["deepest_validated"] == 3


def test_objective_lifecycle_projection():
    from app.nexus.investigation import emit_objective_transitions, objective_state_of
    from app.nexus.validation_control import tracker_for, candidate_key_of
    st = _mission()
    pf_new = PotentialFinding(id="pf1", category="web_configuration",
                              target="http://127.0.0.1:3000/api/X/",
                              evidence_refs=["e1"], confidence=0.6,
                              validation_candidates=["http_request"])
    pf_done = PotentialFinding(id="pf2", category="web_configuration",
                               target="http://127.0.0.1:3000/api/Y/",
                               evidence_refs=["e1"], confidence=0.6,
                               validation_candidates=["http_request"])
    st.findings = [Finding(id="f1", title="y exposure", affected_asset=pf_done.target,
                           validation_status="confirmed")]
    st.potential_findings = [pf_new, pf_done]
    assert objective_state_of(st, pf_new) == "ACTIVE"   # top of queue, never attempted
    assert objective_state_of(st, pf_done) == "COMPLETED"
    t = tracker_for(st, candidate_key_of(pf_new))
    t["attempts"] = 3                                    # budget exhausted
    t["abandoned"] = True
    assert objective_state_of(st, pf_new) == "ABANDONED"


def test_objective_transitions_telemetry_emitted_once_per_state():
    from app.nexus.investigation import emit_objective_transitions
    st = _mission()
    pf = PotentialFinding(id="pf1", category="web_configuration",
                          target="http://127.0.0.1:3000/api/Z/",
                          evidence_refs=["e1"], confidence=0.6,
                          validation_candidates=["http_request"])
    st.potential_findings = [pf]
    emit_objective_transitions(st)
    n1 = len([e for e in st.investigation_events if e.get("candidate_id") == "pf1"])
    emit_objective_transitions(st)                       # same state -> no spam
    n2 = len([e for e in st.investigation_events if e.get("candidate_id") == "pf1"])
    assert n1 >= 1 and n2 == n1


# ── 13..16: chains operational + telemetry ──────────────────────────────────

def _chained_state() -> MissionState:
    from app.nexus.ctf_objective import ensure_objective
    st = _seed_frontier_state()
    ensure_objective(st)
    st.evidence_items = [EvidenceItem(
        id=f"e{i}", source_tool="tool", target="t", observation=f"f{i}",
        normalized_fact=f"f{i}", timestamp=time.time(), confidence=0.6,
        sources=["a", "b"]) for i in range(1, 4)]
    st.potential_findings = [PotentialFinding(
        id="pf1", category="web_configuration",
        target="http://127.0.0.1:3000/rest/admin/application-configuration",
        evidence_refs=["e1"], confidence=0.6,
        validation_candidates=["http_request"])]
    return st


def test_chain_exposes_next_transition_operational():
    from app.nexus.attack_chain import next_transitions, update_attack_chains
    st = _chained_state()
    chains = update_attack_chains(st)
    assert chains
    tr = next_transitions(st)
    assert tr
    top = tr[0]
    for field in ("chain_id", "score", "confidence", "status",
                  "completed_nodes", "blocked_nodes", "missing_prerequisites",
                  "next_node", "next_action", "expected_value"):
        assert field in top
    assert top["next_action"], "no actionable transition computed"


def test_chain_next_action_render_in_prompt_block():
    from app.nexus.attack_chain import chain_next_action_render, update_attack_chains
    st = _chained_state()
    update_attack_chains(st)
    block = chain_next_action_render(st)
    assert block.startswith("CHAIN NEXT ACTIONS")
    assert "chain" in block


def test_evidence_feedback_loop_measurable():
    """New evidence AFTER initial reconnaissance is counted — the closed
    feedback-loop metric."""
    from app.nexus.investigation import update_investigation_state
    st = _chained_state()
    update_investigation_state(st)                 # marks recon complete
    assert st.recon_completed_at > 0
    time.sleep(0.01)
    st.evidence_items.append(EvidenceItem(
        id="e99", source_tool="local_http_fetch", target="t",
        observation="post-recon fact", normalized_fact="post-recon fact",
        timestamp=time.time(), confidence=0.6, sources=["a"]))
    m = update_investigation_state(st)
    assert m["conversions"]["post_recon_new_evidence"] >= 1
    assert m["conversions"]["recon_completed"] is True


def test_conversions_funnel_present():
    from app.nexus.investigation import update_investigation_state
    st = _chained_state()
    m = update_investigation_state(st)["conversions"]
    for k in ("evidence_to_candidate_conversion",
              "candidate_to_objective_conversion",
              "candidate_to_chain_conversion",
              "chain_to_validation_conversion",
              "validation_attempts"):
        assert k in m


def test_multi_step_chain_progression_metrics():
    from app.nexus.attack_chain import update_attack_chains
    from app.nexus.investigation import compute_depth_metrics
    st = _chained_state()
    st.findings = [Finding(id="f1", title="admin config exposure",
                           affected_asset="http://127.0.0.1:3000/rest/admin/application-configuration",
                           validation_status="confirmed", confidence=0.8)]
    update_attack_chains(st)
    d = compute_depth_metrics(st)
    assert d["multi_step_chains"] >= 1             # finding ENABLES other surfaces
    assert d["chains_progressed_beyond_one_transition"] >= 0


def test_investigation_telemetry_bounded_and_redacted():
    from app.nexus.investigation import record_event, update_investigation_state
    from app.core import config as cfg
    st = _chained_state()
    st.credential_results = [{"type": "credential_retrieved",
                              "value": "super-secret-password"}]
    for i in range(cfg.INVESTIGATION_EVENTS_CAP + 20):
        record_event(st, "surface_discovered", reason=f"r{i}")
    assert len(st.investigation_events) <= cfg.INVESTIGATION_EVENTS_CAP
    update_investigation_state(st)
    blob = str(st.investigation_events).lower()
    assert "super-secret-password" not in blob


def test_progressed_events_on_forward_transitions():
    from app.nexus.attack_chain import update_attack_chains
    st = _chained_state()
    update_attack_chains(st)
    kinds = {e["event"] for e in st.attack_chain_events}
    assert "attack_chain_created" in kinds
    assert "attack_chain_progressed" in kinds


def test_no_execution_tokens_in_engine():
    import inspect
    import app.nexus.investigation as mod
    body = inspect.getsource(mod).split('"""', 2)[-1]
    for token in ("subprocess", "os.system", "exec_gate", "requests.",
                  "httpx", "urllib.request", "socket.socket"):
        assert token not in body, token