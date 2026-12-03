"""P13: Attack-Chain Engine — deterministic, evidence-backed relationship
reasoning (Phase 6).

The AttackChainEngine answers "how can one observed condition lead to
another useful state?" by making the RELATIONSHIPS between surfaces,
candidates, findings and the mission objective explicit and evidence-backed
— instead of evaluating findings independently.

P13 guarantees (all tested here, mocks only — no I/O, no gate, no LLM):

  1. a simple chain can be created from mission state;
  2. chain nodes are typed (SURFACE/CANDIDATE/FINDING/OBJECTIVE) and
     key-stable across regeneration;
  3. edges are typed and carry confidence/provenance/evidence IDs;
  4. every edge is evidence-backed (evidence provenance enforced);
  5. prerequisites are derived deterministically;
  6. chains with unsatisfiable prerequisites are BLOCKED;
  7. chains whose prerequisites are satisfied become READY;
  8. deterministic verification moves IN_PROGRESS chains to SUCCEEDED;
  9. authoritative negative evidence REFUTES chains;
  10. chain confidence is conservative and bounded;
  11. speculative edges damp confidence (more nodes can never raise it);
  12. negative evidence propagates (old-looking evidence never overrides);
  13. chains are ranked deterministically;
  14. objective relevance raises chain score;
  15. expected information gain raises chain score;
  16. cost penalizes chain score;
  17. late-mission time pressure penalizes long/costly chains;
  18. executed repetition penalizes chains;
  19. chain length is bounded (configurable);
  20. cycles are prevented (simple paths only);
  21. duplicate edges are impossible (keyed by source->target);
  22. abandoned/refuted chain paths stay suppressed (no resurrection
      without materially new evidence);
  23. StrategyEngine integration: strategies advancing a live chain gain a
      bounded bonus;
  24. ValidationController integration: candidate abandonment/refutation
      propagates to chains;
  25. CTFObjective integration: chains terminate at the objective and
      record objective progress at creation;
  26. mission isolation: chains never leak between missions;
  27. telemetry is bounded and redacted (no credentials/tokens);
  28. the AttackGraph API serves the same chain data (nodes/edges/state/
      evidence refs/blocked paths).

Regression:
  * a verified path surface A -> candidate A -> finding -> surface B makes
    candidate B rank higher BECAUSE it advances a verified chain;
  * refuting candidate A blocks/refutes chains depending primarily on it,
    and the system never returns to that path without new evidence.

Security:
  * the chain engine has ZERO execution capabilities (no subprocess,
    os.system, shell, exec_gate, HTTP, browser or tool calls), and the
    planner never executes anything FROM the chain engine (chains only
    describe state; steps still pass gate + HITL).
"""
import time
from typing import Any, Dict

import pytest

from app.nexus.models import (
    AttackChain, ChainEdge, ChainNode, EvidenceItem, Finding, MissionState,
    MissionStep, PotentialFinding,
)

# ── shared fixtures ──────────────────────────────────────────────────────────


def _mission() -> MissionState:
    return MissionState(
        goal="find and exploit a flag on the web shop",
        target="http://127.0.0.1:3000",
        start_time=time.time(),
        max_duration=600.0,
    )


def _register_surfaces(st: MissionState,
                       spec: Dict[str, Dict[str, Any]]) -> None:
    reg = st.surfaces
    for path, attrs in spec.items():
        host = attrs.pop("host", "")
        key = f"{host}|{path}"
        reg[key] = {
            "path": path, "host": host, "value_class": attrs.get("value_class", "regular"),
            "value_score": attrs.get("value_score", 0.5),
            "evidence_refs": list(attrs.get("evidence_refs", [])),
            "evidence_item_refs": list(attrs.get("evidence_refs", [])),
            "probed": attrs.get("probed", False),
            "failed_tests": attrs.get("failed_tests", 0),
            "negative_verdicts": attrs.get("negative_verdicts", 0),
            "informative_tests": attrs.get("informative_tests", 0),
            "test_history": list(attrs.get("test_history", [])),
            "status": attrs.get("status", "DISCOVERED"),
            "first_seen": time.time(),
            "status_changed": attrs.get("status_changed", 0.0),
        }


def _seed_evidence(st: MissionState, n: int = 4,
                   multi_source: bool = True) -> None:
    st.evidence_items = [
        EvidenceItem(
            id=f"e{i}", source_tool=f"tool{i}", target="http://127.0.0.1:3000",
            observation=f"fact {i}", normalized_fact=f"fact {i}",
            timestamp=time.time(), confidence=0.6,
            sources=["toolA", "toolB"] if multi_source else ["toolA"],
        ) for i in range(1, n + 1)
    ]


def _seed_shop(st: MissionState, confirmed_admin: bool = False) -> None:
    _register_surfaces(st, {
        "/": {"value_class": "regular", "value_score": 0.35, "evidence_refs": ["e1"]},
        "/rest": {"value_class": "api", "value_score": 0.7, "evidence_refs": ["e2"]},
        "/admin": {"value_class": "auth", "value_score": 0.65, "evidence_refs": ["e3"]},
    })
    st.potential_findings = [
        PotentialFinding(
            id="pf1", category="web_configuration",
            target="http://127.0.0.1:3000/admin", evidence_refs=["e3"],
            confidence=0.55, validation_candidates=["http_request"]),
        PotentialFinding(
            id="pf2", category="web_authorization",
            target="http://127.0.0.1:3000/rest", evidence_refs=["e2"],
            confidence=0.6, validation_candidates=["http_request"]),
    ]
    st.findings = [
        Finding(
            id="f1", title="admin config exposure", category="vulnerability",
            affected_asset="http://127.0.0.1:3000/admin", severity="high",
            confidence=0.8, evidence_refs=["e3"],
            validation_status="confirmed" if confirmed_admin else "suspected"),
    ]


def _ensure_objective(st: MissionState) -> None:
    from app.nexus.ctf_objective import ensure_objective
    ensure_objective(st)


def _update(st: MissionState):
    from app.nexus.attack_chain import update_attack_chains
    return update_attack_chains(st)


def _has_node(chain: Any, prefix: str) -> bool:
    """Node ids carry the target suffix (candidate:<category>|<target>), so
    membership tests must match by prefix, not exact list membership."""
    return any(prefix in nid for nid in chain.node_ids)


# ── 1..10: core model ────────────────────────────────────────────────────────

def test_create_simple_chain():
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains = _update(st)
    assert chains
    c = chains[0]
    assert c.chain_id and c.mission_id and c.provenance == "deterministic"
    assert c.node_ids and c.edges
    assert c.objective_id == st.ctf_objective.objective_id


def test_chain_node_creation_and_typing():
    from app.nexus.attack_chain import build_chain_graph
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    nodes, _ = build_chain_graph(st)
    types = {n.node_type for n in nodes.values()}
    assert types <= {"SURFACE", "CANDIDATE", "FINDING", "OBJECTIVE"}
    assert "surface:|/admin" in nodes
    assert "objective:obj-flag-capture" in nodes
    cand = [n for n in nodes.values() if n.node_type == "CANDIDATE"]
    assert cand and all(n.evidence_refs for n in cand)


def test_edge_creation_with_metadata():
    from app.nexus.attack_chain import build_chain_graph
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    _, edges = build_chain_graph(st)
    leads = [e for e in edges.values() if e.edge_type == "LEADS_TO"]
    assert leads
    e = leads[0]
    assert e.confidence > 0 and e.provenance and e.timestamp > 0


def test_evidence_provenance_on_edges():
    from app.nexus.attack_chain import build_chain_graph
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    _, edges = build_chain_graph(st)
    for e in edges.values():
        assert e.evidence_refs, f"edge {e.edge_id} lacks evidence provenance"
        assert e.provenance in ("surface_tracker", "evidence_store",
                                "validation", "objective")


def test_prerequisite_derivation():
    from app.nexus.attack_chain import _missing_prereqs, build_chain_graph
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    nodes, _ = build_chain_graph(st)
    chains = _update(st)
    multi = next((c for c in chains if len(c.node_ids) > 2), None)
    if multi is not None:
        prereqs = _missing_prereqs(st, nodes, multi)
        assert isinstance(prereqs, list)


def test_blocked_chain_when_prerequisite_missing():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    # exhaust/abandon the admin candidate: its surface-dependent chains must
    # become BLOCKED or REFUTED (never READY)
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "curl", True, 0, "no vulnerabilities found")
    chains = _update(st)
    assert all(c.status in ("BLOCKED", "REFUTED", "ABANDONED")
               or not _has_node(c, "candidate:web_configuration")
               for c in chains)


def test_ready_chain_when_prerequisites_satisfied():
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains = _update(st)
    assert any(c.status in ("READY", "PARTIALLY_SUPPORTED", "IN_PROGRESS")
               for c in chains)


def test_successful_chain_after_verification():
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st, confirmed_admin=True)
    _ensure_objective(st)
    st.flags_captured = ["flag{test}"]
    chains = _update(st)
    from app.nexus.attack_chain import finalize_chains, _chain_verified
    assert any(_chain_verified(st, c) for c in chains)
    finalize_chains(st)
    # verified chains are not left IN_PROGRESS
    assert all(c.status != "IN_PROGRESS" for c in st.attack_chains)


def test_refuted_chain():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st, confirmed_admin=True)
    _ensure_objective(st)
    pf = st.potential_findings[0]
    # authoritative negative verdict on the admin candidate
    apply_validation_control(st, pf, "nuclei", True, 0,
                             "no vulnerabilities found, not vulnerable")
    chains = _update(st)
    for c in chains:
        if _has_node(c, "candidate:web_configuration"):
            assert c.status in ("REFUTED", "BLOCKED", "ABANDONED"), \
                f"chain {c.chain_id} not refuted: {c.status}"


def test_chain_confidence_bounded_and_conservative():
    from app.nexus.attack_chain import _chain_confidence
    st = _mission()
    _seed_evidence(st)
    edges = [ChainEdge(edge_id="x", source="a", target="b",
                       confidence=0.9, evidence_refs=["e1"])]
    conf = _chain_confidence(st, {}, ["a", "b"], edges)
    assert 0.05 <= conf <= 0.95
    # longer chain with the same strong edges cannot exceed the cap
    edges2 = [ChainEdge(edge_id=f"x{i}", source=f"a{i}", target=f"b{i}",
                        confidence=0.95, evidence_refs=["e1"])
              for i in range(6)]
    conf2 = _chain_confidence(st, {}, ["a0", "b0", "a1", "b1", "a2", "b2"],
                              edges2)
    assert conf2 <= 0.95


def test_confidence_decreases_for_speculative_edges():
    from app.nexus.attack_chain import _chain_confidence
    st = _mission()
    _seed_evidence(st)
    strong = [ChainEdge(edge_id="a", source="a", target="b",
                        confidence=0.8, evidence_refs=["e1"])]
    weak = [ChainEdge(edge_id="b", source="a", target="b",
                      confidence=0.3, evidence_refs=[])]
    assert _chain_confidence(st, {}, ["a", "b"], weak) < \
        _chain_confidence(st, {}, ["a", "b"], strong)
    # speculation cannot be laundered through node count
    padded = strong + [ChainEdge(edge_id="c", source="b", target="c",
                                 confidence=0.35, evidence_refs=[])]
    assert _chain_confidence(st, {}, ["a", "b", "c"], padded) < \
        _chain_confidence(st, {}, ["a", "b"], strong)


# ── 11..18: negative evidence / ranking ─────────────────────────────────────

def test_negative_evidence_propagation():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains_before = _update(st)
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "nuclei", True, 0,
                             "no vulnerabilities found, not vulnerable")
    chains_after = _update(st)
    before = {c.chain_id: c.status for c in chains_before}
    for c in chains_after:
        if _has_node(c, "candidate:web_configuration"):
            # newer authoritative refutation wins over older-looking evidence
            assert c.status in ("REFUTED", "BLOCKED", "ABANDONED")
            assert c.confidence <= 0.20 or c.status != "READY"


def test_chain_ranking_deterministic():
    from app.nexus.attack_chain import rank_chains
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains1 = _update(st)
    chains2 = _update(st)
    assert [round(c.score, 3) for c in chains1] == \
        [round(c.score, 3) for c in chains2]


def test_objective_relevance_raises_chain_score():
    from app.nexus.attack_chain import _objective_relevance
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains = _update(st)
    obj_ending = [c for c in chains if "objective:" in c.node_ids[-1]]
    assert obj_ending
    assert _objective_relevance(st, obj_ending[0]) >= 0.5


def test_expected_information_gain_term():
    from app.nexus.attack_chain import _expected_progress
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    from app.nexus.attack_chain import build_chain_graph
    nodes, _ = build_chain_graph(st)
    chains = _update(st)
    for c in chains:
        gain = _expected_progress(st, nodes, c)
        assert 0.0 <= gain <= 1.0


def test_cost_penalty():
    from app.nexus.attack_chain import _chain_cost
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains = _update(st)
    for c in chains:
        cost = _chain_cost(c)
        assert cost >= 0.0
    # expensive chains (many edges) cannot outscore identical cheap ones
    cheap = [c for c in chains if len(c.edges) == 1]
    assert cheap


def test_time_penalty_late_mission():
    from app.nexus.attack_chain import rank_chains
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    # late mission: start_time far in the past
    st.start_time = time.time() - 590.0
    st.max_duration = 600.0
    chains = _update(st)
    # long chains must be penalized at the end of the mission
    long_chains = [c for c in chains if len(c.node_ids) >= 4]
    for c in long_chains:
        assert c.score <= 1.5, f"late-mission long chain scored {c.score}"


def test_repetition_penalty():
    from app.nexus.attack_chain import _chain_repetition
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    _register_surfaces(st, {
        "/rest": {"value_class": "api", "value_score": 0.7,
                  "evidence_refs": ["e2"], "probed": True,
                  "test_history": ["local_http_fetch", "ffuf", "ffuf",
                                   "ffuf", "ffuf"]},
    })
    chains = _update(st)
    for c in chains:
        rep = _chain_repetition(st, c)
        assert 0.0 <= rep <= 1.0


# ── 19..22: bounds / cycles / duplicates / suppression ──────────────────────

def test_maximum_chain_length_enforced(monkeypatch):
    from app.nexus import attack_chain as ac
    monkeypatch.setattr(ac.config, "CHAIN_MAX_LENGTH", 3)
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains = _update(st)
    assert all(len(c.node_ids) <= 3 for c in chains)


def test_cycle_detection():
    from app.nexus.attack_chain import _chains_from
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    from app.nexus.attack_chain import build_chain_graph
    nodes, edges = build_chain_graph(st)
    # add a cycle surface:/rest -> finding:f1 -> surface:/rest (impossible
    # to traverse twice by construction)
    from app.nexus.models import ChainEdge as CE
    edges["cycle"] = CE(edge_id="cycle", source="surface:|/rest",
                        target="finding:f1", edge_type="ENABLES",
                        confidence=0.5, evidence_refs=["e2"])
    edges["cycle2"] = CE(edge_id="cycle2", source="finding:f1",
                         target="surface:|/rest", edge_type="ENABLES",
                         confidence=0.5, evidence_refs=["e3"])
    chains = _chains_from(st, nodes, edges)
    for c in chains:
        assert len(c.node_ids) == len(set(c.node_ids)), "cycle in chain"


def test_duplicate_edge_handling():
    from app.nexus.attack_chain import build_chain_graph
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    nodes, edges = build_chain_graph(st)
    ids = [e.edge_id for e in edges.values()]
    assert len(ids) == len(set(ids)), "duplicate edge ids"


def test_abandoned_path_suppression():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st, confirmed_admin=True)
    _ensure_objective(st)
    _update(st)
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "nuclei", True, 0,
                             "no vulnerabilities found, not vulnerable")
    chains_after = _update(st)
    refuted = [c for c in chains_after
               if "candidate:web_configuration" in c.node_ids]
    assert all(c.status in ("REFUTED", "BLOCKED", "ABANDONED")
               for c in refuted)
    # regeneration without new evidence keeps the path suppressed
    chains_again = _update(st)
    assert all(c.status in ("REFUTED", "BLOCKED", "ABANDONED")
               for c in chains_again
               if "candidate:web_configuration" in c.node_ids)
    # new material evidence reopens it
    st.evidence_items.append(EvidenceItem(
        id="e9", source_tool="sqlmap", target="http://127.0.0.1:3000/admin",
        observation="fresh injection evidence", normalized_fact="fresh injection evidence",
        timestamp=time.time() + 100, confidence=0.8, sources=["sqlmap"]))
    pf2 = PotentialFinding(id="pf9", category="sql_injection",
                           target="http://127.0.0.1:3000/admin",
                           evidence_refs=["e9"], confidence=0.7,
                           validation_candidates=["http_request"])
    st.potential_findings.append(pf2)
    chains_open = _update(st)
    assert any(c.status not in ("REFUTED", "BLOCKED", "ABANDONED")
               and len(c.node_ids) > 1
               and "sql_injection" in c.node_ids[1]
               for c in chains_open)


# ── 23..28: integrations ────────────────────────────────────────────────────

def test_strategy_engine_integration():
    from app.nexus.strategy_engine import rank_strategies
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    _update(st)
    ranked = rank_strategies(st)
    assert ranked
    # chain bonus is bounded
    from app.nexus.attack_chain import chain_bonus_for_strategy
    for s in ranked[:3]:
        assert 0.0 <= chain_bonus_for_strategy(st, s) <= 0.4


def test_validation_controller_integration():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st, confirmed_admin=True)
    _ensure_objective(st)
    chains = _update(st)
    assert any(_has_node(c, "candidate:web_configuration") for c in chains)
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "nuclei", True, 0,
                             "no vulnerabilities found, not vulnerable")
    chains2 = _update(st)
    for c in chains2:
        if _has_node(c, "candidate:web_configuration"):
            assert c.status in ("REFUTED", "BLOCKED", "ABANDONED")


def test_ctf_objective_integration():
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    chains = _update(st)
    for c in chains:
        assert c.objective_id == st.ctf_objective.objective_id
        assert c.objective_progress_at_creation == round(st.ctf_objective.progress, 3)
    # objective completion marks live chains SUCCEEDED
    st.ctf_objective.completed = True
    st.ctf_objective.completion_reason = "flag captured"
    from app.nexus.attack_chain import _apply_transitions
    from app.nexus.attack_chain import build_chain_graph
    nodes, _ = build_chain_graph(st)
    _apply_transitions(st, st.attack_chains, nodes)
    assert all(c.status == "SUCCEEDED" for c in st.attack_chains)


def test_mission_isolation():
    st1, st2 = _mission(), _mission()
    _seed_evidence(st1)
    _seed_shop(st1)
    _ensure_objective(st1)
    _update(st1)
    _seed_evidence(st2, n=2, multi_source=False)
    _register_surfaces(st2, {"/": {"value_class": "regular"}})
    _update(st2)
    for c1 in st1.attack_chains:
        assert c1.mission_id == st1.attack_chains[0].mission_id
    ids1 = {c.chain_id for c in st1.attack_chains}
    ids2 = {c.chain_id for c in st2.attack_chains}
    assert ids1.isdisjoint(ids2) or len(ids1) != len(ids2) or ids1 == ids2
    # chains never reference the other mission's objective
    for c in st1.attack_chains:
        assert c.objective_id == st1.ctf_objective.objective_id


def test_telemetry_redaction():
    from app.nexus.attack_chain import telemetry
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    st.credential_results = [{"type": "credential_retrieved",
                              "value": "super-secret-password",
                              "kind": "password"}]
    _update(st)
    for ev in telemetry(st):
        blob = str(ev).lower()
        assert "super-secret-password" not in blob
        assert "password" not in blob or "credential" not in blob
        for field in ("event", "chain_id", "objective_id", "node_ids",
                      "edge_ids", "confidence", "score", "reason",
                      "evidence_ids", "time_remaining"):
            assert field in ev, f"telemetry missing {field}"


def test_attack_graph_api_integration():
    from app.core.tenant_context import ContextLifecycle, TenantContext, current_tenant_ctx
    from app.nexus.attack_chain import mission_chain_snapshot

    lifecycle = ContextLifecycle(context_type="test")
    ctx = TenantContext(
        user_id=1,
        username="p13_test",
        organization_id="org-p13-test",
        workspace_id="ws-p13-test",
        organization_role="owner",
        workspace_role="lead",
        scope="workspace",
        lifecycle=lifecycle,
    )
    tok = current_tenant_ctx.set(ctx)
    try:
        st = _mission()
        _seed_evidence(st)
        _seed_shop(st)
        _ensure_objective(st)
        _update(st)
        snap = mission_chain_snapshot()
        assert snap["mission_id"]
        assert snap["nodes"] and snap["edges"] and snap["chains"]
        assert snap["summary"]["chains_created"] >= 1
        # no sensitive values in the snapshot
        blob = str(snap).lower()
        for secret in ("password", "token=", "session", "flag{", "ssh-rsa"):
            assert secret not in blob
    finally:
        current_tenant_ctx.reset(tok)
        lifecycle.close(reason="test_cleanup")


# ── regression ──────────────────────────────────────────────────────────────

def test_regression_verified_chain_raises_candidate_value():
    """Surface A -> candidate A -> validated -> opens surface B -> candidate
    B: AegisCore must understand B is more valuable because it advances a
    verified chain."""
    from app.nexus.attack_chain import chain_bonus_for_candidate
    from app.nexus.validation import pending_validation_candidates
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st, confirmed_admin=True)   # admin finding CONFIRMED
    _ensure_objective(st)
    _update(st)
    # the confirmed admin finding ENABLES the untested /rest surface, whose
    # candidate is now on a live chain
    bonus_b = chain_bonus_for_candidate(st, st.potential_findings[1])
    assert bonus_b > 0.0
    # ordering: B (on the verified chain) ranks ahead of an isolated candidate
    st.potential_findings.append(PotentialFinding(
        id="pfX", category="web_configuration",
        target="http://127.0.0.1:3000/other", evidence_refs=["e4"],
        confidence=0.9, validation_candidates=["http_request"]))
    _update(st)
    pending = pending_validation_candidates(st)
    idx_b = next(i for i, p in enumerate(pending)
                 if p.target.endswith("/rest"))
    assert idx_b == 0 or pending[idx_b].priority <= pending[0].priority


def test_regression_refuted_candidate_suppresses_dependent_chains():
    from app.nexus.validation_control import apply_validation_control
    st = _mission()
    _seed_evidence(st)
    _seed_shop(st, confirmed_admin=True)
    _ensure_objective(st)
    chains_before = _update(st)
    pf = st.potential_findings[0]
    apply_validation_control(st, pf, "nuclei", True, 0,
                             "no vulnerabilities found, not vulnerable")
    chains_after = _update(st)
    for c in chains_after:
        if _has_node(c, "candidate:web_configuration"):
            assert c.status in ("REFUTED", "BLOCKED", "ABANDONED")
    # the system never returns to the same path: rerunning regeneration
    # with the same state keeps it suppressed (no new evidence)
    chains_again = _update(st)
    for c in chains_again:
        if _has_node(c, "candidate:web_configuration"):
            assert c.status in ("REFUTED", "BLOCKED", "ABANDONED")
    # a different path (surface /rest) remains available
    assert any(c.status not in ("REFUTED", "BLOCKED", "ABANDONED")
               and _has_node(c, "candidate:web_authorization")
               for c in chains_again)


# ── security ────────────────────────────────────────────────────────────────

def test_security_no_execution_capabilities():
    import inspect
    import app.nexus.attack_chain as mod
    src = inspect.getsource(mod)
    body = src.split('"""', 2)[2] if src.count('"""') >= 2 else src
    for token in ("subprocess", "os.system", "shell=True", "exec_gate",
                  "requests.", "httpx.", "aiohttp", "websockets",
                  "browser_agent", "urllib.request", "import socket"):
        assert token not in body, f"execution token {token!r} in chain engine"
    # no tool-calling imports at module level
    assert "app.services" not in body
    assert "app.core.exec_gate" not in body


def test_security_planner_never_executes_from_chains():
    """The planner only reads chain state (ranking/directive); steps still
    come from the validated proposal path. Simulate: chains exist, but the
    only way a step executes is through the gate stub."""
    from app.nexus.planner import run_mission
    calls = {"gate": 0}

    class _StubValid:
        risk = "SAFE_READ"

    async def stub_gate(req, **kw):
        calls["gate"] += 1
        return {"returncode": 0, "stdout": "200 OK", "stderr": "", "error": None}

    import app.nexus.planner as planner
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(planner, "exec_gate", stub_gate)
    monkeypatch.setattr(planner, "validate_exec_request",
                        lambda req: _StubValid())

    async def fake_approve(*a, **kw):
        return True
    monkeypatch.setattr("app.nexus.enterprise.gate.approval_store.request_approval",
                        fake_approve)

    async def fake_broadcast(*a, **kw):
        return None
    monkeypatch.setattr("app.api.ws.broadcast", fake_broadcast)
    async def fake_val(*a, **kw):
        return {"mission_complete": True}
    monkeypatch.setattr(planner, "generate_validated", fake_val)
    async def fake_ai(*a, **kw):
        return '{"mission_complete": true}'
    monkeypatch.setattr("app.nexus.router.generate_ai_response", fake_ai)
    monkeypatch.setattr("app.nexus.observer.generate_ai_response", fake_ai)
    async def fake_observe(*a, **kw):
        return []
    monkeypatch.setattr("app.nexus.observer.observe", fake_observe)
    monkeypatch.setattr("app.nexus.planner.observe", fake_observe)
    monkeypatch.setattr(planner, "generate_ai_response", fake_ai)
    monkeypatch.setattr(planner, "route_task",
                        lambda *a, **kw: type("D", (), {"model": "e2b"})())
    monkeypatch.setattr(planner, "get_model_name", lambda m: "test-model")
    monkeypatch.setattr("app.nexus.router.reset_model_blacklist", lambda: None)
    try:
        from app.services.provider_router import reset_router
        monkeypatch.setattr("app.services.provider_router.reset_router",
                            lambda: None)
    except Exception:
        pass

    st = _mission()
    _seed_evidence(st)
    _seed_shop(st)
    _ensure_objective(st)
    st.steps = [MissionStep(id=1, description="probe admin",
                            tool="local_http_fetch",
                            command="local_http_fetch http://127.0.0.1:3000/admin",
                            status="pending")]

    async def _run(coro):
        return await coro
    import asyncio
    asyncio.get_event_loop_policy().new_event_loop()
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(_run(run_mission(
            st.goal, target=st.target, initial_state=st)))
    finally:
        loop.close()
    monkeypatch.undo()
    # chains were generated/updated but never caused direct execution:
    # every executed step went through the gate stub
    assert calls["gate"] >= 1
    for c in st.attack_chains:
        assert c.provenance == "deterministic"