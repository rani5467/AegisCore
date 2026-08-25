"""Stage 0 (reasoning-architecture implementation): reproduced defect regressions.

Every test here is RED against the pre-fix tree and GREEN after the
corresponding Stage 0 fix. Each maps to a finding in
docs/INVESTIGATION_REASONING_ARCHITECTURE_STUDY.md:

  R0-1  probe-parameter pollution: a candidate for endpoint X must never
        receive a neutral probe with a parameter observed on a DIFFERENT
        endpoint of the same evidence entry ("robots.txt?q=a" bug);
  R0-2  attack-chain BLOCKED one-way door: when prerequisites clear, a
        BLOCKED chain returns to the live state machine;
  R0-3  attack-chain ENABLES edges are host-aware (no cross-host enables);
  R0-4  chain verification via CONFIRMED validation results is target-aware
        (flag capture stays mission-global by CTF semantics — documented);
  R0-5  iteration-cap termination records an honest stopped_reason;
  R0-6  tool-output memory collections are mission-scoped (no shared
        "default" bucket across missions);
  R0-7  singular/plural surface semantics: /product and /products are both
        data-class surfaces (the "products"-only whitelist gap).
"""
import time
from types import SimpleNamespace

import pytest

from app.nexus.models import (
    AttackChain, ChainNode, EvidenceItem, MissionState, PotentialFinding,
)


def _mission() -> MissionState:
    return MissionState(
        goal="assess the web application", target="http://127.0.0.1:3000",
        start_time=time.time(), max_duration=600.0)


# ── R0-1: probe-parameter pollution ──────────────────────────────────────────

def test_r0_1_no_cross_endpoint_parameter_pollution():
    """A /robots.txt candidate whose evidence entry also contains
    /search?q=test must NOT produce a ?q=a probe."""
    from app.nexus.validation import _known_query_param
    st = _mission()
    # one evidence entry produced by the homepage fetch: it saw robots.txt
    # AND a search link carrying q — parameters belong to THEIR endpoints.
    st.application_facts["e1"] = {
        "endpoints": [
            {"method": "GET", "path": "/robots.txt", "source": "link"},
            {"method": "GET", "path": "/search?q=test", "source": "link"},
        ],
        "parameters": [{"name": "q", "value": "test",
                        "location": "query", "semantic_type": "string"}],
        "signals": [],
    }
    pf = PotentialFinding(id="pfR", category="web_configuration",
                          target="http://127.0.0.1:3000/robots.txt",
                          evidence_refs=["e1"], confidence=0.5,
                          validation_candidates=["http_request"])
    assert _known_query_param(st, pf) == ""


def test_r0_1_own_endpoint_query_still_wins():
    """The matching endpoint's OWN query string still supplies the probe
    parameter (no information destroyed)."""
    from app.nexus.validation import _known_query_param
    st = _mission()
    st.application_facts["e2"] = {
        "endpoints": [
            {"method": "GET", "path": "/search?q=legacy", "source": "link"},
            {"method": "GET", "path": "/other?z=9", "source": "link"},
        ],
        "parameters": [],
        "signals": [],
    }
    pf = PotentialFinding(id="pfS", category="web_configuration",
                          target="http://127.0.0.1:3000/search",
                          evidence_refs=["e2"], confidence=0.5,
                          validation_candidates=["http_request"])
    assert _known_query_param(st, pf) == "q"


# ── R0-2: BLOCKED one-way door ───────────────────────────────────────────────

def _chain_with_nodes(node_specs):
    nodes = {}
    for nid, ntype, status in node_specs:
        nodes[nid] = ChainNode(node_id=nid, node_type=ntype, status=status,
                               label=nid)
    c = AttackChain(chain_id="chX", node_ids=list(nodes))
    return c, nodes


def test_r0_2_blocked_chain_unblocks_when_prerequisites_clear():
    from app.nexus.attack_chain import _apply_transitions
    st = _mission()
    c, nodes = _chain_with_nodes([
        ("surface:h|/a", "SURFACE", "PARTIALLY_SUPPORTED"),
        ("candidate:web_authentication|h|/a", "CANDIDATE", "PROPOSED"),
    ])
    c.status = "BLOCKED"
    c.prerequisites = ["candidate has no supporting evidence yet"]
    _apply_transitions(st, [c], nodes)          # prerequisites present -> stays blocked
    assert c.status == "BLOCKED"
    c.prerequisites = []                        # prerequisite cleared (evidence arrived)
    _apply_transitions(st, [c], nodes)
    assert c.status in ("PARTIALLY_SUPPORTED", "READY"), (
        "BLOCKED chain must re-enter the live state machine once its "
        "prerequisites clear")


# ── R0-3: ENABLES host-awareness ─────────────────────────────────────────────

def test_r0_3_enables_edge_never_crosses_hosts():
    """A confirmed finding on host A must not ENABLE an untested surface on
    host B (registry hosts known and different)."""
    from app.nexus.attack_chain import build_chain_graph
    st = _mission()
    st.target = "http://hosta.example:80"
    st.surfaces = {
        "hosta.example:80|/admin": {
            "path": "/admin", "host": "hosta.example:80",
            "value_class": "auth", "value_score": 0.8,
            "discovered_by": "t", "evidence_refs": ["s1"],
            "probed": True, "failed_tests": 0, "negative_verdicts": 0,
            "decoy_hits": 0, "first_seen": 0.0, "last_tested": 0.0,
            "informative_tests": 1, "status": "IN_PROGRESS",
            "test_history": [], "evidence_item_refs": [],
        },
        "hostb.example:80|/rest": {
            "path": "/rest", "host": "hostb.example:80",
            "value_class": "api", "value_score": 0.9,
            "discovered_by": "t", "evidence_refs": ["s2"],
            "probed": False, "failed_tests": 0, "negative_verdicts": 0,
            "decoy_hits": 0, "first_seen": 0.0, "last_tested": 0.0,
            "informative_tests": 0, "status": "DISCOVERED",
            "test_history": [], "evidence_item_refs": [],
        },
    }
    st.findings = [SimpleNamespace(
        id="f1", title="authentication bypass confirmed on admin panel",
        category="vulnerability", affected_asset="http://hosta.example:80/admin",
        severity="high", confidence=0.9, evidence_refs=["s1"],
        validation_status="confirmed")]
    _, edges = build_chain_graph(st)
    cross = [e for e in edges if e.edge_type == "ENABLES"
             and "hostb.example:80|/rest" in e.target
             and "f1" in e.source]
    assert cross == [], "ENABLES must stay within the confirmed finding's host"


# ── R0-4: target-aware CONFIRMED-result verification ─────────────────────────

def test_r0_4_confirmed_result_verification_is_target_aware():
    from app.nexus.attack_chain import _chain_verified
    st = _mission()
    st.validation_results = [{
        "type": "vulnerability_validated", "result_class": "CONFIRMED",
        "target": "http://127.0.0.1:3000/admin7441", "fact": "x"}]
    other, nodes_other = _chain_with_nodes([
        ("surface:h|/unrelated", "SURFACE", "PARTIALLY_SUPPORTED")])
    assert not _chain_verified(st, other, nodes_other), (
        "a CONFIRMED result on /admin7441 must not verify a chain that "
        "contains no node for that target")
    mine, nodes_mine = _chain_with_nodes([
        ("candidate:web_authentication|http://127.0.0.1:3000/admin7441",
         "CANDIDATE", "PARTIALLY_SUPPORTED")])
    assert _chain_verified(st, mine, nodes_mine)


# ── R0-5: honest iteration-cap terminal reason ───────────────────────────────

def test_r0_5_iteration_cap_reason_is_recorded():
    from app.nexus.planner import note_iteration_cap_stop
    st = _mission()
    note_iteration_cap_stop(st)
    assert st.status == "incomplete"
    assert st.stopped_reason == "iteration_cap_reached"


# ── R0-6: mission-scoped tool-output memory ─────────────────────────────────

def test_r0_6_state_gets_unique_mission_scope_and_observer_passes_it(monkeypatch):
    from app.nexus.planner import Planner
    p1, p2 = Planner(callback=lambda *a, **k: None), Planner(
        callback=lambda *a, **k: None)
    s1 = MissionState(goal="g", target="http://127.0.0.1:3000")
    s2 = MissionState(goal="g", target="http://127.0.0.1:3000")
    p1._ensure_mission_scope(s1)
    p2._ensure_mission_scope(s2)
    assert s1.mission_id and s2.mission_id and s1.mission_id != s2.mission_id

    captured = {}

    def fake_store(step_id, tool, command, output, mission_id="default"):
        captured["mission_id"] = mission_id

    async def fake_validated(*a, **k):
        raise RuntimeError("no provider in unit test")

    async def fake_generate(model, prompt, format_type=None):
        return "[]"

    monkeypatch.setattr(
        "app.nexus.observer.generate_validated", fake_validated)
    monkeypatch.setattr(
        "app.nexus.observer.generate_ai_response", fake_generate)
    monkeypatch.setattr("app.nexus.observer.store_tool_output", fake_store)
    import asyncio
    from app.nexus.observer import observe
    asyncio.get_event_loop_policy().new_event_loop().run_until_complete(
        observe(1, "local_http_fetch", "cmd", "out", None,
                mission_id=s1.mission_id))
    assert captured["mission_id"] == s1.mission_id


# ── R0-7: singular/plural data-class semantics ───────────────────────────────

def test_r0_7_product_singular_is_data_class():
    from app.nexus.surface_tracker import classify_surface
    cls_singular, score_s = classify_surface("product?id=1")
    cls_plural, score_p = classify_surface("products?id=1")
    assert cls_singular == "data", (
        "'/product' must classify as data like '/products' does "
        f"(got {cls_singular})")
    assert cls_plural == "data"
    assert score_s >= 0.7 and score_p >= 0.7


def test_r0_7_distinct_endpoints_stay_distinct_surfaces():
    from app.nexus.surface_tracker import normalize_path, surface_key
    keys = {
        surface_key("/", "h"),
        surface_key("/products", "h"),
        surface_key("/product", "h"),
        surface_key("/backup", "h"),
        surface_key("/api/products", "h"),
    }
    assert len(keys) == 5
    # same endpoint, different parameter VALUES -> same structural surface
    # family only when the query is stripped by the caller; normalization
    # itself preserves the query (information preservation).
    assert normalize_path("/products?id=1") == "/products?id=1"
    assert normalize_path("/products/?id=1") == "/products?id=1"
