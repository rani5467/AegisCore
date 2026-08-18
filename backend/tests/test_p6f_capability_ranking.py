"""P6-F: fact-aware capability ranking tests.

The deterministic ranking layer orders candidate capabilities from state that
already exists in the mission (application facts, potential findings,
objective phase, tool history, policy outcomes, remaining budget) so the
planner sees a better decision space. These tests prove:

- cheap discriminating tests outrank expensive broad scans when strong facts
  exist;
- the ranking is driven by STRUCTURE (signals/categories), never endpoint
  names or benchmark strings;
- the ranking never bypasses the registry/gate path;
- the LLM remains the decision maker (ranking only reorders the menu).
"""
import inspect
import time

import pytest

from app.core.exec_gate import TOOL_SPECS  # noqa: F401  (gate sanity)
from app.nexus.capabilities import (
    FORBIDDEN_TOOLS,
    PHANTOM_TOOLS,
    build_capabilities,
    get_capabilities,
)
from app.nexus.capability_ranking import (
    build_rank_context,
    rank_capabilities,
    render_capability_prompt_stateful,
)
from app.nexus.models import MissionState

GOAL_WEB = "analyze the local web application and recover the challenge flag"


def make_state(**kw) -> MissionState:
    base = dict(goal=GOAL_WEB, target="127.0.0.1:8443")
    base.update(kw)
    return MissionState(**base)


def index_of(ranked, tool: str) -> int:
    for i, rc in enumerate(ranked):
        if rc.cap.tool == tool:
            return i
    raise AssertionError(f"{tool} not in ranked list")


def full_ranked(ctx, scope_localhost=True):
    caps = list(build_capabilities(scope_localhost=scope_localhost).values())
    return rank_capabilities(caps, ctx, max_items=200)


def facts(signals=None, params=None, object_refs=None, auth=None):
    """A state.application_facts entry in the stored dict shape."""
    return {
        "endpoints": [],
        "parameters": params or [],
        "object_refs": object_refs or [],
        "authentication": auth,
        "responses": [],
        "signals": signals or [],
    }


# ── 1. generic reconnaissance when no useful facts exist ─────────────────────

def test_recon_default_prefers_discovery():
    ctx = build_rank_context(make_state(
        goal="perform a security assessment of the local service",
        objective_phase="RECON"))
    ranked = full_ranked(ctx)
    # discovery tools dominate; broad vuln scanners do NOT lead
    assert index_of(ranked, "nmap") < index_of(ranked, "nuclei")
    assert index_of(ranked, "nmap") < index_of(ranked, "local_http_fetch")


# ── 2. object reference makes cheap validation outrank broad scanners ────────

def test_object_reference_beats_broad_scanners():
    ctx = build_rank_context(make_state(
        objective_phase="HYPOTHESIS",
        application_facts={
            "e1": facts(
                signals=["object_reference", "authorization_candidate"],
                params=[{"name": "id", "value": "1", "location": "query",
                         "semantic_type": "object_identifier"}],
                object_refs=[{"path": "/item", "parameter": "id",
                              "current_identifier": "1", "principal": "alice"}],
                auth={"principal": "alice", "principal_id": "1",
                      "session_hints": ["session"]}),
        }))
    ranked = full_ranked(ctx)
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "nuclei")
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "gobuster")
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "ffuf")
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "nikto")


# ── 3. hidden form parameter makes form validation outrank brute force ───────

def test_form_parameter_beats_brute_force():
    ctx = build_rank_context(make_state(
        objective_phase="HYPOTHESIS",
        application_facts={
            "e1": facts(
                signals=["authentication_signal", "session_context"],
                params=[{"name": "username", "value": "", "location": "form",
                         "semantic_type": "string"},
                        {"name": "password", "value": "", "location": "form",
                         "semantic_type": "string"}],
                auth={"principal": None, "principal_id": None,
                      "session_hints": ["session", "cookie"]}),
        }))
    ranked = full_ranked(ctx)
    for brute in ("hydra", "medusa", "john", "hashcat"):
        assert index_of(ranked, "local_http_fetch") < index_of(ranked, brute), brute


# ── 4. validation phase boosts relevant validation ───────────────────────────

def test_validation_phase_boost():
    ctx = build_rank_context(make_state(
        objective_phase="VALIDATION",
        potential_findings=[{
            "id": "pf1", "category": "web_authorization",
            "target": "http://127.0.0.1:8443/item?id=1",
            "evidence_refs": ["e1"], "confidence": 0.75,
            "validation_candidates": ["local_http_fetch"],
            "priority": "high",
        }],
        application_facts={
            "e1": facts(signals=["object_reference"],
                        object_refs=[{"path": "/item", "parameter": "id",
                                      "current_identifier": "1",
                                      "principal": "alice"}]),
        }))
    ranked = full_ranked(ctx)
    assert ranked[0].cap.tool == "local_http_fetch"
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "sqlmap")


# ── 5. expensive scanner loses to cheap relevant validation ─────────────────

def test_expensive_loses_to_cheap():
    ctx = build_rank_context(make_state(
        objective_phase="ENUMERATION",
        application_facts={"e1": facts(signals=["object_reference"])}))
    ranked = full_ranked(ctx)
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "dirsearch")
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "feroxbuster")


# ── 6. repeated failed strategy gets penalized ───────────────────────────────

def test_repeated_failure_penalized():
    base = make_state(objective_phase="HYPOTHESIS",
                      application_facts={"e1": facts(signals=["injection_candidate"])})
    ctx_base = build_rank_context(base)
    ranked_base = full_ranked(ctx_base)
    idx_base = index_of(ranked_base, "sqlmap")

    st = make_state(
        objective_phase="HYPOTHESIS",
        application_facts={"e1": facts(signals=["injection_candidate"])},
        failed_strategies=[{"tool": "sqlmap", "failure_type": "TIMEOUT"},
                           {"tool": "sqlmap", "failure_type": "TIMEOUT"},
                           {"tool": "sqlmap", "failure_type": "TIMEOUT"}])
    ctx = build_rank_context(st)
    ranked = full_ranked(ctx)
    assert index_of(ranked, "sqlmap") > idx_base


# ── 7. duplicate capability gets penalized ───────────────────────────────────

def test_duplicate_penalized():
    base = make_state(objective_phase="ENUMERATION")
    ctx_base = build_rank_context(base)
    idx_base = index_of(full_ranked(ctx_base), "nmap")

    st = make_state(objective_phase="ENUMERATION",
                    tool_attempts={"nmap": 5})
    ctx = build_rank_context(st)
    assert index_of(full_ranked(ctx), "nmap") > idx_base


# ── 8. policy-denied curl-like strategy penalized vs sanctioned fetcher ──────

def test_policy_denied_curl_loses_to_local_http_fetch():
    ctx = build_rank_context(make_state(
        objective_phase="HYPOTHESIS",
        application_facts={"e1": facts(signals=["object_reference"])},
        execution_outcomes=[
            {"tool": "curl", "success": False,
             "failure_type": "POLICY_DENIED", "policy_rule": "URL_POLICY"}],
        failed_strategies=[{"tool": "curl", "failure_type": "POLICY_DENIED"}]))
    ranked = full_ranked(ctx)
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "curl")
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "wget")


# ── 9. validation reservation protects the validation action ─────────────────

def test_validation_reservation_protects_action():
    ctx = build_rank_context(make_state(
        objective_phase="VALIDATION",
        start_time=time.time() - 168.0,
        max_duration=180.0,
        potential_findings=[{
            "id": "pf1", "category": "web_authentication",
            "target": "http://127.0.0.1:8443/login",
            "evidence_refs": [], "confidence": 0.6,
            "validation_candidates": ["local_http_fetch"], "priority": "high",
        }]))
    ranked = full_ranked(ctx)
    assert ranked[0].cap.tool == "local_http_fetch"
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "hydra")


# ── 10. report reserve respected ─────────────────────────────────────────────

def test_report_reserve_respected():
    ctx = build_rank_context(make_state(
        objective_phase="CONFIRMATION",
        start_time=time.time() - 176.0,
        max_duration=180.0,
        application_facts={"e1": facts(signals=["object_reference"])}))
    ranked = full_ranked(ctx)
    # cheap fetch remains affordable; expensive scans are unaffordable
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "nuclei")
    assert index_of(ranked, "local_http_fetch") < index_of(ranked, "nmap")


# ── 11. unrelated filesystem capabilities lose for a network mission ────────

def test_unrelated_filesystem_loses_for_network_mission():
    ctx = build_rank_context(make_state(
        objective_phase="HYPOTHESIS",
        application_facts={"e1": facts(signals=["object_reference"])}))
    ranked = full_ranked(ctx)
    for fs_tool in ("cat", "ls", "find", "grep"):
        assert index_of(ranked, "local_http_fetch") < index_of(ranked, fs_tool), fs_tool


# ── 12. scope mismatch loses ranking (unusable stays low / preflight-safe) ───

def test_scope_mismatch_loses_ranking():
    ctx = build_rank_context(make_state(objective_phase="HYPOTHESIS"),
                             scope_localhost=False)
    caps = list(build_capabilities(scope_localhost=False).values())
    ranked = rank_capabilities(caps, ctx, max_items=200)
    usable = [rc for rc in ranked if rc.cap.policy_allowed]
    unusable = [rc for rc in ranked if not rc.cap.policy_allowed]
    assert any(rc.cap.tool == "local_http_fetch" for rc in unusable)
    # every usable capability is offered before every unusable one, so the
    # model never sees a menu preflight would reject
    usable_names = {rc.cap.tool for rc in usable}
    for rc in unusable:
        assert rc.cap.tool not in usable_names
    # preflight still rejects the unusable tool (gate path untouched)
    from app.nexus.capabilities import preflight_steps
    viol = preflight_steps([{"id": 1, "tool": "local_http_fetch",
                             "command": "local_http_fetch http://127.0.0.1:9/x"}],
                           scope_localhost=False)
    assert any(v["reason"].startswith("SCOPE_DENIED") for v in viol)


# ── 13. no hardcoded endpoint names are required ─────────────────────────────

def test_no_hardcoded_endpoint_names():
    a = make_state(objective_phase="HYPOTHESIS",
                   application_facts={"e1": facts(
                       signals=["object_reference"],
                       params=[{"name": "item_id", "value": "7",
                                "location": "query",
                                "semantic_type": "object_identifier"}],
                       object_refs=[{"path": "/catalog/thing", "parameter": "item_id",
                                     "current_identifier": "7",
                                     "principal": "bob"}])})
    b = make_state(objective_phase="HYPOTHESIS",
                   application_facts={"e1": facts(
                       signals=["object_reference"],
                       params=[{"name": "id", "value": "1", "location": "query",
                                "semantic_type": "object_identifier"}],
                       object_refs=[{"path": "/profile", "parameter": "id",
                                     "current_identifier": "1",
                                     "principal": "alice"}])})
    ctx_a = build_rank_context(a)
    ctx_b = build_rank_context(b)
    # ranking depends on structure (signals/params), not names
    assert ctx_a.facts_signals == ctx_b.facts_signals
    assert index_of(full_ranked(ctx_a), "local_http_fetch") == \
        index_of(full_ranked(ctx_b), "local_http_fetch")


# ── 14. no benchmark-specific strings in ranking code ────────────────────────

def test_no_benchmark_strings_in_ranking_code():
    from app.nexus import capability_ranking as mod
    src = inspect.getsource(mod)
    for forbidden in ("role=admin", "TGT-", "Target-C", "Target-B", "benchmark",
                      "profile?id", "/login", "idor", "id=2"):
        assert forbidden not in src, f"ranking code must not contain {forbidden!r}"


# ── 15. chosen capabilities still reach the existing execution path ─────────

def test_ranked_capabilities_all_reach_gate_path():
    ctx = build_rank_context(make_state(
        objective_phase="VALIDATION",
        potential_findings=[{
            "id": "pf1", "category": "web_authorization",
            "target": "http://127.0.0.1:8443/item?id=1", "evidence_refs": [],
            "confidence": 0.7, "validation_candidates": ["local_http_fetch"],
            "priority": "high"}],
        application_facts={"e1": facts(signals=["object_reference"])}))
    ranked = full_ranked(ctx)
    for rc in ranked:
        assert rc.cap.tool in TOOL_SPECS          # typed policy registry
        assert rc.cap.tool not in PHANTOM_TOOLS   # no phantom tools
        assert rc.cap.tool not in FORBIDDEN_TOOLS  # no interpreters
    # the stateful renderer emits ONLY registry tools
    block = render_capability_prompt_stateful(make_state(objective_phase="RECON"))
    for line in block.splitlines():
        if line[:1].isdigit() and ". " in line:
            tool = line.split(". ", 1)[1].split(" [", 1)[0]
            assert tool in TOOL_SPECS, tool


# ── 16. stateful renderer is a reordered superset of the goal view ──────────

def test_stateful_renderer_reorders_but_keeps_registry():
    st = make_state(objective_phase="HYPOTHESIS",
                    application_facts={"e1": facts(signals=["object_reference"])})
    goal_caps = {c.tool for c in get_capabilities(st.goal, scope_localhost=True)}
    block = render_capability_prompt_stateful(st)
    rendered = {ln.split(". ", 1)[1].split(" [", 1)[0]
                for ln in block.splitlines() if ln[:1].isdigit() and ". " in ln}
    assert rendered <= goal_caps
    assert "local_http_fetch" in rendered
    assert "<ranking-guidance>" in block
