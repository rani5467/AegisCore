"""Stage 5: attack-chain causal-edge hardening.

The Stage-0 bundle fixed BLOCKED-unblock, ENABLES host-awareness and
target-aware CONFIRMED verification. This stage closes the last cross-host
leak: candidate->finding VERIFIES/SUPPORTS matching previously accepted
raw substring containment, which could pair a finding with a candidate on
a DIFFERENT host via partial-hostname overlap.

  R5-1  a finding on host B is never VERIFIES/SUPPORTS-matched to a
        candidate whose target lives on host A (both hosts known);
  R5-2  same-host path matches keep working (no information destroyed).
"""
import time
from types import SimpleNamespace

import pytest

from app.nexus.models import MissionState


def _state_with(candidate_target: str, finding_asset: str):
    st = MissionState(goal="g", target="http://hosta.example",
                      start_time=time.time(), max_duration=600.0)
    st.surfaces = {}
    st.potential_findings = [SimpleNamespace(
        id="pf1", category="web_authentication", target=candidate_target,
        confidence=0.7, evidence_refs=["e1"])]
    st.findings = [SimpleNamespace(
        id="f1", title="authentication bypass confirmed",
        category="vulnerability", affected_asset=finding_asset,
        severity="high", confidence=0.9, evidence_refs=["e1"],
        validation_status="confirmed")]
    return st


def test_r5_1_no_cross_host_verifies_edge():
    from app.nexus.attack_chain import build_chain_graph
    st = _state_with(
        candidate_target="http://sub.hosta.example/login",
        finding_asset="http://other.example/login")
    _, edges = build_chain_graph(st)
    bad = [e for e in edges.values() if e.edge_type in ("VERIFIES", "SUPPORTS")
           and "f1" in e.target]
    assert bad == [], (
        "partial-hostname substring overlap must not create cross-host "
        "VERIFIES/SUPPORTS edges")


def test_r5_2_same_host_match_survives():
    from app.nexus.attack_chain import build_chain_graph
    st = _state_with(
        candidate_target="http://hosta.example/admin7441",
        finding_asset="http://hosta.example/admin7441")
    _, edges = build_chain_graph(st)
    assert any(e.edge_type == "VERIFIES" for e in edges.values()), (
        "legitimate same-host candidate->confirmed-finding edge must exist")
