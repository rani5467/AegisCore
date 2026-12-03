"""Additive hardening: information gain calculation and diminishing returns.

Tracks after each step:
- new_endpoints
- new_parameters
- new_auth_state
- new_evidence
- new_security_signals
- new_validation_candidates
- new_root_causes

If a capability repeatedly produces new_information == 0, applies a bounded
diminishing-return penalty in ranking.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

logger = logging.getLogger(__name__)


def snapshot_information_state(state: Any) -> Dict[str, Any]:
    """Capture snapshot of information counts before step execution."""
    surfaces = getattr(state, "surfaces", {}) or {}
    evidence = getattr(state, "evidence_items", []) or []
    candidates = getattr(state, "potential_findings", []) or []
    auth_ctxs = getattr(state, "auth_contexts", {}) or {}
    root_causes = getattr(state, "root_cause_groups", {}) or {}

    endpoints = set(surfaces.keys())
    params = set()
    for s in surfaces.values():
        if isinstance(s, dict):
            for p in s.get("parameters", []) or []:
                params.add(f"{s.get('path')}:{p}")

    return {
        "endpoint_count": len(endpoints),
        "param_count": len(params),
        "evidence_count": len(evidence),
        "candidate_count": len(candidates),
        "auth_count": len(auth_ctxs),
        "root_cause_count": len(root_causes),
    }


def compute_information_gain(
    before: Dict[str, Any],
    after: Dict[str, Any],
) -> Dict[str, Any]:
    """Calculate net-new information gain between two snapshots."""
    gain_endpoints = max(0, after.get("endpoint_count", 0) - before.get("endpoint_count", 0))
    gain_params = max(0, after.get("param_count", 0) - before.get("param_count", 0))
    gain_evidence = max(0, after.get("evidence_count", 0) - before.get("evidence_count", 0))
    gain_candidates = max(0, after.get("candidate_count", 0) - before.get("candidate_count", 0))
    gain_auth = max(0, after.get("auth_count", 0) - before.get("auth_count", 0))
    gain_root_causes = max(0, after.get("root_cause_count", 0) - before.get("root_cause_count", 0))

    total_gain = (
        gain_endpoints * 1
        + gain_params * 2
        + gain_evidence * 2
        + gain_candidates * 3
        + gain_auth * 5
        + gain_root_causes * 4
    )

    return {
        "new_endpoints": gain_endpoints,
        "new_parameters": gain_params,
        "new_evidence": gain_evidence,
        "new_validation_candidates": gain_candidates,
        "new_auth_state": gain_auth,
        "new_root_causes": gain_root_causes,
        "total_information_gain": total_gain,
        "has_new_information": total_gain > 0,
    }
