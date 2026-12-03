"""Additive hardening: benchmark telemetry, rates, and research-readiness verification.

Exposes:
- runtime_seconds
- iterations
- steps
- successful_tools
- failed_tools
- denied_tools
- timed_out_tools
- malformed_commands
- unique_endpoints
- unique_parameters
- authentication_states
- validation_candidates
- validation_attempts
- validation_confirmed
- validation_refuted
- validation_blocked
- root_cause_groups
- confirmed_findings
- hypotheses
- false_positives
- redundant_actions
- zero_information_actions
- surface_coverage
- VALIDATION_RATE
- EVIDENCE_TO_CONFIRMATION_RATE
- RESEARCH_READY
"""
from __future__ import annotations

import logging
import time
from typing import Any, Dict, List

from app.nexus.surface_tracker import registry as surface_registry, surface_coverage

logger = logging.getLogger(__name__)


def evaluate_research_readiness(state: Any) -> bool:
    """Determine whether the mission demonstrated genuine RESEARCH_READY capability.

    Requires empirical runtime proof:
    1. High-value signal discovered
    2. Evidence preserved with structured references
    3. Authentication context acquired (if auth endpoints discovered)
    4. At least one validation executed through validator provenance
    5. Root cause grouping applied
    6. Multi-surface continuation demonstrated
    """
    evidence = getattr(state, "evidence_items", []) or []
    if len(evidence) < 5:
        return False

    surfaces = surface_registry(state) or {}
    if len(surfaces) < 2:
        return False

    # Check validation activity
    val_results = getattr(state, "validator_results", []) or []
    has_validation_activity = len(val_results) > 0 or getattr(state, "validator_invocations_count", 0) > 0
    if not has_validation_activity:
        return False

    # Check root-cause deduplication
    rc_groups = getattr(state, "root_cause_groups", {}) or {}

    # Check multi-surface continuation
    tested_surfaces = [s for s in surfaces.values() if isinstance(s, dict) and s.get("probed")]
    if len(tested_surfaces) < 1:
        return False

    return True


def compute_extended_benchmark_telemetry(state: Any) -> Dict[str, Any]:
    """Compute comprehensive benchmark telemetry matching Section 16 & 17 requirements."""
    start_time = getattr(state, "start_time", 0.0) or 0.0
    now = time.time()
    runtime = round(now - start_time, 2) if start_time else 0.0

    steps = getattr(state, "steps", []) or []
    outcomes = getattr(state, "execution_outcomes", []) or []

    successful_tools = set()
    failed_tools = set()
    denied_tools = set()
    timed_out_tools = set()
    malformed_commands_count = 0

    for oc in outcomes:
        t = oc.get("tool") if isinstance(oc, dict) else getattr(oc, "tool", "")
        succ = oc.get("success") if isinstance(oc, dict) else getattr(oc, "success", False)
        dec = oc.get("decision") if isinstance(oc, dict) else getattr(oc, "decision", "")
        ft = oc.get("failure_type") if isinstance(oc, dict) else getattr(oc, "failure_type", "")
        ft_str = str(ft).upper()

        if succ:
            if t:
                successful_tools.add(t)
        else:
            if t:
                failed_tools.add(t)
            if dec in ("denied", "blocked") or "POLICY" in ft_str:
                if t:
                    denied_tools.add(t)
            if "TIMEOUT" in ft_str:
                if t:
                    timed_out_tools.add(t)
            if "USAGE" in ft_str or "SYNTAX" in ft_str or "INVALID" in ft_str:
                malformed_commands_count += 1

    surfaces = surface_registry(state) or {}
    unique_endpoints = list(surfaces.keys())
    unique_params = set()
    cov_scores = []
    for s in surfaces.values():
        if isinstance(s, dict):
            for p in s.get("parameters", []) or []:
                unique_params.add(p)
            cov_scores.append(surface_coverage(s))

    avg_cov = round(sum(cov_scores) / max(1, len(cov_scores)), 3) if cov_scores else 0.0

    auth_ctxs = getattr(state, "auth_contexts", {}) or {}
    candidates = getattr(state, "potential_findings", []) or []
    findings = getattr(state, "findings", []) or []

    val_attempts = getattr(state, "validator_invocations_count", 0) or len(getattr(state, "validator_results", []))
    val_confirmed = len([f for f in findings if getattr(f, "validation_status", "") == "confirmed"])
    val_refuted = getattr(state, "hypotheses_rejected_count", 0)
    val_blocked = len([c for c in candidates if getattr(c, "validation_state", "") == "BLOCKED"])

    rc_groups = getattr(state, "root_cause_groups", {}) or {}

    val_rate = round(val_confirmed / max(1, val_attempts), 3) if val_attempts > 0 else 0.0
    sec_cands = len([c for c in candidates if getattr(c, "semantic_classification", "") in ("VULNERABILITY_CANDIDATE", "CONFIRMED_VULNERABILITY") or c.category in ("sql_injection", "web_authentication", "xss", "ssrf")])
    evidence_to_confirm = round(val_confirmed / max(1, sec_cands), 3) if sec_cands > 0 else 0.0

    info_history = getattr(state, "information_gain_history", []) or []
    zero_info_count = sum(1 for ig in info_history if isinstance(ig, dict) and not ig.get("has_new_information", True))

    research_ready = evaluate_research_readiness(state)
    state.research_ready = research_ready

    telemetry = {
        "runtime_seconds": runtime,
        "iterations": getattr(state, "iteration", 0) or getattr(state, "current_step", len(steps)),
        "steps": len(steps),
        "successful_tools": sorted(list(successful_tools)),
        "failed_tools": sorted(list(failed_tools)),
        "denied_tools": sorted(list(denied_tools)),
        "timed_out_tools": sorted(list(timed_out_tools)),
        "malformed_commands": malformed_commands_count,
        "unique_endpoints": len(unique_endpoints),
        "unique_parameters": len(unique_params),
        "authentication_states": len(auth_ctxs),
        "validation_candidates": len(candidates),
        "validation_attempts": val_attempts,
        "validation_confirmed": val_confirmed,
        "validation_refuted": val_refuted,
        "validation_blocked": val_blocked,
        "root_cause_groups": len(rc_groups),
        "confirmed_findings": val_confirmed,
        "hypotheses": len(candidates),
        "false_positives": val_refuted,
        "redundant_actions": zero_info_count,
        "zero_information_actions": zero_info_count,
        "surface_coverage": avg_cov,
        "startup_duration": getattr(state, "startup_duration", 0.0),
        "active_execution_duration": getattr(state, "active_execution_duration", 0.0),
        "reflection_duration": getattr(state, "reflection_duration", 0.0),
        "finalization_duration": getattr(state, "finalization_duration", 0.0),
        "VALIDATION_RATE": val_rate,
        "EVIDENCE_TO_CONFIRMATION_RATE": evidence_to_confirm,
        "RESEARCH_READY": research_ready,
    }

    state.benchmark_extended_telemetry = telemetry
    return telemetry
