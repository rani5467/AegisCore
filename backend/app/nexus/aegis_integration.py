"""Integration helpers that wire the AegisScore architecture modules
(semantic_task_identity, asset_graph, hypothesis_engine, telemetry,
capability_ranker) into the existing planner / mission-queue pipeline.

The planner calls these helpers at well-defined points:

  * ``before_enqueue`` — BEFORE the planner inserts a task into the
    queue. Suppresses semantic duplicates and returns a verdict so the
    planner can fall back to a higher-information alternative.

  * ``after_execute`` — AFTER the executor records an outcome. Updates
    the semantic task ledger, the asset graph, and the hypothesis
    engine with the new evidence.

  * ``after_observation`` — AFTER the observer extracts facts from the
    raw tool output. Adds asset-graph entries for newly discovered
    endpoints, with representation validation in front.

  * ``rank_candidates`` — Computes diminishing-returns scores for the
    candidate set returned by the strategy engine.

  * ``finalize`` — Renders the Section 17 telemetry for the benchmark.

The helpers are deliberately additive — they read the existing state,
return flags / new state objects, and NEVER mutate the existing
fields. Existing callers (validation.py, mission_queue.py, etc.) are
unaffected when the helpers are not invoked.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from app.nexus.telemetry import state_get


def _get_or_create_ledger(state: Any):
    from app.nexus.semantic_task_identity import SemanticTaskLedger
    ledger = state_get(state, "semantic_task_ledger")
    if ledger is None:
        ledger = SemanticTaskLedger()
        state.semantic_task_ledger = ledger
    return ledger


def _get_or_create_asset_graph(state: Any):
    from app.nexus.asset_graph import AssetGraph
    graph = state_get(state, "asset_graph")
    if graph is None:
        graph = AssetGraph()
        state.asset_graph = graph
    return graph


def _get_or_create_hypothesis_engine(state: Any):
    from app.nexus.hypothesis_engine import HypothesisEngine
    engine = state_get(state, "hypothesis_engine")
    if engine is None:
        engine = HypothesisEngine()
        state.hypothesis_engine = engine
    return engine


# ─── Pre-enqueue dedup hook ──────────────────────────────────────────────────


def before_enqueue(state: Any, *, tool: str, argv: List[str],
                   target: str = "", method: str = "GET",
                   technique: str = "unknown",
                   capability_id: str = "",
                   purpose: str = "",
                   query_param_names: Optional[List[str]] = None,
                   normalized_input: str = "") -> Tuple[bool, str, str]:
    """Check semantic dedup BEFORE the planner enqueues a task.

    Returns ``(should_enqueue, suppression_reason, semantic_key)``.
    ``should_enqueue`` is False when the identity is already in the
    ledger; the planner should pick a different task.

    The helper NEVER mutates the queue — the queue has its own dedup
    logic. The semantic ledger here is the ARCHITECTURE-level record
    kept for diagnostics.
    """
    from app.nexus.semantic_task_identity import make_identity
    ident = make_identity(
        capability_id=capability_id or technique or "unknown",
        method=method, target=target, purpose=purpose,
        query_param_names=query_param_names or (),
        argv=argv or (),
    )
    ledger = _get_or_create_ledger(state)
    rec, is_new, reason = ledger.register_or_suppress(
        ident, tool=tool or "", command=" ".join(argv or []) or "",
        now=time.time(),
    )
    return (is_new, reason or "", rec.key)


def after_execute(state: Any, *, semantic_key: str,
                  outcome_class: str, reason: str = "") -> None:
    """Record the post-execution outcome on the semantic task ledger."""
    ledger = _get_or_create_ledger(state)
    if semantic_key and semantic_key in [r.key for r in ledger.all_records()]:
        ledger.record_outcome(semantic_key, outcome_class=outcome_class,
                               reason=reason or "", now=time.time())


# ─── Post-observation asset-graph hook ──────────────────────────────────────


def after_observation(state: Any, *, target: str,
                      representation_result: Any = None,
                      asset_kind: Optional[str] = None,
                      provenance: str = "observer",
                      evidence_refs: Optional[List[str]] = None) -> Optional[Any]:
    """Record an asset in the asset graph based on a validated response.

    ``representation_result`` is a :class:`RepresentationResult` from
    :mod:`representation_validator`. When it indicates a content-type
    mismatch, we DO NOT promote the asset to ``API_SPEC`` — instead we
    classify it as ``FRONTEND_ROUTE`` or ``STATIC_FILE`` based on the
    detected representation.

    A recorded mismatch ALSO feeds the admission layer (Rule 9):
    redundant retrievals of the same asset are penalized; representation-
    investigation capabilities are promoted.
    """
    from app.nexus.asset_graph import AssetKind, classify_path
    if not target:
        return None
    graph = _get_or_create_asset_graph(state)
    content_type = ""
    representation = ""
    mismatch_kind = ""
    if representation_result is not None:
        content_type = getattr(representation_result, "content_type", "") or ""
        rep_value = getattr(representation_result, "detected_representation", None)
        representation = getattr(rep_value, "value", "") if rep_value is not None else ""
        mismatch = getattr(representation_result, "mismatch", None)
        if mismatch:
            mismatch_kind = str(getattr(mismatch, "value", mismatch))
            if mismatch_kind.endswith("mismatch"):
                # When the URL was supposed to be a structured spec but the
                # body wasn't, we still register the asset but downgrade its
                # kind to what the body actually was.
                asset_kind = None  # let classifier pick based on the body
                # Bridge into the admission layer (Rule 9) — record the
                # mismatch so the ranker can penalize redundant retrievals
                # and promote representation-investigation work.
                try:
                    from app.nexus.capability_admission import (
                        record_representation_mismatch,
                    )
                    detail = (
                        f"expected={getattr(representation_result, 'expected_representation', None)} "
                        f"got={representation}"
                    )
                    asset_id = getattr(getattr(state, "asset_graph", None),
                                        "last_asset_id", lambda: target)() \
                        if state_get(state, "asset_graph") \
                        else target
                    record_representation_mismatch(
                        state, asset_id=str(asset_id or target),
                        mismatch_kind=mismatch_kind, detail=detail)
                except Exception:
                    pass
    if asset_kind is None:
        kind = classify_path(target.split("?", 1)[0].split("#", 1)[0],
                              content_type=content_type,
                              representation=representation)
    else:
        try:
            kind = AssetKind(asset_kind)
        except ValueError:
            kind = classify_path(target.split("?", 1)[0].split("#", 1)[0],
                                  content_type=content_type,
                                  representation=representation)
    node, _edges = graph.register_url(
        target, asset_kind=kind,
        representation=representation,
        evidence_refs=evidence_refs,
        content_type=content_type,
        provenance=provenance,
    )
    return node


# ─── Capability ranking hook ────────────────────────────────────────────────


def rank_candidates(state: Any, capability_ids: List[str], *,
                    top_k: Optional[int] = None) -> List[Any]:
    """Rank candidate capabilities for the current mission state.

    Returns the top-k :class:`RankedTask` objects. The planner should
    pick the first non-suppressed one when selecting the next task.
    """
    from app.nexus.capability_ranker import (
        CapabilityContext, rank_capabilities,
    )
    attempted = set()
    task_records = state_get(state, "task_records") or {}
    if isinstance(task_records, dict):
        for r in task_records.values():
            if r.get("status") in {"success", "failed"}:
                attempted.add(r.get("capability_id", "") or "")
    open_hyps = 0
    hyps_list = list(state_get(state, "hypotheses", []) or []) + \
                list(state_get(state, "hypotheses_v2", []) or [])
    for h in hyps_list:
        if isinstance(h, dict):
            st = h.get("status") or h.get("hypothesis_status") or ""
        else:
            st = getattr(h, "hypothesis_status",
                         getattr(h, "status", "")) or ""
        if str(st).lower() in {"open", "testing", "validating"}:
            open_hyps += 1
    confirmable = len(list(state_get(state, "potential_findings", []) or []))
    app_surfaces = 0
    kinds = set()
    graph = state_get(state, "asset_graph")
    if graph is not None:
        try:
            kinds = set((graph.diagnostics() or {}).get("asset_types_discovered", {}).keys())
            app_surfaces = sum(
                (graph.diagnostics() or {}).get("asset_types_discovered", {}).get(k, 0)
                for k in ("web_application", "frontend_route", "api_endpoint")
            )
        except Exception:
            pass
    family_hist = state_get(state, "capability_family_history", {}) or {}
    if not isinstance(family_hist, dict):
        family_hist = {}
    rem = max(0.0, float(state_get(state, "max_duration", 600.0)) -
                max(0.0, time.time() - float(state_get(state, "start_time", time.time()))))
    ctx = CapabilityContext(
        attempted_capabilities=attempted,
        open_hypotheses=open_hyps,
        confirmable_candidates=confirmable,
        application_surfaces_known=app_surfaces,
        asset_kinds_known=kinds,
        family_history=family_hist,
        remaining_budget=rem,
        state_ref=state,
    )
    return rank_capabilities(capability_ids, ctx, top_k=top_k)


# ─── Hypothesis creation hook ──────────────────────────────────────────────


def create_hypothesis(state: Any, *, category: str, target_url: str = "",
                      rationale: str = "", confidence: float = 0.5,
                      supporting_evidence: Optional[List[str]] = None) -> Any:
    """Create a typed hypothesis for a category, returning the engine's
    :class:`HypothesisV2` object."""
    from app.nexus.hypothesis_engine import create_hypothesis_from_template
    engine = _get_or_create_hypothesis_engine(state)
    return create_hypothesis_from_template(
        engine, category=category, target_url=target_url,
        rationale=rationale, confidence=confidence,
        supporting_evidence=supporting_evidence,
        now=time.time(),
    )


# ─── Telemetry ──────────────────────────────────────────────────────────────


def finalize(state: Any) -> Dict[str, Any]:
    """Render the Section 17 telemetry for the benchmark harness."""
    from app.nexus.telemetry import aggregate as _aggregate
    return _aggregate(state)