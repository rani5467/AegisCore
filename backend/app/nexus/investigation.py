"""Phase 7: state-aware investigation engine.

Turns the discovery pipeline into a closed feedback loop:

    EVIDENCE -> surface/candidate/objective update -> attack-chain update
              -> planner reprioritization -> next investigative action

Everything here is DETERMINISTIC and PURE: it reads MissionState and
produces (a) an INVESTIGATION FRONTIER (what is known/unexplored/blocked/
validated), (b) DEPTH metrics (how deep the investigation has gone),
(c) an objective-lifecycle projection over validation candidates
(CREATED/QUEUED/ACTIVE/BLOCKED/VALIDATING/COMPLETED/REJECTED/ABANDONED),
and (d) bounded redacted telemetry that lets a human reconstruct WHY the
planner chose each action. No execution path exists in this module.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from app.core import config
from app.nexus.models import MissionState

# ── frontier buckets ─────────────────────────────────────────────────────────

F_UNEXPLORED = "discovered_unexplored"
F_PARTIAL = "partially_explored"
F_HIGH_VALUE_UNVALIDATED = "high_value_unvalidated"
F_BLOCKED = "blocked_missing_prerequisite"
F_VALIDATED = "already_validated"
F_NO_VALUE = "duplicate_no_value"

_HIGH_VALUE_CLASSES = ("api", "auth", "file", "config", "data")


def _now() -> float:
    return time.time()


def _remaining_time(state: MissionState) -> float:
    end = float(getattr(state, "start_time", 0.0)) + float(
        getattr(state, "max_duration", 600.0))
    return max(0.0, end - _now())


# ── telemetry (bounded, redacted) ────────────────────────────────────────────

def record_event(state: MissionState, event: str,
                 reason: str = "", **fields: Any) -> None:
    """Append one bounded redacted investigation event. Identifiers and
    counts only — never credentials/tokens/payloads."""
    events = getattr(state, "investigation_events", None)
    if events is None:
        events = []
        try:
            state.investigation_events = events
        except Exception:
            return
    rec = {
        "event": event,
        "reason": reason or "",
        "time_remaining": round(_remaining_time(state), 1),
        "iteration": int(getattr(state, "iteration", 0)),
        "ts": _now(),
    }
    for k, v in fields.items():
        if v is not None:
            rec[k] = v
    events.append(rec)
    if len(events) > config.INVESTIGATION_EVENTS_CAP:
        del events[: len(events) - config.INVESTIGATION_EVENTS_CAP]


# ── frontier ─────────────────────────────────────────────────────────────────

def _candidate_keys_by_target(state: MissionState) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = {}
    for pf in getattr(state, "potential_findings", None) or []:
        tgt = (pf.target or "").split("?", 1)[0].rstrip("/")
        out.setdefault(tgt, []).append({
            "id": pf.id, "category": pf.category,
            "confidence": round(float(pf.confidence), 3),
        })
    return out


def compute_frontier(state: MissionState) -> Dict[str, Any]:
    """Deterministic investigation frontier over the surface registry.

    Buckets every surface into exactly one of:
      discovered_unexplored / partially_explored / high_value_unvalidated /
      blocked_missing_prerequisite / already_validated / duplicate_no_value
    """
    from app.nexus.surface_tracker import surface_is_exhausted
    from app.nexus.validation_control import candidate_abandoned, candidate_key_of

    reg = getattr(state, "surfaces", None) or {}
    cand_by_target = _candidate_keys_by_target(state)
    buckets: Dict[str, List[str]] = {b: [] for b in (
        F_UNEXPLORED, F_PARTIAL, F_HIGH_VALUE_UNVALIDATED, F_BLOCKED,
        F_VALIDATED, F_NO_VALUE)}

    for key, s in reg.items():
        path = s.get("path", "") or "/"
        vc = s.get("value_class", "regular")
        tested = bool(s.get("probed"))
        informative = int(s.get("informative_tests", 0) or 0)
        confirmed = s.get("status") == "CONFIRMED"
        exhausted = surface_is_exhausted(state, path, s.get("host", ""))

        # candidates anchored on this surface's target
        target_url = f"http://{s.get('host', '')}{path}".rstrip("/")
        cands = (cand_by_target.get(target_url)
                 or cand_by_target.get(path) or [])
        abandoned = any(
            candidate_abandoned(state, type("P", (), {
                "category": c["category"], "target": target_url})())
            for c in cands)

        if exhausted or abandoned:
            buckets[F_NO_VALUE].append(path)
        elif confirmed or (tested and s.get("status") in ("CONFIRMED",)):
            buckets[F_VALIDATED].append(path)
        elif not tested:
            if vc in _HIGH_VALUE_CLASSES:
                # high-value surfaces are tracked twice: their bucket AND the
                # unexplored bucket (the frontier headline)
                buckets[F_HIGH_VALUE_UNVALIDATED].append(path)
                buckets[F_UNEXPLORED].append(path)
            else:
                buckets[F_UNEXPLORED].append(path)
        elif informative == 0:
            buckets[F_PARTIAL].append(path)
        else:
            # probed + informative but no confirmation yet
            if vc in _HIGH_VALUE_CLASSES and not any(
                    c["confidence"] >= 0.7 for c in cands):
                buckets[F_BLOCKED].append(path)
            else:
                buckets[F_PARTIAL].append(path)
    return {
        b: {"count": len(paths), "surfaces": paths[:12]}
        for b, paths in buckets.items()
    }


# ── depth ────────────────────────────────────────────────────────────────────

def compute_depth_metrics(state: MissionState) -> Dict[str, Any]:
    """Investigation-depth model:

      depth 1 = discovered directly from probing the initial target
      depth N = discovered from the CONTENT of a depth N-1 surface
      candidate depth = its surface depth + 1
      validated depth = a candidate with >=1 validation attempt

    Reported: max/average discovery depth, deepest validated interaction,
    number of multi-step chains, chains progressing beyond one transition.
    """
    reg = getattr(state, "surfaces", None) or {}
    depths = [int(s.get("depth", 1) or 1) for s in reg.values()]
    max_depth = max(depths) if depths else 0
    avg_depth = round(sum(depths) / len(depths), 2) if depths else 0.0

    # deepest validated interaction: candidate on the deepest surface that
    # received at least one validation attempt
    from app.nexus.validation_control import tracker_for, candidate_key_of
    deepest_validated = 0
    surf_depth_by_path = {}
    for key, s in reg.items():
        surf_depth_by_path[f"http://{s.get('host', '')}{s.get('path', '/')}".rstrip("/")] = \
            int(s.get("depth", 1) or 1)
    for pf in getattr(state, "potential_findings", None) or []:
        t = tracker_for(state, candidate_key_of(pf))
        if int(t.get("attempts", 0) or 0) > 0:
            d = surf_depth_by_path.get((pf.target or "").split("?")[0].rstrip("/"), 1)
            deepest_validated = max(deepest_validated, d + 1)

    chains = getattr(state, "attack_chains", None) or []
    multi_step_chains = sum(1 for c in chains if len(c.node_ids) > 2)
    progressed = sum(1 for c in chains if c.status in ("IN_PROGRESS", "SUCCEEDED")
                     or c.selected_count > 0)

    return {
        "max_discovery_depth": max_depth,
        "avg_discovery_depth": avg_depth,
        "deepest_validated": deepest_validated,
        "multi_step_chains": multi_step_chains,
        "chains_progressed_beyond_one_transition": progressed,
    }


# ── objective lifecycle projection (observable, no second engine) ───────────

_OBJECTIVE_EVENT_OF_STATE = {
    "CREATED": "objective_created",
    "QUEUED": "objective_queued",
    "ACTIVE": "objective_queued",
    "BLOCKED": "objective_blocked",
    "VALIDATING": "objective_created",
    "COMPLETED": "objective_completed",
    "REJECTED": "objective_completed",
    "ABANDONED": "objective_blocked",
}


def objective_state_of(state: MissionState, pf: Any) -> str:
    """Deterministic investigative-objective state for one candidate.

    CREATED     newly generated, never attempted
    QUEUED      pending validation, not currently top-of-queue
    ACTIVE      top pending candidate (next deterministic step would target it)
    BLOCKED     prerequisite missing: below the validation confidence
                threshold (P15 visibility) or no approved capability left
    VALIDATING  escalated to exploitation phase
    COMPLETED   confirmed finding
    REJECTED    authoritative negative verdict
    ABANDONED   validation budget exhausted without confirmation
    """
    from app.core import config as _c
    from app.nexus.validation_control import tracker_for, candidate_key_of
    t = tracker_for(state, candidate_key_of(pf))
    if t.get("abandoned"):
        return ("REJECTED" if t.get("last_result_class") == "REFUTED"
                else "ABANDONED")
    findings = getattr(state, "findings", None) or []
    tgt_path = (pf.target or "").split("?")[0]
    for f in findings:
        asset = (getattr(f, "affected_asset", "") or "")
        status = getattr(f, "validation_status", "") or ""
        if isinstance(f, dict):
            asset = f.get("affected_asset", "") or ""
            status = f.get("validation_status", "") or ""
        if asset.split("?")[0] == tgt_path and status == "confirmed":
            return "COMPLETED"
    if t.get("escalated"):
        return "VALIDATING"
    attempts = int(t.get("attempts", 0) or 0)
    # P15: below the validation threshold a candidate is invisible to the
    # pending queue — say so instead of leaving it silently CREATED.
    if float(pf.confidence) < float(_c.VALIDATION_CONFIDENCE_THRESHOLD):
        return "BLOCKED"
    if attempts == 0:
        pending = pending_ids(state)
        if pending and pending[0] == pf.id:
            return "ACTIVE"
        return "CREATED"
    if next_validation_possible(state, pf):
        return "QUEUED"
    return "BLOCKED"


def pending_ids(state: MissionState) -> List[str]:
    try:
        from app.nexus.validation import pending_validation_candidates
        return [pf.id for pf in pending_validation_candidates(state)]
    except Exception:
        return []


def next_validation_possible(state: MissionState, pf: Any) -> bool:
    """Deterministic prerequisite check: does ANY approved validation class
    still have an unused semantic strategy?"""
    try:
        from app.nexus.validation import next_validation_step
        return next_validation_step(state, pf) is not None
    except Exception:
        return False


def emit_objective_transitions(state: MissionState) -> None:
    """Emit bounded objective_* telemetry for observable transitions
    (deduped per candidate+state so regeneration cannot spam)."""
    seen_key = "_emitted_objective_states"
    seen: Dict[str, str] = {}
    for ev in getattr(state, "investigation_events", None) or []:
        cid = ev.get("candidate_id")
        st = ev.get("objective_state")
        if cid and st:
            seen[cid] = st
    for pf in getattr(state, "potential_findings", None) or []:
        st = objective_state_of(state, pf)
        if seen.get(pf.id) == st:
            continue
        reason = f"objective {st.lower()}"
        if st == "BLOCKED":
            from app.core import config as _c
            from app.nexus.validation_control import tracker_for, candidate_key_of
            t = tracker_for(state, candidate_key_of(pf))
            if float(pf.confidence) < float(_c.VALIDATION_CONFIDENCE_THRESHOLD):
                reason = (f"confidence {pf.confidence:.2f} below validation "
                          f"threshold {_c.VALIDATION_CONFIDENCE_THRESHOLD:.2f} "
                          "- needs stronger evidence")
            elif not next_validation_possible(state, pf):
                reason = "no approved validation capability remains"
        record_event(
            state, _OBJECTIVE_EVENT_OF_STATE.get(st, "objective_created"),
            reason=reason,
            candidate_id=pf.id, category=pf.category,
            objective_state=st, confidence=round(float(pf.confidence), 3))


# ── conversion funnel (§18 metrics) ─────────────────────────────────────────

def compute_conversions(state: MissionState) -> Dict[str, Any]:
    """Evidence→candidate→objective→chain→validation conversion rates plus
    post-recon discovery (the feedback-loop proof)."""
    n_facts = len(getattr(state, "evidence_items", None) or [])
    cands = list(getattr(state, "potential_findings", None) or [])
    chains = list(getattr(state, "attack_chains", None) or [])

    from app.nexus.validation_control import tracker_for, candidate_key_of
    validated = sum(1 for pf in cands
                    if int(tracker_for(state, candidate_key_of(pf))
                           .get("attempts", 0) or 0) > 0)

    recon_at = float(getattr(state, "recon_completed_at", 0.0) or 0.0)
    post_recon_evidence = 0
    if recon_at > 0:
        post_recon_evidence = sum(
            1 for it in getattr(state, "evidence_items", None) or []
            if float(getattr(it, "timestamp", 0.0) or 0.0) > recon_at)

    chain_ids_with_candidates = set()
    for c in chains:
        for nid in c.node_ids:
            if nid.startswith("candidate:"):
                chain_ids_with_candidates.add(nid.split(":", 1)[1])
    cand_to_chain = sum(1 for pf in cands
                        if f"{pf.category}|{pf.target}" in chain_ids_with_candidates)

    def _pct(a: int, b: int) -> float:
        return round(a / b, 3) if b else 0.0

    return {
        "evidence_facts": n_facts,
        "candidates": len(cands),
        "evidence_to_candidate_conversion": _pct(len(cands), max(1, n_facts)),
        "candidate_to_objective_conversion": _pct(len(cands), max(1, len(cands))),
        "candidate_to_chain_conversion": _pct(cand_to_chain, max(1, len(cands))),
        "chain_to_validation_conversion": _pct(validated, max(1, len(chains))),
        "validation_attempts": validated,
        "post_recon_new_evidence": post_recon_evidence,
        "recon_completed": recon_at > 0,
    }


# ── main entry ───────────────────────────────────────────────────────────────

def update_investigation_state(state: MissionState) -> Dict[str, Any]:
    """Recompute frontier + depth + conversions, mark recon completion,
    emit objective/frontier telemetry. Called by the planner after each
    executed step and inside reflection. Pure; bounded."""
    frontier = compute_frontier(state)
    depth = compute_depth_metrics(state)
    conversions = compute_conversions(state)

    # recon completion marker (first time enough surfaces are known)
    if float(getattr(state, "recon_completed_at", 0.0) or 0.0) == 0.0 \
            and int(frontier["discovered_unexplored"]["count"]
                    + frontier["partially_explored"]["count"]
                    + frontier["high_value_unvalidated"]["count"]) \
            >= config.RECON_COMPLETE_SURFACES:
        try:
            state.recon_completed_at = _now()
            record_event(state, "frontier_updated",
                         reason="initial reconnaissance complete",
                         **{"frontier": {b: v["count"] for b, v in frontier.items()}})
        except Exception:
            pass

    prev_frontier = ((getattr(state, "investigation_metrics", None) or {})
                     .get("frontier") or {})
    metrics = {
        "frontier": frontier,
        "depth": depth,
        "conversions": conversions,
        "updated_at": _now(),
    }
    try:
        state.investigation_metrics = metrics
    except Exception:
        pass

    # frontier_updated only when something moved (bounded churn)
    cur_counts = {b: v["count"] for b, v in frontier.items()}
    prev_counts = {b: v.get("count", 0) for b, v in prev_frontier.items()}
    if cur_counts != prev_counts:
        record_event(state, "frontier_updated",
                     reason="frontier changed",
                     frontier=cur_counts)
    try:
        emit_objective_transitions(state)
    except Exception:
        pass
    return metrics


def frontier_render(state: MissionState, n: int = 5) -> str:
    """Compact prompt block: what the mission knows it has NOT explored."""
    m = getattr(state, "investigation_metrics", None) or {}
    fr = m.get("frontier") or {}
    if not fr:
        return ""
    lines = ["INVESTIGATION FRONTIER (deterministic):"]
    order = (F_HIGH_VALUE_UNVALIDATED, F_UNEXPLORED, F_PARTIAL,
             F_BLOCKED, F_VALIDATED, F_NO_VALUE)
    labels = {
        F_HIGH_VALUE_UNVALIDATED: "HIGH-VALUE UNVALIDATED",
        F_UNEXPLORED: "DISCOVERED BUT UNEXPLORED",
        F_PARTIAL: "PARTIALLY EXPLORED",
        F_BLOCKED: "BLOCKED BY MISSING PREREQUISITE",
        F_VALIDATED: "ALREADY VALIDATED",
        F_NO_VALUE: "DUPLICATE / NO NEW VALUE",
    }
    for bucket in order:
        entry = fr.get(bucket) or {}
        cnt = int(entry.get("count", 0))
        tops = ", ".join(entry.get("surfaces", [])[:n])
        lines.append(f"- {labels[bucket]}: {cnt}" +
                     (f" (top: {tops})" if tops and bucket in
                      (F_HIGH_VALUE_UNVALIDATED, F_UNEXPLORED) else ""))
    d = m.get("depth") or {}
    lines.append(
        f"depth: max {d.get('max_discovery_depth', 0)}, "
        f"avg {d.get('avg_discovery_depth', 0)}, "
        f"deepest validated {d.get('deepest_validated', 0)}")
    lines.append("RULE: prefer HIGH-VALUE UNVALIDATED surfaces over "
                 "re-scanning known ones; do not repeat DUPLICATE/NO-VALUE "
                 "paths.")
    return "\n".join(lines)


def investigation_trace(state: MissionState) -> List[Dict[str, Any]]:
    """P16: the full causal chain per validation attempt —

        evidence_id → objective_id(candidate) → chain_id → selected_action
        → validation_result → final_finding_state

    Reconstructed deterministically from mission state so a human can answer:
    why was this action chosen, what evidence caused it, which chain it
    advanced, what came back, and where the finding ended. Redacted:
    identifiers and classes only."""
    from app.nexus.validation_control import tracker_for, candidate_key_of

    # candidate → chain
    cand_chain: Dict[str, str] = {}
    for c in getattr(state, "attack_chains", None) or []:
        for nid in c.node_ids:
            if nid.startswith("candidate:"):
                cand_chain[nid.split(":", 1)[1]] = c.chain_id

    # finding state by target path
    finding_state: Dict[str, str] = {}
    for f in getattr(state, "findings", None) or []:
        if isinstance(f, dict):
            asset = f.get("affected_asset", "") or ""
            st_ = f.get("validation_status", "") or ""
        else:
            asset = getattr(f, "affected_asset", "") or ""
            st_ = getattr(f, "validation_status", "") or ""
        finding_state[asset.split("?")[0].rstrip("/")] = st_

    rows: List[Dict[str, Any]] = []
    for pf in getattr(state, "potential_findings", None) or []:
        t = tracker_for(state, candidate_key_of(pf))
        tgt = (pf.target or "").split("?")[0].rstrip("/")
        rows.append({
            "evidence_ids": list((pf.evidence_refs or [])[:8]),
            "objective_id": pf.id,
            "chain_id": cand_chain.get(f"{pf.category}|{pf.target}", ""),
            "selected_action": (
                f"{t.get('last_tool', '')} ({t.get('last_result_class', '')})"
                if t.get("attempts") else "not yet attempted"),
            "validation_attempts": int(t.get("attempts", 0) or 0),
            "validation_result": t.get("last_result_class", "") if t.get("attempts") else "",
            "finding_state": (
                "confirmed" if finding_state.get(tgt) == "confirmed"
                else "rejected" if t.get("abandoned")
                and t.get("last_result_class") == "REFUTED"
                else "abandoned" if t.get("abandoned")
                else "validating" if t.get("escalated")
                else "suspected"),
            "confidence": round(float(pf.confidence), 3),
        })
    return rows


def investigation_summary(state: MissionState) -> Dict[str, Any]:
    """Report-safe snapshot of all §18 metrics."""
    m = getattr(state, "investigation_metrics", None) or {}
    cycles = sum(1 for ev in getattr(state, "investigation_events", None) or []
                 if ev.get("event") == "investigation_cycle_completed")
    out = dict(m.get("conversions") or {})
    out.update(m.get("depth") or {})
    out["investigation_cycles"] = cycles
    chains = getattr(state, "attack_chains", None) or []
    out["chains_created_total"] = sum(
        1 for ev in getattr(state, "attack_chain_events", None) or []
        if ev.get("event") == "attack_chain_created")
    out["chains_active"] = sum(1 for c in chains if c.status in (
        "PROPOSED", "PARTIALLY_SUPPORTED", "READY", "IN_PROGRESS"))
    out["chains_completed"] = sum(1 for c in chains if c.status == "SUCCEEDED")
    out["chains_blocked"] = sum(1 for c in chains if c.status == "BLOCKED")
    out["chains_abandoned"] = sum(1 for c in chains if c.status == "ABANDONED")
    try:
        out["coverage"] = coverage_snapshot(state)
    except Exception:
        pass
    return out

# ── Stage 3: coverage controller (reasoning study §26) ────────────────────────
# Answers "what meaningful hypothesis has NOT been tested yet?" instead of
# "what can I generate from the latest text?". Pure projection over existing
# registries (surfaces, potential_findings, candidate_validation trackers) —
# no new state, no I/O, no execution.

_COVER_CLASS_CAP = 8
_COVER_SURFACE_CAP = 8

SECURITY_COVERAGE_CATEGORIES = [
    "attack_surface_discovered",
    "API",
    "file_access",
    "authentication",
    "data_exposure",
    "configuration",
]


def coverage_snapshot(state: MissionState) -> Dict[str, Any]:
    """Deterministic per-class validation coverage + unprobed high-value
    surfaces + candidate surfaces whose hypothesis class has never had a
    single validation attempt anywhere in the mission."""
    classes: Dict[str, Dict[str, Any]] = {}
    for pf in getattr(state, "potential_findings", None) or []:
        cat = (pf.category or "unknown").strip() or "unknown"
        entry = classes.setdefault(cat, {"candidates": 0, "tested": False})
        entry["candidates"] += 1
    trackers = getattr(state, "candidate_validation", None) or {}
    for key, t in trackers.items():
        cat = key.split("|", 1)[0] if isinstance(key, str) and "|" in key else ""
        try:
            attempts = int((t or {}).get("attempts", 0) or 0)
        except Exception:
            attempts = 0
        if cat in classes and attempts > 0:
            classes[cat]["tested"] = True
    untested_class_surfaces: List[str] = []
    seen: set = set()
    for pf in getattr(state, "potential_findings", None) or []:
        cat = (pf.category or "unknown").strip() or "unknown"
        if classes.get(cat, {}).get("tested"):
            continue
        tgt = (pf.target or "").strip()
        if tgt and tgt not in seen:
            seen.add(tgt)
            untested_class_surfaces.append(tgt)
    unprobed_high_value: List[str] = []
    reg = getattr(state, "surfaces", None) or {}
    for key in sorted(reg):
        s = reg.get(key) or {}
        if s.get("probed"):
            continue
        try:
            score = float(s.get("value_score", 0.0) or 0.0)
        except Exception:
            score = 0.0
        if score >= 0.7 and len(unprobed_high_value) < _COVER_SURFACE_CAP:
            unprobed_high_value.append(str(s.get("path") or key))

    probed_vcs = {
        s.get("value_class") for s in reg.values() if (s or {}).get("probed")
    }
    categories = {
        "attack_surface_discovered": len(reg) > 0,
        "API": "api" in probed_vcs,
        "file_access": "file" in probed_vcs or "directory" in probed_vcs,
        "authentication": "auth" in probed_vcs,
        "data_exposure": "data" in probed_vcs,
        "configuration": "config" in probed_vcs,
    }

    return {
        "classes": classes,
        "categories": categories,
        "untested_class_surfaces": untested_class_surfaces[:_COVER_CLASS_CAP],
        "unprobed_high_value": unprobed_high_value,
        "cells_discovered": len(reg),
        "cells_probed": sum(1 for s in reg.values() if (s or {}).get("probed")),
    }



def coverage_gaps_render(state: MissionState) -> str:
    """Bounded deterministic reflection block naming the coverage gaps."""
    snap = coverage_snapshot(state)
    lines: List[str] = ["COVERAGE GAPS:"]
    untested = sorted(c for c, v in snap["classes"].items()
                      if not v["tested"])
    if untested:
        lines.append(
            "UNTESTED HYPOTHESIS CLASSES (never validated this mission): "
            + ", ".join(untested[:_COVER_CLASS_CAP]))
    for tgt in snap["untested_class_surfaces"][:_COVER_SURFACE_CAP]:
        lines.append(f"- class-untested surface awaiting first probe: {tgt}")
    if snap["unprobed_high_value"]:
        lines.append(
            "UNPROBED HIGH-VALUE SURFACES: "
            + ", ".join(snap["unprobed_high_value"][:_COVER_SURFACE_CAP]))
    lines.append(
        f"CELLS: {snap['cells_probed']}/{snap['cells_discovered']} probed")
    return "\n".join(lines)
