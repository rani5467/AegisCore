"""P41-PL — Plateau / queue diagnostics (Phase 9-12).

Wraps the existing :mod:`app.nexus.mission_queue` to expose the
state needed by the planner preflight:

    * :func:`ready_count_for`     — number of READY/PENDING tasks
    * :func:`original_plan_size_for` — number of items in the initial plan
    * :func:`active_hypotheses_with_actions_for`

Also exposes :func:`can_plateau_terminate` which returns False when
there are still viable READY tasks (Phase 11: aggressive plateau
detection must be disabled while work remains).

This module never executes anything. It is pure.
"""
from __future__ import annotations

from typing import Any, List, Optional


def _get_queue(state) -> Any:
    q = getattr(state, "mission_queue", None)
    if q is None:
        return None
    return q


def ready_count_for(state) -> int:
    """Count of READY/PENDING tasks in the mission queue."""
    q = _get_queue(state)
    if q is None:
        return 0
    try:
        return sum(1 for t in q.all_tasks()
                   if getattr(t, "status", None) is not None
                   and str(getattr(t.status, "value", t.status)) in
                   ("pending", "ready"))
    except Exception:
        return 0


def running_count_for(state) -> int:
    q = _get_queue(state)
    if q is None:
        return 0
    try:
        return sum(1 for t in q.all_tasks()
                   if str(getattr(t.status, "value", t.status)) == "running")
    except Exception:
        return 0


def original_plan_unexecuted_for(state) -> int:
    """Count of steps from the original plan that have not yet completed
    in any terminal state. Survives failed-task deletions so the planner
    can keep pushing work after a failure."""
    steps = list(getattr(state, "steps", []) or [])
    unexecuted = 0
    for s in steps:
        status = getattr(s, "status", "")
        # Only count steps that have NEVER executed (status "pending"
        # AND the cursor has not reached them yet). Once a step has
        # been started, it is "consumed" — the queue handles the
        # bookkeeping for replacements and original plan tasks.
        if status == "pending":
            unexecuted += 1
    return unexecuted


def active_hypotheses_with_actions_for(state) -> int:
    """Count of hypotheses whose next action has not been executed yet."""
    hyps = list(getattr(state, "hypotheses", []) or [])
    n = 0
    for h in hyps:
        status = getattr(h, "status", "active")
        result = getattr(h, "result", "untested")
        if status in ("active", "testing") and result == "untested":
            n += 1
    return n


def validation_candidates_for(state) -> int:
    """Count of validation candidates that still need to be executed.

    Pulls from the new ``hypotheses_v2`` list (post-fix-#4) AND the
    legacy ``potential_findings`` list. A hypothesis with
    ``status == "active"`` AND ``result == "untested"`` is a pending
    validation candidate.
    """
    n = 0
    hyps = list(getattr(state, "hypotheses_v2", []) or [])
    for h in hyps:
        status = getattr(h, "status", "active")
        result = getattr(h, "result", "untested")
        if status in ("active", "testing") and result == "untested":
            n += 1
    pf = list(getattr(state, "potential_findings", []) or [])
    n += len(pf)
    return n


def high_value_attack_surface_uncovered_for(state) -> int:
    """Count of high-value surfaces that have been discovered but not
    yet tested at least once.

    Reads from ``state.surfaces`` (Phase 9 surface registry). A high-
    value surface is one with value_class in
    {high_value, vulnerable, exposed} OR any surface whose test
    history is empty AND whose asset_type is not FRONTEND_ROUTE /
    STATIC_FILE (those are low-priority boilerplate).
    """
    try:
        surfaces = getattr(state, "surfaces", {}) or {}
    except Exception:
        return 0
    n = 0
    for key, surf in surfaces.items():
        if not isinstance(surf, dict):
            continue
        value_class = surf.get("value_class", "regular")
        tested = surf.get("informative_tests", 0)
        asset_type = surf.get("asset_type", "")
        if value_class in {"high_value", "vulnerable", "exposed"}:
            if tested <= 0:
                n += 1
            continue
        if asset_type in {"FRONTEND_ROUTE", "STATIC_FILE"}:
            continue
        if tested <= 0 and asset_type in {"API_ENDPOINT", "DIRECTORY",
                                            "AUTH_ENDPOINT", "ADMIN"}:
            n += 1
    return n


def can_plateau_terminate(state) -> bool:
    """Phase 11: plateau termination is forbidden when ANY of the
    following hold (P41-PL — extends the original three-condition
    guard with the spec-required validation + attack-surface checks):

        * ready tasks > 0
        * original plan has unexecuted steps
        * there are active hypotheses with actions
        * there are pending validation candidates
        * there are high-value attack surfaces still untested

    A rejected hypothesis or a valid negative target response IS
    progress — the guard MUST count those as work-already-done, not
    as reasons to extend the mission.
    """
    if ready_count_for(state) > 0:
        return False
    if original_plan_unexecuted_for(state) > 0:
        return False
    if active_hypotheses_with_actions_for(state) > 0:
        return False
    if validation_candidates_for(state) > 0:
        return False
    if high_value_attack_surface_uncovered_for(state) > 0:
        return False
    # Multi-port service coverage check: unassessed services forbid plateau termination
    try:
        from app.nexus.service_inventory import has_unassessed_services
        if has_unassessed_services(state):
            return False
    except Exception:
        pass
    return True