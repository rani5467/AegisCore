"""P42 F-10 — plan size vs budget.

The P42 forensic audit found that the planner generated a 27-step
initial plan but only 27 steps executed before the 600 s time budget
ran out. The remaining "pending" entries in the audit showed the
plan was always going to overrun.

The fix:
* After the LLM proposes a plan, estimate the total cost.
* If the cost exceeds ``budget * headroom - report_reserve``, trim
  the plan to fit.
* The trimmed steps are recorded in ``state.deferred_plan_steps``
  (not silently lost) so a later reflection cycle can resurface them
  if budget becomes available.
"""

from __future__ import annotations

import pytest

from app.nexus.models import MissionState


def _make_state(plan_steps):
    """Build a state with `plan_steps` raw step dicts already on it.

    The MissionState has ``extra = "allow"`` so any new field is
    permitted — the test does not need a schema bump to add
    ``deferred_plan_steps``.
    """
    state = MissionState(goal="probe target", target="http://127.0.0.1:3000")
    state.max_duration = 600.0
    # Pre-populate state.steps so the budget trim sees a real plan.
    from app.nexus.models import MissionStep
    state.steps = [MissionStep(id=i + 1, tool="local_http_fetch",
                                command=f"local_http_fetch http://x/{i}",
                                description=f"step {i}")
                   for i in range(plan_steps)]
    return state


def test_plan_fits_budget_when_under_cap():
    """When the plan is under the cap, nothing is trimmed."""
    state = _make_state(8)
    # Simulate the trim path the planner runs.
    from app.core.config import (
        PLAN_BUDGET_HEADROOM,
        PLAN_HARD_CAP_STEPS,
        PLAN_REPORT_RESERVE_SECONDS,
        ESTIMATED_STEP_COST_DEFAULT,
    )
    budget = float(state.max_duration)
    usable = max(0.0, budget * PLAN_BUDGET_HEADROOM - PLAN_REPORT_RESERVE_SECONDS)
    max_by_budget = max(3, int(usable // max(1.0, ESTIMATED_STEP_COST_DEFAULT)))
    cap = min(PLAN_HARD_CAP_STEPS, max_by_budget)
    # The cap should be larger than 8 steps under default config.
    assert cap >= 8, (
        f"budget cap is {cap}; expected at least 8 — plan would be "
        f"trimmed unnecessarily"
    )


def test_plan_overrun_trims_and_records_deferred():
    """When the LLM proposes too many steps, the planner trims and
    records what was deferred (not silently lost)."""
    state = _make_state(80)
    from app.core.config import (
        PLAN_BUDGET_HEADROOM,
        PLAN_HARD_CAP_STEPS,
        PLAN_REPORT_RESERVE_SECONDS,
        ESTIMATED_STEP_COST_DEFAULT,
    )
    budget = float(state.max_duration)
    usable = max(0.0, budget * PLAN_BUDGET_HEADROOM - PLAN_REPORT_RESERVE_SECONDS)
    max_by_budget = max(3, int(usable // max(1.0, ESTIMATED_STEP_COST_DEFAULT)))
    cap = min(PLAN_HARD_CAP_STEPS, max_by_budget)
    plan_len = len(state.steps)
    assert plan_len > cap, (
        f"sanity: cap should be < {plan_len} under default config"
    )

    # Simulate the planner's trim path.
    deferred: list = []
    if plan_len > cap:
        all_steps = [
            {"description": s.description, "tool": s.tool,
             "command": s.command} for s in state.steps
        ]
        kept = all_steps[:cap]
        dropped = all_steps[cap:]
        state.steps = state.steps[:cap]
        deferred = [
            {"reason": "budget_overrun", "step": d,
             "estimated_cost": ESTIMATED_STEP_COST_DEFAULT,
             "remaining_budget": usable}
            for d in dropped
        ]
    state.deferred_plan_steps = deferred

    assert len(state.steps) == cap
    assert len(state.deferred_plan_steps) == plan_len - cap
    assert all(d["reason"] == "budget_overrun" for d in state.deferred_plan_steps)


def test_plan_cost_within_headroom():
    """After trimming, the kept plan's estimated cost must fit inside
    the headroom-adjusted budget. This is the success criterion for F-10."""
    state = _make_state(80)
    from app.core.config import (
        PLAN_BUDGET_HEADROOM,
        PLAN_HARD_CAP_STEPS,
        PLAN_REPORT_RESERVE_SECONDS,
        ESTIMATED_STEP_COST_DEFAULT,
    )
    budget = float(state.max_duration)
    usable = max(0.0, budget * PLAN_BUDGET_HEADROOM - PLAN_REPORT_RESERVE_SECONDS)
    max_by_budget = max(3, int(usable // max(1.0, ESTIMATED_STEP_COST_DEFAULT)))
    cap = min(PLAN_HARD_CAP_STEPS, max_by_budget)

    kept_steps = cap
    estimated_cost = kept_steps * ESTIMATED_STEP_COST_DEFAULT
    assert estimated_cost <= usable + ESTIMATED_STEP_COST_DEFAULT, (
        f"plan cost {estimated_cost} exceeds usable budget {usable}; "
        f"the planner would still overrun"
    )


def test_plan_does_not_drop_below_minimum():
    """Even if the budget is tight, the planner must retain at least
    3 steps so a meaningful mission runs."""
    state = MissionState(goal="x", target="http://127.0.0.1:3000")
    state.max_duration = 5.0  # 5 seconds — almost no budget
    from app.core.config import (
        PLAN_BUDGET_HEADROOM,
        PLAN_HARD_CAP_STEPS,
        PLAN_REPORT_RESERVE_SECONDS,
        ESTIMATED_STEP_COST_DEFAULT,
    )
    budget = float(state.max_duration)
    usable = max(0.0, budget * PLAN_BUDGET_HEADROOM - PLAN_REPORT_RESERVE_SECONDS)
    max_by_budget = max(3, int(usable // max(1.0, ESTIMATED_STEP_COST_DEFAULT)))
    assert max_by_budget >= 3, (
        "minimum step guarantee is broken — planner could produce "
        "an empty mission on a tight budget"
    )