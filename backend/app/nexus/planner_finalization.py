"""NEXUS bounded mission finalization pipeline.

Extracted from ``app.nexus.planner._run_mission_impl`` so final chain
reconciliation, stop-reason settlement, telemetry, report building, and
persistent memory synchronization live in a small, testable module.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Optional

from app.nexus.models import MissionState

logger = logging.getLogger(__name__)


async def finalize_mission_execution(
    *,
    state: MissionState,
    planner: Any,
    goal: str,
    mission_id: str,
    t_final_start: float,
    active_window_elapsed: float,
    is_guided_juice_shop: bool,
) -> Optional[dict]:
    """Run bounded post-loop finalization and return optional benchmark score."""
    computed_benchmark_score: Optional[dict] = None
    try:
        try:
            from app.nexus.attack_chain import finalize_chains, update_attack_chains
            update_attack_chains(state)
            finalize_chains(state)
        except Exception as e:
            logger.warning("finalize_chains failed: %s", e)

        try:
            from app.nexus.investigation import investigation_trace
            await planner._emit("investigation_trace", {"trace": investigation_trace(state)})
        except Exception as e:
            logger.warning(f"investigation trace emit failed: {e}")

        from app.nexus.planner import finalize_mission_status
        finalize_mission_status(state)

        for step in getattr(state, "steps", []):
            if getattr(step, "status", "") == "running":
                step.status = "failed"
                step.terminal_reason = "failed: aborted_on_mission_termination"
            elif getattr(step, "status", "") == "pending":
                step.status = "cancelled"
                step.terminal_reason = f"cancelled: mission_terminated ({state.stopped_reason or state.status})"

        from app.nexus.stop_reason import finalize_actual_stop
        finalize_actual_stop(state)

        try:
            from app.nexus.benchmark_telemetry import compute_extended_benchmark_telemetry
            compute_extended_benchmark_telemetry(state)
        except Exception as e:
            logger.warning(f"extended benchmark telemetry computation failed: {e}")

        if is_guided_juice_shop:
            try:
                from app.nexus.benchmark import evaluate_juice_shop_benchmark_score
                computed_benchmark_score = evaluate_juice_shop_benchmark_score(
                    state.model_dump(),
                    elapsed_seconds=active_window_elapsed,
                )
                if not isinstance(state.benchmark_extended_telemetry, dict):
                    state.benchmark_extended_telemetry = {}
                state.benchmark_extended_telemetry["benchmark_score"] = computed_benchmark_score
            except Exception as e:
                logger.warning(f"guided Juice Shop post-mission benchmark scoring failed: {e}")

        try:
            from app.nexus.token_tracker import token_tracker
            state.token_usage = token_tracker.get_mission_summary(
                mission_id or getattr(state, "mission_id", "")
            )
        except Exception as e:
            logger.warning(f"token accounting aggregation failed: {e}")

        if not state.report:
            try:
                from app.nexus.report_mission import build_mission_report
                state.report = build_mission_report(state)
            except Exception:
                state.report = ""
        state.report = planner._redact_mission_text(state.report, state)

        if state.flags_captured and state.status == "complete":
            try:
                from app.nexus import memory
                from app.core.secret_redaction import deep_redact
                memory.store_technique(
                    challenge_name=goal[:100],
                    vulnerability_type="unknown",
                    tools_used=list(set(s.tool or "" for s in state.steps if s.tool)),
                    exploit_pattern=f"Completed mission using {len(state.steps)} steps",
                    commands=deep_redact([s.command or "" for s in state.steps if s.command]),
                    success=True,
                )
            except Exception:
                pass

        try:
            from app.services.security_memory import sync_mission_to_persistent_memory
            sync_mission_to_persistent_memory(state)
        except Exception as sme:
            logger.warning("Failed to sync mission to persistent security memory: %s", sme)
    finally:
        state.finalization_duration = max(0.0, time.monotonic() - t_final_start)
        state.total_duration = max(0.0, time.monotonic() - getattr(state, "start_monotonic", t_final_start))
        if isinstance(state.mission_context, dict):
            state.mission_context["timing_breakdown"] = {
                "startup": round(state.startup_duration, 2),
                "active_execution": round(state.active_execution_duration, 2),
                "reflection": round(state.reflection_duration, 2),
                "finalization": round(state.finalization_duration, 2),
                "total": round(state.total_duration, 2),
            }
    return computed_benchmark_score
