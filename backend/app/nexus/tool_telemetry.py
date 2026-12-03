"""Tool selection telemetry and execution attribution for AegisCore."""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional
from app.core import exec_gate
from app.nexus.models import MissionState
from app.nexus.capabilities import (
    build_capabilities,
    FORBIDDEN_TOOLS,
    PHANTOM_TOOLS,
    TOOL_CATEGORIES,
)
from app.nexus.surface_tracker import (
    registry,
    surface_coverage,
    has_meaningful_untested_surface,
    has_untested_complementary_capabilities,
)
from app.nexus.capability_ranking import (
    build_rank_context,
    score_capability,
    rank_capabilities,
)


def compute_tool_telemetry(state: MissionState) -> Dict[str, Any]:
    """Compute structured telemetry explaining why tools were or were not executed."""
    reg = registry(state) or {}
    all_caps = build_capabilities(scope_localhost=getattr(state, "is_localhost", True))
    
    # 1. Executed tools
    executed_tools = set()
    for st in getattr(state, "steps", []) or []:
        t = getattr(st, "tool", None) or (st.get("tool") if isinstance(st, dict) else "")
        status = getattr(st, "status", None) or (st.get("status") if isinstance(st, dict) else "")
        if t and status in ("done", "failed"):
            executed_tools.add(t)

    # 2. Available capabilities
    available_tools = [c.tool for c in all_caps.values() if c.installed and c.policy_allowed and c.resource_ready]

    # 3. Presented capabilities (top 24 from current state)
    ctx = build_rank_context(state)
    ranked = rank_capabilities(list(all_caps.values()), ctx, max_items=24)
    presented_tools = [rc.cap.tool for rc in ranked if rc.cap.installed and rc.cap.policy_allowed]

    # 4. Admitted vs rejected vs deferred
    admitted_tools = list(executed_tools)
    rejected_reasons: Dict[str, str] = {}
    defer_reasons: Dict[str, str] = {}

    techs = set(str(t).lower() for t in (getattr(state, "technologies", None) or []))
    has_params = any("?" in s.get("path", "") or bool(s.get("parameters")) for s in reg.values())
    has_tokens = bool(getattr(state, "token_vault", None))

    for tool_name, cap in all_caps.items():
        if tool_name in executed_tools:
            continue

        # Check why it wasn't executed
        if not cap.installed:
            rejected_reasons[tool_name] = "not installed"
        elif tool_name in FORBIDDEN_TOOLS or tool_name in PHANTOM_TOOLS:
            rejected_reasons[tool_name] = "rejected by safety policy"
        elif not cap.policy_allowed:
            rejected_reasons[tool_name] = "out of scope"
        elif tool_name == "wpscan" and "wordpress" not in techs:
            rejected_reasons[tool_name] = "unsuitable target"
        elif tool_name in ("sqlmap", "dalfox") and not has_params:
            rejected_reasons[tool_name] = "unsuitable surface"
        elif tool_name == "nikto" and any("/api/" in s.get("path", "") for s in reg.values()) and not any(s.get("path") in ("/", "") for s in reg.values() if not s.get("probed")):
            rejected_reasons[tool_name] = "unsuitable surface"
        elif tool_name in ("ffuf", "dirb", "dirsearch", "gobuster") and any(o.get("tool") == "ffuf" for o in getattr(state, "execution_outcomes", []) or [] if isinstance(o, dict)):
            # If root already scanned by ffuf
            defer_reasons[tool_name] = "redundant for current surface"
        elif tool_name in ("authorization_testing", "ssh") and not has_tokens and getattr(state, "active_session", None) is None:
            defer_reasons[tool_name] = "waiting for prerequisite evidence"
        elif cap.tool in presented_tools:
            defer_reasons[tool_name] = "provider/planner did not select it"
        else:
            defer_reasons[tool_name] = "lower priority"

    # Surface counts
    surfaces_discovered = len(reg)
    surfaces_tested = len([s for s in reg.values() if s.get("probed")])
    coverage_score = round(sum(surface_coverage(s) for s in reg.values()) / max(1, surfaces_discovered), 3) if surfaces_discovered else 0.0

    # Validation coverage
    pfs = getattr(state, "potential_findings", []) or []
    hyps_total = len(pfs)
    hyps_confirmed = len([pf for pf in pfs if getattr(pf, "validation_state", "") == "CONFIRMED" or getattr(pf, "status", "") == "confirmed"])
    validation_coverage = round(hyps_confirmed / max(1, hyps_total), 3) if hyps_total else (1.0 if getattr(state, "findings", []) else 0.0)

    telemetry = {
        "capabilities_available": available_tools,
        "capabilities_presented": presented_tools,
        "capabilities_admitted": admitted_tools,
        "capabilities_executed": list(executed_tools),
        "capabilities_rejected": list(rejected_reasons.keys()),
        "capabilities_deferred": list(defer_reasons.keys()),
        "rejection_reasons": rejected_reasons,
        "defer_reasons": defer_reasons,
        "surfaces_discovered": surfaces_discovered,
        "surfaces_tested": surfaces_tested,
        "coverage_score": coverage_score,
        "validation_coverage": validation_coverage,
    }
    return telemetry


def update_tool_telemetry(state: MissionState) -> Dict[str, Any]:
    """Update state.tool_selection_telemetry and return the dict."""
    telem = compute_tool_telemetry(state)
    state.tool_selection_telemetry = telem
    return telem
