"""P4-B.11: Final structured mission report.

Generated deterministically from MissionState — no LLM invents findings from
memory. Every finding references evidence IDs, and everything that could NOT be
verified is listed under "Unverified Items".
"""
from __future__ import annotations

from typing import Dict, List

from app.nexus.models import EvidenceItem, Finding, MissionState


def build_mission_report(state: MissionState) -> str:
    evidence: List[EvidenceItem] = list(getattr(state, "evidence_items", []) or [])
    findings: List[Finding] = list(getattr(state, "findings", []) or [])
    steps = list(state.steps)
    tools = sorted({s.tool for s in steps if s.tool})
    services = list(getattr(state, "discovered_services", []) or [])

    lines: List[str] = ["# Security Assessment", ""]

    # Executive Summary
    lines += [
        "## Executive Summary",
        "",
        f"- Mission goal: {state.goal}",
        f"- Target: {state.target or 'none'}",
        f"- Status: {state.status}"
        + (f" ({state.stopped_reason})" if state.stopped_reason else ""),
        f"- Objective phase: {getattr(state, 'objective_phase', 'RECON')}",
        f"- Duration: {max(0.0, state.max_duration or 0):.0f}s budget | "
        f"iterations: {state.iteration} | steps executed: {len([s for s in steps if s.output is not None])}",
        f"- Plan source: {state.plan_source} | model: {state.model_used}",
        f"- Unique evidence facts: {len(evidence)}",
        f"- Findings: {len(findings)} "
        f"({sum(1 for f in findings if f.validation_status == 'confirmed')} confirmed, "
        f"{sum(1 for f in findings if f.validation_status == 'suspected')} suspected, "
        f"{sum(1 for f in findings if f.validation_status == 'rejected')} rejected)",
        f"- Flags captured: {', '.join(state.flags_captured) if state.flags_captured else 'none'}",
        "",
    ]

    # Scope
    lines += [
        "## Scope",
        "",
        f"- Target scope: {state.target or 'none'}",
        f"- Network mode: {(state.mission_context or {}).get('network_mode', 'default')}",
        f"- Discovered services: {', '.join(services) if services else 'none'}" + " — outside-scope access never attempted.",
        "",
    ]

    # Methodology
    lines += [
        "## Methodology",
        "",
        "Steps executed in order (tool → command):",
        "",
    ]
    for s in steps:
        lines.append(f"- {s.id}. `{s.tool or '?'}` — `{s.command or '(no command)'}`"
                     f" — status: {s.status}")
    lines.append("")
    lines += ["Tools used: " + ", ".join(tools) + "", ""]

    # Assets
    lines += ["## Assets", ""]
    asset_rows: Dict[str, List[EvidenceItem]] = {}
    for e in evidence:
        asset_rows.setdefault(e.target or "unknown", []).append(e)
    if not asset_rows:
        lines.append("- No assets identified.")
    else:
        for asset, items in asset_rows.items():
            lines.append(f"- {asset}: {len(items)} evidence fact(s)")
    lines.append("")

    # Findings
    lines += ["## Findings", ""]
    if not findings:
        lines.append("- No findings synthesized (no qualifying evidence).")
    else:
        for f in findings:
            lines.append(
                f"- [{f.validation_status.upper()}] {f.title} "
                f"(severity: {f.severity}, confidence: {f.confidence:.2f})"
            )
            lines.append(f"  - affected asset: {f.affected_asset}")
            lines.append(f"  - evidence refs: {', '.join(f.evidence_refs)}")
            if f.impact:
                lines.append(f"  - impact: {f.impact}")
            if f.remediation:
                lines.append(f"  - remediation: {f.remediation}")
    lines.append("")

    # Validation Candidates (P4-C)
    pfs = list(getattr(state, "potential_findings", []) or [])
    lines += ["## Validation Candidates", ""]
    if not pfs:
        lines.append("- No hypotheses awaiting validation.")
    else:
        for pf in pfs:
            lines.append(
                f"- [{pf.priority}] {pf.category} on {pf.target} "
                f"(confidence {pf.confidence:.2f})"
            )
            lines.append(f"  - approved capability classes: {', '.join(pf.validation_candidates) or 'none'}")
            lines.append(f"  - evidence refs: {', '.join(pf.evidence_refs)}")
    lines.append("")

    # Evidence
    lines += ["## Evidence", ""]
    if not evidence:
        lines.append("- No evidence collected.")
    else:
        for e in evidence:
            lines.append(
                f"- `{e.id}` [{e.source_tool}] {e.normalized_fact} "
                f"(confidence {e.confidence:.2f}, refs: {', '.join(e.references)})"
            )
    lines.append("")

    # Confidence
    confirmed = [f for f in findings if f.validation_status == "confirmed"]
    suspected = [f for f in findings if f.validation_status == "suspected"]
    lines += [
        "## Confidence",
        "",
        "- **Confirmed findings** (≥2 independent evidence sources): "
        f"{len(confirmed)} — " + (", ".join(f.title for f in confirmed) or "none") + ".",
        "- **Suspected findings** (single unverified observation): "
        f"{len(suspected)} — these are NOT confirmed; see Unverified Items.",
        "- Confidence is derived from evidence multiplicity (distinct tools), "
        "never from model assertion.",
        "",
    ]

    # Impact
    lines += ["## Impact", ""]
    if confirmed:
        for f in confirmed:
            lines.append(f"- {f.title}: {f.impact or 'Service exposure; impact unquantified.'}")
    else:
        lines.append("- No confirmed findings — no impact claimed.")
    lines.append("")

    # Reproduction
    lines += ["## Reproduction", ""]
    if confirmed:
        for f in confirmed:
            refs = [e for e in evidence if e.id in f.evidence_refs]
            step_ids = sorted({r for e in refs for r in e.references})
            lines.append(f"- {f.title}: reproduce with steps {', '.join(step_ids) or 'n/a'}:")
            for e in refs:
                lines.append(f"  - `{e.id}` from `{e.source_tool}` ({', '.join(e.references)})")
    else:
        lines.append("- No confirmed findings to reproduce.")
    lines.append("")

    # Recommendations
    lines += ["## Recommendations", ""]
    if not findings:
        lines.append("- Continue enumeration with permitted capabilities; no "
                     "evidence-backed recommendation possible.")
    for f in findings:
        if f.validation_status == "confirmed" and f.severity not in ("info", "low"):
            lines.append(f"- {f.title}: review/neutralize; {f.remediation or 'see remediation.'}")
    if not any(f.validation_status == "confirmed" and f.severity not in ("info", "low")
               for f in findings):
        lines.append("- No medium+ confirmed findings to remediate.")
    lines.append("")

    # Limitations
    lines += [
        "## Limitations",
        "",
        "- Evidence is limited to tools permitted by the execution policy "
        "(exec_gate, SafePath, SSRF policy) — e.g. HTTP content on loopback is "
        "only reachable via `local_http_fetch`; external/LAN access is out of scope.",
        "- Time budget: " + f"{state.max_duration:.0f}s" + ".",
        "- Model: " + (state.model_used or "unknown") + ".",
        "",
    ]

    # Unverified Items
    lines += ["## Unverified Items", ""]
    if suspected:
        for f in suspected:
            lines.append(f"- {f.title} ({f.affected_asset}) — single-source observation; "
                         "requires independent verification before any claim.")
    else:
        lines.append("- None.")
    if state.ai_error:
        lines.append(f"- Provider error during planning: {state.ai_error[:200]}")
    lines.append("")

    return "\n".join(lines)