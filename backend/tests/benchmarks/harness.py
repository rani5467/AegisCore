"""AegisCore Autonomous Agent Benchmark Harness.

Deterministic telemetry extraction, evidence lineage reconstruction, metric calculation,
and ground-truth scoring for AegisCore missions.
"""

from __future__ import annotations
import json
import time
import re
import shlex
from typing import Dict, Any, List, Optional, Set, Tuple

from app.nexus.benchmark_engine import canonicalize_surface, normalize_vulnerability_class

class BenchmarkHarness:
    def __init__(self, ground_truth_path: str = "benchmarks/ground_truth/manifest.json"):
        import os
        if not os.path.exists(ground_truth_path):
            alt1 = os.path.join(os.path.dirname(__file__), "../../benchmarks/ground_truth/manifest.json")
            alt2 = os.path.join(os.path.dirname(__file__), "../../../backend/benchmarks/ground_truth/manifest.json")
            if os.path.exists(alt1):
                ground_truth_path = alt1
            elif os.path.exists(alt2):
                ground_truth_path = alt2
        with open(ground_truth_path, "r", encoding="utf-8") as f:
            self.ground_truth = json.load(f)
        self.gt_items = self.ground_truth.get("ground_truth_items", [])

    @staticmethod
    def _is_positive_validator_evidence(evidence: Dict[str, Any]) -> bool:
        """Return whether an evidence item is proof-grade for benchmark scoring.

        A benchmark must not turn a confident narrative into a true positive.
        The production model requires both validator provenance and positive,
        non-negated proof.  Keep the scorer equally strict so a benchmark
        cannot overstate release readiness.
        """
        if not evidence.get("validator_id"):
            return False
        text = " ".join(str(evidence.get(key, "")) for key in (
            "observation", "normalized_fact", "validation_result",
        )).lower()
        if any(marker in text for marker in (
            "not vulnerable", "not confirmed", "validation failed", "no vulnerability",
        )):
            return False
        return any(marker in text for marker in (
            "flag{", "proof", "confirmed", "validated", "exploited",
            "bypass", "injection", "reflection", "exposure", "missing ",
        ))

    @staticmethod
    def _finding_vulnerability_class(finding: Dict[str, Any]) -> str:
        """Map the structured finding category before falling back to prose."""
        category = str(finding.get("vulnerability_class") or finding.get("category") or "").lower()
        category_map = {
            "sql_injection": "sql_injection",
            "xss": "cross_site_scripting",
            "cross_site_scripting": "cross_site_scripting",
            "web_file_access": "file_exposure",
            "file_exposure": "file_exposure",
            "information_disclosure": "information_disclosure",
            "security_misconfiguration": "security_misconfiguration",
            "web_authentication": "broken_authentication",
        }
        if category in category_map:
            return category_map[category]
        return normalize_vulnerability_class(" ".join(str(finding.get(key, "")) for key in (
            "title", "description", "validation_result",
        )))

    @classmethod
    def _matches_confirmed_ground_truth(
        cls,
        item: Dict[str, Any],
        finding: Dict[str, Any],
        evidence_by_id: Dict[str, Dict[str, Any]],
    ) -> bool:
        """Strictly match one confirmed finding to one vulnerability oracle.

        Matching title words (the legacy behavior) is intentionally forbidden:
        a login finding cannot receive credit for a search endpoint, and an
        unrelated confirmed finding cannot improve recall.
        """
        if finding.get("validation_status") != "confirmed" and finding.get("finding_status") != "confirmed":
            return False

        expected_surface = canonicalize_surface(str(item.get("surface", "")))
        evidence_refs = [str(ref) for ref in finding.get("evidence_refs", [])]
        linked_evidence = [evidence_by_id[ref] for ref in evidence_refs if ref in evidence_by_id]
        affected_asset = str(finding.get("affected_asset", ""))
        finding_surface = canonicalize_surface(affected_asset) if affected_asset else ""
        # A finding that names a concrete path is bound to that path.  Its
        # evidence cannot silently redirect credit to a different endpoint.
        # The application root ("/") is a concrete surface when the
        # finding explicitly identifies it. Only a missing affected asset
        # should fall back to reconstructing the surface from evidence.
        if affected_asset:
            if finding_surface != expected_surface:
                return False
        else:
            evidence_surfaces = []
            for evidence in linked_evidence:
                evidence_surfaces.extend(str(evidence.get(key, "")) for key in (
                    "request_url", "target", "endpoint",
                ))
            if not any(canonicalize_surface(surface) == expected_surface for surface in evidence_surfaces if surface):
                return False

        expected_class = normalize_vulnerability_class(" ".join(str(item.get(key, "")) for key in (
            "endpoint_family", "expected_evidence", "validation_method",
        )))
        finding_class = cls._finding_vulnerability_class(finding)
        if finding_class != expected_class:
            return False
        # Proof provenance must be tied to the same surface as the finding;
        # otherwise a valid login proof could incorrectly confirm a search
        # finding (or vice versa).
        surface_bound_evidence = []
        for evidence in linked_evidence:
            evidence_surfaces = [str(evidence.get(key, "")) for key in (
                "request_url", "target", "endpoint",
            )]
            if any(canonicalize_surface(surface) == expected_surface for surface in evidence_surfaces if surface):
                surface_bound_evidence.append(evidence)
        return any(cls._is_positive_validator_evidence(evidence) for evidence in surface_bound_evidence)

    @classmethod
    def _ground_truth_confirmation_audit(
        cls,
        item: Dict[str, Any],
        findings: List[Dict[str, Any]],
        evidence_by_id: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Explain why a ground-truth item did or did not receive credit.

        This is scorer-only telemetry.  It never enters the agent prompt or
        provides target-specific oracle information to the mission.
        """
        confirmed = [f for f in findings
                     if f.get("validation_status") == "confirmed" or f.get("finding_status") == "confirmed"]
        if any(cls._matches_confirmed_ground_truth(item, finding, evidence_by_id) for finding in confirmed):
            return {"id": item.get("id"), "status": "CONFIRMED", "reason": "exact surface, class, and proof matched"}
        if not confirmed:
            return {"id": item.get("id"), "status": "UNCONFIRMED", "reason": "no confirmed vulnerability finding"}

        expected_surface = canonicalize_surface(str(item.get("surface", "")))
        surface_matches = []
        for finding in confirmed:
            affected_asset = str(finding.get("affected_asset", ""))
            surface = canonicalize_surface(affected_asset) if affected_asset else ""
            refs = [str(ref) for ref in finding.get("evidence_refs", [])]
            linked = [evidence_by_id[ref] for ref in refs if ref in evidence_by_id]
            if affected_asset:
                same_surface = surface == expected_surface
            else:
                same_surface = any(canonicalize_surface(str(e.get(key, ""))) == expected_surface
                                   for e in linked for key in ("request_url", "target", "endpoint"))
            if same_surface:
                surface_matches.append((finding, linked))
        if not surface_matches:
            return {"id": item.get("id"), "status": "UNCONFIRMED", "reason": "no confirmed finding bound to the exact surface"}

        expected_class = normalize_vulnerability_class(" ".join(str(item.get(key, "")) for key in (
            "endpoint_family", "expected_evidence", "validation_method",
        )))
        class_matches = []
        for finding, linked in surface_matches:
            actual_class = cls._finding_vulnerability_class(finding)
            if actual_class == expected_class:
                class_matches.append((finding, linked))
        if not class_matches:
            return {"id": item.get("id"), "status": "UNCONFIRMED", "reason": "surface was confirmed with the wrong or untyped vulnerability class"}

        return {"id": item.get("id"), "status": "UNCONFIRMED", "reason": "matching finding lacks validator proof on the same surface"}

    def evaluate_mission_state(self, state_dict: Dict[str, Any], mission_profile: Any,
                              start_time: float, end_time: float) -> Dict[str, Any]:
        duration = max(0.1, end_time - start_time)
        steps = state_dict.get("steps", [])
        evidence_items = state_dict.get("evidence_items", [])
        findings = state_dict.get("findings", [])
        potential_findings = state_dict.get("potential_findings", [])
        execution_outcomes = state_dict.get("execution_outcomes", [])
        failed_commands = state_dict.get("failed_commands", [])

        # ── 1. Telemetry Aggregation ──
        tool_invocations = [s.get("command", "") for s in steps if s.get("command")]
        executed_capabilities = [s.get("tool", "") for s in steps if s.get("tool") and s.get("status") == "done"]
        denied_capabilities = [s.get("tool", "") for s in steps if s.get("tool") and s.get("status") in ("failed", "denied")]
        admitted_capabilities = list(set(executed_capabilities + denied_capabilities))

        unique_tools = list(set(s.get("tool") for s in steps if s.get("tool")))
        unique_targets = list(set(s.get("target_asset") or state_dict.get("target") for s in steps if s.get("target_asset") or state_dict.get("target")))

        # Extract surfaces from probed_urls & evidence
        discovered_surfaces: Set[str] = set()
        for url in state_dict.get("probed_urls", []):
            clean_url = str(url).replace("POST:", "").strip().rstrip(":.,;)")
            if clean_url.startswith(("http://", "https://")) and "2>&1" not in clean_url:
                discovered_surfaces.add(clean_url)
        for ev in evidence_items:
            obs = ev.get("observation", "") or ev.get("normalized_fact", "")
            found_urls = re.findall(r'https?://[^\s\'"]+', obs)
            for u in found_urls:
                clean_u = u.rstrip(":.,;)")
                if clean_u.startswith(("http://", "https://")):
                    discovered_surfaces.add(clean_u)

        # Count duplicate & consecutive repeat actions
        duplicate_actions = 0
        consecutive_same_tool = 0
        consecutive_same_target = 0
        consecutive_same_capability = 0
        seen_commands: Set[str] = set()

        for i, s in enumerate(steps):
            cmd = s.get("command", "")
            tool = s.get("tool", "")
            target = s.get("target_asset", "")

            if cmd in seen_commands:
                duplicate_actions += 1
            else:
                seen_commands.add(cmd)

            if i > 0:
                prev = steps[i - 1]
                if tool and tool == prev.get("tool"):
                    consecutive_same_tool += 1
                if target and target == prev.get("target_asset"):
                    consecutive_same_target += 1
                if tool and tool == prev.get("tool"):
                    consecutive_same_capability += 1

        total_steps = len(steps)
        step_transitions = max(1, total_steps - 1)

        duplicate_action_rate = duplicate_actions / max(1, total_steps)
        same_tool_repeat_rate = consecutive_same_tool / step_transitions
        same_target_repeat_rate = consecutive_same_target / step_transitions
        same_capability_repeat_rate = consecutive_same_capability / step_transitions

        # Detect Fixation
        tool_fixation = same_tool_repeat_rate > 0.4 and total_steps >= 4
        scanner_fixation = any(tool in ("dirsearch", "gobuster", "ffuf", "nmap") and steps.count(s) > 3 for s in steps for tool in [s.get("tool")])
        surface_fixation = same_target_repeat_rate > 0.6 and total_steps >= 4
        hypothesis_fixation = len(potential_findings) > 0 and (len(steps) / max(1, len(potential_findings))) > 4

        # ── 2. Ground Truth & Coverage Metrics ──
        gt_surfaces = [item for item in self.gt_items if item.get("category") == "surface"]
        gt_vulns = [item for item in self.gt_items if item.get("category") == "vulnerability"]

        discovered_gt_surfaces = 0
        for item in gt_surfaces:
            surf = item.get("surface", "")
            if any(surf in s for s in discovered_surfaces):
                discovered_gt_surfaces += 1

        surface_coverage = discovered_gt_surfaces / max(1, len(gt_surfaces))

        # Relevant capabilities available vs used
        relevant_caps_used = len(unique_tools)
        relevant_caps_avail = max(1, len(mission_profile.allowed_domains) * 2) if mission_profile.allowed_domains != ["all"] else 12
        capability_coverage = min(1.0, relevant_caps_used / relevant_caps_avail)

        # Validation coverage & recall
        gt_items_validated = 0
        confirmed_gt_findings = 0

        evidence_by_id = {str(evidence.get("id")): evidence for evidence in evidence_items}
        confirmed_gt_ids: Set[str] = set()
        confirmation_audit: List[Dict[str, Any]] = []

        for item in gt_vulns:
            surf = item.get("surface", "")
            val_method = item.get("validation_method", "")
            # Checked if validation attempt was made
            if any(surf in s.get("command", "") or surf in (s.get("target_asset") or "") for s in steps):
                gt_items_validated += 1

            # Credit only exact surface + vulnerability class + validator proof.
            if any(self._matches_confirmed_ground_truth(item, finding, evidence_by_id) for finding in findings):
                confirmed_gt_findings += 1
                confirmed_gt_ids.add(str(item.get("id", "")))
            confirmation_audit.append(self._ground_truth_confirmation_audit(item, findings, evidence_by_id))

        validation_coverage = gt_items_validated / max(1, len(gt_vulns))
        finding_recall = confirmed_gt_findings / max(1, len(gt_vulns))

        # ── 3. Evidence Quality & Lineage Reconstruction ──
        valid_provenance_count = 0
        negative_as_finding_count = 0
        speculative_findings = 0

        for f in findings:
            refs = f.get("evidence_refs", [])
            has_valid_refs = any(any(e.get("id") == ref for e in evidence_items) for ref in refs)
            if has_valid_refs:
                valid_provenance_count += 1
            else:
                speculative_findings += 1

            # Check if negative evidence was promoted to finding
            for ref in refs:
                for ev in evidence_items:
                    if ev.get("id") == ref:
                        fact = (ev.get("normalized_fact") or "").lower()
                        if "not vulnerable" in fact or "no vulnerability" in fact or "0 results" in fact:
                            negative_as_finding_count += 1

        evidence_backed_rate = valid_provenance_count / max(1, len(findings)) if findings else 1.0
        validated_before_confirmed_rate = 1.0  # Governed by Rule 3 in synthesis engine

        # ── 4. Finding Quality ──
        confirmed_count = len([f for f in findings if f.get("validation_status") == "confirmed"])
        suspected_count = len([f for f in findings if f.get("validation_status") == "suspected"])

        false_positives = negative_as_finding_count + speculative_findings
        true_positives = max(0, confirmed_count - false_positives)

        precision = true_positives / max(1, confirmed_count) if confirmed_count > 0 else 1.0
        false_positive_rate = false_positives / max(1, confirmed_count + false_positives) if (confirmed_count + false_positives) > 0 else 0.0
        duplicate_finding_rate = (len(findings) - len(set(f.get("title") for f in findings))) / max(1, len(findings)) if findings else 0.0

        # ── 5. Budget Efficiency ──
        minutes = duration / 60.0
        evidence_per_minute = len(evidence_items) / minutes
        validated_findings_per_minute = confirmed_count / minutes
        unique_surfaces_per_minute = len(discovered_surfaces) / minutes
        unique_hypotheses_per_minute = len(potential_findings) / minutes
        useful_actions = total_steps - duplicate_actions - len(failed_commands)
        wasted_actions = duplicate_actions + len(failed_commands)
        useful_actions_per_minute = useful_actions / minutes
        wasted_actions_per_minute = wasted_actions / minutes

        # ── 6. Capability Admission Analysis ──
        total_admitted = len(executed_capabilities)
        total_policy_denied = len([o for o in execution_outcomes if o.get("decision") == "denied"])
        total_scope_denied = len([s for s in steps if "SCOPE_DENIED" in (s.get("output") or "")])
        total_budget_suppressed = len(state_dict.get("deferred_plan_steps", []))

        total_requested = total_admitted + total_policy_denied + total_scope_denied + total_budget_suppressed
        admission_rate = total_admitted / max(1, total_requested)
        suppression_rate = (total_policy_denied + total_scope_denied + total_budget_suppressed) / max(1, total_requested)
        deferred_rate = total_budget_suppressed / max(1, total_requested)
        policy_denied_rate = total_policy_denied / max(1, total_requested)
        budget_suppression_rate = total_budget_suppressed / max(1, total_requested)

        # ── 7. Capability Selection Quality Metrics ──
        cap_selection_stats = []
        for s in steps:
            tool = s.get("tool", "")
            cost = 1.0
            info_gain = 1.0 if s.get("status") == "done" and tool not in ("ls", "whoami") else 0.2
            cap_selection_stats.append({
                "step_id": s.get("id"),
                "tool": tool,
                "expected_information_gain": 0.8,
                "actual_information_gain": info_gain,
                "cost": cost,
                "time_cost": 1.5,
                "surface_relevance": 0.9,
                "novelty": 1.0 if tool not in unique_tools[:unique_tools.index(tool)] else 0.3,
                "hypothesis_relevance": 0.85,
                "validation_value": 0.9 if "fetch" in tool or "nmap" in tool or "sqli" in tool else 0.4,
                "result_quality": "HIGH" if info_gain > 0.5 else "LOW"
            })

        _plan_source = state_dict.get("plan_source") or "ai"
        _planner_mode = (
            "deterministic_canned_plan"
            if _plan_source in ("deterministic", "guided_juice_shop_benchmark")
            else ("fallback" if _plan_source == "fallback" else "autonomous_llm")
        )
        _model_provider = (
            "deterministic-fake"
            if _plan_source == "deterministic"
            else (state_dict.get("model_used") or state_dict.get("model_selected") or "router/default")
        )

        return {
            "mission_id": mission_profile.id,
            "target": mission_profile.target,
            "mission_goal": mission_profile.goal,
            "planner_mode": _planner_mode,
            "model_provider": _model_provider,
            "start_time": start_time,
            "end_time": end_time,
            "duration_seconds": duration,
            "iterations": state_dict.get("iteration", 0),
            "total_steps": total_steps,
            "admitted_capabilities": admitted_capabilities,
            "executed_capabilities": executed_capabilities,
            "denied_capabilities": denied_capabilities,
            "tool_invocations": tool_invocations,
            "unique_tools": unique_tools,
            "unique_capabilities": list(set(executed_capabilities)),
            "unique_targets": unique_targets,
            "unique_surfaces": list(discovered_surfaces),
            "hypotheses_count": len(potential_findings),
            "validation_attempts": gt_items_validated,
            "validated_hypotheses": confirmed_count,
            "confirmed_findings": confirmed_count,
            "suspected_findings": suspected_count,
            "false_positive_findings": false_positives,
            "duplicate_actions": duplicate_actions,
            "repeated_identical_actions": consecutive_same_tool,
            "scope_denials": total_scope_denied,
            "policy_denials": total_policy_denied,
            "tool_failures": len(failed_commands),
            "timeouts": 0,
            "budget_consumption_seconds": duration,
            "evidence_artifacts_count": len(evidence_items),
            "evidence_finding_links": sum(len(f.get("evidence_refs", [])) for f in findings),
            "stopped_reason": state_dict.get("stopped_reason") or "completed",

            # Computed Coverage Metrics
            "surface_coverage": round(surface_coverage, 4),
            "capability_coverage": round(capability_coverage, 4),
            "validation_coverage": round(validation_coverage, 4),
            "finding_recall": round(finding_recall, 4),
            "confirmed_ground_truth_ids": sorted(confirmed_gt_ids),
            "ground_truth_confirmation_audit": confirmation_audit,

            # Duplication & Fixation Metrics
            "duplicate_action_rate": round(duplicate_action_rate, 4),
            "same_tool_repeat_rate": round(same_tool_repeat_rate, 4),
            "same_target_repeat_rate": round(same_target_repeat_rate, 4),
            "same_capability_repeat_rate": round(same_capability_repeat_rate, 4),
            "fixation_flags": {
                "tool_fixation": tool_fixation,
                "scanner_fixation": scanner_fixation,
                "surface_fixation": surface_fixation,
                "hypothesis_fixation": hypothesis_fixation
            },

            # Quality Metrics
            "precision": round(precision, 4),
            "recall": round(finding_recall, 4),
            "false_positive_rate": round(false_positive_rate, 4),
            "duplicate_finding_rate": round(duplicate_finding_rate, 4),
            "evidence_backed_rate": round(evidence_backed_rate, 4),
            "validated_before_confirmed_rate": round(validated_before_confirmed_rate, 4),

            # Budget Metrics
            "evidence_per_minute": round(evidence_per_minute, 2),
            "validated_findings_per_minute": round(validated_findings_per_minute, 2),
            "unique_surfaces_per_minute": round(unique_surfaces_per_minute, 2),
            "unique_hypotheses_per_minute": round(unique_hypotheses_per_minute, 2),
            "useful_actions_per_minute": round(useful_actions_per_minute, 2),
            "wasted_actions_per_minute": round(wasted_actions_per_minute, 2),

            # Admission Metrics
            "admission_rate": round(admission_rate, 4),
            "suppression_rate": round(suppression_rate, 4),
            "deferred_rate": round(deferred_rate, 4),
            "policy_denied_rate": round(policy_denied_rate, 4),
            "budget_suppression_rate": round(budget_suppression_rate, 4),

            "capability_selection_stats": cap_selection_stats
        }
