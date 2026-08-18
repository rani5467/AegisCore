"""P4-C mission planner: validation-first, evidence-backed mission execution.

The planner owns the full ReAct mission loop:

* ``create_initial_plan`` — model-generated plan via the provider router,
  with a deterministic fallback when no provider is available (never silent).
* ``execute_step`` — typed-command execution through the security gate
  (CommandProposal -> validate_exec_request -> exec_gate), P3-B failed-
  strategy memory with duplicate prevention, P4-C per-tool budget cap,
  deterministic evidence/flag capture and plateau tracking.
* ``reflect`` — LLM reflection over structured context (objective phase,
  potential findings, budget status, mission scope, execution policy,
  strategy memory, available capabilities). Early completion is blocked
  while high-confidence candidates remain unvalidated (P4-C.2).
* ``run_mission`` — the mission loop: loop-top time-budget and confirmation
  checks, cheap probe insertion, the deterministic validation chain
  (P4-C.2: inserted validation steps execute immediately with NO
  intervening reflection), then reflection. MIN_ITERATIONS, plateau and
  iteration caps bound the loop.
"""
import asyncio
import hashlib
import inspect
import json
import logging
import re
import shlex
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.core.command_proposal import proposal_from_command_string
from app.core.config import (
    HITL_APPROVAL_REQUIRED,
    HEXSTRIKE_PRIMARY_MODEL,
    MCP_BRIDGE_ENABLED,
    NEXUS_MAX_ITERATIONS,
    TOOL_MAX_EXECUTION_SECONDS,
)
from app.core import config as _config
from app.core.exec_gate import ExecRequest, GateDenied, exec_gate, validate_exec_request
from app.nexus.capabilities import TOOL_CATEGORIES
from app.nexus.capability_ranking import render_capability_prompt_stateful
from app.nexus.evidence import EvidenceStore, sync_state_evidence
from app.nexus.execution_outcome import (
    ALTERNATIVES,
    ExecutionOutcome,
    FailedStrategyMemory,
    FailureType,
    MissionContext,
    outcome_from_denial,
    outcome_from_result,
)
from app.nexus.memory_compressor import MemoryCompressor
from app.nexus.models import MissionState, MissionStep
from app.nexus.models_validated import MissionPlan, ReflectionResult
from app.nexus.observer import observe
from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT
from app.nexus.router import (
    generate_ai_response,
    generate_validated,
    get_model_name,
    route_task,
)
from app.nexus.synthesis import synthesize_findings
from app.nexus.validation import (
    budget_status_render,
    candidate_render,
    capture_flags,
    cheap_validation_probe,
    confirmed_vulnerability,
    estimated_next_step_cost,
    extract_endpoint_facts,
    next_validation_step,
    objective_requirements,
    objective_requirements_met,
    pending_validation_candidates,
    queued_validation_step,
    remaining_mission_time,
    update_objective_phase,
    update_potential_findings,
    validation_result_facts,
)
from app.nexus.validation_intent import (
    http_request_post_argv,
    local_fetch_post_argv,
    rewrite_blocked_http_argv,
)

logger = logging.getLogger(__name__)

MIN_ITERATIONS = 3


async def _default_callback(event: str, data: dict):
    pass


def extract_json(text: str) -> str:
    """Robustly extracts the first JSON object from a string."""
    if not text:
        return ""
    text = text.strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        return text[start : end + 1]
    return text


def _generate_fallback_plan(goal: str, target: str) -> List[Dict[str, Any]]:
    """Generate a safe default plan when AI models are unavailable."""
    goal_lower = goal.lower()
    steps: List[Dict[str, Any]] = []

    ssh_user = None
    ssh_pass = None
    ssh_host = None
    ssh_port = "22"
    tcp_port = None
    tcp_host = None

    ssh_match = re.search(r"ssh.*?(\w+@[\w.-]+)", goal)
    if ssh_match:
        parts = ssh_match.group(1).split("@")
        if len(parts) == 2:
            ssh_user = parts[0]
            ssh_host = parts[1]

    import os as _os

    if not ssh_host:
        ssh_host = _os.environ.get("HEXSTRIKE_FALLBACK_SSH_HOST")
    if not ssh_user:
        ssh_user = _os.environ.get("HEXSTRIKE_FALLBACK_SSH_USER")
    if not ssh_pass:
        ssh_pass = _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PASS")
    ssh_port = _os.environ.get("HEXSTRIKE_FALLBACK_SSH_PORT", "22")

    if ssh_port != "22":
        port_match = re.search(r"Port\s*(\d{4,5})", goal)
        if port_match:
            ssh_port = port_match.group(1)

    port_match = re.search(r"Port\s*(\d{4,5})", goal)
    if port_match:
        tcp_port = port_match.group(1)
        tcp_host = ssh_host

    port_match2 = re.search(r"port\s*(\d{4,5})", goal_lower)
    if port_match2 and not tcp_port:
        tcp_port = port_match2.group(1)
        tcp_host = ssh_host

    import string as _s

    password_match = re.search(r"[Pp]assword\s+(\S+)", goal)
    if password_match:
        ssh_pass = password_match.group(1).rstrip(_s.punctuation)

    if ssh_user and ssh_host and ("ssh" in goal_lower or target not in ("", "127.0.0.1")):
        steps.append({
            "id": 1,
            "description": "List files on remote host via SSH",
            "tool": "sshpass",
            "command": f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no -p {ssh_port} {ssh_user}@{ssh_host} 'ls -la'",
        })
        steps.append({
            "id": 2,
            "description": "Read source code or check binary properties",
            "tool": "sshpass",
            "command": f"sshpass -p '{ssh_pass}' ssh -o StrictHostKeyChecking=no -p {ssh_port} {ssh_user}@{ssh_host} 'cat *.c 2>/dev/null || echo No .c files; cat Makefile 2>/dev/null; file ch93 2>/dev/null; checksec --file=ch93 2>/dev/null'",
        })

    if tcp_port and tcp_host:
        steps.append({
            "id": len(steps) + 1,
            "description": f"Connect to TCP service on {tcp_host}:{tcp_port} and examine the protocol",
            "tool": "python3",
            "command": f"python3 -c \"import socket;s=socket.socket();s.settimeout(5);s.connect(('{tcp_host}',{tcp_port}));print(s.recv(4096).decode(errors='replace'));s.close()\"",
        })
        steps.append({
            "id": len(steps) + 1,
            "description": f"Multi-step interaction with the TCP service on port {tcp_port}",
            "tool": "tcp_interact",
            "command": f'tcp_interact {tcp_host} {tcp_port} [{{"send": "test\\n", "expect": ">> ", "timeout": 5}}] 10',
        })
    elif "challenge" in goal_lower or "root-me" in goal_lower:
        _host = ssh_host or "challenge04.root-me.org"
        steps.append({
            "id": len(steps) + 1,
            "description": "Probe TCP service on standard CTF port 61093",
            "tool": "python3",
            "command": f"python3 -c \"import socket;s=socket.socket();s.settimeout(5);s.connect(('{_host}',61093));print(s.recv(4096).decode(errors='replace'));s.close()\"",
        })
        steps.append({
            "id": len(steps) + 1,
            "description": "Connect to CTF service with test input",
            "tool": "tcp_interact",
            "command": f'tcp_interact {_host} 61093 [{{"send": "test\\n", "expect": ">> ", "timeout": 5}}] 10',
        })

    if steps:
        return steps
    _tgt = " ".join(target.split()) if target else "127.0.0.1"
    return [
        {"id": 1, "description": "Basic reconnaissance: scan network/host",
         "tool": "ping", "command": f"ping -c 1 {_tgt}"},
        {"id": 2, "description": "Check local system information",
         "tool": "ip", "command": "ip addr show 2>/dev/null || ifconfig"},
    ]


_ai_analysis_global: Optional[str] = None


def set_ai_analysis(analysis: str):
    global _ai_analysis_global
    _ai_analysis_global = analysis


def get_ai_analysis() -> str:
    return _ai_analysis_global or ""


DIAGNOSTIC_KEYWORDS = [
    "what is your", "what are your", "tell me about yourself",
    "maximum context", "context window", "how many tokens",
    "what models", "list every tool", "max iteration",
    "max length", "rate limit", "environment variable",
    "list all", "your capacity", "your limits", "your max",
    "can you execute", "how many concurrent",
]


# ── Module-level helpers (P4-C / P5-C / P6-F contracts) ──────────────────────

def _apply_mission_context(state: MissionState, target: Optional[str]) -> None:
    """Record the target's operational context (scope, network mode) on the
    state without clobbering an existing context (P6-F blackbox contract)."""
    if state.mission_context:
        return
    try:
        state.mission_context = MissionContext.from_target(target or "").to_dict()
    except Exception:
        state.mission_context = {}


def _mission_scope_allowed(step: MissionStep, state: MissionState) -> Tuple[bool, str]:
    """P5-C scope guard: filesystem tools may only touch the mission target's
    files when the goal explicitly hints at local-file analysis."""
    _FILESYSTEM_TOOLS = {
        "ls", "cat", "head", "tail", "strings", "file", "find", "grep", "sed",
        "awk", "objdump", "readelf", "checksec", "tar", "unzip", "base64",
        "xxd", "hexdump", "stat", "du", "tree", "dd", "sha256sum", "md5sum",
        "exiftool", "binwalk", "foremost",
    }
    _PROTECTED_PATH_MARKERS = ("/home/", "/root/", "/etc/", "/var/", "/usr/",
                               "/opt/", "/boot/", "/srv/", "/tmp/")
    _SCOPE_HINT_KEYWORDS = ("download", "binary", "analyze the file",
                            "source code", "pcap", "hash", "forensic",
                            "challenge file", "local file", "examine the file",
                            "challenge binary", "inspect the file")
    if not step.command:
        return True, ""
    parts = shlex.split(step.command)
    tool = parts[0] if parts else (step.tool or "")
    if tool not in _FILESYSTEM_TOOLS:
        return True, ""
    goal = (state.goal or "").lower()
    if any(h in goal for h in _SCOPE_HINT_KEYWORDS):
        return True, ""
    _target = (state.target or "").strip()
    _remote = _target and _target not in ("127.0.0.1", "localhost",
                                          "local_ctf_challenge")
    if _remote:
        return False, ("[SCOPE_DENIED] local filesystem access is outside this "
                       "remote-target mission; stay on the mission target.")
    if any(m in (step.command or "") for m in _PROTECTED_PATH_MARKERS):
        return False, ("[SCOPE_DENIED] host filesystem access is outside this "
                       "mission's scope; stay within the mission target.")
    return True, ""


def _pending_validation(state: MissionState) -> Optional[MissionStep]:
    """The next deterministic validation step: an already-queued probe or
    validation step is authoritative; otherwise generate one for the top
    pending candidate (P4-C.2)."""
    queued = queued_validation_step(state)
    if queued is not None:
        return queued
    pending = pending_validation_candidates(state)
    if not pending:
        return None
    return next_validation_step(state, pending[0])


def plateau_stop_triggered(state: MissionState,
                           min_iterations: int = MIN_ITERATIONS) -> bool:
    """Stop when the mission is stuck producing no new evidence."""
    return int(getattr(state, "plateau_streak", 0)) >= 3 and int(
        getattr(state, "iteration", 0)) >= min_iterations


def finalize_mission_status(state: MissionState) -> None:
    """Settle the final mission status when the loop ended without an explicit
    verdict: preserved failures/explicit-incompletes, never an unearned
    COMPLETE (P4-B.9 / P5-C DEFECT 3)."""
    if state.status in ("failed", "complete"):
        return
    if state.status == "incomplete" and state.stopped_reason:
        return
    reqs = objective_requirements(state)
    if reqs and not objective_requirements_met(state):
        state.status = "incomplete"
        state.stopped_reason = "plan_exhausted"
        return
    if objective_requirements_met(state) and (
            reqs or state.completed_objectives or state.flags_captured
            or confirmed_vulnerability(state) is not None):
        state.status = "complete"
        state.stopped_reason = "objective_achieved"
        return
    state.status = "incomplete"
    state.stopped_reason = "plan_exhausted"


class Planner:
    """ReAct mission planner with validation-first execution."""

    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback or _default_callback
        self.memory_compressor = MemoryCompressor()
        self.evidence_store = EvidenceStore()
        self.failed_memory = FailedStrategyMemory()

    # ── callback plumbing (supports sync and async callbacks) ────────────────
    async def _emit(self, event: str, payload: dict):
        try:
            res = self.callback(event, payload)
            if inspect.isawaitable(res):
                await res
        except Exception:
            logger.warning("planner callback failed for %s", event, exc_info=True)

    async def _emit_status(self, status: str, message: str = ""):
        payload = {"status": status}
        if message:
            payload["message"] = message
        await self._emit("status", payload)

    # ── plan generation ───────────────────────────────────────────────────────
    async def create_initial_plan(self, goal: str, target: str) -> MissionState:
        state = MissionState(goal=goal, target=target, status="planning")
        _apply_mission_context(state, target)

        from app.nexus import router as _router
        from app.services.local_gemma_agent import get_candidate_models
        from app.services.provider_router import get_router

        try:
            try:
                candidates = get_candidate_models()
                ordered = await get_router().select_models(candidates)
                model = ordered[0] if ordered else _config.HEXSTRIKE_PRIMARY_MODEL
            except Exception as _router_err:
                model = _config.HEXSTRIKE_PRIMARY_MODEL
            state.model_selected = model

            try:
                recommendations = _router.get_tactical_recommendations(goal)
            except Exception:
                recommendations = {"tools": [], "strategy": ""}
            rec_text = (f"\nTactical Recommendations (Use these if applicable): "
                        f"{', '.join(recommendations['tools'])}\n"
                        f"Strategy: {recommendations['strategy']}")

            skill_summaries = ""
            try:
                from app.nexus.skills_loader import skills_loader
                skill_summaries = skills_loader.get_skill_summaries(goal)
            except Exception:
                pass
            script_suggestions = ""
            try:
                from app.nexus.skill_dispatcher import get_script_suggestions
                script_suggestions = get_script_suggestions(goal, target)
            except Exception:
                pass

            goal_lower = goal.lower()
            _scan_mode_section = ""
            if any(kw in goal_lower for kw in
                   ["scan", "recon", "enumeration", "discover", "port", "service", "nmap"]):
                if any(kw in goal_lower for kw in ["deep", "full", "exhaustive", "maximum", "complete"]):
                    _scan_mode = "deep"
                elif any(kw in goal_lower for kw in ["quick", "fast", "rapid", "light", "basic"]):
                    _scan_mode = "quick"
                else:
                    _scan_mode = "standard"
                try:
                    from app.nexus.skills_loader import skills_loader
                    scan_playbook = skills_loader.extract_playbook_section(
                        f"scan-mode-{_scan_mode}", "## Methodology")
                    if scan_playbook:
                        _scan_mode_section = (f"\n\n--- SCAN MODE: {_scan_mode.upper()} ---\n"
                                              f"Follow this methodology:\n{scan_playbook}\n")
                except Exception:
                    pass

            _past_techniques = ""
            try:
                from app.nexus.memory import get_technique_summary
                _past_techniques = get_technique_summary(goal)
            except Exception:
                pass

            ai_analysis = get_ai_analysis()
            analysis_section = (f"\n\nPRELIMINARY AI ANALYSIS (use this to understand "
                                f"the vulnerability):\n{ai_analysis[:2000]}\n"
                                if ai_analysis else "")

            _tcp_guidance = (
                "\n\nTCP INTERACTION GUIDANCE:\n"
                "For services that require multi-step protocol interaction "
                "(send-prompt -> wait-for-response -> send-next -> ...):\n"
                "  - Use `tcp_interact <host> <port> '<steps_json>' [timeout]`\n"
                "  - Each step: send data, then wait for 'expect' string before proceeding.\n"
                "  - Wrap JSON in single quotes so it stays as one argument.\n"
                "  - For simple send-receive, use python3 -c one-liners.\n"
            )

            prompt = (f"Goal: {goal}\nTarget: {target}{rec_text}\n\n"
                      f"{skill_summaries}\n{script_suggestions}{analysis_section}"
                      f"{_past_techniques}{_tcp_guidance}{_scan_mode_section}\n\n"
                      "Generate a plan with the tools available. Use the AI analysis "
                      "above to understand the vulnerability before generating steps.")

            plan = await generate_validated(model, prompt, MissionPlan,
                                            system=E4B_PLANNER_PROMPT)
            if plan is None:
                raise ValueError("model returned no plan")
            steps_data = [s.model_dump() for s in plan.steps]

            try:
                from app.nexus.memory import is_asset_authorized
                is_auth = is_asset_authorized(target)
                is_complex_tactical = _router.score_complexity(goal) > 50
                if not is_auth and is_complex_tactical and target != "local_ctf_challenge":
                    steps_data.insert(0, {
                        "description": f"Asset Discovery and Authorization for {target}",
                        "tool": "nmap",
                        "command": f"nmap -sn {shlex.quote(target)}",
                    })
            except Exception:
                pass

            for i, s in enumerate(steps_data):
                s["id"] = i + 1
                state.steps.append(MissionStep(**s))
            state.plan_source = "ai"
            state.model_used = model
        except Exception as e:
            logger.error("AI plan generation failed: %s. Using fallback plan.", e)
            state.plan_source = "fallback"
            state.ai_error = str(e)
            state.model_used = _config.HEXSTRIKE_PRIMARY_MODEL
            for s in _generate_fallback_plan(goal, target):
                state.steps.append(MissionStep(**s))
        return state

    # ── step execution ────────────────────────────────────────────────────────
    async def _fail_step(self, step: MissionStep, state: MissionState,
                         outcome: ExecutionOutcome, prefix: str = "") -> None:
        step.status = "failed"
        step.outcome = outcome.to_dict()
        lines = [prefix] if prefix else []
        if outcome.stderr:
            lines.append(outcome.stderr)
        step.output = " ".join(lines).strip() or "[DENIED]"
        if step.command:
            state.failed_commands.append(step.command)
        state.execution_outcomes.append(outcome.to_dict())
        await self._emit("step_end", {
            "step_id": step.id, "status": step.status, "output": step.output,
            "command": step.command, "outcome": step.outcome,
        })

    def _memory_blocked(self, tool: str, argv: List[str],
                        target: str) -> Optional[ExecutionOutcome]:
        """Reconstruct the blocked outcome from strategy memory when a
        non-retryable strategy for the same tool+target was already tried."""
        probe = ExecutionOutcome(tool=tool, argv=list(argv or []),
                                 target=target or "", success=False,
                                 decision="denied",
                                 failure_type=FailureType.UNKNOWN_FAILURE)
        if not self.failed_memory.repeat_of_any(probe):
            return None
        for key, entry in reversed(list(self.failed_memory._entries.items())):
            if entry.get("retryable"):
                continue
            if key[0] == tool and (key[2] == target or key[2] == "" or target == ""):
                ftype = entry.get("failure_type", "UNKNOWN_FAILURE")
                return ExecutionOutcome(
                    tool=tool, argv=list(argv or []),
                    target=entry.get("target") or target or "",
                    success=False, decision="denied",
                    failure_type=FailureType(ftype),
                    policy_rule=entry.get("policy_rule", ""),
                    retryable=False,
                    alternatives=ALTERNATIVES.get(ftype, []),
                )
        return None

    async def execute_step(self, step: MissionStep, state: MissionState):
        state.status = "executing"
        step.status = "running"
        _rewrite_unobtained_sshpass_password(step, state)
        await self._emit("step_start", {
            "step_id": step.id, "command": step.command, "tool": step.tool})

        if not step.command:
            step.status = "failed"
            step.output = "No command provided for step."
            await self._emit("step_end", {
                "step_id": step.id, "status": step.status, "output": step.output,
                "command": step.command})
            return

        # ── 1) typed argv resolution ──
        argv: Optional[List[str]] = None
        for rederiver in (local_fetch_post_argv, http_request_post_argv):
            try:
                argv = rederiver(step.command)
            except Exception:
                argv = None
            if argv:
                break
        if not argv:
            try:
                argv = rewrite_blocked_http_argv(step.command, state.target or "")
            except Exception:
                argv = None
        if not argv:
            try:
                proposal = proposal_from_command_string(
                    step.command, target=state.target,
                    reason=step.description or f"mission step {step.id}",
                    source="planner")
                argv = proposal.argv
            except GateDenied as e:
                await self._fail_step(
                    step, state,
                    outcome_from_denial(e, argv=shlex.split(step.command) or ["unknown"],
                                        target=state.target or "", source="planner"),
                    prefix="[GATE]")
                return

        if not argv:
            step.status = "failed"
            step.output = "[UNPARSEABLE] command produced no argv"
            await self._emit("step_end", {
                "step_id": step.id, "status": step.status, "output": step.output,
                "command": step.command})
            return

        tool = argv[0]
        if tool != step.tool:
            step.tool = tool

        # ── 2) unknown-tool preflight (no validate, no gate) ──
        if tool not in TOOL_CATEGORIES:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.POLICY_DENIED,
                policy_rule="UNKNOWN_TOOL", retryable=False,
                alternatives=ALTERNATIVES.get(FailureType.POLICY_DENIED.value, []))
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome,
                                  prefix=f"[UNKNOWN TOOL] tool '{tool}' is not an approved capability")
            return

        # ── 3) per-tool execution cap (pure arithmetic — NO clock reads) ──
        used = float(state.tool_durations.get(tool, 0.0))
        est = estimated_next_step_cost(state, tool)
        if used + est > TOOL_MAX_EXECUTION_SECONDS:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.TIMEOUT,
                policy_rule="TIME_BUDGET", retryable=False,
                alternatives=ALTERNATIVES.get(FailureType.TIMEOUT.value, []))
            self.failed_memory.remember(outcome)
            await self._fail_step(
                step, state, outcome,
                prefix=f"[TIME BUDGET] tool '{tool}' would consume {used + est:.0f}s "
                       f"vs per-tool cap {TOOL_MAX_EXECUTION_SECONDS:.0f}s")
            return

        # ── 4) P3-B strategy-memory preflight (hard block before the gate) ──
        blocked = self._memory_blocked(tool, argv, state.target or "")
        if blocked is not None:
            self.failed_memory.repeat_blocked(blocked)
            await self._fail_step(
                step, state, blocked,
                prefix="[STRATEGY BLOCKED] repeat of a previously failed strategy")
            return

        exec_request = ExecRequest(
            argv=argv, source="planner", user="planner",
            target=state.target or "",
            reason=step.description or f"mission step {step.id}",
            timeout=120,
        )

        # ── 5) typed-argv validation (CommandProposal path) ──
        try:
            validate_exec_request(exec_request)
        except GateDenied as e:
            outcome = outcome_from_denial(e, argv=argv, target=state.target or "",
                                          source="planner")
            if self.failed_memory.repeat_blocked(outcome):
                await self._fail_step(step, state, outcome,
                                      prefix="[STRATEGY BLOCKED] repeat of a denied strategy")
                return
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome, prefix="[GATE]")
            return

        # ── 6) security gate ──
        result: Dict[str, Any] = {}
        outcome: Optional[ExecutionOutcome] = None
        try:
            result = await exec_gate(exec_request, callback=self.callback)
            result = result or {}
            outcome = outcome_from_result(result, argv=argv,
                                          target=state.target or "",
                                          risk_class="unknown", source="planner")
        except GateDenied as e:
            outcome = outcome_from_denial(e, argv=argv, target=state.target or "",
                                          source="planner")
            if self.failed_memory.repeat_blocked(outcome):
                await self._fail_step(step, state, outcome,
                                      prefix="[STRATEGY BLOCKED]")
                return
            self.failed_memory.remember(outcome)
            await self._fail_step(step, state, outcome, prefix="[GATE]")
            return
        except Exception as e:
            outcome = ExecutionOutcome(
                tool=tool, argv=list(argv), target=state.target or "",
                success=False, decision="denied",
                failure_type=FailureType.UNKNOWN_FAILURE,
                policy_rule="EXECUTION_ERROR", retryable=True,
                alternatives=ALTERNATIVES.get(FailureType.UNKNOWN_FAILURE.value, []))
            result = {"returncode": 1, "stdout": "", "stderr": str(e), "error": str(e)}

        if not outcome.success:
            self.failed_memory.remember(outcome)

        output = (result.get("stdout") or result.get("output")
                  or result.get("stderr") or "")
        step.status = "done" if outcome.success else "failed"
        step.output = output or ""
        step.outcome = outcome.to_dict()
        state.execution_outcomes.append(outcome.to_dict())
        if not outcome.success:
            state.failed_commands.append(step.command)

        # probe/validation dedup bookkeeping
        if outcome.success and tool == "local_http_fetch":
            url = argv[-1] if argv else ""
            if "POST" in argv and ("-m" in argv or "--method" in argv):
                entry = f"POST:{url}"
            else:
                entry = url
            if entry not in state.probed_urls:
                state.probed_urls.append(entry)

        exec_time = float(result.get("execution_time") or result.get("duration") or 0.0)
        state.tool_attempts[tool] = state.tool_attempts.get(tool, 0) + 1
        state.tool_durations[tool] = state.tool_durations.get(tool, 0.0) + exec_time
        state.phase_times[state.objective_phase] = (
            state.phase_times.get(state.objective_phase, 0.0) + exec_time)

        await self._emit("step_end", {
            "step_id": step.id, "status": step.status, "output": step.output,
            "command": step.command, "outcome": step.outcome})

        # ── 7) observe + evidence + findings ──
        state.status = "observing"
        await self._emit_status("observing")
        findings: List[str] = []
        if step.output:
            findings = list(await observe(step.id, tool or "unknown",
                                          step.command or "", step.output,
                                          outcome) or [])
            step.findings = findings
            state.evidence.extend(findings)
            await self._emit("findings", {"step_id": step.id, "findings": findings})

        observations = list(findings)
        observations.extend(extract_endpoint_facts(output, tool))
        for rec in validation_result_facts(output, tool,
                                           evidence_ref=str(step.id)):
            state.validation_results.append(rec)
            observations.append(rec.get("fact", ""))
        new_items, new_facts = self.evidence_store.add(
            str(step.id), tool, state.target or "", observations)
        sync_state_evidence(state, self.evidence_store)

        captured = capture_flags(state, output)
        if captured:
            await self._emit_status("objective", f"Captured {captured} flag token(s)")

        if new_facts == 0:
            state.plateau_streak += 1
        else:
            state.plateau_streak = 0

        update_potential_findings(state)
        update_objective_phase(state)

        # cross-mission technique memory (module-attribute access for tests)
        try:
            from app.nexus import memory
            memory.store_technique(
                challenge_name=(state.goal or "")[:100],
                vulnerability_type="unknown",
                tools_used=[tool],
                exploit_pattern=f"mission step {step.id}",
                commands=[step.command],
                success=outcome.success,
            )
        except Exception:
            pass

    # ── plan/step insertion ───────────────────────────────────────────────────
    async def _insert_probe(self, state: MissionState, step: MissionStep,
                            reason: str = "validation"):
        """Insert a deterministic probe/validation step at the current
        position so it executes next (P4-C.2), announcing the plan update."""
        idx = min(state.current_step, len(state.steps))
        step.id = idx + 1
        state.steps.insert(idx, step)
        await self._emit("plan_updated", {
            "new_steps": [step.model_dump()], "reason": reason})

    async def _append_step(self, state: MissionState, step: MissionStep,
                           reason: str = "reflection"):
        step.id = len(state.steps) + 1
        state.steps.append(step)
        await self._emit("plan_updated", {
            "new_steps": [step.model_dump()], "reason": reason})

    async def reflect(self, state: MissionState) -> bool:
        state.status = "reflecting"
        await self._emit_status("reflecting")

        if confirmed_vulnerability(state) is not None:
            update_objective_phase(state)
            state.status = "complete"
            state.stopped_reason = "vulnerability_confirmed"
            return True

        if not state.steps or state.current_step >= len(state.steps):
            return True

        last_step = state.steps[state.current_step]
        evidence_list = state.evidence[-10:] if len(state.evidence) > 10 else state.evidence
        evidence_text = "\n".join(evidence_list) if evidence_list else "None"
        if len(evidence_text) > 4000:
            try:
                evidence_text = self.memory_compressor.compress_text(
                    evidence_text, max_tokens=2000)
            except Exception:
                evidence_text = evidence_text[-3000:]

        _max_snippet = 3000 if last_step.command and "cat" in last_step.command else 1000
        output_snippet = ((last_step.output[:_max_snippet] + "...")
                          if last_step.output and len(last_step.output) > _max_snippet
                          else (last_step.output or "None"))

        failed_history = ""
        if state.failed_commands:
            failed_history = ("\nFAILED COMMAND HISTORY:\n"
                              + "\n".join(state.failed_commands[-5:]))

        try:
            from app.nexus.skill_dispatcher import get_script_suggestions
            reflection_scripts = get_script_suggestions(state.goal)
        except Exception:
            reflection_scripts = ""

        prompt = REFLECTION_PROMPT.format(
            goal=state.goal,
            evidence=evidence_text + failed_history + reflection_scripts,
            step_id=last_step.id,
            output=output_snippet,
        )

        prompt += f"\n\nCURRENT OBJECTIVE PHASE: {state.objective_phase}"

        pending_candidates = pending_validation_candidates(state)
        prompt += "\n\nPOTENTIAL FINDINGS:\n" + candidate_render(state)

        prompt += "\n\nBUDGET STATUS:\n" + budget_status_render(state)

        prompt += ("\n\nVALIDATION-FIRST RULES:\n"
                   "- Never declare the mission complete while a high-confidence "
                   "potential finding remains unvalidated.\n"
                   "- Run cheap deterministic probes and form validations BEFORE "
                   "long-running scanners.\n"
                   "- A vulnerability is CONFIRMED only with POSITIVE proof: a "
                   "captured flag token or an explicit positive outcome phrase.\n"
                   "- When the same result repeats with no new evidence, switch to "
                   "a DIFFERENT TOOL CLASS.\n"
                   "- Stay within the mission scope; never touch host files outside "
                   "the mission target.")

        if state.plateau_streak >= 2:
            prompt += f"\n\nPlateau streak: {state.plateau_streak}"
            prompt += "\nDIFFERENT TOOL CLASS"

        mc = state.mission_context or {}
        try:
            ctx = MissionContext(**mc).render_for_model()
        except Exception:
            try:
                ctx = MissionContext.from_target(state.target or "127.0.0.1").render_for_model()
            except Exception:
                ctx = "<mission-context> unavailable"
        prompt += "\n\n<mission-context>\n" + ctx

        policy_section = ""
        if last_step.outcome:
            od = last_step.outcome
            try:
                pol = ExecutionOutcome(
                    tool=od.get("tool", "unknown"),
                    argv=od.get("argv", []),
                    target=od.get("target", state.target or ""),
                    success=bool(od.get("success")),
                    stdout=od.get("stdout", ""),
                    stderr=od.get("stderr", ""),
                    failure_type=FailureType(od.get("failure_type", "UNKNOWN_FAILURE")),
                    policy_rule=od.get("policy_rule", ""),
                    retryable=bool(od.get("retryable", True)),
                    alternatives=od.get("alternatives", []),
                    decision=od.get("decision", "denied"),
                )
                policy_section = pol.render_for_model()
            except Exception:
                policy_section = ""
        if policy_section:
            prompt += "\n\n" + policy_section
        else:
            prompt += "\n\n<execution-policy>\ndecision: unknown\n</execution-policy>"

        mem_render = self.failed_memory.render(max_items=8)
        if mem_render:
            prompt += "\n\nSTRATEGY MEMORY:\n" + mem_render

        prompt += ("\n\navailable-capabilities:\n"
                   + render_capability_prompt_stateful(
                       state, scope_localhost=True, max_items=24))

        model_decision = route_task("evaluate mission complete and plan update")
        model_name = get_model_name(model_decision.model)

        raw: Dict[str, Any] = {}
        try:
            res = await generate_ai_response(model_name, prompt, format_type="json")
            if res:
                raw = json.loads(extract_json(res))
        except Exception:
            raw = {}

        reflection = None
        try:
            reflection = await generate_validated(model_name, prompt,
                                                  ReflectionResult, max_retries=1)
        except Exception:
            reflection = None

        mission_complete = bool(getattr(reflection, "mission_complete", False))
        new_steps = list(getattr(reflection, "new_steps", []) or [])

        if mission_complete:
            for pf in pending_validation_candidates(state):
                vs = next_validation_step(state, pf)
                if vs is not None:
                    await self._append_step(state, vs, reason="validation-first override")
                    update_objective_phase(state)
                    return False
            if not objective_requirements_met(state):
                state.status = "incomplete"
                state.stopped_reason = "objective_not_met"
                return True
            state.status = "complete"
            state.stopped_reason = "objective_achieved_by_reflection"
            return True

        next_capability = (getattr(reflection, "next_capability", None)
                           or raw.get("next_capability"))
        arguments = (list(getattr(reflection, "arguments", None) or [])
                     or raw.get("arguments") or [])
        decision = getattr(reflection, "decision", None) or raw.get("decision", "continue")
        if next_capability:
            cmd_parts = [str(next_capability)] + [str(a) for a in arguments]
            command = " ".join(cmd_parts).strip()
            if next_capability in TOOL_CATEGORIES:
                await self._append_step(state, MissionStep(
                    id=0,
                    description=f"{decision} with {next_capability}",
                    tool=next_capability,
                    command=command or next_capability,
                    status="pending"))
            else:
                state.failed_commands.append(command)
                state.tool_attempts[next_capability] = (
                    state.tool_attempts.get(next_capability, 0) + 1)

        if new_steps:
            for s in new_steps:
                sd = s.model_dump()
                await self._append_step(state, MissionStep(
                    id=0,
                    description=sd.get("description", ""),
                    tool=sd.get("tool"),
                    command=sd.get("command"),
                    status="pending"))

        return (state.current_step >= len(state.steps)
                or (state.current_step == len(state.steps) - 1
                    and state.steps[state.current_step].status in ("done", "failed")))


async def run_mission(goal: str, target: str = None,
                      callback: Optional[Callable] = None,
                      ai_analysis: str = "",
                      initial_state: MissionState = None,
                      explicit_mission: bool = False) -> dict:
    """Entry point to run a full validation-first ReAct mission loop."""
    if ai_analysis:
        set_ai_analysis(ai_analysis)

    # Diagnostic gate: system queries are handled conversationally.
    if not explicit_mission and any(kw in goal.lower() for kw in DIAGNOSTIC_KEYWORDS):
        set_ai_analysis("")
        return {
            "status": "rejected",
            "error": ("Diagnostic/system queries about agent capabilities are "
                      "handled conversationally, not via autonomous missions."),
            "goal": goal,
        }

    active_target = target or "127.0.0.1"

    # Reset per-mission model blacklist + router health snapshot.
    from app.nexus.router import reset_model_blacklist
    reset_model_blacklist()
    try:
        from app.services.provider_router import reset_router
        reset_router()
    except Exception:
        pass

    try:
        from app.nexus.executor import set_mission_target as _set_target
        _set_target(active_target)
    except Exception:
        pass

    planner = Planner(callback)
    state = initial_state if initial_state is not None else (
        await planner.create_initial_plan(goal, active_target))

    if state.status == "failed":
        return state.model_dump()

    _apply_mission_context(state, active_target)

    if not state.max_duration or state.max_duration <= 0:
        state.max_duration = 180.0

    # ── HITL: Plan Approval ──
    from app.nexus.enterprise.gate import approval_store
    plan_summary = "\n".join(
        [f"Step {s.id}: {s.description} ({s.command})" for s in state.steps])

    from app.api import ws as _ws
    await _ws.broadcast("nexus_update", {
        "event": "chat_message",
        "data": {"text": f"Mission plan ({len(state.steps)} steps):\n{plan_summary}",
                 "role": "ai"}})

    if HITL_APPROVAL_REQUIRED:
        await planner._emit_status(
            "awaiting_approval", "Mission plan generated. Awaiting supervisor approval.")
        is_approved = await approval_store.request_approval(
            f"PROPOSED MISSION PLAN:\n{plan_summary}", user="planner")
    else:
        await planner._emit_status(
            "awaiting_approval", "Mission plan generated. Auto-approved (HITL disabled).")
        is_approved = True

    if not is_approved:
        state.status = "failed"
        await planner._emit("error", {"error": "Mission Plan REJECTED by supervisor or timed out."})
        return state.model_dump()

    await planner._emit_status("executing", "Mission plan approved. Starting execution.")

    state.start_time = time.time()

    try:
        while True:
            # loop-top time budget (checked BEFORE iteration increment)
            if remaining_mission_time(state) <= 0:
                state.status = "incomplete"
                state.stopped_reason = "time_budget"
                break
            if confirmed_vulnerability(state) is not None:
                state.status = "complete"
                state.stopped_reason = "vulnerability_confirmed"
                break

            state.iteration += 1
            if state.iteration > NEXUS_MAX_ITERATIONS:
                break

            # P5-C scope preflight for the queued step
            if state.current_step < len(state.steps):
                step = state.steps[state.current_step]
                ok, reason = _mission_scope_allowed(step, state)
                if not ok:
                    step.status = "failed"
                    step.output = reason
                    outcome = ExecutionOutcome(
                        tool=step.tool or "unknown",
                        argv=shlex.split(step.command or ""),
                        target=state.target or "", success=False,
                        decision="denied",
                        failure_type=FailureType.PATH_DENIED,
                        policy_rule="SCOPE_DENIED", retryable=False,
                        alternatives=ALTERNATIVES.get(FailureType.PATH_DENIED.value, []))
                    step.outcome = outcome.to_dict()
                    state.execution_outcomes.append(outcome.to_dict())
                    if step.command:
                        state.failed_commands.append(step.command)
                    await planner._emit("step_end", {
                        "step_id": step.id, "status": "failed",
                        "output": step.output, "command": step.command})
                    state.current_step += 1
                    continue

            # loop-top cheap probe (budget-gated, once per URL)
            probe = cheap_validation_probe(state)
            if probe is not None:
                await planner._insert_probe(state, probe)

            # ── P4-C.2: deterministic validation chain (no reflection between) ──
            confirmed_break = False
            while True:
                pv = _pending_validation(state)
                if pv is None:
                    break
                if state.current_step >= len(state.steps) or pv is not state.steps[state.current_step]:
                    await planner._insert_probe(state, pv)
                await planner.execute_step(pv, state)
                state.current_step += 1
                synthesize_findings(state)
                update_potential_findings(state)
                update_objective_phase(state)
                if confirmed_vulnerability(state) is not None:
                    state.status = "complete"
                    state.stopped_reason = "vulnerability_confirmed"
                    confirmed_break = True
                    break
                if remaining_mission_time(state) <= 0:
                    state.status = "incomplete"
                    state.stopped_reason = "time_budget"
                    confirmed_break = True
                    break
            if confirmed_break:
                break

            # regular queued step
            if state.current_step < len(state.steps):
                step = state.steps[state.current_step]
                await planner.execute_step(step, state)
                state.current_step += 1
                synthesize_findings(state)
                update_potential_findings(state)
                update_objective_phase(state)
                if confirmed_vulnerability(state) is not None:
                    state.status = "complete"
                    state.stopped_reason = "vulnerability_confirmed"
                    break

            # reflection
            is_done = await planner.reflect(state)
            if state.status in ("complete", "failed", "incomplete"):
                break
            if is_done and state.iteration >= MIN_ITERATIONS:
                break
            if plateau_stop_triggered(state, min_iterations=MIN_ITERATIONS):
                state.status = "incomplete"
                state.stopped_reason = "plateau"
                break
    except Exception:
        import traceback
        traceback.print_exc()
        state.status = "failed"
        await planner._emit("error", {"error": "Mission execution crashed"})

    finalize_mission_status(state)

    # Evidence-backed report.
    if not state.report:
        try:
            from app.nexus.report_mission import build_mission_report
            state.report = build_mission_report(state)
        except Exception:
            state.report = ""

    # Store technique in cross-mission memory if a flag was captured.
    if state.flags_captured and state.status == "complete":
        try:
            from app.nexus import memory
            memory.store_technique(
                challenge_name=goal[:100],
                vulnerability_type="unknown",
                tools_used=list(set(s.tool or "" for s in state.steps if s.tool)),
                exploit_pattern=f"Completed mission using {len(state.steps)} steps",
                commands=[s.command or "" for s in state.steps if s.command],
                success=True,
            )
        except Exception:
            pass

    final_state = state.model_dump()
    await planner._emit("mission_complete", {"state": final_state})
    try:
        await _ws.broadcast("nexus_update", {
            "event": "chat_message",
            "data": {"text": f"Mission complete ({state.status}): {state.stopped_reason}",
                     "role": "ai"}})
    except Exception:
        pass
    return final_state
