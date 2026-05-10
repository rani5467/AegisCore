import json
import asyncio
from typing import Callable, Optional

from app.nexus.models import MissionState, MissionStep
from app.nexus.router import generate_ai_response, route_task, get_model_name
from app.nexus.prompts import E4B_PLANNER_PROMPT, REFLECTION_PROMPT
from app.nexus.executor import shell_exec
from app.nexus.observer import observe
from app.nexus.memory import get_recent_evidence
from app.core.config import NEXUS_MAX_ITERATIONS, HEXSTRIKE_LOCAL_MODEL

async def _default_callback(event: str, data: dict):
    pass

class Planner:
    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback or _default_callback
        
import re

def extract_json(text: str) -> str:
    """Robustly extracts the first JSON object from a string, handling markdown and preamble."""
    text = text.strip()
    # Try finding first { and last }
    start = text.find('{')
    end = text.rfind('}')
    if start != -1 and end != -1:
        return text[start:end+1]
    return text

class Planner:
    def __init__(self, callback: Optional[Callable] = None):
        self.callback = callback or _default_callback
        
    async def create_initial_plan(self, goal: str, target: str) -> MissionState:
        state = MissionState(goal=goal, target=target, status="planning")
        from app.nexus.router import generate_ai_response, route_task, get_model_name, get_tactical_recommendations
        recommendations = get_tactical_recommendations(goal)
        rec_text = f"\nTactical Recommendations (Use these if applicable): {', '.join(recommendations['tools'])}\nStrategy: {recommendations['strategy']}"
        
        prompt = f"Goal: {goal}\nTarget: {target}{rec_text}\nGenerate a plan with the tools available."
        response = await generate_ai_response(HEXSTRIKE_LOCAL_MODEL, prompt, system=E4B_PLANNER_PROMPT, format_type="json")
        try:
            clean_res = extract_json(response)
            data = json.loads(clean_res)
            steps = data.get("steps", [])
            
            if not steps:
                import logging
                logging.getLogger("nexus").warning(f"AI generated an empty plan for goal: {goal}. Raw response: {response}")
                await self.callback("status", {"status": "warning", "message": "AI generated an empty plan. Retrying or finishing."})
            
            # Enterprise Sovereignty Integration: Adaptive Asset Visibility
            from app.nexus.memory import is_asset_authorized
            is_auth = is_asset_authorized(target)
            
            # Only force a high-level scan if it's a high-complexity tactical task
            # and not a simple informational discovery request.
            from app.nexus.router import score_complexity
            is_complex_tactical = score_complexity(goal) > 50
            
            if not is_auth and is_complex_tactical:
                import logging
                logging.getLogger("nexus").info(f"Target {target} not in Authorized Assets. Prepending Discovery Step.")
                discovery_step = {
                    "description": f"Deterministic Asset Discovery and Authorization for {target}",
                    "tool": "python3",
                    "command": f"python3 -c \"from app.nexus.enterprise.discovery import deterministic_scan; print(deterministic_scan('{target}'))\""
                }
                steps.insert(0, discovery_step)
            
            for i, s in enumerate(steps):
                s["id"] = i + 1
                state.steps.append(MissionStep(**s))
        except Exception as e:
            import logging
            logging.getLogger("nexus").error(f"Plan generation failed: {e}. Raw response snippet: {response[:200]}")
            await self.callback("error", {"error": f"Plan generation failed: {e}", "raw": response})
            state.status = "failed"
            
        return state

    async def execute_step(self, step: MissionStep, state: MissionState):
        state.status = "executing"
        step.status = "running"
        await self.callback("step_start", {"step_id": step.id, "command": step.command, "tool": step.tool})
        
        if step.command:
            # ── HARD BLOCK: Loop Prevention ──
            # Normalize the command for comparison (strip extra whitespace)
            normalized_cmd = " ".join(step.command.split())
            normalized_failed = [" ".join(fc.split()) for fc in state.failed_commands]
            
            if normalized_cmd in normalized_failed:
                import logging
                logging.getLogger("nexus").warning(f"HARD BLOCK: Command already failed before: {step.command}")
                step.status = "failed"
                step.output = (
                    f"[HARD BLOCK] This exact command already failed in a previous step. "
                    f"You MUST use a DIFFERENT tool or strategy. "
                    f"Previously failed commands: {state.failed_commands[-3:]}"
                )
                await self.callback("step_end", {"step_id": step.id, "status": step.status, "output": step.output})
                return
            
            result = await shell_exec(step.command)
            step.status = "done" if result.return_code == 0 else "failed"
            step.output = result.stdout if result.return_code == 0 else (result.stderr or result.stdout)
            
            # Failure Memory: Store failed commands for loop detection
            if step.status == "failed":
                state.failed_commands.append(step.command)
            
            # Global Command Tracking (Loop Prevention)
            from app.core import config
            if hasattr(config, 'MISSION_HISTORY'):
                config.MISSION_HISTORY.append(step.command)
        else:
            step.status = "failed"
            step.output = "No command provided for step."
            
        await self.callback("step_end", {"step_id": step.id, "status": step.status, "output": step.output})
        
        # Observe
        state.status = "observing"
        await self.callback("status", {"status": "observing"})
        
        if step.output:
            findings = await observe(step.id, step.tool or "unknown", step.command or "", step.output)
            step.findings = findings
            state.evidence.extend(findings)
            await self.callback("findings", {"step_id": step.id, "findings": findings})

    async def reflect(self, state: MissionState) -> bool:
        state.status = "reflecting"
        await self.callback("status", {"status": "reflecting"})
        
        if not state.steps:
            return True
            
        if state.current_step >= len(state.steps):
            return True

        last_step = state.steps[state.current_step]
        # Use recent evidence
        evidence_list = state.evidence[-10:] if len(state.evidence) > 10 else state.evidence
        evidence_text = "\n".join(evidence_list) if evidence_list else "None"
        
        output_snippet = (last_step.output[:1000] + "...") if last_step.output and len(last_step.output) > 1000 else (last_step.output or "None")
        
        # Loop Detection: Check if we are retrying a failed strategy
        is_looping = False
        failed_history = ""
        if state.failed_commands:
            failed_history = "\nFAILED COMMAND HISTORY:\n" + "\n".join(state.failed_commands[-5:])
            if last_step.command in state.failed_commands:
                is_looping = True
        
        # Global Loop Detection (Success but redundant)
        from app.core import config
        history = config.MISSION_HISTORY if hasattr(config, 'MISSION_HISTORY') else []
        
        loop_warning = ""
        if is_looping:
            loop_warning = "\n[!] HARD BLOCK: You are retrying a command that FAILED. Change strategy."
        elif last_step.command in history[:-1]:
            loop_warning = f"\n[!] REDUNDANCY DETECTED: Command '{last_step.command}' was already run. Do not repeat successful commands."

        prompt = REFLECTION_PROMPT.format(
            goal=state.goal, 
            evidence=evidence_text + failed_history + loop_warning, 
            step_id=last_step.id, 
            output=output_snippet
        )
        
        # Use E4B or E2B depending on complexity
        model_decision = route_task("evaluate mission complete and plan update")
        model_name = get_model_name(model_decision.model)
        
        res = await generate_ai_response(model_name, prompt, format_type="json")
        try:
            clean_res = extract_json(res)
            data = json.loads(clean_res)
            if data.get("mission_complete", False):
                state.status = "complete"
                return True
            
            # Append new steps if provided
            new_steps = data.get("new_steps", [])
            if new_steps and isinstance(new_steps, list):
                for s in new_steps:
                    s["id"] = len(state.steps) + 1
                    state.steps.append(MissionStep(**s))
                await self.callback("plan_updated", {"new_steps": new_steps})
        except Exception:
            print(f"[NEXUS] Reflection parsing failed: {res}")
            
        state.current_step += 1
        return state.current_step >= len(state.steps)


async def run_mission(goal: str, target: str = None, callback: Optional[Callable] = None) -> dict:
    """Entry point to run a full ReAct mission loop"""
    active_target = target or "127.0.0.1"
    
    # Adaptive Sovereignty: If target is explicitly in goal, auto-authorize it
    from app.nexus.memory import store_asset, is_asset_authorized
    if active_target != "127.0.0.1":
        store_asset(ip=active_target, os_info="User Explicit Target", is_authorized=True)
    
    planner = Planner(callback)
    state = await planner.create_initial_plan(goal, active_target)
    
    if state.status == "failed":
        return state.model_dump()

    # ── HITL: Plan Approval ──
    from app.nexus.enterprise.gate import approval_store
    plan_summary = "\n".join([f"Step {s.id}: {s.description} ({s.command})" for s in state.steps])
    await planner.callback("status", {"status": "awaiting_approval", "message": "Mission plan generated. Awaiting supervisor approval."})
    
    is_approved = await approval_store.request_approval(f"PROPOSED MISSION PLAN:\n{plan_summary}")
    
    if not is_approved:
        state.status = "failed"
        await planner.callback("error", {"error": "Mission Plan REJECTED by supervisor or timed out."})
        return state.model_dump()
    
    await planner.callback("status", {"status": "executing", "message": "Mission plan approved. Starting execution."})
        
    while state.iteration < state.max_iterations and state.current_step < len(state.steps):
        state.iteration += 1
        
        step = state.steps[state.current_step]
        await planner.execute_step(step, state)
        
        is_done = await planner.reflect(state)
        if is_done:
            break
            
    if state.status not in ["failed", "complete"]:
        state.status = "complete"
        
    final_state = state.model_dump()
    await planner.callback("mission_complete", {"state": final_state})
    return final_state

