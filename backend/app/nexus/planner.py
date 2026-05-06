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
        await self.callback("status", {"status": "planning"})
        
        prompt = f"Goal: {goal}\nTarget: {target}\nGenerate a plan with the tools available."
        response = await generate_ai_response(HEXSTRIKE_LOCAL_MODEL, prompt, system=E4B_PLANNER_PROMPT, format_type="json")
        try:
            clean_res = extract_json(response)
            data = json.loads(clean_res)
            steps = data.get("steps", [])
            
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
            await self.callback("error", {"error": f"Plan generation failed: {e}", "raw": response})
            state.status = "failed"
            
        return state

    async def execute_step(self, step: MissionStep, state: MissionState):
        state.status = "executing"
        step.status = "running"
        await self.callback("step_start", {"step_id": step.id, "command": step.command, "tool": step.tool})
        
        if step.command:
            result = await shell_exec(step.command)
            step.status = "done" if result.return_code == 0 else "failed"
            step.output = result.stdout if result.return_code == 0 else (result.stderr or result.stdout)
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
        
        prompt = REFLECTION_PROMPT.format(
            goal=state.goal, 
            evidence=evidence_text, 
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
        
    while state.iteration < NEXUS_MAX_ITERATIONS and state.current_step < len(state.steps):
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

