from enum import Enum
import requests
import time
from typing import Dict, Any, Optional
from app.core import config
from app.nexus.models import ModelDecision
from app.nexus.tracing import tracer
from app.nexus.guardrails import SecurityGuardrail
from app.core.patterns import TargetType, TOOL_EFFECTIVENESS, ATTACK_PATTERNS
import logging
import re

logger = logging.getLogger(__name__)

class MissionPhase(Enum):
    PLANNING = "planning"
    RECON = "recon"
    EXPLOIT = "exploit"
    REPORT = "report"
    COMPLETED = "completed"

class MissionState:
    """Tracks the state and evidence collected during an autonomous mission."""
    def __init__(self, target: str):
        self.target = target
        self.current_phase = MissionPhase.PLANNING
        self.evidence: Dict[str, Any] = {}
        self.history: list = []

class AgentCoordinator:
    """Manages explicit handoffs between specialized AI Agents (Phase 2)."""
    @staticmethod
    def handoff(state: MissionState, next_phase: MissionPhase, new_evidence: dict) -> MissionState:
        logger.info(f"🔄 AGENT HANDOFF: {state.current_phase.name} -> {next_phase.name}")
        state.history.append({
            "phase": state.current_phase.name,
            "evidence_collected": new_evidence
        })
        state.evidence.update(new_evidence)
        state.current_phase = next_phase
        return state

class TaskComplexity(Enum):
    REFLEXIVE = "e2b"
    COGNITIVE = "e4b"

async def generate_ai_response(model: str, prompt: str, system: str = "", format_type: str = "") -> str:
    """
    Unified AI generation entry point for NEXUS.
    Routes to HexStrike AI Core with Guardrails and Observability.
    """
    start_time = time.time()
    
    # [PHASE 3] Guardrails Execution
    is_flagged, clean_prompt = SecurityGuardrail.sanitize_input(prompt)
    if is_flagged:
        # Trace the rejection
        tracer.log_trace(agent_name="Guardrail", model=model, system_prompt=system, user_prompt=prompt, response=clean_prompt, latency_ms=0, guardrail_flagged=True)
        return clean_prompt
        
    from app.services.local_gemma_agent import call_local_gemma
    
    try:
        result = await call_local_gemma(message=clean_prompt, system_prompt=system, format_type=format_type)
        response_text = result.get("response", "")
        
        # Estimate tokens (naive split for tracking)
        prompt_tokens = len(clean_prompt.split()) + len(system.split())
        completion_tokens = len(response_text.split())
        latency_ms = (time.time() - start_time) * 1000
        
        # [PHASE 1] Tracing Execution
        tracer.log_trace(
            agent_name="NexusRouter",
            model=model,
            system_prompt=system,
            user_prompt=clean_prompt,
            response=response_text,
            latency_ms=latency_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            guardrail_flagged=False
        )
        
        return response_text
    except Exception as e:
        logger.error(f"AI Generation Failed: {e}")
        return f'{{"error": "AI Engine Failure: {str(e)}"}}'

def score_complexity(task: str) -> int:
    """Heuristic scoring: keyword weights + structural analysis"""
    score = 0
    task_lower = task.lower()
    
    e4b_keywords = [
        "exploit", "pivot", "chain", "reverse", "crypto", "script", "plan", 
        "complex", "strategy", "wifi", "wireless", "password", "crack", 
        "handshake", "ctf", "challenge", "target", "machine", "box", 
        "room", "ip", "url", "capture", "flag", "ingredient", "secret"
    ]
    if any(kw in task_lower for kw in e4b_keywords):
        score += 50
        
    generation_keywords = [
        "write", "generate", "craft", "create payload", "bruteforce", 
        "dictionary", "scan", "enumerate", "recon", "discovery", "audit"
    ]
    if any(kw in task_lower for kw in generation_keywords):
        score += 40
        
    # Check for IP addresses or URLs
    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', task_lower) or "http" in task_lower:
        score += 40

    if task_lower.count("then") > 1 or task_lower.count("and") > 2:
        score += 20
        
    if len(task_lower.split()) > 30:
        score += 15
        
    return min(score, 100)

def get_tactical_recommendations(goal: str) -> Dict[str, Any]:
    """Provides tool and strategy recommendations based on the mission goal."""
    goal_lower = goal.lower()
    recommendations = {
        "tools": [],
        "strategy": "standard",
        "priority_targets": []
    }
    
    # Match against attack patterns
    for pattern_name, steps in ATTACK_PATTERNS.items():
        if any(word in goal_lower for word in pattern_name.split("_")):
            recommendations["tools"].extend([s["tool"] for s in steps])
            recommendations["strategy"] = pattern_name
            
    # Add effectiveness-based tools
    if "web" in goal_lower:
        web_tools = sorted(TOOL_EFFECTIVENESS[TargetType.WEB_APPLICATION.value].items(), key=lambda x: x[1], reverse=True)
        recommendations["tools"].extend([t[0] for t in web_tools[:3]])
    elif "network" in goal_lower or "ip" in goal_lower:
        net_tools = sorted(TOOL_EFFECTIVENESS[TargetType.NETWORK_HOST.value].items(), key=lambda x: x[1], reverse=True)
        recommendations["tools"].extend([t[0] for t in net_tools[:3]])
        
    # De-duplicate
    recommendations["tools"] = list(dict.fromkeys(recommendations["tools"]))
    return recommendations

def route_task(task_description: str) -> ModelDecision:
    """Decides whether to use E2B or E4B based on complexity."""
    score = score_complexity(task_description)
    
    if score >= config.NEXUS_COMPLEXITY_THRESHOLD:
        return ModelDecision(model="e4b", reason="High complexity features detected", complexity_score=score)
    else:
        return ModelDecision(model="e2b", reason="Task is reflexive and simple", complexity_score=score)

def get_model_name(decision: str) -> str:
    return config.HEXSTRIKE_LOCAL_MODEL
