from enum import Enum
import requests
import time
from typing import Dict, Any, Optional, Type, TypeVar
from pydantic import BaseModel
from app.core import config
from app.nexus.models import ModelDecision
from app.nexus.tracing import tracer
from app.nexus.guardrails import SecurityGuardrail
from app.core.patterns import TargetType, TOOL_EFFECTIVENESS, ATTACK_PATTERNS
from app.core.patterns import get_tactical_recommendations as _patterns_tactical, score_complexity as _patterns_complexity
import logging
import re
import json

T = TypeVar("T", bound=BaseModel)

# Per-mission model blacklist: models that failed hard get skipped for rest of mission
_mission_model_blacklist: set = set()  # noqa: F824

def reset_model_blacklist():
    """Call at mission start to clear the blacklist."""
    global _mission_model_blacklist
    _mission_model_blacklist = set()

def blacklist_model(model: str):
    """Mark a model as dead for this mission."""
    global _mission_model_blacklist  # noqa: F824
    _mission_model_blacklist.add(model)
    logger.warning(f"Model {model} blacklisted for this mission")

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


async def generate_validated(
    model: str,
    prompt: str,
    response_model: Type[T],
    system: str = "",
    max_retries: int = 1,
) -> T:
    import traceback
    if model == "glm-5.1:cloud":
        print(f"[TRACE] generate_validated called with glm-5.1:cloud from:")
        traceback.print_stack()
    """
    Generate a validated AI response using Instructor + LiteLLM.
    Falls back through the model queue if the preferred model fails.
    """
    import litellm
    import instructor

    client = instructor.from_litellm(
        litellm.acompletion,
        mode=instructor.Mode.MD_JSON,
    )

    # Build model queue: try given model first, then fallbacks
    model_queue = [model]
    if config.HEXSTRIKE_PRIMARY_MODEL and config.HEXSTRIKE_PRIMARY_MODEL != model:
        model_queue.append(config.HEXSTRIKE_PRIMARY_MODEL)
    if config.HEXSTRIKE_FALLBACK_MODEL and config.HEXSTRIKE_FALLBACK_MODEL not in model_queue:
        model_queue.append(config.HEXSTRIKE_FALLBACK_MODEL)

    # Filter out blacklisted models for this mission
    model_queue = [m for m in model_queue if m not in _mission_model_blacklist]
    
    last_error = None
    for current_model in model_queue:
        # Skip models that are clearly unavailable (connection refused)
        attempts_to_try = max_retries + 1
        for attempt in range(attempts_to_try):
            try:
                result = await client.chat.completions.create(
                    model=current_model,
                    messages=[
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt},
                    ],
                    response_model=response_model,
                    max_retries=1,
                )
                return result
            except Exception as e:
                err_str = str(e).lower()
                # Connection errors won't be fixed by retrying — blacklist and skip
                if "cannot connect" in err_str or "connection refused" in err_str or "econnrefused" in err_str:
                    blacklist_model(current_model)
                    logger.warning(f"Model {current_model} unavailable (connection error), skipping to next.")
                    break
                # Rate limit errors — blacklist temporarily
                if "rate limit" in err_str or "429" in err_str or "quota exceeded" in err_str or "too many requests" in err_str:
                    blacklist_model(current_model)
                    logger.warning(f"Model {current_model} rate-limited, skipping to next.")
                    break
                last_error = e
                logger.warning(f"Validation ({current_model}) attempt {attempt + 1} failed: {e}")
                if attempt < max_retries:
                    correction_prompt = (
                        f"Your previous response was rejected because: {e}\n\n"
                        f"Original request: {prompt}\n\n"
                        f"Please provide a corrected response that matches the required format."
                    )
                    prompt = correction_prompt
                    continue
        logger.warning(f"All attempts failed for model {current_model}, trying next...")

    raise last_error or ValueError("All models in validation queue failed")

def score_complexity(task: str) -> int:
    return _patterns_complexity(task)

def get_tactical_recommendations(goal: str) -> Dict[str, Any]:
    result = _patterns_tactical(goal)
    return {
        "tools": result.get("tools", []),
        "strategy": result.get("strategy", "standard"),
        "priority_targets": [],
    }

def route_task(task_description: str) -> ModelDecision:
    """Decides whether to use E2B or E4B based on complexity."""
    score = score_complexity(task_description)
    
    if score >= config.NEXUS_COMPLEXITY_THRESHOLD:
        return ModelDecision(model="e4b", reason="High complexity features detected", complexity_score=score)
    else:
        return ModelDecision(model="e2b", reason="Task is reflexive and simple", complexity_score=score)

def get_model_name(decision: str) -> str:
    return config.HEXSTRIKE_PRIMARY_MODEL
