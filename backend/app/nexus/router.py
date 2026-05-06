from enum import Enum
import requests
from typing import Dict, Any
from app.core import config
from app.nexus.models import ModelDecision

class TaskComplexity(Enum):
    REFLEXIVE = "e2b"
    COGNITIVE = "e4b"

async def generate_ai_response(model: str, prompt: str, system: str = "", format_type: str = "") -> str:
    """
    Unified AI generation entry point for NEXUS.
    Routes to HexStrike AI Core (Cloud primary, Local fallback).
    """
    from app.services.local_gemma_agent import call_local_gemma
    
    # We pass 'format_type' to support JSON mode if requested
    result = await call_local_gemma(message=prompt, system_prompt=system, format_type=format_type)
    
    # Extract the main response text
    # Note: call_local_gemma returns a dict with 'response', 'thought', etc.
    # For NEXUS loop, we primarily need the 'response' (or 'command' if applicable)
    
    response_text = result.get("response", "")
    
    # If the model is supposed to return JSON, we should ensure we return clean JSON
    # The 'response' from call_local_gemma might contain markdown or status messages
    # but for Planner/Observer we need the raw content.
    
    return response_text

def score_complexity(task: str) -> int:
    """Heuristic scoring: keyword weights + structural analysis"""
    score = 0
    task_lower = task.lower()
    
    e4b_keywords = ["exploit", "pivot", "chain", "reverse", "crypto", "script", "plan", "complex", "strategy"]
    if any(kw in task_lower for kw in e4b_keywords):
        score += 40
        
    generation_keywords = ["write", "generate", "craft", "create payload"]
    if any(kw in task_lower for kw in generation_keywords):
        score += 30
        
    if task_lower.count("then") > 1 or task_lower.count("and") > 2:
        score += 20
        
    if len(task_lower.split()) > 30:
        score += 10
        
    return min(score, 100)

def route_task(task_description: str) -> ModelDecision:
    """Decides whether to use E2B or E4B based on complexity."""
    score = score_complexity(task_description)
    
    if score >= config.NEXUS_COMPLEXITY_THRESHOLD:
        return ModelDecision(model="e4b", reason="High complexity features detected", complexity_score=score)
    else:
        return ModelDecision(model="e2b", reason="Task is reflexive and simple", complexity_score=score)

def get_model_name(decision: str) -> str:
    return config.HEXSTRIKE_LOCAL_MODEL
