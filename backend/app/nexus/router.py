from enum import Enum
import requests
from typing import Dict, Any

from app.core.config import NEXUS_E2B_MODEL, NEXUS_E4B_MODEL, NEXUS_COMPLEXITY_THRESHOLD, OLLAMA_BASE_URL
from app.nexus.models import ModelDecision

class TaskComplexity(Enum):
    REFLEXIVE = "e2b"
    COGNITIVE = "e4b"

def generate_ollama(model: str, prompt: str, system: str = "", format_type: str = "") -> str:
    payload = {
        "model": model,
        "prompt": prompt,
        "system": system,
        "stream": False,
        "options": {"temperature": 0.1}
    }
    if format_type == "json":
        payload["format"] = "json"
    
    try:
        res = requests.post(f"{OLLAMA_BASE_URL}/api/generate", json=payload, timeout=120)
        
        # Memory Fallback Check: If 500 OOM occurs, retry with gemma:2b (Reflexive)
        if res.status_code == 500 and "memory" in res.text.lower() and model != "gemma:2b":
            print(f"[RECOVERY] OOM detected for {model}. Falling back to gemma:2b...")
            payload["model"] = "gemma:2b"
            res = requests.post(f"{OLLAMA_BASE_URL}/api/generate", json=payload, timeout=120)
            
        res.raise_for_status()
        return res.json().get("response", "")
    except Exception as e:
        print(f"Ollama generation error ({model}): {e}")
        return ""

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
    
    if score >= NEXUS_COMPLEXITY_THRESHOLD:
        return ModelDecision(model="e4b", reason="High complexity features detected", complexity_score=score)
    else:
        return ModelDecision(model="e2b", reason="Task is reflexive and simple", complexity_score=score)

def get_model_name(decision: str) -> str:
    return NEXUS_E4B_MODEL if decision == "e4b" else NEXUS_E2B_MODEL
