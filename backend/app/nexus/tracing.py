import json
import time
import os
from datetime import datetime
from pathlib import Path

# Ensure logs directory exists
LOGS_DIR = Path(__file__).parent.parent.parent / "logs"
LOGS_DIR.mkdir(exist_ok=True)
TRACE_FILE = LOGS_DIR / "ai_traces.jsonl"

class NexusTracer:
    """
    Advanced LLM Observability & Tracing System for CyberAI.
    Inspired by Arize Phoenix. Records full execution context of all LLM calls.
    """
    
    @staticmethod
    def log_trace(
        agent_name: str,
        model: str,
        system_prompt: str,
        user_prompt: str,
        response: str,
        latency_ms: float,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        guardrail_flagged: bool = False
    ):
        """Appends a structured trace log to the local JSONL file."""
        trace_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "agent": agent_name,
            "model": model,
            "latency_ms": round(latency_ms, 2),
            "tokens": {
                "prompt": prompt_tokens,
                "completion": completion_tokens,
                "total": prompt_tokens + completion_tokens
            },
            "guardrail_flagged": guardrail_flagged,
            "io": {
                "system_context": system_prompt,
                "user_prompt": user_prompt,
                "response": response
            }
        }
        
        try:
            with open(TRACE_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(trace_data) + "\n")
        except Exception as e:
            # Fallback if file system fails, don't crash the agent
            print(f"[TRACING ERROR] Failed to write trace log: {e}")

    @staticmethod
    def log_model_call(record: dict):
        """Phase 7 fix: structured per-LLM-call telemetry for the
        generate_validated() path (previously completely invisible — the
        benchmark could not tell which model made a decision).

        Records metadata ONLY: timestamps, ids, model names, latency, token
        counts, failure categories. Never secrets, JWTs, passwords,
        authentication tokens, or raw prompt/response bodies."""
        rec = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "agent": "ModelCall",
            **record,
        }
        try:
            with open(TRACE_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception:
            pass

# Global instance for easy imports
tracer = NexusTracer()
