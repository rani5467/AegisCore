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


class ProviderTemporaryFailure(Exception):
    """Raised when an LLM provider encounters temporary 503/service unavailable/exhausted errors."""
    pass

# ── Phase 7 fix: bounded cooldown instead of a mission-long blacklist ────────
# Benchmark shop_ctf_postfix_oxalpha_v3: two transient 429s permanently removed
# the PRIMARY model from every generate_validated() queue for the rest of the
# mission ("blacklisted for this mission"), silently deputizing fallback models
# for ~80% of all reasoning. The ProviderRouter (app/services/provider_router)
# already established the correct architecture for this: category-based
# cooldown with exponential backoff and a hard cap. The mission-level gate now
# uses the same shape:
#   - a rate-limited/unavailable model is SKIPPED only until its cooldown
#     expires (bounded seconds, escalating with consecutive failures);
#   - after MAX_MODEL_COOLDOWN_EVENTS cooldown placements for one model in one
#     mission, it is dropped for good (no infinite retry loop);
#   - when EVERY model in the queue is cooling, the soonest-expiring model is
#     attempted anyway (last-resort attempt beats guaranteed failure);
#   - every transition is recorded to telemetry (tracer.log_model_call).

import threading

_model_cooldown_lock = threading.Lock()
# model -> {"until": epoch_s, "consecutive": int, "events": int}
_model_cooldowns: Dict[str, Dict[str, float]] = {}

# Cooldown base seconds per provider_router failure category (mirrors
# _COOLDOWN_BASE there; slightly tighter so transient 429s recover within a
# single benchmark mission).
_COOLDOWN_BASE_SECONDS = {
    "rate_limit": 45.0,
    "credits": 600.0,
    "unavailable": 1800.0,
    "connection": 20.0,
    "timeout": 30.0,
    "structured_output": 10.0,
    "other": 15.0,
}
_COOLDOWN_ESCALATION_CAP = 4          # 2^n backoff cap
_MAX_MODEL_COOLDOWN_EVENTS = 4        # per model per mission; then dropped


def reset_model_blacklist():
    """Call at mission start to clear all cooldown state."""
    global _model_cooldowns
    with _model_cooldown_lock:
        _model_cooldowns = {}


def blacklist_model(model: str, error: str = "") -> float:
    """Place a model on a BOUNDED cooldown (never mission-long).

    Returns the cooldown length in seconds. After
    ``_MAX_MODEL_COOLDOWN_EVENTS`` events for the same model the cooldown
    becomes permanent-for-the-mission (bounded degradation, still no infinite
    retry). Every transition is written to telemetry."""
    from time import time as _now
    from app.services.provider_router import classify_failure
    category = classify_failure(error or "")
    base = _COOLDOWN_BASE_SECONDS.get(category, _COOLDOWN_BASE_SECONDS["other"])
    with _model_cooldown_lock:
        rec = _model_cooldowns.setdefault(
            model, {"until": 0.0, "consecutive": 0, "events": 0})
        rec["consecutive"] = int(rec["consecutive"]) + 1
        rec["events"] = int(rec["events"]) + 1
        permanent = rec["events"] >= _MAX_MODEL_COOLDOWN_EVENTS
        if permanent:
            seconds = float(2 ** 31)      # effectively mission-long, capped
        else:
            seconds = min(base * (2 ** min(int(rec["consecutive"]) - 1,
                                           _COOLDOWN_ESCALATION_CAP)),
                          max(_COOLDOWN_BASE_SECONDS.values()))
        rec["until"] = _now() + seconds
    logger.warning(
        f"Model {model} cooling down {seconds:.0f}s "
        f"(category={category or 'unknown'}, event={rec['events']}"
        f"{' PERMANENT' if permanent else ''})")
    try:
        tracer.log_model_call({
            "event": "model_cooldown",
            "model": model,
            "failure_category": category,
            "cooldown_seconds": round(seconds, 1),
            "cooldown_event_count": rec["events"],
            "permanent": bool(permanent),
        })
    except Exception:
        pass
    return seconds


def model_available(model: str) -> bool:
    """True when the model is not inside a cooldown window."""
    from time import time as _now
    with _model_cooldown_lock:
        rec = _model_cooldowns.get(model)
    return not (rec and rec["until"] > _now())


def _queue_with_cooldowns(model_queue):
    """Filter a candidate queue by cooldown; if EVERY entry is cooling, keep
    them ordered by soonest expiry (a last-resort attempt always exists)."""
    from time import time as _now
    with _model_cooldown_lock:
        snapshot = {m: dict(v) for m, v in _model_cooldowns.items()}
    avail = [m for m in model_queue
             if not (snapshot.get(m, {}).get("until", 0) > _now())]
    if avail:
        return avail
    return sorted(model_queue,
                  key=lambda m: snapshot.get(m, {}).get("until", 0.0))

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
    Routes to AegisCore AI Core with Guardrails and Observability.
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

    Phase 7 fix: every call now records structured telemetry (requested vs
    actual model, fallback status, latency, token usage, failure category)
    via tracer.log_model_call, and queue fallback uses BOUNDED cooldowns
    instead of a mission-long blacklist. Metadata only — never prompt or
    response bodies, never secrets.
    """
    import time as _time
    import uuid as _uuid
    import litellm
    import instructor

    _req_id = _uuid.uuid4().hex[:12]

    def _log(**fields):
        try:
            tracer.log_model_call({"request_id": _req_id,
                                   "model_requested": model,
                                   "response_model": getattr(response_model, "__name__", ""),
                                   **fields})
        except Exception:
            pass

    client = instructor.from_litellm(
        litellm.acompletion,
        mode=instructor.Mode.MD_JSON,
    )

    # Build model queue: try given model first, then fallbacks (locked to single model in benchmark)
    from app.nexus.benchmark import is_benchmark_mode
    if is_benchmark_mode():
        model_queue = [model]
    else:
        model_queue = [model]
        if config.HEXSTRIKE_PRIMARY_MODEL and config.HEXSTRIKE_PRIMARY_MODEL != model:
            model_queue.append(config.HEXSTRIKE_PRIMARY_MODEL)
        if config.HEXSTRIKE_FALLBACK_MODEL and config.HEXSTRIKE_FALLBACK_MODEL not in model_queue:
            model_queue.append(config.HEXSTRIKE_FALLBACK_MODEL)
        model_queue = _queue_with_cooldowns(model_queue)

    last_error = None
    for current_model in model_queue:
        attempts_to_try = max_retries + 1
        for attempt in range(attempts_to_try):
            t0 = _time.time()
            from app.core import vault
            from app.core.tenant_context import get_current_tenant_context
            prov = vault.get_provider_for_model(current_model)
            _active_ctx = get_current_tenant_context()
            api_key = (
                vault.get_runtime_credential(
                    prov,
                    organization_id=_active_ctx.organization_id,
                    user=f"user:{_active_ctx.user_id}" if _active_ctx.user_id is not None else "system",
                )
                if (prov and _active_ctx is not None and _active_ctx.is_valid and _active_ctx.organization_id)
                else None
            )
            try:
                call_kwargs = {
                    "model": current_model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt},
                    ],
                    "response_model": response_model,
                    "max_retries": 0,
                    "request_timeout": config.AI_COMPLETION_TIMEOUT,
                }
                if api_key:
                    call_kwargs["api_key"] = api_key
                result, raw = await client.chat.completions.create_with_completion(**call_kwargs)
                _latency_ms = (_time.time() - t0) * 1000.0
                usage = getattr(raw, "usage", None)
                _p_tokens = getattr(usage, "prompt_tokens", None) if usage else None
                _c_tokens = getattr(usage, "completion_tokens", None) if usage else None
                _r_tokens = 0
                if usage:
                    _cd = getattr(usage, "completion_tokens_details", None)
                    if _cd:
                        _r_tokens = getattr(_cd, "reasoning_tokens", 0) or 0
                try:
                    from app.nexus.token_tracker import token_tracker
                    token_tracker.record_call(
                        model=current_model,
                        prompt_tokens=_p_tokens or 0,
                        completion_tokens=_c_tokens or 0,
                        reasoning_tokens=_r_tokens,
                        operation="planning",
                        latency_ms=_latency_ms,
                    )
                except Exception:
                    pass
                _log(model_used=current_model,
                     fallback=current_model != model,
                     attempt=attempt + 1,
                     status="ok",
                     latency_ms=round(_latency_ms, 1),
                     prompt_tokens=_p_tokens,
                     completion_tokens=_c_tokens)
                return result
            except Exception as e:
                safe_err = vault.redact_secrets(str(e))
                err_str = safe_err.lower()
                _latency_ms = (_time.time() - t0) * 1000.0
                from app.services.provider_router import classify_failure
                category = classify_failure(err_str)
                rate_limited = category == "rate_limit"
                _log(model_used=current_model,
                     fallback=current_model != model,
                     attempt=attempt + 1,
                     status="error",
                     latency_ms=round(_latency_ms, 1),
                     provider_error=safe_err[:300],
                     failure_category=category,
                     rate_limit_event=rate_limited)

                # Transient 503 / ServiceUnavailable / ResourceExhausted exponential backoff
                is_transient = any(t in err_str for t in (
                    "503", "service unavailable", "serviceunavailable",
                    "resource exhausted", "overloaded", "temporarily unavailable"
                ))
                if is_transient:
                    if attempt < attempts_to_try - 1:
                        backoff_delay = min(8.0, 1.0 * (2 ** attempt))
                        logger.warning(
                            f"Transient provider error ({current_model}) on attempt {attempt + 1}: {safe_err}. Retrying in {backoff_delay}s..."
                        )
                        import asyncio as _asyncio
                        await _asyncio.sleep(backoff_delay)
                        continue
                    else:
                        last_error = ProviderTemporaryFailure(f"Transient provider failure exhausted retries: {safe_err}")
                        break

                # Connection errors won't be fixed by retrying — bounded
                # cooldown and skip to the next model in the queue.
                if "cannot connect" in err_str or "connection refused" in err_str or "econnrefused" in err_str:
                    blacklist_model(current_model, error=safe_err)
                    break
                # Rate limit errors — bounded cooldown instead of a
                # permanent mission blacklist.
                if "rate limit" in err_str or "429" in err_str or "quota exceeded" in err_str or "too many requests" in err_str:
                    blacklist_model(current_model, error=safe_err)
                    break
                last_error = e
                logger.warning(f"Validation ({current_model}) attempt {attempt + 1} failed: {safe_err}")
                if attempt < max_retries:
                    correction_prompt = (
                        f"Your previous response was rejected because: {safe_err}\n\n"
                        f"Original request: {prompt}\n\n"
                        f"Please provide a corrected response that matches the required format."
                    )
                    prompt = correction_prompt
                    continue
            finally:
                del api_key
        logger.warning(f"All attempts failed for model {current_model}, trying next...")

    if isinstance(last_error, ProviderTemporaryFailure):
        raise last_error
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
