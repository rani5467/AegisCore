"""AegisCore Token Accounting & Calculation Engine.

Tracks, calculates, and estimates token consumption across all model providers
(Gemini, Claude, DeepSeek, Grok, OpenAI, local) and operations (planning,
reflection, chat, validation). Calculates exact token counts and metrics in
Millions of Tokens (M tokens), along with estimated USD infrastructure cost.
"""

import time
import threading
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


# Standard pricing per 1,000,000 (1 Million) tokens in USD
# (prompt_price_per_1M, completion_price_per_1M)
MODEL_PRICING_PER_MILLION: Dict[str, tuple[float, float]] = {
    # Gemini
    "gemini/gemini-3.1-flash-lite-preview": (0.075, 0.30),
    "gemini/gemini-2.0-flash": (0.10, 0.40),
    "gemini/gemini-1.5-pro": (1.25, 5.00),
    "gemini-3.1-flash-lite-preview": (0.075, 0.30),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-1.5-pro": (1.25, 5.00),
    "gemini-3.1-pro-preview": (1.25, 5.00),
    # DeepSeek
    "deepseek/deepseek-chat": (0.14, 0.28),
    "deepseek/deepseek-reasoner": (0.55, 2.19),
    "deepseek-chat": (0.14, 0.28),
    # xAI Grok
    "xai/grok-2-1212": (2.00, 10.00),
    "xai/grok-beta": (2.00, 10.00),
    "grok-2-1212": (2.00, 10.00),
    "grok-4.20-reasoning": (2.00, 10.00),
    # Anthropic Claude
    "anthropic/claude-3-5-sonnet-20241022": (3.00, 15.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-sonnet-4-20250514": (3.00, 15.00),
    # OpenAI
    "openai/gpt-4o": (2.50, 10.00),
    "openai/gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    # OpenRouter
    "openrouter/auto": (1.00, 3.00),
    # Default fallback rate
    "default": (1.00, 3.00),
}


def _get_pricing_for_model(model: str) -> tuple[float, float]:
    m = (model or "").lower().strip()
    if m in MODEL_PRICING_PER_MILLION:
        return MODEL_PRICING_PER_MILLION[m]
    for k, v in MODEL_PRICING_PER_MILLION.items():
        if k in m or m in k:
            return v
    return MODEL_PRICING_PER_MILLION["default"]


def calculate_million_tokens(tokens: int) -> float:
    """Calculate token count in Millions of Tokens with 6-digit precision."""
    return round(max(0, tokens) / 1_000_000.0, 6)


def format_million_tokens(tokens: int) -> str:
    """Format token count as human-readable Million tokens metric."""
    m_val = calculate_million_tokens(tokens)
    return f"{m_val:.6f} M tokens ({tokens:,} tokens)"


def calculate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Calculate estimated cost in USD based on per-million token pricing."""
    p_price, c_price = _get_pricing_for_model(model)
    prompt_cost = (max(0, prompt_tokens) / 1_000_000.0) * p_price
    completion_cost = (max(0, completion_tokens) / 1_000_000.0) * c_price
    return round(prompt_cost + completion_cost, 6)


class TokenCallRecord(BaseModel):
    timestamp: float = Field(default_factory=time.time)
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    reasoning_tokens: int = 0
    total_tokens: int = 0
    million_tokens: float = 0.0
    estimated_cost_usd: float = 0.0
    operation: str = "general"
    latency_ms: float = 0.0
    mission_id: str = ""
    organization_id: str = ""
    workspace_id: str = ""


class TokenAccounting:
    """Thread-safe accounting tracker for LLM token consumption and costs."""

    def __init__(self):
        self._lock = threading.Lock()
        self._calls: List[TokenCallRecord] = []
        self._mission_calls: Dict[str, List[TokenCallRecord]] = {}

    def record_call(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        reasoning_tokens: int = 0,
        operation: str = "general",
        latency_ms: float = 0.0,
        mission_id: str = "",
        organization_id: str = "",
        workspace_id: str = "",
    ) -> TokenCallRecord:
        """Record a single LLM invocation token consumption."""
        if not mission_id:
            try:
                from app.nexus.executor import get_mission_id
                mission_id = get_mission_id() or ""
            except Exception:
                pass
        if not organization_id or not workspace_id:
            try:
                from app.core.tenant_context import get_current_tenant_context
                ctx = get_current_tenant_context()
                if ctx is not None:
                    organization_id = organization_id or (ctx.organization_id or "")
                    workspace_id = workspace_id or (ctx.workspace_id or "")
            except Exception:
                pass

        total = max(0, prompt_tokens) + max(0, completion_tokens)
        m_tokens = calculate_million_tokens(total)
        cost = calculate_cost_usd(model, prompt_tokens, completion_tokens)

        rec = TokenCallRecord(
            model=model or "unknown",
            prompt_tokens=max(0, prompt_tokens),
            completion_tokens=max(0, completion_tokens),
            reasoning_tokens=max(0, reasoning_tokens),
            total_tokens=total,
            million_tokens=m_tokens,
            estimated_cost_usd=cost,
            operation=operation or "general",
            latency_ms=round(latency_ms, 2),
            mission_id=mission_id or "",
            organization_id=organization_id or "",
            workspace_id=workspace_id or "",
        )

        with self._lock:
            self._calls.append(rec)
            # Bound memory to last 5,000 calls
            if len(self._calls) > 5000:
                self._calls = self._calls[-4000:]

            if mission_id:
                m_list = self._mission_calls.setdefault(mission_id, [])
                m_list.append(rec)
                if len(m_list) > 1000:
                    self._mission_calls[mission_id] = m_list[-800:]

        return rec

    def get_summary_from_records(self, records: List[TokenCallRecord]) -> Dict[str, Any]:
        """Generate structured metrics summary from a list of call records."""
        total_prompt = sum(r.prompt_tokens for r in records)
        total_completion = sum(r.completion_tokens for r in records)
        total_reasoning = sum(r.reasoning_tokens for r in records)
        total_tokens = sum(r.total_tokens for r in records)
        total_cost = sum(r.estimated_cost_usd for r in records)
        million_tokens = calculate_million_tokens(total_tokens)

        by_model: Dict[str, Dict[str, Any]] = {}
        for r in records:
            md = by_model.setdefault(r.model, {
                "calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "reasoning_tokens": 0,
                "total_tokens": 0,
                "million_tokens": 0.0,
                "cost_usd": 0.0,
                "total_latency_ms": 0.0,
            })
            md["calls"] += 1
            md["prompt_tokens"] += r.prompt_tokens
            md["completion_tokens"] += r.completion_tokens
            md["reasoning_tokens"] += r.reasoning_tokens
            md["total_tokens"] += r.total_tokens
            md["million_tokens"] = calculate_million_tokens(md["total_tokens"])
            md["cost_usd"] = round(md["cost_usd"] + r.estimated_cost_usd, 6)
            md["total_latency_ms"] += r.latency_ms

        for m_info in by_model.values():
            if m_info["calls"] > 0:
                m_info["avg_latency_ms"] = round(m_info["total_latency_ms"] / m_info["calls"], 1)

        by_op: Dict[str, Dict[str, Any]] = {}
        for r in records:
            op_data = by_op.setdefault(r.operation, {
                "calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "million_tokens": 0.0,
                "cost_usd": 0.0,
            })
            op_data["calls"] += 1
            op_data["prompt_tokens"] += r.prompt_tokens
            op_data["completion_tokens"] += r.completion_tokens
            op_data["total_tokens"] += r.total_tokens
            op_data["million_tokens"] = calculate_million_tokens(op_data["total_tokens"])
            op_data["cost_usd"] = round(op_data["cost_usd"] + r.estimated_cost_usd, 6)

        return {
            "total_calls": len(records),
            "prompt_tokens": total_prompt,
            "completion_tokens": total_completion,
            "reasoning_tokens": total_reasoning,
            "total_tokens": total_tokens,
            "million_tokens": million_tokens,
            "million_tokens_formatted": format_million_tokens(total_tokens),
            "estimated_cost_usd": round(total_cost, 6),
            "estimated_cost_formatted": f"${total_cost:.4f} USD",
            "by_model": by_model,
            "by_operation": by_op,
        }

    def get_mission_summary(self, mission_id: str) -> Dict[str, Any]:
        """Get token summary strictly for a specific mission (empty if none)."""
        with self._lock:
            if not mission_id:
                return self.get_summary_from_records([])
            recs = list(self._mission_calls.get(mission_id, []))
        return self.get_summary_from_records(recs)

    def get_tenant_summary(
        self,
        organization_id: str,
        workspace_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Get token accounting metrics strictly filtered by validated tenant context."""
        if not organization_id:
            return self.get_summary_from_records([])
        with self._lock:
            recs = [
                r for r in self._calls
                if r.organization_id == organization_id
                and (workspace_id is None or r.workspace_id == workspace_id)
            ]
        return self.get_summary_from_records(recs)

    def get_global_summary(self) -> Dict[str, Any]:
        """Get aggregate token accounting metrics across all sessions."""
        with self._lock:
            recs = list(self._calls)
        return self.get_summary_from_records(recs)

    def reset_mission(self, mission_id: str) -> None:
        """Clear recorded calls for a mission."""
        with self._lock:
            self._mission_calls.pop(mission_id, None)

    def reset_all(self) -> None:
        """Clear all in-memory token call records."""
        with self._lock:
            self._calls.clear()
            self._mission_calls.clear()


# Global singleton instance
token_tracker = TokenAccounting()
