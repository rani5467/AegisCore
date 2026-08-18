"""
P4-D1 — Provider/Model health router.

Selects the healthiest eligible LLM before a mission using measured
latency/error history with cooldown-based backoff. Provider-agnostic: it only
orders model identifiers produced by the existing config-driven candidate list
(app.services.local_gemma_agent.get_candidate_models). It has ZERO authority
over tool execution — it chooses the LLM, nothing else.

Design rules (P4-D1):
- Track per model: success count, failure count, consecutive failures,
  last failure + category, rolling (EMA) latency, last success, cooldown.
- Failure categories: rate_limit (429), credits (402), unavailable (404/model),
  connection, timeout, structured_output, other.
- Cooldown/backoff per category with escalation, capped — a single transient
  error never permanently blacklists a model.
- select_models(): eligible (not in cooldown) models first, ordered by measured
  latency/success; in-cooldown models retained at the tail as a last-resort
  fallback chain; if nothing is healthy the full chain is returned so the
  caller attempts and records a loud failure.
"""
import logging
import threading
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
# Wall-clock captured at import: cooldown/health bookkeeping is real-time and
# must NOT be affected by tests that fake `time.time` for mission-budget
# simulation (they patch the shared time module attribute).
from time import time as _wall_time

logger = logging.getLogger(__name__)

# ── Stable failure categories (stored in mission state / logs) ──
RATE_LIMIT = "rate_limit"            # 429
CREDITS = "credits"                  # 402 / billing / insufficient balance
MODEL_UNAVAILABLE = "unavailable"    # 404 / model-not-found / not enabled
CONNECTION = "connection"
TIMEOUT = "timeout"
STRUCTURED_OUTPUT = "structured_output"
OTHER = "other"

_CATEGORIES = (
    RATE_LIMIT, CREDITS, MODEL_UNAVAILABLE, CONNECTION, TIMEOUT,
    STRUCTURED_OUTPUT, OTHER,
)

# Base cooldown (seconds) per category; escalates with consecutive failures
# (×2^min(consec-1,4)) and is capped — no permanent blacklist.
_COOLDOWN_BASE = {
    RATE_LIMIT: 60.0,
    CREDITS: 600.0,
    MODEL_UNAVAILABLE: 1800.0,
    CONNECTION: 30.0,
    TIMEOUT: 45.0,
    STRUCTURED_OUTPUT: 20.0,
    OTHER: 15.0,
}
_COOLDOWN_CAP = 3600.0
_ESCALATION_CAP = 4


def classify_failure(error: str) -> str:
    """Classify an exception string into a stable failure category."""
    err = (error or "").lower()
    if any(k in err for k in (
            "402", "insufficient balance", "requires more credits", "no credits",
            "payment required", "insufficient_quota", "billing")):
        return CREDITS
    if any(k in err for k in (
            "429", "rate limit", "rate_limit", "too many requests",
            "quota exceeded", "resource exhausted", "temporarily rate-limited")):
        return RATE_LIMIT
    if any(k in err for k in (
            "404", "not found", "model_not_found", "model not found",
            "does not exist", "not enabled", "unknown model")):
        return MODEL_UNAVAILABLE
    if any(k in err for k in (
            "cannot connect", "connection refused", "econnrefused",
            "name or service not known", "connection error",
            "apiconnectionerror")):
        return CONNECTION
    if any(k in err for k in (
            "timeout", "timed out", "read timeout", "connect timeout",
            "request timed out")):
        return TIMEOUT
    if any(k in err for k in (
            "validation", "failed to parse", "pydantic", "json decode",
            "response validation", "md_json")):
        return STRUCTURED_OUTPUT
    return OTHER


@dataclass
class ModelHealth:
    model: str
    success_count: int = 0
    failure_count: int = 0
    consecutive_failures: int = 0
    last_failure: Optional[float] = None
    last_failure_category: str = ""
    last_success: Optional[float] = None
    avg_latency: float = 0.0        # EMA of successful call latency (s)
    latency_samples: int = 0
    cooldown_until: float = 0.0     # epoch seconds; 0 = healthy


class ProviderRouter:
    def __init__(self) -> None:
        self._health: Dict[str, ModelHealth] = {}
        # threading.Lock (not asyncio.Lock): the critical sections below never
        # await, so a loop-agnostic lock is correct and works across test
        # event loops. Single-threaded asyncio makes contention negligible.
        self._lock = threading.Lock()

    # ── test / admin API ──
    def reset(self) -> None:
        self._health.clear()

    def get_health(self, model: str) -> ModelHealth:
        h = self._health.get(model)
        if h is None:
            h = ModelHealth(model=model)
            self._health[model] = h
        return h

    # ── recording ──
    async def record_success(self, model: str, latency: Optional[float]) -> None:
        with self._lock:
            h = self.get_health(model)
            h.success_count += 1
            h.consecutive_failures = 0
            h.last_success = _wall_time()
            h.cooldown_until = 0.0
            if latency is not None and latency >= 0:
                n = h.latency_samples
                if n == 0:
                    h.avg_latency = float(latency)
                else:
                    h.avg_latency = (h.avg_latency * n + float(latency)) / (n + 1)
                h.latency_samples += 1

    async def record_failure(self, model: str, error: str) -> str:
        category = classify_failure(error)
        with self._lock:
            h = self.get_health(model)
            h.failure_count += 1
            h.consecutive_failures += 1
            h.last_failure = _wall_time()
            h.last_failure_category = category
            h.cooldown_until = _wall_time() + self._cooldown_for(category, h.consecutive_failures)
        return category

    # ── selection ──
    def in_cooldown(self, model: str) -> bool:
        h = self._health.get(model)
        return bool(h and h.cooldown_until > _wall_time())

    def _estimate_latency(self, model: str) -> float:
        """Measured latency for known models; for unknown models, the median
        of measured latencies (default 10 s) — so measured-fast models beat
        unknowns, but unknowns still beat measured-slow models (exploration
        before known-bad)."""
        h = self._health.get(model)
        if h is not None and h.latency_samples > 0:
            return h.avg_latency
        known = [x.avg_latency for x in self._health.values() if x.latency_samples > 0]
        if not known:
            return 10.0
        known_sorted = sorted(known)
        return known_sorted[len(known_sorted) // 2]

    def _rank_key(self, model: str, index: int) -> Tuple[float, float, int]:
        """Lower sorts first: estimated latency, then success rate (descending),
        then original candidate index so the configured order is preserved for
        otherwise-equal models (no history → no reordering of operator intent)."""
        h = self._health.get(model)
        success_rate = (h.success_count / max(h.success_count + h.failure_count, 1)) if h else 0.0
        return (self._estimate_latency(model), -success_rate, index)

    async def select_models(self, candidates: List[str]) -> List[str]:
        """Return an ordered model chain: healthy models first (fastest,
        most reliable), then in-cooldown models as a last-resort fallback.
        If nothing is healthy, the full chain is returned in cooldown order so
        the caller attempts it and records a loud failure (never silent)."""
        with self._lock:
            now = _wall_time()
            eligible: List[str] = []
            cooling: List[str] = []
            index: Dict[str, int] = {m: i for i, m in enumerate(candidates)}
            for m in candidates:
                h = self._health.get(m)
                if h and h.cooldown_until > now:
                    cooling.append(m)
                else:
                    eligible.append(m)
            eligible.sort(key=lambda m: self._rank_key(m, index.get(m, 0)))
            cooling.sort(key=lambda m: self._health[m].cooldown_until)
            if eligible:
                return eligible + cooling
            return cooling or list(candidates)

    def health_summary(self) -> List[Dict]:
        """Snapshot for logging / mission state (no lock — caller may hold it)."""
        out: List[Dict] = []
        for m, h in sorted(self._health.items()):
            out.append({
                "model": m,
                "success_count": h.success_count,
                "failure_count": h.failure_count,
                "consecutive_failures": h.consecutive_failures,
                "last_failure_category": h.last_failure_category,
                "avg_latency": round(h.avg_latency, 3) if h.latency_samples else None,
                "in_cooldown": self.in_cooldown(m),
            })
        return out

    @staticmethod
    def _cooldown_for(category: str, consecutive: int) -> float:
        base = _COOLDOWN_BASE.get(category, _COOLDOWN_BASE[OTHER])
        return min(base * (2 ** min(max(consecutive - 1, 0), _ESCALATION_CAP)),
                   _COOLDOWN_CAP)


_router: Optional[ProviderRouter] = None


def get_router() -> ProviderRouter:
    """Process-wide singleton router (sync accessor; mutating methods are
    async and internally locked). Single-threaded asyncio makes the lazy
    init race-free in practice."""
    global _router
    if _router is None:
        _router = ProviderRouter()
    return _router


def reset_router() -> None:
    """Test/admin hook: clears all health history (no permanent state)."""
    global _router
    if _router is not None:
        _router.reset()
