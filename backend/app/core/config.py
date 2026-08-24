import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file — try project root first, then cwd
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
load_dotenv(dotenv_path=_PROJECT_ROOT / ".env")
load_dotenv()


def _env(name: str, legacy: str, default: str = "") -> str:
    """Canonical AEGISCORE_* variable first, legacy HEXSTRIKE_* fallback."""
    return os.environ.get(name, os.environ.get(legacy, default))


def _env_bool(name: str, legacy: str, default: str = "false") -> bool:
    """Boolean variant of _env — identical semantics for both names."""
    return os.environ.get(name, os.environ.get(legacy, default)).lower() == "true"

# ──────────────────────────────────────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATE_DIR = BASE_DIR / "templates"
ENV_FILE = _PROJECT_ROOT / ".env"

# Frontend discovery — AegisCore serves the HTML dashboard directly
FRONTEND_DIRS = [
    _PROJECT_ROOT,                  # /home/kam/Desktop/files (6)/
    _PROJECT_ROOT / "frontend",
    BASE_DIR / "static",
]

# ──────────────────────────────────────────────────────────────────────────────
# App Identity
# ──────────────────────────────────────────────────────────────────────────────
TITLE       = "AegisCore Enterprise Agent"
DESCRIPTION = "AegisCore — Autonomous Security Assessment & Orchestration Platform"
VERSION     = "4.0.0"
PLATFORM    = "Kali Linux"

# ──────────────────────────────────────────────────────────────────────────────
# Database
# ──────────────────────────────────────────────────────────────────────────────
_default_db = _PROJECT_ROOT / "cyberai.db"
DATABASE_URL              = os.environ.get("DATABASE_URL", f"sqlite:///{_default_db}")
SQLALCHEMY_DATABASE_URL   = DATABASE_URL  # used by session.py   # alias used by session.py

# ──────────────────────────────────────────────────────────────────────────────
# Security / Auth
# ──────────────────────────────────────────────────────────────────────────────
import secrets as _secrets
_secret = os.environ.get("SECRET_KEY", "")
if not _secret:
    import warnings
    _secret = _secrets.token_hex(32)
    warnings.warn(f"SECRET_KEY not set. Auto-generated ephemeral key: {_secret[:16]}... (set SECRET_KEY env var for persistence)")
SECRET_KEY = _secret
ALGORITHM                   = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", 60))

# ──────────────────────────────────────────────────────────────────────────────
# AI Provider Keys (Cloud-First Universal Switchboard)
# ──────────────────────────────────────────────────────────────────────────────
OPENROUTER_API_KEY      = os.environ.get("OPENROUTER_API_KEY", "")
GEMINI_API_KEY          = os.environ.get("GEMINI_API_KEY", "")
ANTHROPIC_API_KEY       = os.environ.get("ANTHROPIC_API_KEY", "")
OPENAI_API_KEY          = os.environ.get("OPENAI_API_KEY", "")
NVIDIA_API_KEY          = os.environ.get("NVIDIA_API_KEY", "")
CLAUDE_API_KEY          = ANTHROPIC_API_KEY          # alias
DEEPSEEK_API_KEY        = os.environ.get("DEEPSEEK_API_KEY", "")
XAI_API_KEY             = os.environ.get("XAI_API_KEY", "")
GROK_API_KEY            = XAI_API_KEY                # alias
VIRUSTOTAL_API_KEY      = os.environ.get("VIRUSTOTAL_API_KEY", "")
HEXSTRIKE_CLOUD_API_KEY = os.environ.get(
    "AEGISCORE_CLOUD_API_KEY",
    os.environ.get("HEXSTRIKE_CLOUD_API_KEY", OPENROUTER_API_KEY))  # alias
OLLAMA_CLOUD_API_KEY    = ""                         # Ollama is local, no key needed
OLLAMA_BASE_URL         = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")

# ──────────────────────────────────────────────────────────────────────────────
# AI Model Configuration
# ──────────────────────────────────────────────────────────────────────────────
HEXSTRIKE_AI_MODE       = _env("AEGISCORE_AI_MODE", "HEXSTRIKE_AI_MODE", "cloud")
DISABLE_LOCAL_FALLBACK  = os.environ.get("DISABLE_LOCAL_FALLBACK", "false").lower() == "true"

HEXSTRIKE_PRIMARY_MODEL  = _env(
    "AEGISCORE_PRIMARY_MODEL",
    "HEXSTRIKE_PRIMARY_MODEL",
    "openrouter/cognitivecomputations/dolphin-mistral-24b-venice-edition:free"
)
HEXSTRIKE_FALLBACK_MODEL = _env(
    "AEGISCORE_FALLBACK_MODEL",
    "HEXSTRIKE_FALLBACK_MODEL",
    "gemini/gemini-3.1-flash-preview"
)
HEXSTRIKE_LOCAL_MODEL    = _env("AEGISCORE_LOCAL_MODEL", "HEXSTRIKE_LOCAL_MODEL", "ollama/gemma:2b")
HEXSTRIKE_DEFAULT_TARGET = _env("AEGISCORE_DEFAULT_TARGET", "HEXSTRIKE_DEFAULT_TARGET", "")

# Legacy model name aliases (used by older modules)
MODEL_NAME       = HEXSTRIKE_PRIMARY_MODEL
GEMINI_MODEL_NAME = os.environ.get("GEMINI_MODEL_NAME", "gemini-3.1-pro-preview")

# ──────────────────────────────────────────────────────────────────────────────
# NEXUS Engine Settings
# ──────────────────────────────────────────────────────────────────────────────
NEXUS_MAX_ITERATIONS       = int(os.environ.get("NEXUS_MAX_ITERATIONS", 10))
NEXUS_STEP_TIMEOUT         = int(os.environ.get("NEXUS_STEP_TIMEOUT", 120))
# P15-experiment: optional mission-duration override in seconds. 0 = use the
# model default (600). Lets an authorized unrestricted benchmark let the
# agent run until it finishes instead of the fixed wall clock.
NEXUS_MISSION_DURATION     = float(os.environ.get("NEXUS_MISSION_DURATION", "0"))
# P7: LLM completion limits for the reasoning switchboard. The previous hard
# values (25s / 2048 tokens) starved REASONING models: the token budget was
# consumed by hidden reasoning and the call returned empty content.
# P15: default timeout lowered 120 -> 90 so a single stalled provider attempt
# (with the queue's failover) always stays inside the supervisor keepalive
# window; queue failover handles transient provider load.
AI_COMPLETION_TIMEOUT      = int(os.environ.get("AI_COMPLETION_TIMEOUT", "90"))
AI_COMPLETION_MAX_TOKENS   = int(os.environ.get("AI_COMPLETION_MAX_TOKENS", "8192"))
NEXUS_MEMORY_DIR           = os.environ.get("NEXUS_MEMORY_DIR", str(BASE_DIR / "nexus_memory"))
NEXUS_COMPLEXITY_THRESHOLD = int(os.environ.get("NEXUS_COMPLEXITY_THRESHOLD", 60))
HEXSTRIKE_UNRESTRICTED_MODE = _env_bool("AEGISCORE_UNRESTRICTED_MODE", "HEXSTRIKE_UNRESTRICTED_MODE", "false")
MCP_BRIDGE_ENABLED = os.environ.get("MCP_BRIDGE_ENABLED", "false").lower() == "true"

# ──────────────────────────────────────────────────────────────────────────────
# Enterprise Sovereignty & HITL
# ──────────────────────────────────────────────────────────────────────────────
HITL_APPROVAL_REQUIRED = os.environ.get("HITL_APPROVAL_REQUIRED", "true").lower() == "true"
RESTRICTED_ACTIONS     = os.environ.get(
    "RESTRICTED_ACTIONS", "msfconsole,rm,systemctl"
).split(",")

# ──────────────────────────────────────────────────────────────────────────────
# Ghidra (Headless Reverse Engineering)
# ──────────────────────────────────────────────────────────────────────────────
GHIDRA_INSTALL_DIR = os.environ.get("GHIDRA_INSTALL_DIR", "/usr/share/ghidra")

# ──────────────────────────────────────────────────────────────────────────────
# Redis (optional, for future task queuing)
# ──────────────────────────────────────────────────────────────────────────────
REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

# ──────────────────────────────────────────────────────────────────────────────
# CORS
# ──────────────────────────────────────────────────────────────────────────────
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "http://localhost:8005,http://localhost:5173").split(",")
CORS_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
CORS_HEADERS = ["Authorization", "Content-Type"]
# ──────────────────────────────────────────────────────────────────────────────
# P4-C: Validation-first mission efficiency (env-overridable)
# ──────────────────────────────────────────────────────────────────────────────
VALIDATION_CONFIDENCE_THRESHOLD = float(os.environ.get(
    "VALIDATION_CONFIDENCE_THRESHOLD", "0.5"))
MISSION_BUDGET_ALLOCATION = {
    "RECON": float(os.environ.get("MISSION_BUDGET_RECON", "0.25")),
    "ENUMERATION": float(os.environ.get("MISSION_BUDGET_ENUMERATION", "0.25")),
    "VALIDATION": float(os.environ.get("MISSION_BUDGET_VALIDATION", "0.40")),
    "REPORT": float(os.environ.get("MISSION_BUDGET_REPORT", "0.10")),
}
TOOL_MAX_EXECUTION_SECONDS = float(os.environ.get(
    "TOOL_MAX_EXECUTION_SECONDS", "60.0"))
# P15: per-class step budgets. Wordlist scanners cannot finish common lists
# in the default budget against responsive targets; a killed scan produced
# neither evidence nor a verdict. Ceiling stays NEXUS_STEP_TIMEOUT and the
# mission's remaining time (computed at request time, pure arithmetic).
TOOL_TIMEOUT_DEFAULT = float(os.environ.get("TOOL_TIMEOUT_DEFAULT", "120.0"))
TOOL_TIMEOUT_SCANNERS = float(os.environ.get("TOOL_TIMEOUT_SCANNERS", "240.0"))
ESTIMATED_STEP_COST_DEFAULT = float(os.environ.get(
    "ESTIMATED_STEP_COST_DEFAULT", "25.0"))
# ──────────────────────────────────────────────────────────────────────────────
# P8: Bounded validation control (per-candidate validation budget)
# ──────────────────────────────────────────────────────────────────────────────
# Maximum deterministic validation attempts any single candidate may receive
# (across all strategies). After this the candidate is either escalated to
# EXPLOITATION (promising + informative) or abandoned with evidence recorded.
VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE = int(os.environ.get(
    "VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE", "4"))
# Maximum uses of the SAME semantic strategy (e.g. directory enumeration)
# per candidate. Distinct strategies are preferred; a saturated strategy is
# skipped so name-variant tools cannot re-run the same action.
VALIDATION_MAX_STRATEGY_REPEATS = int(os.environ.get(
    "VALIDATION_MAX_STRATEGY_REPEATS", "2"))
# NO_SIGNAL results (executed, no net-new evidence, no verdict) that abandon
# the candidate once reached.
VALIDATION_NULL_ABANDON_THRESHOLD = int(os.environ.get(
    "VALIDATION_NULL_ABANDON_THRESHOLD", "2"))
# ERROR results (tool failed/denied/timed out) that abandon the candidate.
VALIDATION_ERROR_ABANDON_THRESHOLD = int(os.environ.get(
    "VALIDATION_ERROR_ABANDON_THRESHOLD", "2"))
# P15: step-budget kills (TIMEOUT class) that abandon a candidate when no
# informative result was ever produced. Distinct from ERROR: a killed scan
# is a budget fact, not a tool failure.
VALIDATION_TIMEOUT_ABANDON_THRESHOLD = int(os.environ.get(
    "VALIDATION_TIMEOUT_ABANDON_THRESHOLD", "2"))
# Hard invariant: the deterministic validation chain may never execute more
# consecutive steps per loop-top than this (belt-and-braces on top of the
# per-candidate budget), so reflection always regains control.
VALIDATION_CHAIN_MAX_STEPS = int(os.environ.get(
    "VALIDATION_CHAIN_MAX_STEPS", "6"))
# Confidence at which a still-unconfirmed candidate with informative results
# escalates from VALIDATION to EXPLOITATION instead of being abandoned.
VALIDATION_EXPLOIT_CONFIDENCE = float(os.environ.get(
    "VALIDATION_EXPLOIT_CONFIDENCE", "0.7"))
# Floor: confidence at or below this abandons the candidate (drops out of
# pending validation and phase derivation).
VALIDATION_ABANDON_CONFIDENCE = float(os.environ.get(
    "VALIDATION_ABANDON_CONFIDENCE", "0.35"))
# Confidence decay applied on NO_SIGNAL results and forced strategy repeats.
VALIDATION_DECAY_NULL = float(os.environ.get("VALIDATION_DECAY_NULL", "0.15"))
VALIDATION_DECAY_REPEAT = float(os.environ.get("VALIDATION_DECAY_REPEAT", "0.10"))
# How many EXPLOITATION-phase regular steps may run before an escalated
# candidate that produced no proof is abandoned (guaranteed termination).
VALIDATION_ESCALATION_LIMIT = int(os.environ.get(
    "VALIDATION_ESCALATION_LIMIT", "2"))
# Weight of (candidate validation time / mission duration) in the effective
# confidence used for candidate ordering (time-aware prioritization).
VALIDATION_TIME_PENALTY = float(os.environ.get(
    "VALIDATION_TIME_PENALTY", "0.25"))
# P9: below this many seconds of remaining mission budget, the validation
# chain refuses long-running scanners (ffuf/sqlmap/nuclei/nikto/dirsearch/...)
# so a discovered high-value surface still receives its cheap local_http_fetch
# check before time runs out.
VALIDATION_TIME_SCARCITY_FLOOR = float(os.environ.get(
    "VALIDATION_TIME_SCARCITY_FLOOR", "120.0"))

# ──────────────────────────────────────────────────────────────────────────────
# Phase 6: deterministic attack-chain engine (bounded reasoning state)
# ──────────────────────────────────────────────────────────────────────────────
# Maximum number of candidate chains retained per mission (highest-scoring).
CHAIN_MAX_CHAINS = int(os.environ.get("CHAIN_MAX_CHAINS", "12"))
# Maximum node count per chain (A -> B -> C -> ... bound).
CHAIN_MAX_LENGTH = int(os.environ.get("CHAIN_MAX_LENGTH", "5"))
# Bounds on the underlying graph (performance: no enormous graphs).
CHAIN_MAX_NODES = int(os.environ.get("CHAIN_MAX_NODES", "40"))
CHAIN_MAX_EDGES = int(os.environ.get("CHAIN_MAX_EDGES", "80"))
# Confidence floor: chains below this are pruned (and never resurrected
# without materially new evidence).
CHAIN_MIN_CONFIDENCE = float(os.environ.get("CHAIN_MIN_CONFIDENCE", "0.05"))
# Objective-relevance floor for pruning (fraction of the max possible bonus).
CHAIN_MIN_RELEVANCE = float(os.environ.get("CHAIN_MIN_RELEVANCE", "0.10"))
# Bounded telemetry cap for attack_chain_events.
CHAIN_EVENTS_CAP = int(os.environ.get("CHAIN_EVENTS_CAP", "120"))
# Maximum ranking bonus a chain can confer on a strategy/candidate (bounded,
# never overrides security/cost/time terms).
CHAIN_BONUS_MAX = float(os.environ.get("CHAIN_BONUS_MAX", "0.40"))

# ──────────────────────────────────────────────────────────────────────────────
# Phase 7: state-aware investigation engine
# ──────────────────────────────────────────────────────────────────────────────
# The deterministic validation chain may fall through to the next actionable
# candidate when the top pending candidate cannot produce a step (e.g. its
# single validation class is exhausted). Bounds how many candidates are tried.
VALIDATION_FALLTHROUGH_CANDIDATES = int(os.environ.get(
    "VALIDATION_FALLTHROUGH_CANDIDATES", "8"))
# While deterministic validation work remains actionable, the mission loop may
# extend past NEXUS_MAX_ITERATIONS up to this multiple (hard termination bound:
# iterations never exceed NEXUS_MAX_ITERATIONS * NEXUS_ITERATION_EXTENSION).
NEXUS_ITERATION_EXTENSION = int(os.environ.get(
    "NEXUS_ITERATION_EXTENSION", "2"))
# Bounded investigation telemetry cap.
INVESTIGATION_EVENTS_CAP = int(os.environ.get("INVESTIGATION_EVENTS_CAP", "240"))
# P16: adaptive suppression — consecutive valueless results (NO_SIGNAL /
# DENIED / ERROR) from the SAME tool against the SAME path before the
# planner refuses further identical actions on that path.
ADAPTIVE_SUPPRESS_THRESHOLD = int(os.environ.get(
    "ADAPTIVE_SUPPRESS_THRESHOLD", "2"))
# P16: strategy-class valueless attempts (errors + nulls, no timeout needed)
# that suppress the class when no net-new evidence arrived since the first.
ADAPTIVE_STRATEGY_VALUELESS_LIMIT = int(os.environ.get(
    "ADAPTIVE_STRATEGY_VALUELESS_LIMIT", "3"))
# P17: hard bound on the per-mission surface registry. Eviction is
# deterministic: lowest (value_score, first_seen) first, and CONFIRMED /
# IN_PROGRESS surfaces are never evicted.
SURFACE_REGISTRY_CAP = int(os.environ.get("SURFACE_REGISTRY_CAP", "300"))
# Initial reconnaissance is considered complete when the surface registry first
# holds at least this many discovered surfaces; later evidence/candidates count
# as post-recon discovery (the feedback-loop metric).
RECON_COMPLETE_SURFACES = int(os.environ.get("RECON_COMPLETE_SURFACES", "5"))

# ──────────────────────────────────────────────────────────────────────────────
# Runtime State (In-Memory Only)
# ──────────────────────────────────────────────────────────────────────────────
MISSION_HISTORY = [] # Tracks last N commands to prevent loops
