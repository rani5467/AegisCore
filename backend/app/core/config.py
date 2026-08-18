import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file — try project root first, then cwd
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
load_dotenv(dotenv_path=_PROJECT_ROOT / ".env")
load_dotenv()

# ──────────────────────────────────────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATE_DIR = BASE_DIR / "templates"
ENV_FILE = _PROJECT_ROOT / ".env"

# Frontend discovery — HexStrike serves the HTML dashboard directly
FRONTEND_DIRS = [
    _PROJECT_ROOT,                  # /home/kam/Desktop/files (6)/
    _PROJECT_ROOT / "frontend",
    BASE_DIR / "static",
]

# ──────────────────────────────────────────────────────────────────────────────
# App Identity
# ──────────────────────────────────────────────────────────────────────────────
TITLE       = "HexStrike Enterprise Agent"
DESCRIPTION = "Autonomous Cybersecurity Platform — Cloud-First, Local Execution"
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
HEXSTRIKE_CLOUD_API_KEY = OPENROUTER_API_KEY         # alias
OLLAMA_CLOUD_API_KEY    = ""                         # Ollama is local, no key needed
OLLAMA_BASE_URL         = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")

# ──────────────────────────────────────────────────────────────────────────────
# AI Model Configuration
# ──────────────────────────────────────────────────────────────────────────────
HEXSTRIKE_AI_MODE       = os.environ.get("HEXSTRIKE_AI_MODE", "cloud")
DISABLE_LOCAL_FALLBACK  = os.environ.get("DISABLE_LOCAL_FALLBACK", "false").lower() == "true"

HEXSTRIKE_PRIMARY_MODEL  = os.environ.get(
    "HEXSTRIKE_PRIMARY_MODEL",
    "openrouter/cognitivecomputations/dolphin-mistral-24b-venice-edition:free"
)
HEXSTRIKE_FALLBACK_MODEL = os.environ.get(
    "HEXSTRIKE_FALLBACK_MODEL",
    "gemini/gemini-3.1-flash-preview"
)
HEXSTRIKE_LOCAL_MODEL    = os.environ.get("HEXSTRIKE_LOCAL_MODEL", "ollama/gemma:2b")
HEXSTRIKE_DEFAULT_TARGET = os.environ.get("HEXSTRIKE_DEFAULT_TARGET", "")

# Legacy model name aliases (used by older modules)
MODEL_NAME       = HEXSTRIKE_PRIMARY_MODEL
GEMINI_MODEL_NAME = os.environ.get("GEMINI_MODEL_NAME", "gemini-3.1-pro-preview")

# ──────────────────────────────────────────────────────────────────────────────
# NEXUS Engine Settings
# ──────────────────────────────────────────────────────────────────────────────
NEXUS_MAX_ITERATIONS       = int(os.environ.get("NEXUS_MAX_ITERATIONS", 10))
NEXUS_STEP_TIMEOUT         = int(os.environ.get("NEXUS_STEP_TIMEOUT", 120))
NEXUS_MEMORY_DIR           = os.environ.get("NEXUS_MEMORY_DIR", str(BASE_DIR / "nexus_memory"))
NEXUS_COMPLEXITY_THRESHOLD = int(os.environ.get("NEXUS_COMPLEXITY_THRESHOLD", 60))
HEXSTRIKE_UNRESTRICTED_MODE = os.environ.get("HEXSTRIKE_UNRESTRICTED_MODE", "false").lower() == "true"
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
ESTIMATED_STEP_COST_DEFAULT = float(os.environ.get(
    "ESTIMATED_STEP_COST_DEFAULT", "25.0"))

# ──────────────────────────────────────────────────────────────────────────────
# Runtime State (In-Memory Only)
# ──────────────────────────────────────────────────────────────────────────────
MISSION_HISTORY = [] # Tracks last N commands to prevent loops
