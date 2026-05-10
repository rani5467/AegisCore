import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env file — try project root first, then cwd
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
load_dotenv(dotenv_path=_PROJECT_ROOT / "cyberai.env")
load_dotenv()  # fallback to CWD/.env

# ──────────────────────────────────────────────────────────────────────────────
# Paths
# ──────────────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATE_DIR = BASE_DIR / "templates"
ENV_FILE = _PROJECT_ROOT / "cyberai.env"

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
DATABASE_URL              = os.environ.get("DATABASE_URL", f"sqlite:///{_PROJECT_ROOT}/cyberai.db")
SQLALCHEMY_DATABASE_URL   = DATABASE_URL   # alias used by session.py

# ──────────────────────────────────────────────────────────────────────────────
# Security / Auth
# ──────────────────────────────────────────────────────────────────────────────
SECRET_KEY                  = os.environ.get("SECRET_KEY", "CHANGE_ME_IN_PRODUCTION_hexstrike_2024")
ALGORITHM                   = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", 480))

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

# ──────────────────────────────────────────────────────────────────────────────
# Enterprise Sovereignty & HITL
# ──────────────────────────────────────────────────────────────────────────────
HITL_APPROVAL_REQUIRED = os.environ.get("HITL_APPROVAL_REQUIRED", "false").lower() == "true"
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
CORS_ORIGINS = [
    "http://localhost:8005",
    "http://localhost:5173",
    "http://127.0.0.1:8005",
    "http://127.0.0.1:5173",
]
# ──────────────────────────────────────────────────────────────────────────────
# Runtime State (In-Memory Only)
# ──────────────────────────────────────────────────────────────────────────────
MISSION_HISTORY = [] # Tracks last N commands to prevent loops
