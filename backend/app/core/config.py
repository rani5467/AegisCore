import os
from pathlib import Path
from dotenv import load_dotenv

# Load env before other imports
ENV_FILE = Path(__file__).resolve().parent.parent.parent.parent / "cyberai.env"
load_dotenv(ENV_FILE)

# Base Path
BASE_DIR = Path(__file__).resolve().parent.parent.parent

# Security
SECRET_KEY = os.environ.get("SECRET_KEY", "7b2f3e8a-1c5d-4f9e-9d8c-2b1a0e9d8c7b")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1440  # 24h

# API Keys
CLAUDE_API_KEY = os.environ.get("CLAUDE_API_KEY", "")
DEEPSEEK_API_KEY = os.environ.get("DEEPSEEK_API_KEY", "")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
GEMINI_MODEL_NAME = os.environ.get("GEMINI_MODEL_NAME", "gemini-3-flash-preview")

# Database
SQLALCHEMY_DATABASE_URL = "sqlite:///./cyberai.db"

# Redis
REDIS_HOST = os.environ.get("REDIS_HOST", "localhost")
REDIS_PORT = int(os.environ.get("REDIS_PORT", 6379))

# Project Info
TITLE = "Cyber AI Agent — SOC Platform"
DESCRIPTION = "Autonomous SOC Platform with Red/Blue Team AI"
VERSION = "3.0.0"
PLATFORM = "Kali Linux"

# Frontend Locations
FRONTEND_DIRS = [
    BASE_DIR / "frontend" / "dist",
    BASE_DIR.parent / "cyberai-frontend" / "dist",
    Path("/opt/cyberai/frontend/dist"),
]

# NEXUS Engine
NEXUS_E2B_MODEL = os.environ.get("NEXUS_E2B_MODEL", "gemma:2b")
NEXUS_E4B_MODEL = os.environ.get("NEXUS_E4B_MODEL", "gemma:4-e4b")

NEXUS_MAX_ITERATIONS = int(os.environ.get("NEXUS_MAX_ITERATIONS", 10))
NEXUS_STEP_TIMEOUT = int(os.environ.get("NEXUS_STEP_TIMEOUT", 120))
NEXUS_MEMORY_DIR = os.environ.get("NEXUS_MEMORY_DIR", str(BASE_DIR / "nexus_memory"))
NEXUS_COMPLEXITY_THRESHOLD = int(os.environ.get("NEXUS_COMPLEXITY_THRESHOLD", 60))
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
