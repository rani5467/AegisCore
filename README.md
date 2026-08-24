# AegisCore

AegisCore — Autonomous Security Assessment & Orchestration Platform

Autonomous AI-powered cybersecurity platform for Kali Linux — Red Team, Blue Team, SOC Operations, and Specialized Cyber Workflows.

> **Migration note:** HexStrike has been renamed to **AegisCore**. Configuration
> now reads canonical `AEGISCORE_*` environment variables first and falls back
> to the legacy `HEXSTRIKE_*` names, so existing deployments keep working
> unchanged. See the full migration table in
> `docs/PROJECT_DOCUMENTATION.md` (§ "Renaming HexStrike → AegisCore").

---

## Quick Start

```bash
# 1. Start the backend (auto-starts OpenCode AI server on port 4096)
cd backend && python run.py

# 2. Open the dashboard (frontend pre-built & served at port 8005)
# Access http://localhost:8005 in your browser

# 3. Use the CyberAI CLI
./cyberai status
./cyberai scan 192.168.1.1
./cyberai chat "find open ports on 10.0.0.1"
```

## Auto-Start on Boot

```bash
cd deploy && sudo ./install-service.sh
# The server automatically runs at http://localhost:8005 after every system reboot
```

---

## Capabilities & Features

| Capability / Module | Details |
| :--- | :--- |
| **NEXUS Autonomous Engine** | ReAct mission loop with 5-layer loop prevention, auto SSH key fixing, multi-step TCP protocol handling, and Chain-of-Verification. |
| **OpenCode AI Agent** | Zero-cost default model (`opencode/deepseek-v4-flash-free`) proxied via OpenCode on port 4096 — automatically strips paid API keys from sub-processes. |
| **LiteLLM Switchboard** | Multi-provider fallback queue: Gemini, OpenRouter, Claude, DeepSeek, XAI/Grok, and local Ollama models. |
| **Red Team Suite** | Nmap, Nikto, Sqlmap, Gobuster, Ffuf, Feroxbuster, Httpx, Katana, Msfvenom, Hashcat, Hydra, Medusa, Searchsploit, Strix exploitation tools. |
| **Blue Team & SOC** | SIEM alerting, iptables auto-quarantine, Suricata rules, forensic analysis, incident manager, defense active rules, and threat intelligence. |
| **Specialized Workflows** | Active Directory security, API Security, Cloud & Container Security, CTF Hub & Workflows, Linux/Windows PE, OSINT Suite, Pivoting/Tunneling, Wireless & IoT security. |
| **Ghidra Binary Analysis** | Integrated Ghidra decompilation viewer, binary header parsing, checksec, ROPgadget, and static analysis views. |
| **Sovereignty & HITL Gate** | Human-in-the-Loop approval gate for network, sudo, and high-risk commands with auto-expiring credential TTLs (enabled by default). |
| **MCP Bridge (67 Tools)** | Exposes 67+ Kali Linux security tools via FastMCP server (`/mcp`) with dynamic prompt injection when enabled. |
| **Skill Scripts** | 1,039+ playbooks and executable scripts auto-dispatched by the mission planner upon command failures or target discovery. |
| **Real-Time Streaming** | Authenticated WebSockets with JWT for real-time mission logging, command outputs, and attack graph updates. |
| **ChromaDB Memory** | Long-term vector memory (cosine similarity) storing cross-mission techniques, target intelligence, and CTF writeups. |

---

## Tech Stack

```
Backend:  FastAPI + Uvicorn + SQLAlchemy + SQLite (dev) / PostgreSQL (prod) + Alembic
Frontend: React 19 + Vite 8 + Tailwind CSS v4 + TypeScript (63 UI components)
AI:       OpenCode Agent (default free proxy), LiteLLM multi-provider queue, ChromaDB vector storage
Infra:    Docker Compose, systemd auto-start service, GitHub Actions CI
```

---

## System Architecture & Routing

```
React SPA (63 TSX Components) ──REST/WS (Port 8005)──> FastAPI Backend
                                                            │
                                        ┌───────────────────┴───────────────────┐
                                   NEXUS Engine                            MCP Bridge
                             (Plan → Exec → Observe → Reflect)         (67 Kali MCP Tools)
                                        │
                                   ┌────┴────┐
                            OpenCode AI    LiteLLM
                         (Free DeepSeek    (Fallback Queue:
                          v4 Flash agent)   Gemini → OpenRouter → Claude → Ollama)
                                        │
                                    Kali Linux
                          (Subprocess Tools & Playbooks)
```

### AI Routing Architecture

```
User Request / Mission Plan
  ├── Model prefix "opencode/" → Proxied via call_opencode() to local OpenCode server (port 4096)
  │     └── OpenCode server strips paid provider ENV vars → Forces opencode/deepseek-v4-flash-free
  └── Other Models → Instructor + LiteLLM Failover Queue:
        [Primary Model → Fallback Model → OpenRouter → Claude / DeepSeek → Ollama]
```

---

## Key API Endpoints

All endpoints are hosted at `/api/v1/*` (with `/api/*` legacy support):

| Category | Endpoint | Description |
| :--- | :--- | :--- |
| **Auth** | `POST /api/v1/auth/login` | Authenticate user & return JWT token (rate limited 5/min) |
| **Config** | `POST /api/v1/config/update` | Switch AI models, toggle MCP, set HITL gate — auto-persists to `.env` |
| **AI / Mission** | `POST /api/v1/ai/chat` | AI Chat, mission planning, and ReAct loop execution |
| **Terminal** | `POST /api/v1/terminal/exec` | Execute shell command (strictly whitelist-validated & sanitized) |
| **Red Team** | `POST /api/v1/red/nmap` | Trigger Nmap scanner with structured JSON output |
| **Blue Team** | `POST /api/v1/blue/firewall/block` | Quarantine IP address via iptables |
| **Specialized** | `POST /api/v1/ad-security/*` | Active Directory enumeration & attack vectors |
| | `POST /api/v1/ghidra/*` | Submit binary for Ghidra decompilation & analysis |
| | `POST /api/v1/ctf/*` | CTF challenge ingestion, flag submission, and workflow automation |
| | `POST /api/v1/osint/*` | Subdomain enum, target discovery, and OSINT aggregation |
| | `POST /api/v1/process/*` | Background process inspection, logging, and termination |

---

## Security & Hardening

- **Strong JWT Authentication**: Expiring tokens (60-min default) with bcrypt password hashing (min 8 chars, mixed-case + digit).
- **HITL Sovereignty Gate**: On-by-default approval gate (`enterprise/gate.py`) requiring human confirmation for sudo and network tools.
- **Short Credential TTL**: Cached sudo (300s) and SSH (600s) credentials automatically expire from memory.
- **Command Sanitization**: `shlex.quote()` parameters prevent command injection; argument metacharacter & path traversal checks enforced.
- **Strict Whitelist**: Allowed execution restricted to 60+ designated security binaries and utilities.
- **CORS Protection**: Hardened CORS policy prohibiting credential sharing on wildcard origins.
- **Environment Isolation**: OpenCode agent subprocesses strip paid API keys to ensure zero unexpected API costs.

---

## Repository Structure

```
backend/
├── app/
│   ├── api/          # 40 REST + WebSocket routers (ad_security, ghidra, ctf, osint, soc_enterprise, etc.)
│   ├── core/         # Security, rate limiter, config management, logging, pattern matching
│   ├── db/           # SQLAlchemy models and session management
│   ├── nexus/        # NEXUS ReAct engine (planner, executor, observer, verifier, critic, memory, enterprise gate)
│   ├── services/     # OpenCode agent proxy, FastMCP bridge (67 tools), Kali runners, TCP interceptor
│   └── skills/       # 1,039+ playbooks and executable skill scripts
├── migrations/       # Alembic database migrations
├── deploy/           # systemd auto-start installation scripts
└── run.py            # Main server startup script

cyberai-frontend/
├── src/
│   ├── components/   # 63 TypeScript React components (GhidraView, ADSecurity, CTFWorkflow, DecisionEngine, etc.)
│   ├── hooks/        # Typed useApi hook and state handlers
│   └── services/     # API integration layer & WebSockets
└── vite.config.ts

cyberai               # Executable Python CLI script
README.md             # Project documentation
```

---

## Development & Deployment

```bash
# Backend (Development with Hot Reload)
cd backend && python run.py

# Frontend (Vite Dev Server)
cd cyberai-frontend && npm run dev

# Tests
cd backend && python -m pytest tests/ -v

# Database Migrations
cd backend && alembic upgrade head

# Production Container Stack
docker compose --profile production up
```
