# HexStrike CyberAI v5.0

Autonomous AI-powered cybersecurity platform for Kali Linux — Red Team, Blue Team, and SOC operations.

## Quick Start

```bash
# 1. Start the backend (auto-starts OpenCode AI server on port 4096)
cd backend && python run.py

# 2. Open http://localhost:8005 (frontend is pre-built)

# 3. Use the CLI
./cyberai status
./cyberai scan 192.168.1.1
./cyberai chat "find open ports on 10.0.0.1"
```

## Auto-Start on Boot

```bash
cd deploy && sudo ./install-service.sh
# The server runs at http://localhost:8005 after every reboot
```

## Features

| Area | Capabilities |
|------|-------------|
| **NEXUS Engine** | Autonomous ReAct mission loop: Plan → Execute → Observe → Reflect |
| **Red Team** | Nmap, nikto, sqlmap, gobuster, ffuf, msfvenom, hashcat, hydra |
| **Blue Team** | SIEM alerting, iptables auto-quarantine, Suricata rules, forensic analysis |
| **AI Switchboard** | OpenCode (free AI proxy), LiteLLM multi-provider fallback (Gemini, OpenRouter, Claude, DeepSeek, Ollama) |
| **OpenCode Agent** | Free AI backend via `opencode/deepseek-v4-flash-free` — strips paid provider keys to prevent costly API calls |
| **HITL Gate** | Human approval required for all network/sudo commands |
| **MCP Bridge** | 67+ Kali tools exposed as MCP tools; includes TCP interaction, binary analysis, web scanning, exploitation |
| **Skill Scripts** | 1,000+ playbooks auto-dispatched by the mission planner |
| **Real-Time Streaming** | Live WebSocket log output to the React dashboard |
| **PDF Reports** | AI-generated penetration test and compliance reports |
| **ChromaDB Memory** | Vector storage for long-term agent mission context |

## Tech Stack

```
Backend:  FastAPI + Uvicorn + SQLAlchemy + SQLite/PostgreSQL
Frontend: React 19 + Vite 8 + Tailwind CSS v4 + TypeScript
AI:      OpenCode agent (default), LiteLLM multi-provider fallback, ChromaDB vector memory
Infra:   Docker, systemd auto-start, GitHub Actions CI
```

## Architecture

```
React SPA (port 8005) ──REST/WS──> FastAPI (port 8005)
                                        │
                              ┌─────────┴─────────┐
                          NEXUS Engine         MCP Bridge
                      (Plan→Exec→Observe→Reflect) (67+ Kali tools)
                              │
                         ┌────┴────┐
                   OpenCode AI   LiteLLM
                (free model, no   (fallback queue:
                 API key needed)   Gemini→OpenRouter→...→Ollama)
                              │
                         Kali Linux
                   (nmap, sqlmap, hydra...)
```

### AI Routing

```
User Request → generate_validated(model, prompt)
  ├── model starts with "opencode/" → call_opencode() via OpenCode HTTP API
  │     └── OpenCode serve (port 4096) strips paid provider env vars
  │           └── Uses opencode/deepseek-v4-flash-free (no API key required)
  └── other models → LiteLLM multi-provider queue with failover:
        [PRIMARY → FALLBACK → openrouter/auto → deepseek → ... → ollama]
```

## API

All endpoints available at both `/api/*` (legacy) and `/api/v1/*` (current):

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/auth/login` | Get JWT token |
| POST | `/api/v1/auth/refresh` | Refresh token |
| GET | `/api/v1/health` | Backend health |
| POST | `/api/v1/config/update` | Update AI mode, API keys, MCP toggle — persists to `.env` |
| POST | `/api/v1/red/nmap` | Run Nmap scan |
| POST | `/api/v1/terminal/exec` | Execute command (whitelist-restricted) |
| POST | `/api/v1/ai/chat` | AI chat + mission launch |
| POST | `/api/v1/blue/firewall/block` | Block IP via iptables |

## Configuration

Copy `.env.example` to `.env` and set your AI mode:

```env
# Primary AI mode (default: opencode — free, no API key needed)
HEXSTRIKE_AI_MODE=opencode
HEXSTRIKE_PRIMARY_MODEL=opencode/default

# Fallback if opencode fails (optional API keys)
HEXSTRIKE_FALLBACK_MODEL=gemini/gemini-2.0-flash
GEMINI_API_KEY=AIzaSy...
# or via OpenRouter:
OPENROUTER_API_KEY=sk-or-v1...
```

Mode switching via UI (Config Modal) or API:
```bash
curl -X POST http://localhost:8005/api/v1/config/update \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"hexstrikeMode":"opencode"}'
```

## Development

```bash
# Backend (with hot reload)
cd backend && python run.py

# Frontend (separate dev server)
cd cyberai-frontend && npm run dev

# Docker (production)
docker compose --profile production up

# Docker (development)
docker compose --profile dev up

# Tests
cd backend && python -m pytest tests/ -v
cd cyberai-frontend && npm test

# Database migrations
cd backend && alembic upgrade head
```

## Security

- JWT-authenticated WebSocket connections
- Rate limiting on all sensitive endpoints (auth: 10/min, terminal: 30/min)
- Human-in-the-Loop approval for all sudo/network commands
- Terminal command whitelist (no sudo/bash/sh — 60+ allowed commands)
- Structured JSON logging with request IDs
- PostgreSQL for production deployments
- OpenCode agent strips paid API keys from environment before starting

## Project Structure

```
backend/
├── app/
│   ├── api/          # REST + WebSocket endpoints (config_router, terminal, enterprise)
│   ├── core/         # Config, security, rate limiter, logging, patterns
│   ├── db/           # SQLAlchemy models + session
│   ├── nexus/        # NEXUS engine (planner 764 loc, executor 362 loc, observer, memory, verifier, critic, prompts)
│   ├── services/     # opencode_agent (free AI proxy), mcp_bridge (67 tools), kali, tcp_client
│   └── skills/       # 1,000+ skill playbooks and scripts
├── tests/            # pytest suite (19 tests + Phase 1 environment tests)
├── migrations/       # Alembic DB migrations
├── deploy/           # systemd service files
└── Dockerfile
cyberai-frontend/
├── src/
│   ├── components/   # 27 React components (ConfigModal, AIChat, SSHPasswordModal, AttackGraph)
│   ├── hooks/        # useApi typed hook
│   └── services/     # Typed API client
└── Dockerfile
```
