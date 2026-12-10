<div align="center">

<img src="docs/assets/aegiscore-logo.svg" width="92" alt="AegisCore Logo" />

# AegisCore

**Autonomous Security Assessment, Proof-Grade Validation & SOC Orchestration Platform**

Self-hosted AI-driven Red Team, Blue Team, and Binary Analysis workbench with fail-closed execution policy gates, multi-tenant isolation, and automated continuous verification.

[![CI](https://github.com/rani5467/AegisCore/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rani5467/AegisCore/actions/workflows/ci.yml)
[![Living Doc Gates](https://github.com/rani5467/AegisCore/actions/workflows/documentation-and-coverage-gates.yml/badge.svg?branch=main)](https://github.com/rani5467/AegisCore/actions/workflows/documentation-and-coverage-gates.yml)
[![Gitleaks Secret Scan](https://github.com/rani5467/AegisCore/actions/workflows/secret-scan.yml/badge.svg?branch=main)](https://github.com/rani5467/AegisCore/actions/workflows/secret-scan.yml)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](requirements.txt)
[![React 19](https://img.shields.io/badge/Frontend-React%2019%20%2B%20TS-61DAFB?logo=react&logoColor=black)](cyberai-frontend/package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Quick Start](#quick-start) · [Install Guide](INSTALL.md) · [Screenshots](#screenshots) · [Architecture](#architecture) · [NEXUS Pipeline](#nexus-verification--proof-pipeline) · [Benchmarking](#benchmarking) · [Capabilities](#capabilities) · [Security](#security--release-gates) · [Docs Portal](docs/README.md)

</div>

---

> **HexStrike → AegisCore Compatibility:** Configuration reads canonical `AEGISCORE_*` variables first and falls back to legacy `HEXSTRIKE_*` names in [`backend/app/core/config.py`](backend/app/core/config.py) so existing deployments remain compatible.

## Overview

AegisCore combines a FastAPI orchestration control plane, the **NEXUS** autonomous Plan → Execute → Observe → Verify loop, a React 19 + TypeScript tactical console, and isolated tool/browser execution into one self-hosted platform. Rather than letting a model invoke arbitrary shell strings unchecked, every proposed command is parsed, normalized, scope-checked, risk-classified, and gated before execution.

- **Proof-grade autonomous execution:** NEXUS decomposes objectives, tracks attempted hypotheses, avoids dead-end loops, validates findings against cryptographic provenance rules, and exports structured reports and SARIF.
- **Strict execution sovereignty:** `ExecGate` (`backend/app/core/exec_gate.py`), `CommandValidator`, `UrlPolicy`, and an on-by-default **Human-in-the-Loop (HITL)** approval gate prevent unapproved network mutations, privilege escalation, and shell injection.
- **Multi-tenant fail-closed isolation:** Validated `(organization_id, workspace_id)` `TenantContext` boundaries guard SQL queries, database triggers, ChromaDB vector collections, evidence logs, and generated reports.
- **Unified multi-provider LLM router:** `backend/app/services/provider_router.py` routes across Gemini, OpenRouter, Anthropic, OpenAI, DeepSeek, NVIDIA, and local Ollama via LiteLLM with category-aware cooldowns and failover.
- **Continuous CI & Living Documentation:** Verified on GitHub Actions across a 4-shard backend pytest matrix, React Vitest + TypeScript checks, Gitleaks secret scanning, 1,039 statically compiled skill playbooks, and automated acceptance gates.

---

## Quick Start

### Option 1 — Kali Linux / Local One-Command Setup (Recommended for Local Use)

> **Single-server setup:** `install.sh` builds the React UI into `cyberai-frontend/dist/` so `python3 backend/run.py` serves both the backend API and the full web interface on **`http://127.0.0.1:8005`**.

```bash
# 1. Clone and run the automated installer
git clone https://github.com/rani5467/AegisCore.git
cd AegisCore
bash install.sh

# 2. Securely set your admin password (12+ chars, letters + numbers)
#    (the prompt does not echo it or put it in shell history)
python3 seed_admin.py

# 3. Start AegisCore (backend + web UI on port 8005)
python3 backend/run.py
```

Open **`http://127.0.0.1:8005`** in your browser and sign in with **`admin`** and your password:
- **API Keys & Model Settings:** Click the **Settings (gear icon)** in the top bar next to the clock (or edit `.env` directly).
- **All 43 Security Domains:** Expand automatically in the **left sidebar** once **`Default Organization`** and **`Default Workspace`** are active in the top bar (`seed_admin.py` and startup create these for you automatically).
- **Updating an existing install:**
  ```bash
  cd ~/AegisCore && git pull origin main && (cd cyberai-frontend && npm run build) && (cd backend && python3 -m alembic upgrade head) && python3 seed_admin.py && python3 backend/run.py
  ```

### Option 2 — Docker Compose (Production Stack)

```bash
git clone https://github.com/rani5467/AegisCore.git
cd AegisCore
cp cyberai.env.example .env
# Edit .env to set SECRET_KEY, POSTGRES_PASSWORD, and provider API keys
docker compose --profile production up -d --build
```

Open **`http://localhost:3001`** (UI) or **`http://localhost:8005/docs`** (FastAPI).

See [`INSTALL.md`](INSTALL.md) for step-by-step API key configuration, password reset, Zsh/systemd troubleshooting, PostgreSQL migration, and frontend dev-server instructions.

---

## Screenshots

| Enterprise Command Center | AI Decision Engine |
| :---: | :---: |
| ![Enterprise Command Center](docs/screenshots/command-center.png) | ![AI Decision Engine](docs/screenshots/decision-engine.png) |

| SOC Command Center | Ghidra Reverse Engineering Lab |
| :---: | :---: |
| ![SOC Command Center](docs/screenshots/soc-dashboard.png) | ![Ghidra Reverse Engineering Lab](docs/screenshots/ghidra.png) |

<details>
<summary>More screenshots (Authentication screen)</summary>

| AegisCore Authentication |
| :---: |
| ![Login Screen](docs/screenshots/login.png) |

</details>

---

## Architecture

```mermaid
flowchart LR
  UI["React 19 + TypeScript SPA<br/>(69 Components · REST / WS)"] -->|JWT + Origin Checked| API["FastAPI Control Plane<br/>(45 Router Modules · :8005)"]
  API --> TC["TenantContext & RBAC"]
  API --> NEXUS["NEXUS Mission Engine<br/>(Plan → Execute → Observe → Verify)"]
  API --> MCP["FastMCP Bridge (/mcp)"]

  NEXUS --> PR["ProviderRouter<br/>(LiteLLM Switchboard)"]
  NEXUS --> EG["ExecGate + CommandValidator<br/>+ HITL Approval Gate"]

  EG --> KALI["Kali Tool Runners &<br/>1,039 Skill Playbooks"]
  EG --> SIDECAR["Isolated Browser Sidecar<br/>(:9222 · cap_drop ALL)"]
  EG --> GHIDRA["Ghidra Headless Analysis"]

  NEXUS --> DB[("SQLite / PostgreSQL<br/>(11 Models · Alembic)")]
  NEXUS --> VEC[("ChromaDB Vector Memory<br/>(Workspace-Scoped)")]
```

---

## NEXUS Verification & Proof Pipeline

NEXUS enforces an **anti-hallucination monotonic state machine** so generic tool output (`HTTP 200`, open ports, framework banners, directory listings) can never be auto-promoted into a confirmed vulnerability on LLM text alone:

```mermaid
flowchart LR
  O["1. Observation<br/>(exec_gate output)"] --> H["2. Hypothesis<br/>(PotentialFinding)"]
  H --> R["3. Validation Preemption<br/>(VALIDATION_READY)"]
  R --> V["4. Registered Validator<br/>(20 VALIDATOR_REGISTRY probes)"]
  V --> S["5. Signed Record<br/>(HMAC-SHA256 VerifiedExecutionRecord)"]
  S --> C["6. Confirmed Finding<br/>(Evidence-Backed + Redacted)"]
```

- **Orchestration & Modularity:** [`planner.py`](backend/app/nexus/planner.py) coordinates mission initialization, validation preemption, and bounded reflection, backed by [`planner_ssh.py`](backend/app/nexus/planner_ssh.py) (command normalization & credential redaction), [`planner_finalization.py`](backend/app/nexus/planner_finalization.py) (attack-chain reconciliation & telemetry finalization), [`validation.py`](backend/app/nexus/validation.py) (oracle verification & HMAC signing), and [`budget.py`](backend/app/nexus/budget.py) (phase/tool time reservations).
- **Provider Resilience:** [`provider_router.py`](backend/app/services/provider_router.py) isolates failure taxonomies (`RATE_LIMIT`, `CREDITS`, `OUTAGE`, `TIMEOUT`, `POLICY_DENIED`) with tenant-scoped cooldowns and automatic mid-mission failover while keeping zero execution authority.
- **No Unverified Promotion:** Only cryptographic signed records produced by `VALIDATOR_REGISTRY` probes pass [`synthesis.py`](backend/app/nexus/synthesis.py) and [`report_mission.py`](backend/app/nexus/report_mission.py) confirmation gates.

---

## Benchmarking

AegisCore's OWASP Juice Shop evaluation harness ([`backend/benchmarks/run_benchmark.py`](backend/benchmarks/run_benchmark.py)) explicitly separates deterministic pipeline regression runs from unscripted live-LLM discovery:

| Mode | Command | What It Measures |
| :--- | :--- | :--- |
| **`deterministic`** *(default)* | `cd backend && python3 -m benchmarks.run_benchmark --missions M1 --mode deterministic` | Pipeline regression only: exercises canned plans through `FakeClient`. It is not a measure of autonomous discovery. |
| **`live`** | `cd backend && python3 -m benchmarks.run_benchmark --missions M1 --mode live` | Unscripted autonomous LLM planning and reflection via `ProviderRouter` against `http://127.0.0.1:3000/`. This is the only mode suitable for reporting autonomy metrics. No live benchmark score is currently published. |

---

## Capabilities

| Module | What It Provides |
| :--- | :--- |
| **NEXUS Autonomous Loop** | Goal planning, failure/strategy memory, deterministic benchmark harness, capability admission, critic filtering, and Chain-of-Verification (`backend/app/nexus/`). |
| **Unified Provider Switchboard** | Multi-provider routing and failover across Gemini, OpenRouter, Claude, OpenAI, DeepSeek, NVIDIA, and Ollama (`backend/app/services/provider_router.py`). |
| **Red Team & Offensive Workflows** | Gated orchestration for Nmap, Ffuf, Dirb, Gobuster, Nikto, Sqlmap, Hydra/Medusa, Hashcat, Searchsploit, and CTF / bug-bounty pipelines. |
| **Blue Team, SOC & Defense** | Alert triage, Suricata/iptables containment endpoints, telemetry forensics, incident workflows, and audit trails. |
| **Binary & Reverse Engineering** | Headless Ghidra decompilation integration, mitigation inspection (NX, Canary, PIE, RELRO), and ROP/static analysis views. |
| **Skill Playbook Engine** | `781` skill directories with `1,039` statically verified playbooks (`python3 scripts/living_doc.py verify-skills`). |
| **MCP Bridge** | Authenticated FastMCP endpoint exposing scoped security tool capabilities to external agent clients. |
| **CLI (`./cyberai`)** | Direct terminal interface (`./cyberai status`, `./cyberai scan <target>`, `./cyberai chat "..."`). |

---

## Security & Release Gates

- **Authentication & WebSockets:** JWT access tokens, bcrypt password strength validation, subprotocol token negotiation, origin checks, and watchdog-safe disconnects (`backend/app/core/ws_manager.py`).
- **Fail-Closed Defaults:** Production mode (`AEGISCORE_ENV=production`) halts startup without an explicit high-entropy `SECRET_KEY`; `HITL_APPROVAL_REQUIRED` stays enabled unless explicitly overridden in isolated dev mode.
- **Automated Verification (`scripts/living_doc.py` & `scripts/build_acceptance_registry.py`):**
  - `check-pr --strict`: verifies manifest consistency, documentation link integrity, critical controls, and acceptance evidence hashes across `12,789` files, `286` FastAPI routes, and `232` test suites.
  - `registry --strict` & `release-gate --target single-node --strict`: validates all `27` registered acceptance requirements: `19` verified, `4` accepted limitations, `2` partially verified, and `2` clustered-only blockers. The single-node **GO** is limited to its 15 blocking controls; see [`docs/RELEASE_ACCEPTANCE_REPORT.md`](docs/RELEASE_ACCEPTANCE_REPORT.md).
  - Continuous Gitleaks secret scanning on pushes, PRs, and scheduled runs.

---

## Repository Structure

```text
.
├── backend/                  # FastAPI control plane, NEXUS engine, core gates, Alembic, tests
│   ├── app/
│   │   ├── api/              # REST & WebSocket routers (286 FastAPI routes)
│   │   ├── core/             # Config, Auth/RBAC, ExecGate, TenantContext, UrlPolicy, WSManager
│   │   ├── db/               # SQLAlchemy models (11 core tables) & session management
│   │   ├── nexus/            # Planner, budget, validation, executor, observer, synthesis, memory
│   │   ├── services/         # ProviderRouter, ContainerRunner, BrowserAgent, Ghidra, MCP Bridge
│   │   └── skills/           # 781 skill directories / 1,039 compiled playbooks
│   ├── benchmarks/           # Deterministic (--mode deterministic) & live LLM (--mode live) runners
│   ├── migrations/           # Linear Alembic database migration chain
│   └── tests/                # 232 backend pytest/unittest suites (3,074+ tests across 4 CI shards)
├── cyberai-frontend/         # React 19 + TypeScript + Vite SPA (69 UI components, Vitest suite)
├── deploy/                   # systemd deployment manifests
├── docker/                   # Isolated headless browser sidecar container
├── docs/                     # Runbooks, security briefing, agent architecture specs, .manifest/
├── scripts/                  # Living Documentation gate CLI, backup, and DB migration helpers
├── .github/                  # CI shards, Living Doc gates, Gitleaks workflow, PR/Issue templates, Dependabot
├── docker-compose.yml        # Production & dev multi-container stack
├── install.sh                # Automated Linux / Kali setup script
├── cyberai                   # CLI entrypoint
└── seed_admin.py             # Initial admin account provisioning script
```

---

## Verification Commands

```bash
# One-command full local pre-push gate (flake8, tsc, Vitest, living_doc, unit gates, Gitleaks)
bash scripts/verify.sh
# Include full backend pytest suite:
bash scripts/verify.sh --all

# Refresh Living Documentation snapshot & Acceptance Evidence Registry
python3 scripts/living_doc.py update
AEGISCORE_ENV=test python3 scripts/build_acceptance_registry.py

# Targeted NEXUS & ProviderRouter suites
cd backend
AEGISCORE_ENV=test PYTHONDONTWRITEBYTECODE=1 python3 -B -m pytest \
  tests/test_p42_benchmark_engine.py tests/test_p41_deterministic_benchmark.py \
  tests/test_p4c_validation_priority.py tests/test_p4d1_provider_router.py -v
```

---

## Documentation

| Document | Purpose |
| :--- | :--- |
| [`docs/README.md`](docs/README.md) | Unified documentation index and navigation hub |
| [`INSTALL.md`](INSTALL.md) | Docker, local dev, Kali dependencies, PostgreSQL & systemd setup |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure policy, authorized scope & runtime trust boundaries |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Branch workflow, test/lint expectations & Living Doc checklist |
| [`CHANGELOG.md`](CHANGELOG.md) | Release and remediation history |
| [`docs/OPERATIONS_RUNBOOK.md`](docs/OPERATIONS_RUNBOOK.md) | Operational procedures, environment configuration & service management |
| [`docs/disaster_recovery_runbook.md`](docs/disaster_recovery_runbook.md) | Database backup, atomic restore & recovery verification |
| [`docs/SECURITY_BRIEFING.md`](docs/SECURITY_BRIEFING.md) | Detailed control inventory and risk model |
| [`docs/LIVING_DOCUMENTATION_FOUNDATION.md`](docs/LIVING_DOCUMENTATION_FOUNDATION.md) | AST inventory, route verification & release gate specification |
| [`docs/agent/INDEX.md`](docs/agent/INDEX.md) | Subsystem architecture & verified control index |
| [`LICENSE`](LICENSE) | MIT License |

---

## License

Released under the [MIT License](LICENSE). Only operate AegisCore against systems and infrastructure you are explicitly authorized to assess.
