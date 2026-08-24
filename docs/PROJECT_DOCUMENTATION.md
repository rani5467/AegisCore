# AegisCore: Project Documentation

> This documentation reflects the platform as of **May 23, 2026**.

## Project Overview

CyberAI is an AI-powered cybersecurity platform for Kali Linux. It integrates AI models (OpenCode free AI, Gemini, OpenRouter, Claude, DeepSeek, Ollama) with 67+ Kali security tools via a ReAct mission loop — supporting offensive (Red Team) and defensive (Blue Team) operations.

The default AI backend is **OpenCode** running `opencode/deepseek-v4-flash-free` — a completely free model that requires no API keys. All paid provider keys are stripped from the OpenCode server's environment to prevent accidental usage/costs. LiteLLM serves as a fallback queue when OpenCode is unavailable.

---

## System Architecture

```
React SPA ──REST/WS──> FastAPI ──> NEXUS Engine ──> OpenCode AI (free)
                  (port 8005)      (Plan→Exec→Reflect)   |
                                                     LiteLLM (fallback)
                                                          |
                                                     Kali Linux
                                                (67+ subprocess tools)

OpenCode Architecture:
  call_opencode() → opencode serve (port 4096)
     → Strips: OPENROUTER_API_KEY, GEMINI_API_KEY, XAI_API_KEY, DEEPSEEK_API_KEY, etc.
     → Uses: opencode/deepseek-v4-flash-free (configured in opencode.json)
     → Returns: {thought, response, command, model_used}
```

### Backend

- **Framework**: FastAPI + Uvicorn (Python 3.13+)
- **Database**: SQLite (dev) / PostgreSQL (production) via SQLAlchemy ORM
- **Migrations**: Alembic (`backend/migrations/`)
- **Vector Store**: ChromaDB (persistent, cosine similarity)
- **MCP**: FastMCP (67+ Kali tool adapters) with auto-discovery at `GET /api/v1/graph/tools`
- **Auth**: JWT + bcrypt, WebSocket token, refresh tokens, RBAC (admin/analyst)
- **AI Pipeline**:
  - `generate_validated()` (router.py:109): Structured JSON via Instructor + LiteLLM
  - `call_opencode()` (opencode_agent.py:106): HTTP proxy to `opencode serve` for free model
  - `call_litellm()` (local_gemma_agent.py:45): Multi-provider failover queue
- **Rate Limiting**: slowapi (60/min default, Retry-After + X-RateLimit headers)
- **Logging**: Structured JSON with unique `X-Request-ID` per request
- **Security**: HITL approval gates, hardened whitelist, container isolation, DOMPurify XSS protection, path traversal protection, Chain-of-Verification (verifier.py), Critic Agent (hallucination filtering)

### Frontend

- **Framework**: React 19 + Vite 8 + TypeScript (zero .jsx files)
- **State**: Custom typed `useApi` hook
- **Communication**: Authenticated WebSockets with JWT
- **Styling**: Tailwind CSS v4 + responsive breakpoints
- **Key Components**: ConfigModal (AI mode switching, MCP toggle), AIChat, MissionControl, SSHPasswordModal, AttackGraph (27 total TSX components)

---

## OpenCode AI Agent Integration

The OpenCode agent (`backend/app/services/opencode_agent.py`) proxies AI calls through OpenCode's HTTP API. It is the **default AI backend** — no API keys or credits needed.

### How It Works

1. `_start_server()` (line 41): Spawns `opencode serve --port 4096` as a subprocess
   - Strips all paid provider environment variables to force free model selection
   - Sets `OPENCODE_SERVER_PASSWORD` unset (no auth on internal endpoint)
   - Reads model from project `opencode.json`: `opencode/deepseek-v4-flash-free`
2. `_ensure_session()` (line 78): Creates/reuses HTTP sessions via `POST /session`
3. `call_opencode()` (line 106): Sends messages, extracts `<|think|>` and `<|execute|>` tags
4. Model falls back through LiteLLM queue if OpenCode fails

### Model Selection Logic

```
planner.py:190: _model = PRIMARY if PRIMARY.startswith("opencode/") else LOCAL
observer.py:11: return PRIMARY if PRIMARY.startswith("opencode/") else LOCAL
reporter.py:7: return PRIMARY if PRIMARY.startswith("opencode/") else LOCAL

generate_validated(model, ...):
  1. Build queue: [model, PRIMARY_MODEL, FALLBACK_MODEL]
  2. Filter out opencode/ from LiteLLM queue
  3. If model.startswith("opencode/"): proxy through call_opencode()
  4. Otherwise: iterate model_queue with Instructor + LiteLLM
```

### AI Routing Flow

```
Mission Planner/Prompt → route_task() → complexity scoring
  ├── Simple/E2B → get_model_name() → PRIMARY if opencode else LOCAL
  │     → call_local_gemma() → call_litellm() (LiteLLM queue)
  └── Complex/E4B → Planner.create_initial_plan()
        → generate_validated(_model, prompt, MissionPlan)
              ├── _model starts with opencode/ → call_opencode() [FREE]
              └── _model is other → Instructor + LiteLLM queue
```

---

## NEXUS Engine

### ReAct Loop

```
run_mission(goal, target)
  → reset_model_blacklist()
  → [optional] Docker container isolation
  → create_initial_plan()    [AI + skill scripts OR fallback plan]
  → HITL plan approval       [if HITL_APPROVAL_REQUIRED=true]
  → loop (min 3 iterations, max 180s time budget):
      auto-fix SSH StrictHostKeyChecking     [executor.py:35, before verifier]
      tcp_intercept handler                  [executor.py:39, multi-step TCP]
      Chain-of-Verification (8 checks)       [verifier.py: placeholder rejection]
      Sovereignty Gate                       [enterprise/gate.py: HITL per command]
      execute_step()         [subprocess via run_kali_tool]
      observe()              [extract findings via AI analysis]
      tool failure tracking  [inject alternative after 2 failures]
      loop detection         [cat/ls repetition → inject TCP step]
      objective tracking     [capture_flag, read_source, enum_sudo]
      reflect()              [continue, add steps, or complete]
  → technique storage        [ChromaDB cross-mission memory]
  → mission_complete or failed
```

### Planner (`backend/app/nexus/planner.py`, 764 lines)

- `create_initial_plan()` (line 120): Gathers tactical recommendations, skill summaries, CTF patterns, MCP tools (if enabled), past techniques → calls `generate_validated()` with `E4B_PLANNER_PROMPT` + `MissionPlan` model
- `execute_step()` (line 241): HARD BLOCK loop prevention, calls `shell_exec()`, auto-dispatches skill scripts on failure
- `reflect()` (line 316): Evidence analysis, loop/redundancy detection, can inject new steps mid-mission
- `run_mission()` (line 433): 331-line main loop with multiple exit conditions
- Fallback plan generator (`_generate_fallback_plan()`, line 33): Rule-based plan when AI fails

### Executor (`backend/app/nexus/executor.py`, 362 lines)

- `shell_exec()` (line 28): Main entry point with 15+ processing steps:
  - SSH auto-fix (`-o StrictHostKeyChecking=no`)
  - `tcp_interact` prefix handler → multi-step TCP script
  - `&&` chain recursion (per-sub-command validation)
  - `|` pipeline via `_run_pipeline()` (no shell, subprocess chain)
  - `run_*` alias resolution (run_nmap → nmap, run_feroxbuster → feroxbuster, etc.)
  - ALLOWED_COMMANDS whitelist check (60+ commands)
  - Auto-install missing tools via `tool_installer`
  - Chain-of-Verification (8 checks in verifier.py)
  - Enterprise Sovereignty Gate (HITL per command)
  - Container isolation (Docker)
  - SSH timeout override (30s)
  - Sudo password handling (stdin)

### Allowed Commands (`backend/app/api/terminal.py`)

60+ whitelisted commands across categories:

| Category | Tools |
|----------|-------|
| Reconnaissance | nmap, masscan, rustscan, nikto, whatweb, wpscan, gobuster, dirb, ffuf, wfuzz, nuclei |
| Exploitation | sqlmap, hydra, medusa, hashcat, john, searchsploit, msfvenom |
| Network | ip, ssh, sshpass, socat, ncat, curl, wget |
| TCP Interaction | tcp_interact |
| Scripting | python3, perl, ruby |
| Forensics | strings, binwalk, exiftool, objdump, gdb, radare2 |
| MCP Aliases | run_nmap, run_feroxbuster, run_httpx, run_dirsearch, run_katana |
| Real Tool Names | feroxbuster, httpx, dirsearch, katana |
| Utility | ls, cat, grep, awk, sed, ping, dig, host, whois, etc. |

### Loop Detection

Five overlapping mechanisms prevent infinite loops:
1. **HARD BLOCK** (planner.py:252): Same command that previously failed → immediate rejection
2. **Consecutive failure tracking** (planner.py:555): 3 consecutive failures → auto-inject alternative tool
3. **Command history** (planner.py:578): Duplicate command detection
4. **Target similarity** (planner.py:622): Same target IP, same tool type → injects variety
5. **Cat read loop breaker** (planner.py:641): 4+ cat/read commands on same target → auto-injects TCP interact step

---

## MCP Bridge (67 Tools)

`backend/app/services/mcp_bridge.py` (555 lines) — disabled by default, toggle via ConfigModal or API.

Tools are exposed as MCP functions via FastMCP and mounted at `/mcp`. When enabled, tool names are injected into the planner prompt so the AI can reference them.

### Available Tool Categories

| Section | Tools | Lines |
|---------|-------|-------|
| Recon/Scanning | nmap, masscan, rustscan, arp-scan, autorecon | 84-127 |
| Web Scanning | gobuster, ffuf, feroxbuster, dirsearch, nikto, nuclei, wpscan, wafw00f | 132-185 |
| Exploitation | sqlmap, searchsploit, metasploit, msfvenom, hydra, john, hashcat | 190-229 |
| SMB/Windows | enum4linux, smbmap, rpcclient, netexec, responder | 234-268 |
| OSINT | httpx, katana, subfinder, amass, gau, waybackurls, arjun, paramspider | 274-327 |
| XSS/Injection | dalfox, xsser, dotdotpwn, jaeles, wfuzz | 333-359 |
| Forensics/Binary | strings, binwalk, exiftool, volatility, foremost, steghide, checksec, objdump, ROPgadget, gdb, radare2 | 362-421 |
| Utility | run_command (unrestricted shell), task_status, Ghidra, socat, tcp_client, tcp_interact, tcp_hex_dump | 427-498 |
| Meta | searchsploit-advanced, architecture detection, pwntools check, auto-install | 501-536 |

### MCP Integration with Planner

When `MCP_BRIDGE_ENABLED=true`:
1. Planner fetches full tool list via `list_mcp_tools()`
2. Tool names + descriptions injected into `E4B_PLANNER_PROMPT`
3. AI generates commands referencing MCP tools (e.g., `run_nmap -sV target`)
4. Commands flow through `shell_exec()` which resolves `run_*` aliases to real tools

When `MCP_BRIDGE_ENABLED=false` (default): MCP tools are NOT included in the prompt, preventing AI from hallucinating `run_*` commands.

---

## Config Router

`backend/app/api/config_router.py` (203 lines) — dynamic runtime configuration at `POST /api/v1/config/update`.

### Supported Fields

| Field | Type | Effect |
|-------|------|--------|
| `hexstrikeMode` | string | AI mode: gemini/deepseek/claude/grok/opencode/local |
| `geminiModel` | string | Model name override |
| `mcpEnabled` | bool | Toggle MCP bridge |
| `hitlApprovalRequired` | bool | Toggle HITL gate |
| `hexstrikeUnrestricted` | bool | Bypass all security gates |
| `deepseekKey` / `geminiKey` / `grokKey` | string | Update API keys |
| `ollamaModel` | string | Local model name |
| `opencodeKey` | string | OpenCode base URL |

### Mode Switching Behavior

When mode changes, `AEGISCORE_PRIMARY_MODEL` is auto-set:

| Mode | Primary Model |
|------|---------------|
| `opencode` | `opencode/default` |
| `gemini` | `gemini/{geminiModel}` |
| `deepseek` | `deepseek/deepseek-chat` |
| `claude` | `anthropic/{model}` |
| `grok` | `xai/{grokModel}` |
| `local` | `ollama/{ollamaModel}` |

### Persistence

All changes are:
1. Applied to in-memory config immediately
2. Written to `.env` file via regex substitution
3. Available for the next server restart

---

## TCP Interaction (Multi-Step Protocol Support)

The `tcp_interact` command prefix (executor.py:39) handles multi-step send-wait-receive cycles for interactive TCP protocols:

```
Format: tcp_interact <host> <port> '<steps_json>' [timeout]
steps_json: [{"send": "hello\n", "expect": "name:", "timeout": 5}, ...]
```

- Maintains ONE TCP connection across ALL steps
- Generated via `generate_interact_command()` (tcp_client.py:154) which writes a temp Python script
- Also exposed as MCP tool `run_tcp_interact`
- Supports MCP bridge calls and standalone shell execution

---

## Sovereignty Gate / HITL Approval

Two-level human approval system:

### Level 1: Plan Approval (planner.py:486)
- If `HITL_APPROVAL_REQUIRED=true`: generated plan broadcast to WebSocket, waits 600s for supervisor response

### Level 2: Per-Command Approval (executor.py:180)
- `ValidationGate.evaluate()` in `enterprise/gate.py`
- 15 safe patterns auto-approved (cat, ls, grep, strings, etc.)
- 30+ network/sudo/restricted tools require HITL
- SSH and sudo passwords cached per-session

### Bypass
- `AEGISCORE_UNRESTRICTED_MODE=true` bypasses BOTH verifier and gate
- Cached credentials auto-approve subsequent commands

---

## Testing

### Existing Test Suite (19 tests)

| File | Tests | Coverage |
|------|-------|----------|
| `test_auth.py` | 3 | Login, invalid creds, health |
| `test_security.py` | 3 | Password hashing, JWT tokens |
| `test_terminal.py` | 4 | Whitelist enforcement, blocked commands |
| `test_api_versioning.py` | 4 | Legacy + v1 endpoints, auth, red team |
| `test_integration.py` | 5 | Skill dispatcher, mission rejection, command execution, failure handling |

### Phase 1 Environment Tests (5 tests, all passing)

| Test | Category | Result | Bug Found |
|------|----------|--------|-----------|
| 1.1 .env loads correctly | Config | ✅ PASS | — |
| 1.2 opencode serve with free model | OpenCode | ✅ PASS | `--model` flag not supported by `serve` subcommand; env stripping approach used instead |
| 1.3 session creation + message | OpenCode | ✅ PASS | `OPENCODE_SERVER_PASSWORD=""` enabled auth; changed to `env.pop("OPENCODE_SERVER_PASSWORD", None)` |
| 1.4 config persists to .env | Config | ✅ PASS | `mcpEnabled` didn't set `env_updated_flag=True` — persistence skipped |
| 1.5 mode switch auto-sets PRIMARY | Config | ✅ PASS | — |

### Coverage Gaps

Untested subsystems:
- Executor (verifier, gate, tcp_interact, pipelines, loops)
- Planner (reflection, fallback, loop detection, tool switching)
- Router (generate_validated, model queue, blacklist)
- MCP bridge (tool execution, error handling)
- Observer, Critic, Memory
- Enterprise gate (approval flow, safe patterns)
- Container runner
- Concurrent missions

---

## Known Issues & Recent Fixes

### Fixed in May 23, 2026 (Session 1)

| Bug | File | Fix |
|-----|------|-----|
| OpenCode server used paid OpenRouter model | opencode_agent.py | Strip paid provider env vars from server process |
| `--model` flag crashed `opencode serve` | opencode_agent.py | Removed unsupported flag; use `opencode.json` config instead |
| Server auth enabled with empty password | opencode_agent.py | Changed `env["PASSWORD"]=""` to `env.pop(...)` |
| MCP toggles didn't persist to `.env` | config_router.py | Added `env_updated_flag = True` for `mcpEnabled` |
| `run_*` aliases rejected by ALLOWED_COMMANDS | terminal.py | Added real tool names (feroxbuster, httpx, dirsearch, katana) |
| `_allowed_commands` NameError in Gemma agent | local_gemma_agent.py:172 | Default to empty set when no `<execute>` tags |
| `config` not defined in planner.py | planner.py:154 | Use direct import instead |
| OpenCode JSON extraction failed | router.py:143-158 | Check both `response` and `thought` fields |
| GetModelName returned wrong model | router.py:288-291 | Check `opencode/` prefix for primary model |
| MCP tools in prompt when disabled | planner.py:151-173 | Gate MCP section behind `MCP_BRIDGE_ENABLED` flag |
| GLM model validation spam | config_router.py | Mode change auto-sets primary model |

### Fixed in May 23, 2026 (Session 2 — Security Audit Remediation)

| Bug | Severity | File | Fix |
|-----|----------|------|-----|
| Default `SECRET_KEY` placeholder | **Critical** | `.env` | Replaced `CHANGE_ME_TO...` with real `secrets.token_hex(32)` key |
| Command injection via f-string `planner.py:240` | **Critical** | planner.py | Wrapped `target` with `shlex.quote()` |
| Hardcoded CTF SSH credentials `planner.py:39-42` | **Critical** | planner.py | Removed hardcoded `app-systeme-ch93`; use goal extraction + env var overrides |
| SSH credential injection in `remote_exec.py` | **Critical** | remote_exec.py | Password f-string injection vector |
| `os.system()` in `run.py` | **Critical** | run.py | Replaced with `subprocess.run()` |
| Container `--network host` defeats isolation | **Critical** | container_runner.py | Network namespace isolation broken |
| Admin password leaked to stdout | **Critical** | main.py:42-43 | Changed to `logger.warning()` |
| Ephemeral `SECRET_KEY` fallback | **Critical** | config.py:44-48 | Fallback exists if `.env` missing; key partially leaked |
| Credential stores no TTL (global mutable state) | **High** | gate.py | Added TTL: 300s sudo, 600s SSH; added `clear()` methods |
| `print()` instead of `logging` across 12+ files | **High** | multiple | Converted all `print()` in core app files to structured `logging` |
| Bare `except:` / dead exception handlers | **High** | discovery.py, security.py, planner.py | Fixed bare `except:`, narrowed exception types, removed dead handler |
| CORS wildcard with `allow_credentials=True` | **High** | main.py | Guard strips/replaces `*` when credentials enabled |
| Weak 6-char password minimum | **High** | auth.py | Raised to 8 chars + required letter + digit |
| Hardcoded DB password `cyberai:cyberai` | **High** | docker-compose.yml | Moved to env vars: `POSTGRES_USER/PASSWORD/DB` |
| HITL approval disabled by default | **Medium** | config.py:104 | Changed default to `true` (opt-out) |
| Unrestricted mode missing admin gate | **Medium** | config_router.py | Admin role required; username logged in audit |
| `shell=True` in atomic-red-team skill | **Medium** | agent.py | Replaced with `["bash", "-c", command]` |
| Auth rate limit too generous | **Medium** | auth.py | Reduced from 10/min to 5/min |
| `keys_configured` leaks provider status | **Medium** | config_router.py | Removed from response body |
| No argument-level validation in terminal | **Low** | terminal.py | Added shell metacharacter + path traversal checks |
| 8-hour default token expiry | **Low** | config.py | Reduced from 480 to 60 min |

### Known Issues (Remaining)

| Issue | Severity | Notes |
|-------|----------|-------|
| Global mutable state (`_OC_SESSION_ID`, `MISSION_REGISTRY`) | Medium | Module-level globals unsafe for concurrent missions |
| Concurrent mission support | Low | Serialized OpenCode agent, per-user mission lock |
| `generate_ai_response()` ignores opencode | Low | Legacy function routes through LiteLLM regardless of model prefix |
| `print()` in skill scripts (8966+ occurrences) | Low | Standalone CLI scripts; expected behavior |
| Unsafe file ops in skill scripts | Low | No path traversal validation in deletion functions |

---

## Deployment

### Development
```bash
cd backend && python run.py        # Uvicorn with hot reload on port 8005
cd cyberai-frontend && npm run dev # Vite dev server on port 3000
```

### Production
```bash
docker compose --profile production up
# Backend + Frontend + PostgreSQL
```

### Systemd (auto-start)
```bash
cd deploy && sudo ./install-service.sh
```

---

## Skill Scripts (`backend/app/skills/`)

- 1,039+ files across ~440 skill directories
- ~100 real executable scripts (`scripts/agent.py` or `scripts/process.py`)
- ~940 SKILL.md playbooks (documentation with YAML frontmatter, MITRE ATT&CK mappings)
- Indexed by `skill_dispatcher.py` and matched to mission goals via keyword matching
- Auto-dispatched when a command fails and a matching script exists
- Each skill includes: overview, prerequisites, workflow, commands, expected output, references
- All licensed under Apache 2.0

---

## Renaming HexStrike → AegisCore (migration note)

> **HexStrike has been renamed to AegisCore.**

AegisCore — Autonomous Security Assessment & Orchestration Platform.

### Environment variables

AegisCore reads canonical `AEGISCORE_*` names first; the legacy `HEXSTRIKE_*`
name is used as a fallback when the canonical variable is unset. Behavior,
defaults, and security semantics are identical for both names.

| New name (canonical) | Old name (legacy) | Default | Notes |
|---|---|---|---|
| `AEGISCORE_AI_MODE` | `HEXSTRIKE_AI_MODE` | `cloud` | AI provider mode |
| `AEGISCORE_PRIMARY_MODEL` | `HEXSTRIKE_PRIMARY_MODEL` | dolphin-mistral-24b free | Primary model |
| `AEGISCORE_FALLBACK_MODEL` | `HEXSTRIKE_FALLBACK_MODEL` | gemini flash | Fallback model |
| `AEGISCORE_LOCAL_MODEL` | `HEXSTRIKE_LOCAL_MODEL` | `ollama/gemma:2b` | Local model |
| `AEGISCORE_DEFAULT_TARGET` | `HEXSTRIKE_DEFAULT_TARGET` | `` | Default mission target |
| `AEGISCORE_CLOUD_API_KEY` | `HEXSTRIKE_CLOUD_API_KEY` | OpenRouter key | Provider key alias |
| `AEGISCORE_UNRESTRICTED_MODE` | `HEXSTRIKE_UNRESTRICTED_MODE` | `false` | Bypasses HITL/gate — semantics unchanged, still requires explicit opt-in |
| `AEGISCORE_LOCAL_HTTP_PORTS` | `HEXSTRIKE_LOCAL_HTTP_PORTS` | `3000,8005,5000` | local_http_fetch port scope |
| `AEGISCORE_FALLBACK_SSH_HOST/USER/PASS/PORT` | `HEXSTRIKE_FALLBACK_SSH_*` | unset/`22` | sshpass placeholder credentials |
| `AEGISCORE_CONTAINER_ISOLATION` | `HEXSTRIKE_CONTAINER_ISOLATION` | `` | Container execution mode |

Precedence: `AEGISCORE_*` if defined, otherwise `HEXSTRIKE_*`. Existing
deployments using only the legacy names keep working without changes; the
configuration UI (`POST /api/v1/config/update`) persists the canonical names
and the request fields (`hexstrikeMode`, `hexstrikeApiKey`,
`hexstrikeUnrestricted`, `hexstrikePrimaryModel`) remain supported unchanged
for API compatibility.

### Other identifiers

| Identifier | Status |
|---|---|
| `config.HEXSTRIKE_*` Python attributes | Retained for internal compatibility (exec_gate and ~15 modules reference them) |
| `hexstrike-core` AI model metadata label | Now `aegiscore-core` |
| `/tmp/aegiscore-benchmark/wordlists/common.txt` | Renamed from `/tmp/hexstrike-benchmark/...` (transient runtime path) |
| `aegiscore-runner` container image / `aegiscore-mission-*` prefix | Renamed from `hexstrike-*` |
| `hexstrike.db` / `hexstrike_test_*` legacy names | Still accepted (gitignore + test-DB detection) |
| `admin:HexStrike@2026` seeded dev credential | Unchanged — functional credential, not branding |
| `cyberai*` filesystem/service names (cyberai CLI, cyberai.db, cyberai-frontend, cyberai.service) | Unchanged — pre-existing legacy deployment names, not HexStrike-derived |
