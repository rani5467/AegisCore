# PHASE 3 SECURITY ARCHITECTURE REVIEW

**Project:** HexStrike CyberAI — `/home/kam/Desktop/files (6)/`
**Date:** 2026-08-13
**Mode:** Read-only blueprint (nothing modified, nothing executed)
**Purpose:** Complete execution-sink inventory + one centralized execution-gate design that covers the entire attack surface.

---

## 1. CONFIRMED EXECUTION SINKS

Inventory of every dangerous primitive in `backend/` (source-verified, exhaustive grep + trace).

### 1.1 Native process spawn (shell / argv exec)

| # | Sink | File:Line | Caller chain | Endpoint | Auth | Input source | Validation → Verifier → HITL | Sandbox | Identity | Risk |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| S-1 | `subprocess.Popen(cmd, shell=True)` | services/process_manager_service.py:367-370 | `execute_command_async` (444) ← `process_api.execute_async` (57) | `POST /api/v1/process/execute-async` | **NONE** | raw JSON `command` | none → none → none | none | uvicorn user (kam; root if run under /opt/cyberai) | **CRITICAL** |
| S-2 | `exec(code, exec_globals)` (full builtins) | services/strix_service.py:265 | `python_execute_code` ← `strix_api.python_execute` (105) | `POST /api/v1/strix/python/execute` | **NONE** | raw JSON `code` | none → none → none | none (in-process) | uvicorn user | **CRITICAL** |
| S-3 | `exec` (auto-created session) | services/strix_service.py:307-310 | same | above (session-less) | **NONE** | raw code | none | none | uvicorn | **CRITICAL** |
| S-4 | `run_kali_tool(command.split())` | api/red_team.py:88 | `run_airecon_pipeline` ← `POST /api/v1/red/airecon` (94) | airecon | **NONE** | AI-chosen command (influenced by target output) | none (skips shell_exec entirely) → none → none | none | uvicorn | **CRITICAL** |
| S-5 | `asyncio.create_subprocess_exec(*cmd)` | services/subprocess_runner.py:23 (via `run_subprocess`) | `kali.run_kali_tool` ← `terminal.exec` (103), `shell_exec` (executor.py:509), MCP `run_tool` (58), red/blue modules | many (see §3) | varies | varies — argv | varies (see §7) | none (container only if flag+mission) | uvicorn | LOW-MED (correct argv form) |
| S-6 | `create_subprocess_exec` pipeline | services/subprocess_runner.py:109 | `run_piped_subprocess` ← MCP `run_tool` (49), executor `_run_pipeline` | MCP tools, executor | varies | varies | per-path | none | uvicorn | MED |
| S-7 | `asyncio.create_subprocess_exec` (msfvenom) | api/red_team.py:308 | `POST /api/v1/red/msfvenom` | msfvenom | auth (any role) | `payload_type/lhost/lport/format` — argv-form | none → none → none | none | uvicorn | MED-HIGH (payload gen by design; keys not exec'd) |
| S-8 | `subprocess.run(["which", qemu])` / arch probe | services/arch_detector.py:18,70 | internal (decision/exploit gen) | none direct | n/a | static | n/a | none | uvicorn | LOW |
| S-9 | `subprocess.call` inside generated shell payloads | services/payload_gen.py:93 (string generation only) | `POST /api/v1/payload/*` | payload | **NONE** | template strings | none | none | n/a (generated code) | MED (delivers weaponized code to requester) |
| S-10 | `subprocess.Popen` (strix proxy process) | services/strix_service.py:40 | internal proxy spawn | n/a | n/a | static args | n/a | none | uvicorn | LOW |
| S-11 | `docker exec ... sh -c {command}` | services/container_runner.py:49 | `exec_in_container` ← executor.py:465 (only when `HEXSTRIKE_CONTAINER_ISOLATION=1` + mission container) | NEXUS missions | auth | AI/user command | verifier+gate before | **container (opt-in)** | root in container | intent: isolation — but opt-in + `--network host` caveat (evidence_log) |
| S-12 | `tool_installer` apt/pip subprocess | services/tool_installer.py:60,86 | `check_and_install` ← executor.py:408 (auto-install) | terminal/mission | auth | package name from parsed cmd[0] | none | none | uvicorn | LOW (package installs by design) |

### 1.2 Network request sinks (SSRF surface)

| # | Sink | File:Line | Endpoint | Auth | URL input | Validation | Risk |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| N-1 | `requests.request(method,url,verify=False)` | services/strix_service.py:87 | `POST /api/v1/strix/proxy/send-request` | **NONE** | arbitrary | **none** (follows redirects, no blocklist) | **CRITICAL SSRF** |
| N-2 | strix proxy repeat/view of captured requests | services/strix_service.py:145+ | `/strix/proxy/repeat-request`, `/view-request` | **NONE** | captured attacker URLs | none | HIGH |
| N-3 | httpx OpenRouter `/config/models` | api/config_router.py:42-46 | `GET /api/v1/config/models` | **NONE** | fixed URL | n/a | LOW (key presence oracle) |
| N-4 | requests.* in exploit_generator (BASE from target) | services/exploit_generator.py:111-384 | `decision/…`, `vuln-aggregator`, payload modules | **NONE** | target-supplied | none | HIGH (SSRF via generated exploits) |
| N-5 | requests NVD/GitHub intel | services/cve_intel.py:47-322 | `/api/v1/vuln-intel/*` | auth | fixed public APIs | n/a | LOW |
| N-6 | curl wrappers via shell_exec (crt.sh, linpeas, upload-test) | services/osint_suite.py:101-112; linux_pe.py:60; file_upload_test.py:98 | osint/full, linux-pe, file-upload/test | **NONE** | domain/target_url (shlex.quote'd → no cmd injection, but URL not validated) | HITL (curl = network tool) | MED-HIGH (SSRF gated by HITL, P-1 pass-2) |
| N-7 | `ssh_exec*` remote SSH | services/remote_exec.py:12-73 | NEXUS missions / executor SSH paths | auth | host/user/pwd from mission | verifier ssh checks; password via gate stores | MED (credential use; sshpass -p leaks in process list) |
| N-8 | aiohttp/LLM providers | services/ai_service.py, local_gemma_agent.py | `/ai/chat` | auth | fixed provider URLs + model names | none needed | LOW |

### 1.3 File write / path sinks

| # | Sink | File:Line | Endpoint | Auth | Path input | Control | Risk |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F-1 | `open(path,"w")` report writer | services/report_generator.py:111-112 | `POST /api/v1/report/evidence` (via `evidence_log_path`) & `/report/generate` | **NONE** | full path | none | **HIGH arbitrary file write** |
| F-2 | executor stdout redirect `open(redirect_file,'w')` | nexus/executor.py:261-265 | missions/terminal-like paths | auth | AI/user `> file` | verifier (path exists check; `_CREATOR_CMDS` carve-out) | MED |
| F-3 | tcp_interact temp script write | services/tcp_client.py:169-174 | executor `tcp_interact` | auth | fixed tmp | n/a | LOW |
| F-4 | notes.jsonl append/read | services/notes_service.py:42-59 | `/api/v1/notes/*` | **NONE** | note_id internal | fixed dir | LOW (no traversal: id is generated) |
| F-5 | ghidra service writes analysis outputs | services/ghidra_headless_service.py (project dirs) | `/api/v1/ghidra/*` | auth | binary_path | none observed | MED (arbitrary read of binary_path + writes in its own dirs) |
| F-6 | `.env` rewrite | api/config_router.py:179-218 | `POST /api/v1/config/update` | auth any role | API-key values (regex sub) | none | HIGH (key swap + persist; no role check) |
| F-7 | evidence_log.md append | services/mcp_bridge.py:24-31 | all MCP tools | depends | static path | n/a | LOW (log poisoning content) |

### 1.4 AI / REPL / MCP execution surfaces

| # | Surface | File | Endpoint | Auth | Control chain | Risk |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| A-1 | mission command execution | nexus/planner.py:338 (`shell_exec(step.command)`) | `POST /api/v1/ai/chat` (mission branch) | auth any role | verifier → HITL gate → executor | HIGH (python3 auto-approved) |
| A-2 | skill dispatcher exec | nexus/planner.py:356 | mission | auth | same as A-1 | MED |
| A-3 | MCP `run_command` (arbitrary) | services/mcp_bridge.py:427-431 | `/mcp` tools/call | **NONE** (flag-gated) | **none** (direct run_tool) | **CRITICAL (when enabled)** |
| A-4 | MCP 100+ typed tools (nmap, msfconsole, sqlmap…) | services/mcp_bridge.py:84-1771 | `/mcp` | **NONE** (flag-gated) | none (argv built from typed params) | HIGH (bypasses ALLOWED_COMMANDS) |
| A-5 | `run_metasploit` | services/mcp_bridge.py:201-208 | `/mcp` | **NONE** | `msfconsole -x` | CRITICAL |
| A-6 | air-recon MCP reuse | api/red_team.py:70 (`mcp_bridge.run_nmap`) | airecon | **NONE** | none | HIGH |
| A-7 | decision-engine `build-chain` strings (informational) | services/decision_engine* | `/api/v1/decision/*` | **NONE** | description-only | LOW |

---

## 2. EXECUTION ATTACK SURFACE (path classes + control compliance)

| Path class | Example paths | Auth | AuthZ | Cmd policy (ALLOWED) | Arg validation | Semantic verify | HITL | Container | Audit |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| A. HTTP→exec | terminal/exec; process/execute-async; strix/python/execute; red/airecon; red/{nmap,sqlmap,msfvenom}; module APIs (osint, ctf, linux-pe, wireless, container, ad, api-sec, cloud, pivot, automation, bugbounty) | ⚠ mixed | ✗ | ⚠ terminal only | ⚠ terminal only | ✗ | ✗ | ✗ | ⚠ terminal only |
| B. WS→exec | `/ws/nexus` (mission events) — WS is event-bus only; commands flow back via REST/AI | ✓ (JWT) | ✗ role-neutral | n/a | n/a | n/a | n/a | n/a | ✗ |
| C. AI→exec | ai/chat → planner → shell_exec; airecon → run_kali_tool direct | ✓ (airecon ✗) | ✗ | ✓ (shell_exec) ✗ (airecon) | ✗ | ⚠ syntactic only | ⚠ network tools only | ✗ (opt-in) | ✗ |
| D. MCP→exec | /mcp run_command + typed tools | **✗** (flag only) | ✗ | **✗ (bypassed)** | ✗ | ✗ | ✗ | ✗ | ⚠ evidence log only |
| E. Internal service→exec | executor→kali→subprocess_runner; container_runner; tool_installer; task_manager background tasks; report/notes file writes | n/a | n/a | ⚠ | ✗ | ✗ | ✗ | ✗ | ✗ |
| F. Scheduled→exec | `.github/workflows/ci.yml` SARIF scan (login admin/admin123 → /graph/sarif); alembic startup; admin bootstrap | n/a | n/a | n/a | n/a | n/a | n/a | n/a | ⚠ |

**Conclusions:** no single class passes more than 2 of 8 control layers; the "policy" exists only in `terminal.py` + `executor.py`, both easily bypassed (interpreter whitelisting, airecon direct exec, MCP direct exec). HITL is absent from HTTP processes/terminal/strix/MCP; semantic validation is absent everywhere.

---

## 3. AUTHENTICATION MATRIX (current state — verified pass-2)

| Group | Routers | Auth today |
| :--- | :--- | :--- |
| G1 unauth (22 routers ≈100 endpoints) | process, strix, file-upload, notes, decision, ctf-workflow, linux-pe, windows-pe, osint, pivoting, payload, ad, api-security, cloud, container, wireless, automation, orchestrator, bugbounty, collaboration, report, vuln-aggregator | ✗ |
| G2 partially-unauth | config/models (GET), red/airecon, health, /mcp (flag), ws (JWT-gated), graph/sarif (auth, data from artifact) | ⚠ |
| G3 auth-only (no role) | red (except airecon), blue, soc, onc, threat, vuln-intel, ai, terminal, dashboard, attack_graph, ghidra, config/update, auth/{me,refresh} | ✓ any |
| G4 auth+admin | auth/{users,delete}, enterprise/*, config/update.unrestricted | ✓ admin only |

---

## 4. AUTHORIZATION MATRIX (intended model)

Legend: R/W readonly / RW read+write / EX exec capability / ⚠ role-sensitive toggle

| Router | Public | Analyst | Admin | Read-only? | Security-sens.? | Execution-cap.? | Minimum role (recommended) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| auth/register | ✓ | — | — | RW (self) | yes | no | **public (role forced analyst)** |
| auth/login, /refresh, /me | ✓ | — | — | — | yes | no | public |
| auth/users, /users/{un} | ✗ | ✗ | ✓ | RW | yes | no | **admin** (unchanged) |
| terminal | ✗ | ✓ | ✓ | EX | yes | **yes** | analyst (tools reclassified §8) |
| ai (chat/mission/stop/status/learning) | ✗ | ✓ | ✓ | EX | yes | **yes (indirect)** | analyst |
| red | ✗ | ✓ | ✓ | EX | yes | **yes** | analyst (nmap/sqlmap/etc.) ; airecon→auth |
| blue, soc, soc_enterprise, threat, vuln-intel | ✗ | ✓ | ✓ | RW | yes | ⚠ blue firewall/network-scan | analyst (firewall ops admin) |
| ghidra | ✗ | ✓ | ✓ | RW | yes | ⚠ reads binaries | analyst |
| attack_graph (/tools, /sarif, /attack) | ✗ | ✓ | ✓ | R | yes | no | analyst |
| dashboard | ✗ | ✓ | ✓ | R | medium | no | analyst |
| config/update | ✗ | *toggles: model/keys/redis* | ✓ *unrestricted* | RW | **yes** | ⚠ (MCP enable = exec) | analyst for models; **admin for keys, MCP, unrestricted** |
| config/models | ✓ | ✓ | ✓ | R | medium | no | analyst (require auth) |
| enterprise (approve/reject/sudo/ssh) | ✗ | ✗ | ✓ | W | yes | ⚠ approvals | admin (unchanged) |
| ws / nexus | ✗ | ✓ | ✓ | RW(events) | yes | no | analyst |
| **process** | ✗**→ analyst** | ✓ | ✓ | EX | yes | **yes** | **analyst** (never public) |
| **strix** | ✗**→ analyst** | ✓ | ✓ | EX | yes | **yes** | **admin for python exec; analyst read-only** |
| **file-upload** | ✗**→ analyst** | ✓ | ✓ | EX | yes | yes (to targets) | **admin** (webshell delivery) |
| notes | ✗**→ analyst** | ✓ | ✓ | RW | low | no | analyst |
| decision | ✗**→ analyst** | ✓ | ✓ | R/EX | yes | ⚠ | analyst |
| ctf-workflow, linux-pe, windows-pe | ✗**→ analyst** | ✓ | ✓ | R | yes | ⚠ (read cmds) | analyst (path-restricted) |
| osint, pivoting, wireless, cloud, container, ad, api-security | ✗**→ analyst** | ✓ | ✓ | EX | yes | yes | **admin** for pivoting/wireless/container; analyst osint |
| payload | ✗**→ admin** | ✗ | ✓ | EX | yes | yes (generates shells) | **admin** |
| automation (workflow run/schedule) | ✗**→ admin** | ✗ | ✓ | EX | yes | yes | **admin** |
| report (evidence/gen) | ✗**→ analyst** | ✓ | ✓ | W→files | yes | file write | analyst w/ path policy |
| bugbounty, collaboration, vuln-aggregator | ✗**→ analyst** | ✓ | ✓ | RW | yes | ⚠ | analyst |
| /mcp | ✗ (flag) **→ auth+role** | ✓ (read-only tools) | ✓ (exec tools) | EX | yes | **yes** | **admin for run_command; per-tool matrix** |
| /api/v1/health | ✓ | ✓ | ✓ | R | no | no | public |

---

## 5. CURRENT SECURITY GATES — inventory & gaps

| Gate | Location | Coverage | Gap |
| :--- | :--- | :--- | :--- |
| JWT auth | `app/core/security.py` + `get_current_user` (auth.py:27) | routers with `Depends` | 22 routers + airecon + /mcp + config/models lack it |
| Role check | inline (`user.role != "admin"`, e.g. enterprise.py:14, auth.py:84, config_router.py:154) | ~6 spots | no central require_role; open registration leaks admin |
| Command whitelist | `terminal.py:16-74` ALLOWED_COMMANDS | terminal + shell_exec/verifier | interpreters whitelisted; MCP/airecon/process/strix bypass |
| Metacharc. filter | `terminal.py:76,85-88` | terminal only | not on executor/MCP/process; `>`/`<` unblocked |
| Verifier | `nexus/verifier.py:14-140` | shell_exec path only | syntactic only; python3 passes; unrestricted-mode bypass (line 20) |
| HITL gate | `nexus/enterprise/gate.py:137-209` | shell_exec path only | token/substring based; interpreter crudely auto-approved; MCP/process/strix/terminal/airecon bypass |
| Rate limits | `core/rate_limiter.py` (slowapi) | auth 5/min, terminal 30/min, msfvenom 5/min, ai 20/120 | none on process/strix/file-upload/module routers |
| Container isolation | `executor.py:16` opt-in flag + container_runner | shell_exec only, missions | off by default; `--network host` caveat |
| Audit logging | `services/audit.py` (`log_action`) | terminal + red/nmap only | no logs on process/strix/MCP/modules/config/SSH |

---

## 6. BYPASS PATHS (path → which gates are skipped)

1. **HTTP → process `execute-async`**: skips *everything* (auth, whitelist, verifier, HITL, rate, audit) → `Popen shell=True`.
2. **HTTP → strix python exec**: skips everything → in-process `exec`.
3. **HTTP → airecon**: skips everything (runs `run_kali_tool` directly, not `shell_exec`).
4. **HTTP → module routers** (osint/linux-pe/ctf/wireless/…): skip auth; reach `shell_exec` (verifier+gate apply, but auto-approve for non-network commands incl. `find`, `file`, `strings`, and `python3` chains).
5. **HTTP → terminal** (any authenticated incl. self-registered analyst): `curl -o /tmp/p url` + `python3 /tmp/p` (no metachars) → full RCE; `ncat -e /bin/sh`, `> ` writes.
6. **Config → MCP**: analyst `config/update {mcpEnabled:true}` opens unauth `/mcp` → `run_command` (no policy).
7. **AI → exec**: mission `shell_exec` — semantic gap (python3 auto-approved); airecon — no policy at all.
8. **Scheduled → CI**: `admin/admin123` SARIF scan (post-auth path).
9. **SSRF**: strix `send-request` (no HITL); file-upload/test + linpeas/crtsh (HITL-gated).
10. **File writes**: report/evidence arbitrary path; config/update `.env` rewrite; executor `> file`.

---

## 7. CENTRAL EXECUTION-GATE DESIGN (one policy layer, six entry points)

### 7.1 Architecture

```
                ┌─────────────────────────────────────────────────┐
                │             EXECUTION GATE (app.core.exec_gate) │
 HTTP → auth ──►│  1. AuthN (JWT)        — user identity           │
 WS → auth   ──►│  2. AuthZ (require_role) — analyst|admin         │
 AI → auth   ──►│  3. ExecutionRequest (typed schema, NO strings) │
 MCP → auth  ──►│  4. CommandPolicy (allowlist of argv-safe funcs) │
 internal ─────►│  5. ArgumentValidator (per-tool argv schemas)    │
 scheduled  ───►│  6. RiskClassifier (SAFE/NETWORK/CODE/DESTRUCT)  │
                │  7. HITL (gate.py reuse, per classifier)         │
                │  8. Sandbox (container/seccomp, opt-in→default)  │
                │  9. Executor (create_subprocess_exec ONLY)       │
                │ 10. AuditLog (action, user, argv, verdict)       │
                └─────────────────────────────────────────────────┘
```

### 7.2 Entry/exit responsibilities (existing code to become…)

| Layer | New module/function | Replaces / wraps | Behavior |
| :--- | :--- | :--- | :--- |
| Policy entry | `app/core/exec_gate.py` → `exec_gate.arun(ExecutionRequest, user)` | all callers of `shell_exec`, `run_kali_tool(free-form)`, `run_tool(free-form)`, MCP `run_command`, process `execute_command_async` | single choke point: caller must be authenticated and declare capability |
| Validation entry | `verifier.verify_command` → re-scoped **semantic** verifier (schema+argv) | current syntactic verifier | rejects unknown argv patterns, templateless args, interpreter usage per policy |
| Execution entry | `kali.run_kali_tool` / `subprocess_runner.run_subprocess` — keep as **low-level only**, require input proven by gate (marker/flag param `gated=True`) | direct callers (airecon:88, mcp run_tool, red mushrooms) | refuse un-gated calls (audit flag) |
| Audit entry | `services/audit.py` → `log_execution(actor, request, verdict, exit)` | existing `log_action` | invoked once per execution, includes source path (terminal|ai|mcp|process|module) |
| HITL entry | `enterprise.gate.ValidationGate.evaluate` — unchanged interface, new classifier input | current gate | receives RiskClass instead of string tokens |
| AuthN/AuthZ entry | `app.core.deps.py` → `require_user()`, `require_role("admin")`, `require_role_any("analyst","admin")` | scattered inline `user.role != "admin"` | enforced on every router incl. the 22 |

### 7.3 Caller migration matrix

| Current caller | Become |
| :--- | :--- |
| `executor.shell_exec(command_str)` (AI) | build `ExecutionRequest` via AI command-schema parser (no free strings) |
| `terminal.py:103` | `exec_gate` with tool-specific arg validation |
| `process_manager_service` (S-1) | route through gate or **remove shell exec capability** (process mgmt only) |
| `strix` (S-2) | **remove remote exec** (§11) |
| `red_team.airecon` (S-4) | use `exec_gate` (AI argv proposals go through 4→9) |
| `mcp_bridge.run_command` (A-3) | **delete**; replace with typed, policy-checked tools |
| module services (`osint_suite`, `linux_pe`, …) | call `exec_gate` with fixed argv builders |
| `report_generator`, config `.env` write | path policy (§13), role checks (§4) |

### 7.4 Paths that bypass current/architected policy (to be closed)
(a) process_api, strix_api — auth+deprecation (§9, §11); (b) airecon — gate; (c) MCP enable toggle — admin-only; (d) interpreters — policy class CODE_EXECUTION ⇒ HITL+admin (§8); (e) CI SARIF — secrets (§14); (f) arbitrary file writes — path abstraction (§13).

---

## 8. TERMINAL HARDENING DESIGN

**Principle:** executable-name allowlisting is insufficient because (1) whitelisted interpreters re-introduce arbitrary code, (2) whitelisted network/relay tools provide shells and pivots (`ncat -e`, `socat EXEC:`), (3) `>`/`<`/globs are not metacharacters, (4) args (nmap `--script=…`, ssh `-o ProxyCommand=…`, wget `-O`/`--eexec`, curl `-o`) are themselves executable surfaces. Fix = **structured argv schemas**, never string filters.

| Tool | Verdict | Policy class | Rules |
| :--- | :--- | :--- | :--- |
| `python3`/`python`/`perl`/`ruby` | **REMOVE from terminal + verifier whitelist** (keep only via sandboxed module runner or admin exec console) | CODE_EXECUTION | not reachable from terminal/missions; if kept: `-c` banned, only `file.script` and `skills/` dir |
| `ncat` / `nc` / `socat` | **admin-only + HITL + arg schema** (ban `-e`, `EXEC:`, `SYSTEM:`, raw)


**Arg-schema validation (primary fix, not string filtering):**

```python
TOOL_SCHEMAS = {
  "nmap":   {"flags": {"-sV","-T*","-p","--script","-oA","-oN","-oG","-oX","-Pn","-A","-sS"},
              "args": {"target": IP_OR_HOST},   # no -e/--exec/--interactive …
              "forbid": {"--script":"paths outside /usr/share/nmap/scripts"}},
  "sqlmap": {"flags": {"-u","--batch","--level","--risk","--random-agent","--tables","--dbs","-D","-T"},
              "args": {"url": URL_ONLY(§12)}},
  "curl":   {"flags": {"-s","-o","-L","-d","-F","-G","-X","-H","--data-urlencode"},
              "forbid": {"-o":"only /tmp/*, not .*env, .*key, /etc/*", "-sSX"…}},
  "wget":   {"flags": {"-q","-O","-o"},      "forbid": {"-O": "only /tmp/*"}},
  "sshpass":{"forbid": {"-p": "value must be gate-held reference, never inline"}, "require": {"host","port"}},
  "find":   {"flags": {"-name","-type","-perm","-exec"}, "forbid": {"-exec": "only safe predicates; reject +/{} with rm"},
  "rm":     {"forbid": {"targets in {/home/kam,/tmp} only, no globs"}, "HITL": true},
  "cp/mv/tee": {"dest": "within allowed dirs (§13)"},
}
```

**File:** `backend/app/api/terminal.py` (plus `verifier.py`, `executor.py` use same schemas). Change: replace `ALLOWED_COMMANDS` string set + metachar regex with schema registry consumed by `ArgumentValidator`. Regression tests: T-4, T-5, T-6 (§16).

---

## 9. MCP SECURITY DESIGN

**Determination:** MCP should **NOT** execute raw OS commands at all. String `run_command` (mcp_bridge.py:427-431) must be **removed**; typed tools stay but pass through the same gate (§7).

| Requirement | Design | File |
| :--- | :--- | :--- |
| Authentication middleware | mount `/mcp` behind a `Bearer token` middleware validating JWT (reuse `token_validation.validate_token`), and require MCP session creation to be authenticated (ADFS-style session bound to user) | main.py:129, mcp_bridge.mount_mcp (:1772) |
| Role-based authz | per-tool capability map: `{"analyst": {"read": [run_ls, run_cat(restricted), run_find…], "network": []}, "admin": {+network/scan|exploit tools, run_metasploit}}` | mcp_bridge tool registry |
| Per-tool permissions | a `TOOL_POLICY` decorator/dict with RiskClass per tool; gate consults before execute | exec_gate |
| run_command removal | delete tool; replace with typed tool generation from schemas | mcp_bridge.py:427 |
| Command-policy reuse | all MCP executions route through `exec_gate` (argv built by tool → schemas validated) | exec_gate |
| HITL integration | RiskClass NETWORK/PRIVILEGED ⇒ `approval_store` (admin WŚ gate) before execution | gate.py |
| Rate limiting | slowapi on the `/mcp` HTTP endpoint (per-user 30/min) | rate_limiter |
| Audit logging | every tool call logged with user, session, args, verdict, rc | audit.py |
| Session isolation | MCP sessions keyed per user; `CURRENT_MISSION_ID` per user; no shared state | mcp_bridge/memory |
| Default | **MCP_BRIDGE_ENABLED=false**; enablement admin-only (fix config_router.py:159) | config_router |

Exposure: currently any authenticated user may enable with `role=analyst` — change to admin-only; unauth users get 401 on `/mcp`.

---

## 10. AI SECURITY DESIGN

### 10.1 Trust boundaries & injection points

| Step | Input | Trust | Risk |
| :--- | :--- | :--- | :--- |
| goal/target | user message, target string | **UNTRUSTED** | direct instruction injection (ai.py:17-19 → planner prompts :218-262) |
| tool output | target-controlled (banner, http body, sqli output) | **UNTRUSTED** | indirect injection → observer/reflect feed raw into next prompts (observer.py:15,35; planner.py:398-408) |
| AI command generation | model output | **SUSPECT** (both trusted-injected) | planner.py:338 executes verbatim; airecon:88 executes with no policy |
| executor | gated commands | TRUSTED only after §7 gate | python3 bypass (verifier.py:31, gate.py:139-157) |

### 10.2 Separation design (no "better prompting")

1. **Structured tool results**: observer/reflect wrap tool output as `{"type":"untrusted_output","content":...}` and inject with explicit delimiter markers `<untrusted-data>`…`</untrusted-data>` + a system-level rule that content inside MUST be treated as data (enforced two layers: prompt separation + command schema).
2. **Command schemas**: AI emits a structured `CommandProposal {tool, args: {named, typed}, rationale}` — **no free-form executable strings**; `executor.shell_exec(str)` receives only gate-constructed argv. Remove `$()` substitution (executor.py:101-119) and MCP-call suffix injection (executor.py:123-236) — these are the constructors that make instruction-injection powerful.
3. **Semantic command policy**: verifier upgraded from syntax to semantics: sees argv values; applies tool schemas (§8); rejects placeholder/`rm`/glob/interpreters unless authorized.
4. **Independent verifier**: verifier runs as a separate module with no access to the AI session/memory (no evidence snippets), evaluated after gate (defense in depth).
5. **No direct AI→subprocess**: ban `run_kali_tool(command.split())` / `shell_exec` from AI paths except through `exec_gate`; airecon must use gate (S-4).
6. **Observation/reflection**: proposals for *new* commands from `reflect` re-enter the gate pipeline (they may contain previously untrusted data by construction — the schema blocks free strings).

---

## 11. STRIX SANDBOX DESIGN

**Determination:** an in-process `exec()` with `__builtins__` (strix_service.py:263-265) cannot be safely sandboxed via namespace tricks (imports, metaclasses, `__subclasses__`, ctypes). Options:

| Option | Feasibility | Verdict |
| :--- | :--- | :--- |
| In-process restricted globals | ✗ trivially bypassable | NO |
| seccomp+FILTER in-process | mediator hazard; no safe subprocess from python | NO for full REPL |
| Docker container (fresh, non-root, no socket, no mounts, network off) + `docker exec` per call, kernel-only resources | feasible with per-user container + all host secrets excluded | YES but complex; and dev machine runs docker (needs image available) |
| Remove remote exec entirely | simplest, matches threat model | **RECOMMENDED** |

Required sandbox properties if kept: container isolation (chrooted fs, caps dropped, read-only), seccomp default-deny + allowlist, filesystem isolated (no host `.env`/`/home`), network isolated (`--network=none`, or egress allowlist), PID namespace, resource limits (`--memory`, `--pids-limit`), timeout (per-call, kill the container), per-user session IDs + session-authz binding, session ttl. Given complexity and that the feature is auxiliary (Burp-style proxy already covers its use-case), **recommend deletion of `/strix/python/*` (4 routes) and `/strix/proxy/send-request` SSRF**; keep proxy listing/repeat only behind auth.

---

## 12. SSRF PROTECTION DESIGN

Central module `app/core/url_policy.py` consumed by strix (N-1), file-upload (N-6), osint/linpeas wrappers, decision/exploit generators (N-4), API-security/cloud/ad scans.

```
def validate_http_url(url, allow_internal=False) -> ParsedUrl:
    1. scheme ∈ {http, https}                        # reject file/gopher/dict
    2. resolve hostname (socket.getaddrinfo with own resolver; disallow dynamic tokens)
    3. block IP ∈ loopback/127/::1, RFC1918 (10/8,172.16/12,192.168/16), link-local (169.254/16, fe80::), multicast, broadcast, 0.0.0.0
    4. re-resolve every hop; single-resolver consistency (DNS rebinding guard: pin resolved IP, connect to pinned IP with Host header)
    5. redirects: disabled unless allowlist; if enabled, re-validate EACH redirect target
    6. port allowlist (80/443, or explicit scan ports) — deny redis:6379, 8000/8005 internal
    7. limit content length; timeout floor
```

Perimeter checklist for every outbound client in the app:
- replace `requests.request(...)` in `strix_service.py:87` with `url_policy`-guarded client
- `file_upload_test.py` curl target_url — allowlist-configured targets only (or drop test-to-arbitrary)
- `osint_suite.py` / `linux_pe.py` (crt.sh, linpeas download) — pin exact public URLs (no user-influenced target)
- `exploit_generator` BASE — only admin-provided `target` allowlisted in config
- `cve_intel` / OpenRouter / LLM keys — fixed hosts, no user input (unchanged)
- deny by default the strix proxy replay (*repeat-request*) to non-allowlisted URLs.

---

## 13. FILE ACCESS PROTECTION DESIGN

| Endpoint | Path input | Kind | Fix |
| :--- | :--- | :--- | :--- |
| `POST /report/evidence` (+generate) | `evidence_log_path` | **arbitrary write** | delete endpoint or allowlist `{project_root, /tmp}`; write through `SafePath` |
| `executor` `> file` redirect | `redirect_file` (AI) | write w/ verifier carve-out | `SafePath` allowlist (project/tmp), resolve symlinks, deny `/etc,/home/**/.ssh,/proc` |
| ghidra `binary_path` | read | arb. read | restrict to configured `GHIDRA` artifact dirs |
| `ctf-workflow/run` target, osint domain | path/URL | read | deny absolute paths except {/tmp,/challenge}; URL via UrlPolicy |
| notes | note_id internal | safe | keep; add auth |
| terminal `find`/`cat` | free paths | read | argv schema: allowlist prefixes |
| config `.env` rewrite | none (values) | write | admin-only + backup + atomic write |

**Common abstraction:** `app/core/paths.py` → `SafePath.resolve(user_input, allowed_roots=[PROJECT_ROOT, /tmp, /challenge])`: rejects `..`, absolute escapes, symlink escapes (resolve + realpath check), special nodes (proc, sockets). No endpoint-local regexes. Linux `openat2(RESOLVE_BENEATH)` equivalent.

---

## 14. SECRETS REMEDIATION

1. **Rotate all provider API keys** (GEMINI, OPENROUTER, XAI/GROK, DEEPSEEK, ANTHROPIC/OPENAI, OLLAMA_CLOUD) in provider consoles; update `.env` only via owner.
2. **Remove hardcoded/weak credentials**: delete `seed_admin.py` default `admin123`; `main.py:35-46` bootstrap to require `DEFAULT_ADMIN_PASSWORD` (fail closed if absent); remove `admin/admin123` from CI SARIF step → inject via GitHub Secrets.
3. **Purge git history** with `git filter-repo --invert-paths`/`bfg` for the 5 commits holding keys; `git reflog expire --expire=now --all`; force-push (owner action); verify with `gitleaks`.
4. **CI secrets swap**: `secrets.*` placeholders; `.github` workflow reads env not files.
5. **.env permissions**: `chmod 600 .env`, `chmod 600 .env.sqlite.backup`, remove root-owned 755 backup; no backups beyond need.
6. **Secret scanning**: add Gitleaks/TruffleHog to pre-commit + CI on every push; block-history scan on release.
7. **Startup validation**: `config.py` warn/deny if SECRET_KEY defaults or dev keys present; refuse to boot with keys in `DEPRECATED/` on PYTHONPATH.
8. **Log redaction**: structured logger middleware scrubs `sk-*`, `AIza*`, passwords, tokens from any logged request/response/command payloads (RequestLogMiddleware).
9. **Test fixtures**: replace any key-literal tests with env-injected mocks (`test_ai.py`, CI workflows, skill scripts under `app/skills/` that embed userdata URLs — review).

---

## 15. RECOMMENDED PATCH ORDER

| Phase | Items | Effort | Effect |
| :--- | :--- | :--- | :--- |
| P0-1 | auth.py role whitelist (force analyst); seed/CI creds; env perms; keys rotation | 1d | kills V-1/C-1 paths, CI creds |
| P0-2 | deps: require_user/require_role; wire to the 22 routers + airecon + /config/models + /mcp; `config/update` MCP admin-gate | 2-3d | closes unauthenticated surface |
| P0-3 | remove strix python exec + process execute-async (or gate them); remove MCP run_command; shutdown SSRF send-request or UrlPolicy | 1-2d | closes unauthenticated RCE sinks |
| P0-4 | exec_gate core (ExecutionRequest, schemas, RiskClassifier, gate wiring, `gated=True` enforcement) + airecon/planner/MCP rewiring | 3-5d | single consistent policy |
| P1 | verifier semantic upgrade + interpreter removal + terminal schema validation | 2-3d | terminal/AI hardening |
| P1 | URL policy; SafePath; report/evidence fix | 1-2d | closes SSRF + file writes |
| P2 | per-user gate credential stores, MCP per-tool matrix, audit logging full coverage, rate limits on modules | 2-3d | defense in depth |
| P2 | startup validation, log redaction, secret scan CI | 1d | hygiene |
| Total | — | **≈2-3 weeks part-time** | all findings closed |

---

## 16. REGRESSION TEST PLAN (non-destructive, mocked)

| ID | Test | Method | Pass criterion |
| :--- | :--- | :--- | :--- |
| T-1 | unauth rejected | pytest client, no token → each of 22 routers + airecon + /config/models + /mcp | 401/403; no side effects (mock executor) |
| T-2 | analyst cannot become admin | POST /auth/register role=admin → response role == "analyst"; DB check; /auth/users 403 | role forced |
| T-3 | analyst cannot enable unrestricted/MCP | analyst POST /config/update {hexstrikeUnrestricted:true}/{mcpEnabled:true} → 403 | admin-only |
| T-4 | MCP auth required | unauth call /mcp tools/call run_command → 401; analyst→ admin tool denies | authz enforced |
| T-5 | process API auth | unauth POST /process/execute-async → 401; admin mocked gate records | authz + gate |
| T-6 | strix auth | unauth /strix/python/execute → 401 or route removed | surface closed |
| T-7 | AI cmd policy | mock router.generate_validated returning `python3 -c ...` → gate blocks (interpreter policy); `rm -rf /` → blocked; `nmap -sV target` → allowed via schema | semantic policy |
| T-8 | interpreters restricted | terminal `python3 -c '...'`, `perl -e`, `ncat -e`, `socat EXEC:` → all blocked by schema (mocked executor) | schema enforcement |
| T-9 | SSRF blocked | strix/file-upload/test with `http://127.0.0.1:6379`, RFC1918, `.local` rebinding fixture → connection refused + audit record | UrlPolicy |
| T-10 | path escapes blocked | /report/evidence with `../../etc/cron.d/x`; executor redirect to `/home/kam/.ssh/…` → rejected | SafePath |
| T-11 | audit coverage | trigger gated exec from each source (terminal, ai, mcp mocked, module) → audit log entry contains actor/source/argv/verdict | audit complete |
| T-12 | HITL bypass | gate where Classification=NETWORK → no auto-approval; approval requires admin WS event (mocked store) | HITL intact |
| T-13 | credential isolation | two users submit sudo/ssh creds → each store keyed per user; cross-user access denied | per-user gate |
| T-14 | config key write admin-only | analyst config/update {geminiKey} → 403/deny; admin → allowed + .env atomic + audit | config authz |
| T-15 | secrets scan | run gitleaks on HEAD after purge → 0 findings; pre-commit hook present | hygiene |

All execution tests use `pytest` + `unittest.mock` patching `subprocess_runner.run_subprocess` / container_runner; no real commands run.

---

## 17. REMAINING ARCHITECTURAL RISKS (after the design)

1. **MCP FastMCP http_app internals** — session model & auth hooks must be validated in fastmcp version in use; middleware approach may need an ASGI wrapper if `http_app` short-circuits.
2. **AI semantic verifier** — schema-based verification depends on model emitting structured proposals; fallback routers (planner.py:303-308 fallback plan) must also obey schemas.
3. **Container isolation** remains opt-in; `--network host` (noted in evidence log) negates isolation — must default `--network none` and make isolation mandatory for CODE_EXECUTION class.
4. **Per-user gate stores** (sudo/ssh) migrate TTL caches — the single global `cached_password` (gate.py:49) is a cross-user leak; design must persist per-user + per-session.
5. **Log redaction** may break existing tests asserting raw command text in logs — migration needed.
6. **CI scheduled SARIF scan** hits live instance creds → replaced by authenticated-report artifact upload or local scan.
7. **Skills scripts** under `app/skills/` and `cyberai-frontend` callbacks are outside the gate — any future skill auto-run must also route through exec_gate; existing skills execute arbitrary embedded code (accepted risk, document).
8. **`/api/v1/graph/sarif`** writes files from CI scans — bind to SafePath (internal only).
9. **Legacy `/opt/cyberai/cyberai_backend.py` on 0.0.0.0:8000 (root)** is OUTSIDE this repo — must be decommissioned; the flip side affects all of the above (worst identity an attacker reaches).
10. **Data-plane consistency**: the old `server.log` shows legacy `/api/*` (non-v1) hits — a second, unpatched API may exist in `/opt/cyberai`; import it into the same gate or remove.

---

*Blueprints only — no files modified, no commands run, no accounts created during Phase 3.*