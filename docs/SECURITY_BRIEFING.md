# PROJECT SECURITY BRIEFING

**Target:** AegisCore (formerly HexStrike CyberAI) — `/home/kam/Desktop/files (6)/`
**Date:** 2026-08-13
**Mode:** Read-only reconnaissance (no modifications, no exploitation)
**Operator host:** Kali GNU/Linux Rolling 2026.1

---

## 1. Executive Summary

AegisCore (formerly HexStrike CyberAI) is an AI-powered SOC/offensive-security platform that chains a React SPA → FastAPI backend → NEXUS ReAct engine → OpenCode free AI model, exposing 67+ Kali tools through a whitelisted terminal plus dozens of module APIs. The current repository state contains several **critical security defects** that would allow an unauthenticated attacker to obtain **full administrator access and arbitrary shell execution**:

1. **`POST /api/v1/auth/register` accepts a client-supplied `role` field with no validation** (`auth.py:74`) — any user can register `role=admin` and bypass RBAC.
2. **`process_api.py` mounts an entire unauthenticated process-management API** (bare `APIRouter()`, no `Depends(get_current_user)`), and `process_manager_service.py:367` executes commands via `subprocess.Popen(command, shell=True)` — unauthenticated OS command execution.
3. **Committed secrets in git history**: `DEPRECATED/scratch/test_deepseek.py` and `test_gemini.py` contain real `sk-*` and `AIza*` API keys; `cyberai.env` also carries `GEMINI_API_KEY`. Repo remote `https://github.com/rani5467/cyberai.git` is reachable.
4. **CI workflow hardcodes credentials** `admin/admin123` for its SARIF scan step (`.github/workflows/ci.yml`).
5. **Legacy bootloader serving on `0.0.0.0:8000` as root** (`/opt/cyberai/cyberai_backend.py`) exposes the SOC dashboard to the entire LAN.

Positive notes: the engine has been hardened extensively (slowapi rate limiting, JWT WS auth, path traversal protection, DOMPurify XSS filtering, metacharacter blocking in terminal, HITL default-on). However, the register-role and process-API defects invalidate most of those controls.

---

## 2. Asset Inventory

### Host
| Attribute | Value |
| :--- | :--- |
| OS | Kali GNU/Linux Rolling 2026.1 |
| Kernel | `6.19.11+kali-amd64` |
| Hostname | `kali` |
| User | `kam` (uid 1000) — groups: sudo, docker, wireshark, libvirt, ollama, kvm |
| Firewall | iptables INPUT policy ACCEPT, **no rules** (default-allow) |

### Network
| Interface | Address | State |
| :--- | :--- | :--- |
| wlan0 | `192.168.100.2/24` | UP |
| default gw | `192.168.100.1` (MAC `60:53:75:86:92:9c`) | DHCP |
| docker0 | `172.17.0.1/16` | DOWN |
| DNS | `192.168.100.1` | — |
| ARP table | only gateway present | — |

### Listening services
| Port | Address | Process | Owner | Notes |
| :--- | :--- | :--- | :--- | :--- |
| 8000 | 0.0.0.0 | `/usr/bin/python3 /opt/cyberai/cyberai_backend.py` (pid 1293) | **root** | Legacy bootloader serving "Cyber AI Agent — SOC Dashboard" (HTTP 200) |
| 6379 | 127.0.0.1 + [::1] | redis-server (systemd, private) | redis | Local only |
| 41245 | 127.0.0.1 | opencode-aidesktop (Electron v1.16.2) | kam | Desktop AI |
| 42093 | 127.0.0.1 | opencode-aidesktop | kam | Desktop AI |

> The main FastAPI backend targets port **8005** (`deploy/cyberai.service`), but is **NOT currently running** — the live service is the legacy `/opt/cyberai` bootloader on 8000 serving a pre-built frontend.

### Repository
| Attribute | Value |
| :--- | :--- |
| Remote | `https://github.com/rani5467/cyberai.git` (reachable) |
| Branch | `main` (13 commits), HEAD `fda72f1` |
| Working tree | 30+ modified files, uncommitted (auth.py, terminal.py, ws.py, security.py, models.py, main.py…) |
| Secrets file | `.env` present at project root (values redacted); `.env.sqlite.backup` owned `root:root 755` |

### Database
- SQLite `cyberai.db` (94 KB) at project root; schema: `User, ScanResult, Alert, Incident` (+ JSON-column models)
- Default user `admin` seeded by `seed_admin.py` with password default `admin123`

---

## 3. Scope & Authorization

- **Scope**: workspace `/home/kam/Desktop/files (6)/` (backend, frontend, deploy, docs, DEPRECATED). Host-level networking inspected read-only.
- **Out of scope / not modified**: nothing was written, exploited, or tampered with.
- **Implicit targets**: home LAN `192.168.100.0/24`; gateway observed only. No active scanning performed of other hosts — UNKNOWN authorization.
- **Contained CTF artifacts**: `ch33.zip` (NxShield) and `exploit_ch13.py` (root-me ch13) reference authorized lab targets.

---

## 4. Application Architecture

```
React 19 + Vite + TS (SPA)
   │  REST /api/v1/*  +  WS /ws/*  (JWT bearer / WS token)
   ▼
FastAPI + Uvicorn 0.29 (port 8005 prod / 8000 legacy)
   ├─ SQLAlchemy 2.0.28 + SQLite (dev) / PostgreSQL (prod) + Alembic
   ├─ NEXUS Engine (Plan → Exec → Reflect)
   │     planner.py → executor.py → verifier.py → reporter.py
   │     → call_opencode() → opencode serve (opencode/deepseek-v4-flash-free)
   │     → call_litellm() failover queue (Gemini/OpenRouter/Claude/DeepSeek…)
   ├─ MCP bridge (FastMCP, 67+ Kali tool adapters) — MCP_BRIDGE_ENABLED=False in phase-1 test
   ├─ strix_service (Python exec REPL, sessions)
   ├─ terminal whitelist executor (ALLOWED_COMMANDS)
   ├─ process manager (subprocess.Popen)
   └─ 30+ module routers (red/blue/soc/threat/ctf/ghidra/pivoting/PE/cloud/api-security…)
```
- All routers mounted under `/api/v1` prefix (`main.py:87-126`); WS at `/ws` + `/ws/nexus`.
- Global rate limit slowapi default **600/min/IP** (memory storage); auth login 5/min; terminal `/exec` 30/min; register 5/hour.
- JWT access tokens (python-jose), bcrypt hashing (72-byte truncation), expiry default 60 min, refresh endpoint.
- CORS default origins `http://localhost:8005,http://localhost:5173`; wildcard guard when `allow_credentials=True`.
- **Frontend stores JWT in `localStorage`** (`services/api.ts`) → XSS risk surface despite DOMPurify on AI output.

---

## 5. Potential Vulnerability Areas

| Area | Finding | Risk |
| :--- | :--- | :--- |
| Auth register | `role` client-controlled (see §6.1) | **CRITICAL** |
| Process API | No auth on any endpoint (see §6.2) | **CRITICAL** |
| Git history | Real API keys committed (see §6.3) | **CRITICAL** |
| CI workflow | Hardcoded `admin/admin123` (see §6.4) | **HIGH** |
| Legacy service | `0.0.0.0:8000` as root (see §6.5) | **HIGH** |
| Terminal | Whitelisted but allows python3/perl/ruby + curl/wget/socat/ncat/proxychains; `..` blocked, metachars `;&\|\`$(){}` blocked | MEDIUM |
| Strix REPL | `exec()` of user Python code (isolated namespace, sessions auto-created) | MEDIUM |
| File upload | `/file-upload/test` takes arbitrary `target_url` → runs `curl` via `shell_exec` (SSRF vector) | MEDIUM |
| WS auth | Token accepted via query param (leak into logs/proxies) | LOW/MEDIUM |
| DB defaults | `seed_admin.py` default password `admin123` | LOW |
| LocalStorage | JWT persistence | MEDIUM |

---

## 6. Findings & Evidence

### 6.1 CRITICAL — Privilege escalation via self-registration
- **File**: `backend/app/api/auth.py:50-79`
- `RegisterRequest.role: str = "analyst"` is **client-supplied and unvalidated**; stored verbatim at `models.User(role=req.role)`.
- `GET /api/v1/auth/users` is admin-only (`auth.py:84`), so any unauthenticated `POST /api/v1/auth/register {"username":"x","password":"xpassword1","role":"admin"}` creates a **full admin** account, defeating every RBAC gate (terminal, enterprise approve/reject/sudo, config unrestricted-mode, users listing).
- Rate limit only 5/hour/IP — trivially bypassable.
- **Remediation**: validate `role` against `{analyst, admin}` and/or force `role="analyst"` on public registration; only bootstrap admin via `seed_admin.py`.

### 6.2 CRITICAL — Unauthenticated process management with shell=True
- **Files**: `backend/app/api/process_api.py` (bare `router = APIRouter()`, no auth deps on any of the ~15 handlers); `backend/app/services/process_manager_service.py:367`.
- Endpoints include `GET /processes/list|status/{pid}`, `POST /processes/terminate|pause|resume/{pid}`, `POST /process/execute-async`, `GET /process/get-task-result/{task_id}`, `/process/cache-stats`, `/process/clear-cache`, `/process/resource-usage`, `/process/performance-dashboard`, `/process/auto-scaling`.
- `process_manager_service.py:367` runs `subprocess.Popen(command, shell=True)` — combined with the unauth API this yields **unauthenticated arbitrary command execution** on the host.
- **Remediation**: add `Depends(get_current_user)` (+ admin check), replace `shell=True` with argument arrays.

### 6.3 CRITICAL — API keys committed in git history
- Committed secrets found by scanning all 13 commits:
  - `DEPRECATED/scratch/test_deepseek.py`: `DEEPSEEK_API_KEY = "sk-33ef…REDACTED"` (fda72f1, ac8ea29)
  - `DEPRECATED/scratch/test_gemini.py`: `GEMINI_API_KEY = "AIzaSyCq43…REDACTED"` (fda72f1, ac8ea29)
  - `cyberai.env`: `GEMINI_API_KEY=AIzaSyCq43…REDACTED` (026c8ca, 150c95b, 88b4d29)
- Remote `github.com/rani5467/AegisCore` (formerly `cyberai`) is reachable; if public, historical keys in git history must be rotated.
- **Remediation**: rotate all provider keys, purge history (`filter-branch`/`bfg` + force-push), add `.env*`, `*.env`, `DEPRECATED/scratch/` to `.gitignore` (verify), run gitleaks/trufflehog in CI.

### 6.4 HIGH — Hardcoded test credentials in CI
- **File**: `.github/workflows/ci.yml` — scheduled SARIF scan authenticates with `admin`/`admin123` against `/api/v1/auth/login` before pulling `/api/v1/graph/sarif`.
- Default admin bootstrap (`seed_admin.py`) also defaults to `admin123`.
- **Remediation**: inject credentials via GitHub Secrets; require admin password at seed time; rotate the seeded default.

### 6.5 HIGH — Legacy root service exposed on 0.0.0.0:8000
- `/opt/cyberai/cyberai_backend.py` runs as **root** bound to **all interfaces**, serving the dashboard (HTTP 200). The current `server.log` shows only 127.0.0.1 traffic (legacy `/api/dashboard/stats`, `/api/alerts`, `/api/ai/mission/status` — note: **legacy paths without `/v1`**, different codebase than this repo).
- Any LAN host can reach the SOC dashboard; combined with §6.1/§6.2 the exposure is amplified.
- **Remediation**: bind legacy service to 127.0.0.1, remove/replace with the systemd unit, drop `sudo` privilege.

### 6.6 MEDIUM — Terminal allowlist still grants powerful primitives
- **File**: `backend/app/api/terminal.py:16` — 181+ allowed tools including nmap, sqlmap, hydra, msfvenom, aircrack-ng suite, bluetooth tools, **python3/perl/ruby** (arbitrary code), curl/wget/socat/ncat/sshpass/proxychains/tcp_interact.
- Guards: metacharacter block `;&|\`$(){}` (line 86), `..` traversal block, 30/min rate limit. python3 is allowed but metacharacters are blocked — still allows `python3 -c 'open("/etc/shadow").read()'` style use if the app itself is compromised or via the register-role/admin path.
- **Remediation**: drop interpreters from whitelist or require admin role; add an allowlist of argument patterns.

### 6.7 MEDIUM — SSRF via file-upload test
- **Files**: `backend/app/api/file_upload_api.py` (no auth deps); `backend/app/services/file_upload_test.py:74-100`.
- `POST /api/v1/file-upload/test {"target_url": ..., "field_name": ...}` runs `curl -s -F ... {target_url}` via `shell_exec` against an attacker-chosen URL — internal-network probing + arbitrary upload of generated PHP webshells to that target.
- **Remediation**: require auth, restrict target to a configured scope, avoid `shell_exec`/f-string URL interpolation.

### 6.8 MEDIUM — Strix Python exec REPL
- **File**: `backend/app/services/strix_service.py:263-265` — `exec(code, exec_globals)` on user code (isolated globals, in-memory), auto-create sessions. Auth status of `strix_api.router` needs confirmation; if unprotected it is RCE.
- **Remediation**: require auth/admin, drop `exec` in favor of a restricted sandbox (or remove).

### 6.9 LOW/MEDIUM — Miscellaneous
- WS token accepted as URL query (`ws.py:17`) — token may be logged by proxies.
- JWT in `localStorage` (`cyberai-frontend/src/services/api.ts`) — XSS → full account takeover.
- `.env.sqlite.backup` is `root:root 755` — world-readable backup of secrets.
- bcrypt 72-byte truncation (`security.py`) — long-passphrase weakening.
- Global default rate limit 600/min is high for auth endpoints; login tightened to 5/min (good).
- iptables: INPUT ACCEPT with no rules (host firewall off).

---

## 7. Security Controls Assessment

**Effective (verified):**
- slowapi rate limiting on auth (5/min), terminal (30/min), register (5/hour)
- JWT + bcrypt with 60-min expiry and refresh tokens
- WS auth via `token_validation.validate_token` (query or `sec-websocket-protocol`)
- Terminal metacharacter + `..` traversal blocking; whitelist model
- Path traversal protection on forensic endpoint; DOMPurify on AI chat output
- HITL approval default-on; TTL caches for sudo/SSH credentials (gate.py)
- Command injection fixes already applied: `shlex.quote` on target (planner.py), sshpass f-string fix (remote_exec.py), `os.system` → subprocess (run.py/config_router.py)
- CORS restricted methods/headers; wildcard guard; structured logging with X-Request-ID

**Ineffective (defeated by §6.1/§6.2):**
- RBAC gates everywhere — all bypassable via self-register `role=admin`
- Process API — no auth at all
- Terminal/enterprise admin-only restrictions — moot once admin is obtainable

---

## 8. Remediation Recommendations (Priority Order)

1. **P0** — Fix `auth.py` register: force `role="analyst"`, whitelist allowed roles server-side.
2. **P0** — Add auth + admin checks to `process_api.py`; replace `shell=True` with argv arrays.
3. **P0** — Rotate ALL provider API keys in `.env`; purge committed secrets from git history; force-push.
4. **P1** — Move CI creds to GitHub Secrets; remove default `admin123` from `seed_admin.py`/bootstrap.
5. **P1** — Harden legacy service: bind 127.0.0.1, remove root, migrate to systemd unit on 8005.
6. **P1** — Require admin for `file-upload/test` and `strix` REPL; restrict target scope.
7. **P2** — Remove interpreters (python3/perl/ruby) from terminal whitelist or gate behind admin.
8. **P2** — Enforce firewall (ufw/nftables) to drop inbound except 22/80/443.
9. **P2** — Tighten `.env.sqlite.backup` perms; add secret-scan to CI (gitleaks/trufflehog).
10. **P2** — WS token via header only; consider httpOnly cookie session store.

---

## 9. Authorized-Use Compliance Notes

- All inspection performed read-only; no credentials were used to authenticate, no payloads were executed, no systems outside the workspace were probed.
- Findings are reported for the operator's own project and lab. Offensive tooling (sqlmap, hydra, msfvenom, web shells) must only be used against explicitly authorized targets (CTF lab `ch33`, `challenge02.root-me.org` per `exploit_ch13.py`).
- Committed API keys belong to the project owner and are flagged for rotation, not for external use.

---

## 10. Signed Evidence (hashes/IDs)

- Remote: `origin https://github.com/rani5467/cyberai.git`
- HEAD: `fda72f1` (main, 13 commits)
- Committed secret commits: `fda72f1`, `ac8ea29`, `026c8ca`, `150c95b`, `88b4d29`
- Legacy listener: pid 1293, `/usr/bin/python3 /opt/cyberai/cyberai_backend.py`, `0.0.0.0:8000` (root)
- Redis: 127.0.0.1:6379 (systemd-private)
- OpenCode Desktop: v1.16.2 (127.0.0.1:41245, 127.0.0.1:42093)
- `server.log` last entries: legacy `GET /api/alerts`, `/api/ai/mission/status`, `/api/dashboard/stats` (200 OK), then clean shutdown (process 35896)

---

## 11. Outstanding Questions / Next Steps

- Confirm whether `github.com/rani5467/cyberai` is **public** (determines severity of §6.3). Check via `gh repo view rani5467/cyberai`.
- Verify auth status of `strix_api.router` and `file_upload_api.router` wiring in `main.py` (they are mounted; handlers lack `Depends(get_current_user)` — same pattern as process_api).
- Check `.github/workflows/ci.yml` + `cyberai.env` in git history for any additional secrets (trufflehog full run).
- Decide whether to patch (§8) — read-only recon ends here unless requested.

---

## 12. Source Files Referenced

- `backend/app/main.py` — router mounting under `/api/v1` (lines 87-126)
- `backend/app/api/auth.py` — login/register/users (register role bug at lines 50-79)
- `backend/app/api/terminal.py` — ALLOWED_COMMANDS (line 16), metachar block (86), 30/min (78)
- `backend/app/api/process_api.py` — unauth process endpoints
- `backend/app/services/process_manager_service.py:367` — `Popen(..., shell=True)`
- `backend/app/services/strix_service.py:263-265` — `exec()` REPL
- `backend/app/api/file_upload_api.py` + `services/file_upload_test.py:74-100` — SSRF-style upload test
- `backend/app/core/config.py`, `core/security.py` — DATABASE_URL, CORS, JWT, bcrypt truncation
- `backend/app/db/models.py` — schema
- `backend/app/core/rate_limiter.py` — slowapi global 600/min
- `cyberai-frontend/src/services/api.ts` — API client, JWT in localStorage
- `deploy/cyberai.service` — systemd unit (8005)
- `.github/workflows/ci.yml` — hardcoded admin/admin123
- `seed_admin.py` — default admin password `admin123`
- `opencode.json` (engine) — `opencode/deepseek-v4-flash-free`
- `docs/evidence_log.md` — prior hardening trail

---

## 13. Threat Scenario (most likely attacker path)

1. LAN/user reaches dashboard on `0.0.0.0:8000` (or 8005 once running).
2. `POST /api/v1/auth/register` with `role="admin"` → obtain admin JWT (no validation).
3. Use admin JWT on `POST /api/v1/terminal/exec` (allowed tools incl. python3) OR directly hit unauthenticated `POST /api/v1/process/execute-async` (shell=True) → arbitrary command execution as the service user.
4. Harvest `.env` secrets, pivot to network. **(All preventible by fixing §6.1 and §6.2.)**

---

## 14. Final Verdict

| Category | Status |
| :--- | :--- |
| Confidentiality | **BREACHED** — committed API keys + world-readable `.env.sqlite.backup` |
| Integrity | **HIGH RISK** — unauth `shell=True` exec + register-as-admin |
| Availability | MEDIUM RISK — unauth `/process/clear-cache`, `/process/terminate/{pid}` |
| AuthN/AuthZ | **BROKEN** — client-controlled roles; unauth module routers |
| Overall | **NOT SAFE to expose to any network** until §6.1-6.5 are remediated |

*End of briefing — read-only.*
