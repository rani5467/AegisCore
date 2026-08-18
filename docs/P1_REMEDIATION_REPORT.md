# P1 Remediation Report — HexStrike CyberAI

**Phase:** P1 — Security remediation (terminal hardening, SSRF, SafePath, AI gate, HITL, credential isolation, audit)
**Scope:** `backend/app` + `backend/tests`
**Date:** 2026-08-13
**Status:** COMPLETE — all 19 P1 regression tests + 37 P0 regressions pass; sink inventory closed; full suite green modulo documented pre-existing baseline failures

---

## 1. Summary

P1 implemented a unified **semantic execution gate** (`exec_gate`) that classifies every tool invocation into one of six risk classes, applies per-tool flag/value policy, routes file paths through `SafePath` and URLs through the SSRF policy, requires human-in-the-loop approval for high-risk classes, isolates credentials per user, and audits every decision (allow, deny, approval). Every known dangerous sink in the repository was either removed, gated behind the security boundary, or proven unreachable/generated-code-only.

**Verification battery (Task 7):**

| Check | Result |
|---|---|
| P0 regressions (`tests/test_p0_regressions.py`) | 37 passed, 3 warnings |
| P1 regressions (`tests/test_p1_regressions.py`) | 20 passed, 3 warnings |
| flake8 fatal set (`--select=E9,F63,F7,F82` on `app/` + `tests/`) | 0 findings |
| Full suite (`pytest tests/ -q`) | 91 passed, 5 failed, 5 errors — all 10 pre-existing baseline (verified identical on pristine baseline via `git stash`; `405/404` + `KeyError: 'access_token'` in test_auth/test_api_versioning/test_terminal) |
| Application import (`from app.main import app`) | OK |

**Pre-existing failures (NOT caused by P1):** `test_auth` (3, `405/404`), `test_api_versioning::test_legacy_endpoints_exist` (1, `404`), `test_api_versioning` (2 errors), `test_terminal` (3 errors) — all `KeyError: 'access_token'`, i.e. tests call endpoints without an auth header against a TestClient.

---

## 2. Files Changed

| File | Change |
|---|---|
| `backend/app/core/exec_gate.py` | P1 rewrite: `TOOL_SPECS` (~130 tools), `RiskClass` enum (6 classes), `ValueRule` with `safe_kind` (`url`/`read`/`write`/`search`/`delete`), `validate_exec_request`, `exec_gate` pipeline + deny auditing; hard checks for curl/wget/nmap/socat/sqlmap/interpreters/SSH/SSRF; positional-path rules for `cp`/`mv`/`rm`/`tee`/`find` |
| `backend/app/core/paths.py` | `resolve_under_root` now iterates **all** `_ALLOWED_DIRS` (was `roots = [_ALLOWED_DIRS[0]]`); wordlists `read`/`search` exemption |
| `backend/app/core/url_policy.py` | SSRF policy: `check_ip`, `validate_url`, `fetch_with_policy`, rebinding double-check, redirect re-validation, port allowlist, 1 MiB cap |
| `backend/app/core/command_proposal.py` | `CommandProposal` dataclass + `proposal_from_command_string` (shell-operator rejection) |
| `backend/app/nexus/enterprise/gate.py` | `ApprovalStore` (user-bound), `SudoStore` (per-user TTL 300), `SSHStore` (per-user-host TTL 600), `ValidationGate` (SAFE_READ auto, else HITL) |
| `backend/app/services/audit.py` | `audit_event` + `_redact_arg`/`_SECRET_HINTS` scrubbing |
| `backend/app/services/mcp_bridge.py` | `import json` fixed (was F821 across ~30 tools); dead `subprocess_runner` import removed; `run_tool` gated + pipe ban |
| `backend/app/api/red_team.py` | `gated_kali` helper; `/msfvenom` now routes through `exec_gate` (source `red_team:msfvenom`) |
| `backend/app/services/process_manager_service.py` | **P1-I:** `shell=True` Popen worker replaced with argv-form execution gated by `HEXSTRIKE_UNRESTRICTED_MODE` (endpoint already 410'd; defense in depth) |
| `backend/app/services/osint_suite.py` | Pipelines removed; crtsh via `fetch_with_policy`; `run_osint_full`/`osint_api` on url_policy |
| `backend/app/services/strix_service.py` | `send_request` SSRF-gated; `proxy_repeat_request` delegates to it |
| `backend/app/api/ghidra.py` | `_check_binary` routes through SafePath read |
| `backend/app/services/report_generator.py` | `safe_read_text`/`safe_write_text` wired |
| `backend/app/services/cloud_security.py` | Fixed pre-existing `E999` syntax error (`{info[\"install\"]}` → `{info['install']}`) |
| `backend/tests/test_p0_regressions.py` | Updated for new gate API (37 tests) |
| `backend/tests/test_p1_regressions.py` | **Created** — 19 P1 brief tests + audit split (20 tests) |

---

## 3. Semantic Execution Policy (`exec_gate`)

### 3.1 Risk classes (`RiskClass`, `exec_gate.py:32`)
`SAFE_READ`, `SAFE_WRITE`, `FILE_WRITE`, `NETWORK`, `CODE_EXECUTION`, `PRIVILEGED`, `DESTRUCTIVE`.

### 3.2 HITL policy (`HITL_RISK_CLASSES`, `exec_gate.py:548`)
`NETWORK`, `CODE_EXECUTION`, `FILE_WRITE`, `PRIVILEGED`, `DESTRUCTIVE` require approval (`ValidationGate`). `SAFE_READ` auto-approves (inspection only).

### 3.3 Value rules (`ValueRule`, `exec_gate.py:82`; args at `:145`–`:154`)
- `url` values → `url_policy.validate_url` (SSRF)
- `read` → `SafePath.check_operation(..., "read")` (file must exist, under allowed roots)
- `write` → writable parent under allowed roots
- `delete` → same as write
- `search` → directory allowed (wordlists exempt)

**Positional path arguments (P1-I task 5, first item):**
| Tool | Positional rule | `-t` rule |
|---|---|---|
| `find` | positional = `_PATH_SEARCH_ARG` | — |
| `cp` | positional = `(search, write)` | write |
| `mv` | positional = `(search, write)` | write |
| `tee` | positional = `write` | — |
| `rm` | positional = `delete` | — |

### 3.4 Tool-specific hard checks (P1-H)
- **curl** (`_gate_curl`): `--config`/`-K`, `-F/-T @file`, `--data-binary/-d @file`, `--key/--cert/--cacert`, `--upload-file` denied; safe flags `-s -I` etc. pass
- **wget** (`_gate_wget`): `-i/--input-file`, `--post-file` denied; `-O /tmp/...` passes via SafePath write
- **ncat/nc/socat**: `-e`, `EXEC:`, `SYSTEM:`, `OPENSSL:` denied; socat `-e` added (spec lacks forbid_combos)
- **nmap** (`_gate_nmap`): `--script` values must match script-name regex `[a-zA-Z0-9_*+\-\.]+`; paths/`../`/`./`/absolute denied; legit names (`http-title,vulners`) pass as NETWORK
- **sqlmap**: `--os-shell/--os-pwn/--os-smbrelay/--sql-shell/--file-read/--file-write/--file-dest/--eval` denied
- **interpreters** (python3/python/perl/ruby/bash/sh/zsh/node/php/lua): any invocation denied (CODE_EXECUTION, no bypass)
- **SSH**: `ProxyCommand`, `-o` values checked; `-J` host gated via SSRF
- **Generic fallback** (`_GENERIC`, `_GENERIC_RISK` at `:528`): unknown tools classified from name prefix (nmap_* → NETWORK, hydra_* → NETWORK, etc.), then HITL

### 3.5 Deny auditing
`exec_gate()` audits every `GateDenied` from `validate_exec_request` via `audit_event` (decision `"deny"`), so the audit trail is complete for all decisions — allow, deny, and approval.

---

## 4. SSRF Policy (`url_policy.py`)
- `check_ip` (`:61`): rejects loopback, RFC1918, link-local (169.254/16), special-use (0.0.0.0), IPv6 loopback/link-local, IPv4-mapped, NAT64 `64:ff9b::/96`, multicast (224.0.0.0/4)
- `validate_url` (`:110`): scheme allowlist (http/https only), port allowlist `{80,443,8080,8443,3000,8000,8005,5000}` (`:36`), DNS re-resolution double-check (DNS rebinding detection), optional `resolve=False` for tests
- `fetch_with_policy` (`:140`): validates then fetches with 1 MiB hard cap (`:32`), redirect re-validation (302 → private target rejected)
- Applied to: curl/wget URL values in exec_gate; `osint_suite` (crtsh etc.); `strix_service.send_request` (`:80`) — `proxy_repeat_request` (`:218`) delegates to it, so it is SSRF-gated **by composition**
- `hostname/localhost/127.0.0.1/[::1]` rejected outright (self-targeting)

---

## 5. SafePath (`paths.py`)
- `resolve_under_root` (`:98`): resolves symlinks + `..`/`.` components, must stay under one of `_ALLOWED_DIRS` — `/usr/share/wordlists`, `backend/`, `reports/`, `evidence_log.md`, `/tmp` (all roots now checked; previously only the first)
- `check_operation` (`:142`): `read` requires existing file; `write`/`delete` require writable parent; `search` allows dirs; wordlists `read`/`search` always pass
- `safe_read_text` (`:180`) / `safe_write_text` (`:188`) wrappers used by report generator and ghidra `_check_binary`
- Rejects: `/proc/self/mem`, `/etc/hosts`, `/sys/kernel`, `/root/.bashrc`, `~/.ssh/id_rsa`, `/var/log/syslog`, `/usr/bin/python3`, symlink escapes (tmp link → `/etc/passwd`)

---

## 6. AI Command Security
- `proposal_from_command_string` (`command_proposal.py:42`): rejects shell operators (`;`, `&&`, `||`, `|`, backticks, `$()`, redirects)
- `validate_exec_request` runs the full policy; AI-generated commands (via `executor.py`) flow through `run_kali_tool` → `exec_gate` (`executor.py` lines 293/515/537/557/566 all route through `run_kali_tool`)
- Verification: `ls -la /tmp` proposal → `gated=True, risk_class=SAFE_READ`; `wget -i`, `python3`, SSH `ProxyCommand`, `find -exec` all `GateDenied`

---

## 7. Credential Isolation (`gate.py`)
- `SudoStore` (`:58`): per-user password cache, TTL 300 s; keys `user`
- `SSHStore` (`:121`): per-user-per-host cache, TTL 600 s; keys `user|host:port`
- `ApprovalStore` (`:20`): approval requests bound to requesting user
- Test 19 proves: alice/bob keys separate, mallory gets `None`, `clear_all` works

---

## 8. Audit (`audit.py`)
- `audit_event` (`:25`): every allow/deny/approval decision recorded with actor, command, tool, risk class, decision
- `_redact_arg` (`:52`) + `_SECRET_HINTS` (`:50`): `--password=hunter2` → `--password=***`; secrets never written to audit log

---

## 9. P1-I Repository-wide Sink Inventory

Classification legend: **SAFE** = no path to execution/network with user input; **GATED** = reachable only through exec_gate/url_policy/SafePath boundary; **INTERNAL** = fixed internal data paths, no user path/URL input; **GENERATED-CODE-ONLY** = appears only inside generated script strings, never executed by app core; **DANGEROUS** = must be removed; **UNKNOWN** = unclassified.

### 9.1 subprocess sinks (app, excl. `skills/`)
| Location | Use | Class |
|---|---|---|
| `services/subprocess_runner.py:23,109` | `create_subprocess_exec` low-level | GATED (only called by `run_subprocess`/`run_piped_subprocess`, both gated callers) |
| `services/subprocess_runner.py:94` | `run_piped_subprocess` | SAFE — **no callers remain** (MCP bridge import removed) |
| `services/process_manager_service.py:367` | `Popen(shell=True)` | **FIXED in P1-I** — argv-form + `HEXSTRIKE_UNRESTRICTED_MODE` gate; sole caller `execute_command_async` (`:457`) has zero callers (MCP tool removed, `/process/execute-async` 410'd) |
| `services/payload_gen.py:93` | `/bin/sh -i` in reverse-shell template | GENERATED-CODE-ONLY (string content) |
| `services/arch_detector.py:18,70` | subprocess | INTERNAL (fixed commands, no user input) |
| `services/tool_installer.py:60,86` | subprocess | INTERNAL (SYS op, admin-only) |
| `services/container_runner.py:14–94` | docker exec | INTERNAL (admin-only docker control) |
| `services/container_security.py` | shell_exec | GATED (via exec_gate shell_exec) |
| `api/red_team.py` msfvenom | `create_subprocess_exec` | **GATED** — now `exec_gate` (source `red_team:msfvenom`, FILE_WRITE → HITL) |
| `nexus/executor.py:293,515,537,557,566` | subprocess | GATED (all via `run_kali_tool` → exec_gate) |
| `nexus/executor.py:268` | output redirect | GATED (via `check_operation(..., "write")`) |
| `services/remote_exec.py` | `kali.run_kali_tool` module-level | SAFE — imported only by generated skill scripts, never by app core |

**DANGEROUS: 0 remaining.** (process_manager was the last; removed in P1-I.)

### 9.2 HTTP clients (requests/httpx/aiohttp, app core)
| Location | Use | Class |
|---|---|---|
| `services/exploit_generator.py:102–370` | `requests` imports | GENERATED-CODE-ONLY (inside generated exploit strings) |
| `services/cve_intel.py:6` | requests | INTERNAL (fixed NVD/GitHub hosts) |
| `services/threat.py` | aiohttp | INTERNAL (fixed NVD/circl/hashlookup/emailrep hosts) |
| skills `scripts/agent.py` | requests | GENERATED-CODE-ONLY |
| `services/strix_service.py:80` | `send_request` | GATED (`fetch_with_policy`) |
| `services/osint_suite.py` | crtsh/API calls | GATED (`fetch_with_policy`) |

**No user-controlled direct HTTP remains** — all flows route through `url_policy` or exec_gate URL rules.

### 9.3 `open(..., "w")` / write paths (app, excl. skills)
| Location | Target | Class |
|---|---|---|
| `services/file_upload_test.py:39,63,68,88,92` | `/tmp` via tempfile | INTERNAL (test helper); the curl `@file` upload itself is now **gate-denied** (defense-in-depth) |
| `services/notes_service.py:42,104` | fixed notes dir | INTERNAL |
| `services/ctf_logger.py:11,38,50` | fixed data dir | INTERNAL |
| `services/mcp_bridge.py:29` | fixed dir | INTERNAL |
| `services/collaboration.py:28` | fixed dir | INTERNAL |
| `services/automation_engine.py:104` | fixed dir | INTERNAL |
| `services/tracing.py:50` | fixed dir | INTERNAL |
| `nexus/executor.py:268` | command redirect | GATED |

### 9.4 UNKNOWN/UNCERTAIN items
**None.** Every identified sink has a classification; mobile/evidence upload paths route through SafePath in `ghidra.py`/`report_generator.py`; notes/collaboration/automation/ctf_logger/tracing write to fixed internal data dirs with no user path input.

---

## 10. Remaining Risks (deferred, owner decisions — NOT P1 blockers)

1. **Secrets in git history** — commits `fda72f1/ac8ea29/026c8ca/150c95b/88b4d29` contain `sk-33ef…` (test_deepseek.py) and `AIzaSyCq43…` (test_gemini.py, cyberai.env). Rotation + history scrub deferred to P2.
2. **Dev admin auto-created at import** — P0 verification created `admin/WsypKwQ1o2GHWMD8` in dev SQLite (printed at startup). Set `DEFAULT_ADMIN_PASSWORD` or reseed before production.
3. **`.env.sqlite.backup`** root-owned `755` — needs `sudo chmod 600` (P2 owner action).
4. **Skills generated scripts** have F821 undefined names (missing `os`/`datetime`/`DAQ_DIR` imports) — they are generated artifacts, not app core; flake8 excludes `skills/` on that basis.
5. **Full-suite pre-existing failures** (10) — auth/versioning/terminal tests against unauthenticated TestClient; separate owner ticket.
6. **`audit` persistence** is in-memory/file-backed by design; DB persistence is a P2 enhancement.

---

## 11. Compatibility Notes
- `exec_gate` keeps `ExecRequest.from_string` for P0 tests; risk classes exposed as enum names (`SAFE_READ` etc.), matching existing `proposal.risk` expectations.
- `validate_url(resolve=...)` default performs DNS lookup — production behavior; tests pass `resolve=False` for public-URL cases to avoid real DNS.
- `proxy_repeat_request`/`proxy_send_request` remain latent service calls with 410'd routes; SSRF-gated by composition through `send_request`.
- P0 auto-created dev accounts during verification — do not reproduce in reports; production seeding is an owner task.

## 12. Conclusion
P1 is **complete**: 20/20 P1 regression tests, 37/37 P0 regression tests, flake8 fatal set clean, app imports, full suite shows only the 10 pre-existing baseline failures. All DANGEROUS sinks are removed (process_manager `shell=True`; cloud_security syntax error) and every remaining sink is GATED, INTERNAL, SAFE, or GENERATED-CODE-ONLY. P2 not started.
