# Project Status & Change Log

Last updated: 2026-08-13 — AegisCore (formerly HexStrike CyberAI) at `/home/kam/Desktop/files (6)/`

## 1. Project Overview

AegisCore (formerly HexStrike CyberAI) is an autonomous penetration-testing assistant (FastAPI backend
`backend/`, React/Next.js frontend) with an AI mission planner (E2B/E4B models),
an enterprise sovereignty gate, an MCP tool bridge, red-team/blue-team modules,
terminal executor, Ghidra integration, CTF workflows, and a report generator.

Working tree state: **132 files changed, +10,467 / -13,958 lines** vs. the last
commit — all security remediation (P0 and P1) lives in the working tree,
**uncommitted**. Branch: `main`. A single stale `git stash` created during
baseline verification was verified identical to the worktree and was dropped.

## 2. Phase Status

| Phase | Scope | Status |
|---|---|---|
| P0 | AuthenticationN/authorization wiring, RCE surface removal, initial exec gate | ✅ COMPLETE |
| P1-A | Typed semantic execution policy (`exec_gate`) with 6 RiskClasses | ✅ COMPLETE |
| P1-B | Terminal hardening via structured argv schemas | ✅ COMPLETE |
| P1-C | Central SSRF policy (`url_policy`) + wiring into server-side HTTP | ✅ COMPLETE (see §6 for coverage notes) |
| P1-D | SafePath policy (`paths.py`) + application to report/evidence/ghidra/redirects | ✅ COMPLETE (partial application — see §6) |
| P1-E | AI CommandProposal model — no free-form shell strings | ✅ COMPLETE |
| P1-F | Risk-class HITL + per-user credential stores with TTL | ✅ COMPLETE |
| P1-G | Structured audit events (no secrets) | ✅ COMPLETE |
| P1-H | 19 mocked P1 regression tests | ⏳ IN PROGRESS (0/19 written) |
| P1-I | Repository-wide sink review + classification | ⏳ PENDING |
| — | P1 REMEDIATION REPORT document | ⏳ PENDING |
| P2 | Legacy `/opt/cyberai` decommission, secret rotation, baseline test repair | ⏳ DEFERRED (owner actions + cleanup) |

## 3. P0 — Completed Security Remediation (previous session)

### 3.1 Authentication / Authorization
- `register` endpoint now **forces the `analyst` role** — client-supplied roles are
  ignored (was: client could register as admin).
- `seed_admin` requires a password argument (≥12 chars enforced) — no hardcoded
  credentials; prints usage to stderr and exits 1 otherwise.
- CI workflow no longer hardcodes credentials — uses `secrets.CI_ADMIN_USER` /
  `secrets.CI_ADMIN_PASSWORD`.
- 22 routers wired to auth (`require_user`/`require_role`/`require_admin` from
  `app/core/deps.py`): automation, strix, red_team, osint, file_upload, config,
  terminal, ghidra, ctf_workflow, report, enterprise, websocket, dashboard, SOC,
  threat, ai, etc.
- `/mcp` endpoint protected by JWT middleware in `app/main.py`.

### 3.2 Removal of RCE / high-risk surfaces
- `/strix/python/execute-async` and `/strix/process/execute` → **410 Gone**.
- Strix proxy send/repeat routes → **410 Gone** (service-layer functions were
  later gated in P1 — see §6).
- MCP `run_command` bridge tool **deleted** (bridge now has 216 tools).
- MCP strix Python-exec/proxy send+repeat tools **deleted**.
- `process_manager_service.py` `Popen(shell=True)` **removed**; all subprocess
  execution is now `create_subprocess_exec`.
- AI mission plan approvals: plan-level HITL via `approval_store`; Airecon tool
  became HITL-mandatory.

### 3.3 Tests
- `tests/test_p0_regressions.py`: **37 tests, all passing** (11.9 s).
- `flake8 --select=E9,F63,F7,F82` clean on P0 files.

## 4. P1 — Current Phase: Detailed Change Log

### 4.1 P1-A — Semantic execution policy — `backend/app/core/exec_gate.py` (REWRITTEN)

- `RiskClass` enum: `SAFE_READ`, `NETWORK`, `CODE_EXECUTION`, `FILE_WRITE`,
  `PRIVILEGED`, `DESTRUCTIVE` (str values) — replaces P0 `RiskLevel` +
  `RiskClassifier` (removed).
- `ValueRule` (kinds: `plain`, `url`, `host`, `payload`, `flagtext`, `path`;
  path rules route to SafePath via `safe_kind`, URLs to `url_policy` via
  `safe_kind=url`), `FlagSpec`, `ToolSpec` dataclasses.
- `TOOL_SPECS`: typed argv schemas for **~130 tools** — recon (nmap, masscan,
  gobuster, ffuf, nikto, whatweb, wpscan, hydra, searchsploit, nuclei, dalfox,
  wfuzz, dirb, dirbuster, feroxbuster, httpx, dirsearch, katana, rustscan, DNS
  utilities, enum4linux, theHarvester, recon-ng…), connectivity (ping, traceroute,
  arp-scan, netdiscover), transfer (curl, wget), remote access (ssh, sshpass,
  ssh-keygen, openssl, ncat, nc, socat, proxychains), file inspection (find, ls,
  cat, grep, head, tail, strings, file, base64, checksums, xxd, hexdump, od, sort,
  uniq, wc, cut, tr, echo, printf, xargs, awk, sed, env, which, whoami, id,
  readelf, objdump, nm, exiftool, binwalk), archives (unzip, zipinfo, tar, gzip,
  gunzip, bunzip2, xz, unxz, 7z-family), file mutation (rm, cp, mv, tee, mkdir,
  touch, ln), **interpreters (python3/python/perl/ruby/bash/sh/zsh — declared,
  banned, unreachable)**, exploitation (msfconsole, msfvenom, hashcat, john,
  medusa, crunch, bettercap, kismet, gdb, radare2, r2), wireless (airmon-ng …
  wifite, mdk3/4, reaver, bully, wash, macchanger, iw, iwconfig, iwlist, iwgetid),
  networking (ss, netstat, route, tcpdump, tshark, capinfos), sqlmap.
- `validate_exec_request()`: full-argv walk — unknown flags rejected
  (`Flag not allowed for <tool>: 'x'`), value rules applied per flag and per
  positional, `forbid_combos` (ncat/nc `-e/--exec/--sh-exec/--lua-exec/-c`;
  ssh `-L/-R/-D/-W/-o`; find `-exec/-execdir/-ok/-delete`; curl `--config`),
  hard checks: curl `@file` read/exfil patterns for `--data-binary/--data/-d/-F/
  --form/-T/--upload-file/--key/--cert/--cacert`; wget `-i/--post-file`; ssh
  `-o ProxyCommand/LocalCommand/IdentityFile`; sqlmap `--os-shell/--os-pwn/
  --os-smbrelay/--sql-shell/--file-read/--file-write/--file-dest/--eval`;
  socat `EXEC:/SYSTEM:/OPENSSL:` addresses and `-e`.
- `ValidatedExecRequest` (frozen) produced at `exec_gate.py:683`; `exec_gate()`
  pipeline (validate → audit → HITL (risk-class) → `_run_argv` (argv form, no
  shell) → enriched result `{gated, source, risk_class, elapsed}` → audit), at
  `exec_gate.py:744`.
- `HITL_RISK_CLASSES` = NETWORK, CODE_EXECUTION, FILE_WRITE, PRIVILEGED,
  DESTRUCTIVE (`exec_gate.py:531`).

### 4.2 P1-B — Terminal hardening — `backend/app/api/terminal.py`

- Interpreters `python3`, `python`, `perl`, `ruby` **removed** from
  `ALLOWED_COMMANDS`; `curl`/`wget` kept in remote-access section.
- `terminal_exec` now runs `exec_gate(ExecRequest(argv=…, source="terminal",
  user=user.username, timeout=120))`; `GateDenied` → `{output, status:"blocked"}`
  + `SPV_ALERT` broadcast. The old `kali.run_kali_tool(parts)` direct call is
  gone; the `..` string block was removed (SafePath governs path safety);
  metachar regex `_INJECTION_PATTERNS` retained as first-line defense only.

### 4.3 P1-C — SSRF policy — `backend/app/core/url_policy.py` (NEW)

- `SSRFError`, `ALLOWED_PORTS = {80, 443, 8080, 8443, 3000, 8000, 8005, 5000}`,
  `MAX_RESPONSE_BYTES = 1_000_000`, `MAX_REDIRECTS = 5`, connect timeout 5 s,
  read timeout 15 s.
- `_DISALLOWED_NETWORKS`: 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16,
  100.64/10, 198.18/15, TEST-NET-1/2/3, 224/4, 240/4, 255.255.255.255,
  `::`, `::1`, fc00::/7, fe80::/10, ff00::/8, 64:ff9b::/96; IPv4-mapped
  addresses flattened before classification.
- `check_ip()` / `validate_url()` (returns `(host, port, connect_ip)` after DNS)
  / `fetch_with_policy()` — httpx `verify=True`, `follow_redirects=False`,
  **post-connect DNS re-check (DNS-rebinding protection)**, manual redirect loop
  re-validating every target, response-size cap.
- **Wired into server-side requesters**: `strix_service.send_request` (the old
  `requests.… verify=False` direct call was replaced), `run_osint_full` crt.sh
  (shell curl replaced with `fetch_with_policy`), `/api/v1/osint/crtsh`
  (`shell_exec` curl replaced with `fetch_with_policy`), `run_file_upload_test`
  (`validate_url` at entry). Fixed-host internal fetches (cve_intel NVD/GitHub)
  documented as INTERNAL — constant hosts, no user URL control. Exploit
  generator emits **generated code only** (never fetched server-side); its target
  URL is validated by exec-gate `url` value rules when the code is executed.

### 4.4 P1-D — SafePath — `backend/app/core/paths.py` (NEW)

- `SafePathError`; `DEFAULT_ALLOWED_ROOTS`: `/usr/share/wordlists`, `backend/`
  project tree, `reports/`, `evidence_log.md`, `/tmp` (overridable via
  `set_allowed_roots` test hook).
- Sensitive prefixes blocked: `/proc /sys /dev /etc /boot /root /var/run
  /var/log /var/mail /usr/share /lib /bin /sbin`; sensitive home entries:
  `.ssh .gnupg .aws .config .local .git`.
- `resolve_under_root()`: `..` traversal regex + `realpath` containment +
  symlink-escape detection; `check_operation(path, read|write|delete|execute)`
  (wordlists readable; writes/deletes require writable parent; execute limited
  to project tree); `safe_read_text` (2 MB cap) / `safe_write_text`.
- **Applied to**: `report_generator.save()` (arbitrary `open(path,"w")` →
  `safe_write_text`) and `generate_evidence_report` (→ `safe_read_text`);
  `executor` `> / >>` redirect handler (→ `check_operation(…,"write")`, denied
  redirects return a SafePath error instead of writing); `ghidra._check_binary`
  (→ `check_operation(…,"read")`, HTTP 400 on denial).

### 4.5 P1-E — AI command model — `backend/app/core/command_proposal.py` (NEW) + planner

- `CommandProposal` frozen dataclass (tool, arguments list, target, reason,
  source) — the AI can never hand over a free-form shell line;
  `proposal_from_command_string()` shlex-splits and **rejects any shell
  operator** (`; & | ` ` $ ( ) { } newline`, `&&`, `||`).
- `planner.execute_step` no longer calls `shell_exec` directly (0 occurrences
  remain): every step becomes a `CommandProposal` → `ExecRequest` →
  `exec_gate` (risk-class HITL, no shell). Skill-dispatcher fallback route also
  gated. Auto-discovery step command cleaned (`nmap -sn <target>` — the
  `| grep Up` pipeline removed). `state.timeout` did not exist — fixed
  timeouts used.
- Planner plan-level HITL already at `planner.py:579` (`user="planner"`).

### 4.6 P1-F — HITL & credential isolation — `backend/app/nexus/enterprise/gate.py` (REWRITTEN)

- `ApprovalStore.request_approval(command, user)` — per-user pending approvals,
  600 s timeout, WS `approval_required` broadcast; `approve(request_id, granted)`.
- `SudoStore`: **per-user** cache `{user: (password, timestamp)}`, TTL 300 s;
  `request_password(reason, user)`, `set_password(request_id, password, user)`,
  `get_cached_password(user)`, `clear(user)`.
- `SSHStore`: cache keyed `{user}|{user}@{host}:{port}`, TTL 600 s.
- `ValidationGate.evaluate(command_str, user)`: SAFE_READ auto-approves; every
  other RiskClass → HITL approval (risk from typed argv, never from spelling).
- Callers: `executor.shell_exec(…, user="system")`; `enterprise.py` sudo/ssh
  submit endpoints pass `user.username`; planner passes `user="planner"`.

### 4.7 P1-G — Structured audit — `backend/app/services/audit.py`

- New `audit_event(username, action, details)`: JSON payload persisted in
  `AuditLog.command` (truncated ≤ 4000), `status = decision`.
- `_redact_arg` + `_SECRET_HINTS` (password/passwd/apikey/api_key/token/secret/
  key/credential/hash) scrub argv entries before persisting.
- `exec_gate.audit_exec_event` emits `validate` / `hitl` / `deny` / `allow`
  events with actor, source, tool, argv, target, risk_class, decision, hitl,
  result, error.

### 4.8 Additional P1 wiring
- `mcp_bridge.run_tool`: every MCP tool call now passes through `exec_gate`
  (`source="mcp:<tool>"`); piped commands rejected outright. Missing top-level
  `import json` (pre-existing F821 NameError risk in ~30 tools) fixed.
- `red_team.py`: `gated_kali()` wrapper (`source="red-team"`; `GateDenied` →
  `{status:"security_violation"}`); all direct `kali.run_kali_tool` calls
  converted (gobuster, whatweb ×2, nikto, sqlmap, nmap, searchsploit ×2).
- `osint_suite.generate_commands`: crtsh/hibp `| python3 -c` / `| sort -u |
  head -50` pipelines removed.
- `automation_engine.run_workflow`: dead `shell_exec` import removed.
- `test_p0_regressions.py` updated for the new gate API (36 of 37 original
  assertions retained; `RiskClassifier`/`ALLOWED_AI_TOOLS` references replaced;
  audit assertion now on `audit_event`; metachar message assertion relaxed).

## 5. Test Status

```
backend$ python -m pytest tests/test_p0_regressions.py -q --no-header -p no:cacheprovider
→ 37 passed, 3 warnings (11.9 s)
```

- Patch verification: `python -c "from app.main import app"` → `IMPORT OK`.
- `flake8 --select=E9,F63,F7,F82` clean on all P1-edited files.
- Pre-existing suite failures (identical before P0/P1, verified on pristine
  baseline): `test_auth.py` 3 failed (`test_health_check` expects 200, gets 404),
  `test_api_versioning.py` 1 failed + 2 errors, `test_terminal.py` 3 errors —
  all `KeyError: 'access_token'` (tests use TestClient without auth header).
  **Deferred to P2 (baseline repair)** — not caused by P1.
- `pytest-timeout` is not installed — `--timeout=` is an error; wrap long runs
  with shell `timeout`.

## 6. Known Gaps / Remaining Work (honest status)

1. **P1-H (19 mocked tests) not yet written** — the P1 regression test file
   `backend/tests/test_p1_regressions.py` does not exist yet.
2. **P1-I repository-wide sink review not yet performed** (grep classification
   of `subprocess.*`, `os.system`, `exec(`/`eval(`, `open(…,"w")` etc.).
3. **P1-D partial coverage**: terminal file mutation tools (`cp/mv/rm/tee/find`)
   get SafePath via value rules only for `-o`/`-w`-style flags; positional
   path arguments are validated by pattern, not SafePath-resolved. CTF workflow
   paths and graph/SARIF exports are in-memory (no file writes found). Evidence
   write path (`mobile_evidence` upload) not yet routed through SafePath.
4. **P1-C**: `strix_service.proxy_send_request` is now SSRF-policy-fetched
   (good), but `proxy_repeat_request` still replays from the captured-requests
   store via a manual reconstruction path — review needed in P1-I.
5. **Binary-policy tension**: `curl -F field=@file` uploads are now denied at
   the gate (arbitrary-file exfiltration risk). `file_upload_test` internal
   service may need a whitelisted syscall path (currently relies on its
   `validate_url` guard + HITL).
6. **P0 side effects**: two auto-created dev-admin accounts exist in the dev
   SQLite DB (random passwords printed at import time — not repeated here);
   set `DEFAULT_ADMIN_PASSWORD` or reseed. `.env.sqlite.backup` remains
   root-owned 755 — needs `sudo chmod 600`.

## 7. Deferred / Owner Action Items (P2)

- Rotate leaked secrets from history: `sk-33ef…` (test_deepseek.py),
  `AIzaSyCq43…` (test_gemini.py / cyberai.env) in commits `fda72f1`,
  `ac8ea29`, `026c8ca`, `150c95b`, `88b4d29` (do NOT auto-rewrite history).
- Decommission `/opt/cyberai/cyberai_backend.py` (root service on 0.0.0.0:8000,
  outside the repo).
- Repair baseline tests (`test_auth` health check, TestClient auth header issue).
- Commit the P0+P1 working tree once P1 report is approved.

## 8. How to Verify

```bash
cd "backend"
python -m pytest tests/test_p0_regressions.py -q --no-header -p no:cacheprovider
python -m flake8 --select=E9,F63,F7,F82 app/
python -c "from app.main import app"
```

## 9. References

- `docs/PHASE3_SECURITY_ARCHITECTURE_REVIEW.md` — blueprint (patch order §15,
  test plan §16)
- `docs/SECOND_PASS_SECURITY_VALIDATION.md` — P0 validation record
- `docs/SECURITY_BRIEFING.md`, `docs/PROJECT_DOCUMENTATION.md`
- `backend/tests/test_p0_regressions.py` — 37 passing P0 regressions