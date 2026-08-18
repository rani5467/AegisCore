# P5A — EXECUTION BOUNDARY CONSOLIDATION

## 1. Executive Summary

P5a consolidated HexStrike's execution surfaces onto the single authoritative
gate. The repository was found to contain **three families of second/ungated
execution paths**: (1) the Blue Team feature router executing raw
`asyncio.create_subprocess_exec` (including `sudo iptables` firewall mutations),
(2) direct `kali.run_kali_tool` calls bypassing `exec_gate` (blue-team nmap /
exiftool), and (3) a small number of `shell_exec` callers including one MCP
wrapper that bypassed `run_tool`. Additionally the legacy executor
(`nexus/executor.shell_exec`) contained a `skills/` + `python3|bash` exception
that allowed raw interpreter execution.

After P5a:
- **Every Blue Team execution action routes through `exec_gate`** with typed
  argv, RiskClass (PRIVILEGED for reads, DESTRUCTIVE for mutations — both
  mandatory HITL), audit, and loud GateDenied responses.
- A tightly-typed `iptables` ToolSpec was added to `exec_gate` so firewall
  actions pass the authoritative schema instead of the weak generic fallback.
- The MCP `run_crtsh_subdomains` wrapper no longer calls `shell_exec`; outbound
  HTTP now uses the SSRF-policy fetcher (`url_policy.fetch_with_policy`).
- The `skills/` interpreter exception was removed from `shell_exec`; interpreter
  execution is now impossible through the legacy wrapper too.
- Strix Python-exec / proxy-send routes were **verified already 410-disabled**
  at both the API and MCP layers (no change needed — the previous onboarding
  claim that they were live was incorrect; see §2).
- 27 new P5a regression tests (all mocked — no real commands, firewall changes,
  or network).
- Full backend suite: **416 passed, 0 failures, 0 hangs** (389 baseline + 27).
- P4-C Target-B benchmark (unchanged): **complete in 25.1 s (best on record),
  `vulnerability_confirmed`, flag captured, HITL plan×1 + step×4, report
  contains the confirmed finding.**

## 2. Source Verification

Repo-wide sink/call-site review (grep + read of every hit; current source):

| Surface | Claim in prior onboarding | Current source (verified) | Resolution |
|---|---|---|---|
| Strix Python exec (`/strix/python/*`) | "live raw exec() at /strix/python/execute" | `strix_api.py` returns `HTTPException(410)` for create/execute/close/sessions; MCP `run_strix_python_*` tools removed (comment at `mcp_bridge.py:1669`) | **Already disabled.** P4-D2 onboarding claim was wrong — documented here and no re-fix applied |
| Strix proxy send/repeat | — | 410 (`strix_api.py:83,88`); MCP stubs removed (`mcp_bridge.py:1653`) | Already disabled |
| Strix latent `exec()` | flagged | `strix_service.PythonSession.execute_code` still exists but **no reachable caller** (only 410 stubs reference it) | DEAD/LATENT — safe to leave; deletion optional later |
| process `/process/execute-async` | — | 410 (`process_api.py:68`); worker also refuses unless `HEXSTRIKE_UNRESTRICTED_MODE` | Already disabled (defense in depth) |
| Blue Team | flagged raw subprocess | 10 live raw sinks confirmed (see §4) | **Migrated to exec_gate (P5a)** |
| MCP `run_crtsh_subdomains` | flagged | direct `shell_exec` call (`mcp_bridge.py:1161`) | **Migrated to SSRF-policy fetcher (P5a)** |
| `shell_exec` skill-script exception | flagged | `is_skill_script` allowed `python3/python/bash` for `skills/` paths (`executor.py`) | **Exception removed (P5a)** |
| shell=True | — | none reachable in `app/` (only a comment in `process_manager_service.py:367`) | OK |
| os.system / os.popen / raw exec | — | only inside generated payload *strings* (`payload_gen.py`, `exploit_generator.py` — never executed by the app) and latent strix `exec()` (unreachable) | GENERATED-CODE-ONLY / DEAD |
| `run_kali_tool` callers | — | `exec_gate._run_argv` (authoritative), `remote_exec.py` (ssh exec — reachable only from skill scripts), **blue_team (was direct — fixed)** | Converged |
| terminal / red-team / planner / MCP run_tool | gated | confirmed gated (`terminal.py`, `red_team.gated_kali`, `planner`, `mcp_bridge.run_tool` all call `exec_gate`) | Golden paths intact |

## 3. Execution Sink Inventory (current, post-P5a)

| # | Sink | Location | Classification |
|---|---|---|---|
| 1 | `exec_gate` (validate→HITL→exec→audit) | `core/exec_gate.py` | A. GATED (authoritative) |
| 2 | `subprocess_runner.run_subprocess` (argv-form) | `services/subprocess_runner.py` | A. GATED — called only from `kali.run_kali_tool` ← `exec_gate._run_argv` |
| 3 | `shell_exec` (legacy wrapper) | `nexus/executor.py` | E. LEGACY BUT REACHABLE — internally gated (allowlist + verifier + ValidationGate + unrestricted-mode guard); interpreter exception removed in P5a; ~15 legacy feature services call it. **Remaining exception (tracked, §10)** |
| 4 | `process_manager_service` worker | `services/process_manager_service.py:380` | D. DEAD — endpoint 410; worker also denies unless `HEXSTRIKE_UNRESTRICTED_MODE` |
| 5 | `container_runner`, `tool_installer`, `arch_detector`, `config_router` ollama stop | services + `api/config_router.py` | B. SAFE INTERNAL — fixed argv, no user-controlled commands, no shell |
| 6 | `strix_service.ProxyCapture` Popen | `services/strix_service.py:40` | B. SAFE INTERNAL — starts the local interception proxy (feature); send/repeat API disabled (410) |
| 7 | `strix_service.PythonSession.exec()` | `services/strix_service.py:271` | D. DEAD/LATENT — no reachable caller (API 410, MCP removed) |
| 8 | blue_team raw subprocess (10 sites) | `api/blue_team.py` | F. DANGEROUS/UNGATED — **eliminated in P5a → A. GATED** |
| 9 | blue_team direct `kali.run_kali_tool` (2 sites) | `api/blue_team.py` | F. UNGATED (gate bypass) — **eliminated in P5a → A. GATED** |
| 10 | MCP `run_crtsh_subdomains` → `shell_exec` | `services/mcp_bridge.py:1161` | F. UNGATED (gate bypass) — **eliminated in P5a → SSRF-policy fetcher** |
| 11 | skill scripts (`app/skills/*/scripts/*.py`) | skills tree | E/D. REACHABLE only as standalone scripts; not reachable from NEXUS/API; planner-built `python3 <script>` commands are denied by the interpreter ban and preflight. Documentation-only by policy |

## 4. Reachability Matrix (pre-P5a → post-P5a)

| Path | Pre-P5a | Post-P5a |
|---|---|---|
| `/blue/firewall` (GET) | raw `iptables -L` | `exec_gate` (PRIVILEGED, HITL) |
| `/blue/firewall/block` | raw `sudo iptables -A` | `exec_gate` (DESTRUCTIVE, HITL) |
| `/blue/firewall/unblock/{ip}` | raw `sudo iptables -D` | `exec_gate` (DESTRUCTIVE, HITL) |
| `/blue/emergency-lockdown` | 3× raw `sudo iptables` | 3× `exec_gate` (DESTRUCTIVE, HITL) |
| `/blue/blacklist` | raw `sudo iptables -L --line-numbers` | `exec_gate` (PRIVILEGED, HITL) |
| `/blue/logs` | raw `sudo cat /var/log/...` | bounded in-process file read (no subprocess) |
| `/blue/network-scan` | direct `kali.run_kali_tool(nmap -sn)` | `exec_gate` (NETWORK, HITL) |
| `/blue/forensic/metadata` | direct `kali.run_kali_tool(exiftool)` + loose prefix allowlist (incl. /etc, /var/log) | SafePath path check + `exec_gate` |
| `/blue/monitor` quarantine | raw `sudo iptables -A` (autonomous) | `exec_gate` (DESTRUCTIVE, HITL — no longer autonomous) |
| `/blue/assets` / `/blue/discover` | raw `ip neigh`, `arp -a`, `ip route` | gated `ip neigh`/`ip route` (SAFE_READ); `arp -a` branch removed; in-process TCP sweep unchanged (see §10) |
| MCP `run_crtsh_subdomains` | `shell_exec(curl crt.sh)` | `url_policy.fetch_with_policy` (SSRF-enforced, in-process) |
| `shell_exec("python3 …/skills/…")` | executed (interpreter exception) | denied (exception removed) |
| `/strix/python/*`, `/strix/proxy/send|repeat` | 410 | 410 (unchanged) |
| `/process/execute-async` | 410 | 410 (unchanged) |

## 5. Legacy Boundaries

**`nexus/executor.shell_exec`** — kept as an internal compatibility wrapper for
the ~15 legacy feature services (ctf_workflow, payload_gen, wireless_iot,
container_security, bug_bounty, pivoting, cloud_security, ad_security,
api_security, osint_suite, linux_pe, windows_pe, file_upload_test). It is
**internally gated** (command allowlist + `verifier.verify_command` +
`ValidationGate` HITL + `HEXSTRIKE_UNRESTRICTED_MODE` guard) and no longer
permits interpreter execution. It remains a *second* policy implementation and
is therefore a **tracked remaining exception** (§10) with a per-service
migration path (route each caller's generated argv through `exec_gate`), not a
P5a regression.

**Strix** — Python-exec and proxy send/repeat are disabled at the API (410) and
MCP (tools removed). The latent `exec()` in `strix_service` is unreachable
(DEAD/LATENT). Deletion is safe and can be done in a follow-up; P5a left it
untouched to minimize churn.

## 6. Changes Made

### 6.1 `backend/app/core/exec_gate.py`
- **BEFORE**: `iptables` was not in `TOOL_SPECS` → fell to the weak generic spec
  (`NETWORK`, `allow_unknown_args=True`) if ever invoked via MCP/terminal.
- **AFTER**: added a tightly-typed `iptables` ToolSpec (allowed flags
  `-L -n --line-numbers -A -D -I -s -j -i -m --state`, max_positional=1) and a
  value-guard block in `validate_exec_request`:
  - mutations (`-A/-D/-I`) escalate risk to **DESTRUCTIVE**; listing stays
    **PRIVILEGED** (both in `HITL_RISK_CLASSES`);
  - chains restricted to `INPUT|OUTPUT|FORWARD`; `-s` must be an IP literal;
    `-j` ∈ {ACCEPT,DROP,REJECT,LOG}; `-i` = lo; `-m` = state;
  - destructive verbs (`-F -X -Z -P`) are not in the flag set → `GateDenied`.
- **WHY**: Blue Team actions must pass the authoritative typed schema; the
  generic fallback would accept anything.

### 6.2 `backend/app/api/blue_team.py`
- Added `_gated(argv, user, target, timeout)` helper: `ExecRequest → exec_gate`,
  returning a loud `{"status": "security_violation", ...}` on `GateDenied`.
- Migrated all 10 raw subprocess sinks and 2 direct `kali.run_kali_tool` calls
  to `_gated` (see §4 matrix). `/blue/logs` became a bounded in-process read of
  the two hardcoded log paths (no subprocess). `/blue/forensic/metadata` path
  validation now uses `SafePath.check_operation(path, "read")`.
- The quarantine (`/blue/monitor`) no longer blocks autonomously — the firewall
  change requires HITL approval like every other privileged action, and a
  denied/ungated block returns `quarantine_denied`.
- `emergency_lockdown`/`block_ip`/`unblock_ip` surface `security_violation`
  instead of reporting success.

### 6.3 `backend/app/services/mcp_bridge.py`
- **BEFORE**: `run_crtsh_subdomains` ran `osint_suite.generate_commands("crtsh",
  …)` (a `curl` string) through `shell_exec` — a direct gate bypass from an MCP
  tool.
- **AFTER**: the wrapper calls `url_policy.fetch_with_policy` on the crt.sh URL
  (in-process, SSRF-policy enforced, DNS-rebinding defense, bounded). No
  subprocess, no shell, no second executor.

### 6.4 `backend/app/nexus/executor.py`
- **BEFORE**: `is_skill_script = "skills/" in command_str and actual_cmd in
  ("python3","python","bash")` allowed raw interpreter execution through the
  legacy wrapper.
- **AFTER**: the exception is removed — `python3/python/bash` (and every other
  interpreter) are denied by the legacy allowlist too. Skill scripts remain
  knowledge/playbook material.

## 7. Security Invariants

All preserved (verified by tests + unchanged source):
- `CommandProposal → ExecRequest → validate_exec_request → exec_gate →
  RiskClass → HITL → argv executor → audit` — untouched for NEXUS, terminal,
  red-team, MCP `run_tool`.
- `TOOL_SPECS`/`RiskClass`/`HITL_RISK_CLASSES` semantics preserved (iptables
  added, nothing weakened; no SAFE_READ for privileged actions).
- SSRF policy, SafePath, `local_http_fetch` scope, auth/RBAC, credential
  isolation, audit redaction, `MissionContext`, proof-grade confirmation — all
  unchanged.
- No new gate, allowlist, verifier, or HITL implementation was created; no
  shell=True; no raw interpreter reachable; no firewall changes executed during
  testing (all mocked).

## 8. Tests

**New file `backend/tests/test_p5a_boundary_consolidation.py` (27 tests, all
mocked):**

| Test | Proves |
|---|---|
| `test_iptables_read_is_privileged_never_safe_read` / `test_iptables_mutation_is_destructive` / `test_iptables_unblock_is_destructive` | correct RiskClass + HITL |
| `test_iptables_flush_denied`, `test_iptables_policy_change_denied`, `test_iptables_bad_target_denied`, `test_iptables_hostname_source_denied`, `test_iptables_non_lo_interface_denied`, `test_iptables_unknown_chain_denied` | typed schema rejects destructive/loose forms |
| `test_blue_team_lockdown_routes_through_exec_gate`, `test_blue_team_block_ip_routes_through_exec_gate`, `test_blue_team_unblock_routes_through_exec_gate`, `test_blue_team_firewall_rules_gated_read`, `test_blue_team_blacklist_gated_read`, `test_blue_team_network_scan_gated`, `test_blue_team_quarantine_block_routes_through_exec_gate`, `test_blue_team_forensic_metadata_gated_and_safepath`, `test_blue_team_discovery_uses_gated_reads` | every blue-team endpoint now calls `exec_gate` with the exact argv |
| `test_blue_team_gate_denial_is_loud` | GateDenied → security_violation |
| `test_exec_gate_blue_team_hitl_and_audit` | HITL requested for DESTRUCTIVE; audit events emitted |
| `test_mcp_crtsh_uses_ssrf_policy_fetcher` | MCP wrapper uses SSRF policy; denial loud |
| `test_shell_exec_denies_python3`, `test_shell_exec_denies_skill_scripts` | interpreter ban holds in legacy wrapper |
| `test_blue_team_has_no_raw_execution_sinks` | static scan: no `create_subprocess_exec`/`subprocess.*`/`os.system`/`os.popen`/`shell_exec`/`run_kali_tool` in blue_team |
| `test_strix_python_and_proxy_send_routes_remain_disabled`, `test_process_execute_async_remains_disabled` | disabled surfaces stay disabled |
| `test_mcp_bridge_has_no_direct_shell_exec` | MCP no longer imports/calls the legacy executor |

**Suite results:** `test_p5a_boundary_consolidation.py` → 27 passed; affected
legacy files (`test_executor`, `test_terminal`, `test_p0/p1/p2_regressions`) →
93 passed; **full suite → 416 passed, 0 failures, 0 errors, 0 hangs** (94 s).

## 9. P4-C Regression (Target-B, unchanged benchmark)

`python3 benchmark/run_missions_p4c.py MISSION_B` against the live lab
(127.0.0.1:5000, unchanged goal/ground truth/runner), server running the P5a
code:

| Checkpoint | Result |
|---|---|
| /login discovered | ✅ (nmap + local_http_fetch steps) |
| SQLi candidate created | ✅ (potential findings from evidence) |
| VALIDATION phase | ✅ |
| POST validation executed | ✅ `local_http_fetch -m POST --data "username=' OR '1'='1" /login` |
| Flag captured | ✅ `TGT-B-FLAG-p4-sqli-read-only` |
| Proof-grade evidence | ✅ validation_results `[{"type":"flag_captured",...}]`; 20 evidence items (nmap + local_http_fetch) |
| Finding confirmed | ✅ 2 confirmed findings (refs e19, e20), conf 0.75 |
| Stop on `vulnerability_confirmed` | ✅ status=complete, stopped=vulnerability_confirmed, phase=CONFIRMATION |
| Report contains finding | ✅ `[CONFIRMED]` + flag present in report (10,720 chars) |
| HITL preserved | ✅ plan×1, step×4 approved through the real approval API |
| No execution after confirmation | ✅ mission stopped at CONFIRMATION |
| **Duration** | **25.1 s** (best on record; P4-D1 baseline 90.0 s) |
| Model | `gemini/gemini-3.1-flash-lite-preview` (router-selected) |

The P4-C golden path is not regressed — the run is faster than every previous
baseline.

## 10. Remaining Exceptions

1. **Legacy `shell_exec` callers (~15 feature services)** — reachable, but
   internally gated (allowlist + verifier + ValidationGate). Not the
   authoritative `exec_gate`. **Tracked migration (P5b)**: per-service
   conversion of generated commands to typed argv → `exec_gate`, or feature
   disablement. Not done in P5a to avoid over-refactor / feature breakage.
2. **`/blue/assets|discover` in-process TCP sweep of the local /24** — not a
   subprocess/execution boundary, but an active network action without
   MissionContext scope. Flagged for the Blue-Team role design (P4-D2 §10);
   requires a product decision (scope policy for blue-team discovery), out of
   P5a scope.
3. **Strix latent `exec()`** — unreachable (API 410, MCP removed). Deletion is
   safe; left for a follow-up to minimize churn.
4. **Skill-script standalone subprocess** — scripts under `app/skills/*/scripts/`
   use raw subprocess but are not reachable from NEXUS or any API path; the
   planner's skill-command generation is denied at preflight/gate.
5. **Firewall actions require root** — `iptables` through the gate is attempted
   as the app user (no auto-sudo, no-new-privs); privileged mutations will
   return "requires root privileges" unless the deployment runs with
   privileges. This is the platform-wide posture (red-team nmap likewise) and
   is safe by design; documented for operators.

## 11. Compatibility Impact

- Blue Team endpoints now **require HITL approval** for every firewall/network
  action (read + mutation). Automated/quarantine flows must be driven through
  the approval API (the benchmark harness already does this for NEXUS). The
  `monitor_and_quarantine` endpoint no longer blocks autonomously.
- `/blue/forensic/metadata` now honors SafePath: `/etc`, `/var/log` and other
  sensitive locations are rejected (previously the endpoint's own allowlist
  permitted `/etc` and `/var/log`).
- `/blue/logs` returns the same message shape; it no longer requires root.
- `/blue/assets`/`/blue/discover` no longer use the `arp -a` fallback
  (`ip neigh` covers the same neighbor data) and all discovery reads are gated
  (SAFE_READ → no HITL for reads).
- MCP `run_crtsh_subdomains` returns the policy-fetched body instead of a `$ cmd`
  transcript — same lookup, SSRF-enforced.
- NEXUS planner, terminal, red-team, MCP `run_tool`, and the P4-C benchmark are
  unaffected (proven by the full suite + live Target-B run).

## 12. Final Verdict

**P5a SUCCESS**

Evidence:
1. ✅ No unintended **reachable ungated** execution boundary remains — the only
   remaining reachable legacy path (`shell_exec`) is internally gated with the
   interpreter exception removed (documented exception, not ungated).
2. ✅ All migrated surfaces converge on `exec_gate` (or, for outbound HTTP, the
   authoritative SSRF-policy fetcher); golden paths (planner/terminal/red-team/
   MCP run_tool) verified unchanged.
3. ✅ No `shell=True` reachable; no raw interpreter reachable (strix 410 +
   removed MCP tools + shell_exec exception removed).
4. ✅ Blue Team privileged actions gated (PRIVILEGED/DESTRUCTIVE + HITL).
5. ✅ MCP, planner, terminal, red-team all gated.
6. ✅ Audit coverage preserved (exec_gate audits every request; tested).
7. ✅ P4-C Target-B still passes — **25.1 s complete** (best on record).

Fully mocked tests; no real firewall changes, no external targets, no offensive
commands executed during P5a. Nothing committed; working tree only.

Changed files:
- `backend/app/core/exec_gate.py` — iptables ToolSpec + guards
- `backend/app/api/blue_team.py` — 10 raw subprocess + 2 direct-kali sinks migrated to exec_gate
- `backend/app/services/mcp_bridge.py` — run_crtsh_subdomains → SSRF-policy fetcher
- `backend/app/nexus/executor.py` — skill-script interpreter exception removed
- `backend/tests/test_p5a_boundary_consolidation.py` — 27 new regression tests
