# P5b — Legacy Executor Migration

## 1. Executive Summary

**P5b SUCCESS.** All reachable legacy `shell_exec` callers have been migrated off
the legacy wrapper and onto the single authoritative execution boundary
(`ExecRequest → validate_exec_request → exec_gate → RiskClass → HITL → argv
executor → audit`). No new gate, allowlist, verifier, HITL, or executor was
created — the migration is a **call-site adapter** (`gated_exec`) that
constructs `ExecRequest`s and invokes the existing `exec_gate` unchanged.

- 27 `shell_exec(` call sites across 13 feature services + 2 skill modules
  eliminated; **zero reachable callers remain** outside `executor.py` itself
  (whose remaining `shell_exec` references are internal recursion with no
  external caller — the legacy wrapper is now dead from request paths).
- Actions that cannot be expressed as typed argv (pipes, operators,
  interpreters, flags outside a ToolSpec, SafePath-protected wordlists,
  gate-forbidden tunnels/uploads) are **deterministically deprecated** — they
  return a loud, structured denial and execute nothing.
- 36 new regression tests; **full suite 452 passed, 0 failures, 0 hangs**
  (416 baseline + 36 P5b).
- **P4-C Target-B golden path re-verified live: `vulnerability_confirmed` in
  27.2 s, flag captured, proof-grade evidence, confirmed findings in report,
  HITL plan×1 + step×4, zero execution after confirmation.** No regression.

## 2. Caller Inventory (BEFORE)

| Service | Call sites | Command shape | Input source |
|---|---|---|---|
| `payload_gen.py` | 1 | `msfvenom -p … LHOST=… LPORT=… -f … -e … -o /tmp/…` | user params |
| `file_upload_test.py` | 1 | `curl -s -F @file;filename=… -F 'Content-Type=…'` | user target |
| `wireless_iot.py` | 3 | `iw scan \| grep \| head`, `bluetoothctl … ; … \| head`, `binwalk/strings/hexdump/file \| …` | user iface/filepath |
| `container_security.py` | 3 | `kubectl …`, `docker …`, `cat/ls/mount/capsh/find` | static |
| `bug_bounty.py` | 1 | nmap/whatweb/curl/gobuster/nuclei, `\| python3 -c …` crt.sh | user target |
| `pivoting.py` | 1 | `ssh -L/-R/-D`, chisel, socat, `echo >> /etc/proxychains.conf`, proxychains, sshuttle, ngrok, msfconsole | user tool/hosts |
| `cloud_security.py` | 1 | prowler/scoutsuite/pacu/checkov/trivy/kube-hunter/cloudmapper | user tool/flags |
| `ad_security.py` | 3 | impacket-*, ldapsearch, nmap, bloodhound-python | user domain/DC |
| `api_security.py` | 4 | curl `-D- \| head`, `-G --data-urlencode`, GraphQL `-d` | user target |
| `osint_suite.py` | 1 | shodan/censys CLI, `curl` crt.sh/HIBP/Hunter/BuiltWith `$ENV` | user source/query |
| `linux_pe.py` | 3 | `find / -perm -4000`, `uname -r`, cat/ls cron/kernel, `getcap -r /`, `sudo -l`, `curl \| sh` | static |
| `windows_pe.py` | 3 | `powershell -NoP…`, `sc query`, `wmic`, `reg query`, `whoami /priv` | static |
| `ctf_workflow.py` | 1 | `file`, `strings \| head` | user target |
| `skills/ghidra_analysis.py` | 1 | `analyzeHeadless … -postScript ExportXml.java` | user binary |
| `skills/pwntools_exploit.py` | 1 | `python3 <generated script>` | user content |

All 15 were **reachable** through dedicated API routers (or, for skills, were
STANDALONE-NONREACHABLE but still carried raw sinks worth removing).

## 3. Migration Classification

| Caller | Classification | Reason |
|---|---|---|
| `wireless_iot` wifi/bt/firmware | **MIGRATE** | `iw dev scan`, `bluetoothctl devices`, `binwalk -M -e`, `strings`, `hexdump -C`, `file` are all expressible as typed argv (SAFE_READ/NETWORK). Post-processing (grep/head) moved in-process. |
| `bug_bounty` recon/http/param/vuln | **MIGRATE** | nmap/whatweb/curl are typed argv; grep/head in-process; crt.sh via SSRF-policy fetcher. |
| `bug_bounty` content (gobuster) | **DEPRECATE** | `-w /usr/share/wordlists/…` is SafePath-protected — not expressible through the gate by design. |
| `bug_bounty` vuln (nuclei -severity) | **DEPRECATE** | nuclei spec declares `-severity` value-less → too many positionals; not expressible. |
| `api_security` | **MIGRATE** | All curl forms expressible as typed argv (split `-sI`→`-s -I`, drop `-D-`/`-o /dev/null` pipes, `-d` JSON payloads pass `plain` rule). |
| `osint_suite` shodan/censys | **MIGRATE** | `shodan search/host`, `censys search` are generic-NETWORK typed argv (HITL). |
| `osint_suite` crt.sh/HIBP/Hunter/BuiltWith | **MIGRATE** | SSRF-policy in-process fetcher (no subprocess, no `$ENV` shell expansion). |
| `ctf_workflow` | **MIGRATE** | `file`, `strings` are SAFE_READ typed argv; head in-process. |
| `container_security` kubectl/docker | **MIGRATE** | `kubectl get nodes/clusterroles`, `docker ps/images/info` are generic-NETWORK argv. |
| `container_security` escape-check reads | **MIGRATE** | `cat`/`ls` on /proc and /var/run are SAFE_READ argv. |
| `container_security` jsonpath/capsh/find | **DEPRECATE** | jsonpath expressions, `capsh --print` (no ToolSpec), `find /` (SafePath root-blocked) not expressible. |
| `linux_pe` kernel/cron | **MIGRATE** | `cat /proc/version`, `cat /etc/os-release`, `ls`/`cat` on crontab paths are SAFE_READ argv. |
| `linux_pe` suid/getcap/sudo/linpeas | **DEPRECATE** | `find / -perm -4000` is a SafePath root-blocked scan; `uname -r`/`getcap`/`sudo -l` have no ToolSpec flags; `curl \| sh` is pipe+interpreter. |
| `windows_pe` | **DEPRECATE** | Windows-only commands (powershell/sc/wmic/reg) cannot run on the Linux host; powershell is interpreter-banned. Checklist knowledge retained. |
| `pivoting` | **DEPRECATE** | `ssh -L/-R/-D` are gate-forbidden combos by design; chisel/sshuttle/`echo >> /etc/…`/proxychains-wrapping are shell-operator/unknown-tool forms. Strategy & tool-list knowledge retained. |
| `cloud_security` | **DEPRECATE** | prowler/scoutsuite/pacu/checkov/trivy/kube-hunter/cloudmapper have no ToolSpecs; every invocation uses flags the gate rejects. Availability/install knowledge retained. |
| `ad_security` enum (nmap) | **MIGRATE** | `nmap -p 88,389,445,464,636,3268,3269 <dc>` is typed argv (NETWORK). |
| `ad_security` impacket/ldapsearch/bloodhound | **DEPRECATE** | impacket-*/ldapsearch/bloodhound-python have no ToolSpecs; flag sets not expressible. Attack playbook text retained. |
| `payload_gen` | **DEPRECATE** | msfvenom `-f/-o/-e/-i` declared value-less in ToolSpec → argv overflows max_positional. Script/web-shell code generation (no execution) retained. |
| `file_upload_test` | **DEPRECATE** | `curl -F @file;filename=` is explicitly forbidden by the gate (arbitrary file read/exfiltration protection). Payload/technique knowledge retained. |
| `skills/ghidra_analysis` | **MIGRATE** | `analyzeHeadless` as typed argv (generic NETWORK, gate decides HITL). |
| `skills/pwntools_exploit` | **DEPRECATE** | Executes a generated python3 script — interpreter ban (P5a already closed the legacy exception). Script generation retained. |
| `remote_exec.py` | **DEPRECATE** | Raw sshpass shell strings (password interpolation + remote command); STANDALONE-NONREACHABLE, now deterministically deprecated. |
| `arch_detector.py` | **MIGRATE** | `file` → gated SAFE_READ argv; `which` → in-process `shutil.which` (no subprocess). |
| MCP `run_auto_install` | **DEPRECATE** | `sudo apt install` has no apt ToolSpec; privileged install cannot be expressed. Install guidance returned. |

## 4. Changes Per Service

### Shared adapter — `app/services/gated_exec.py` (new)
`gated_exec(argv, *, source, user, target, timeout)` constructs
`ExecRequest(argv=…)` and awaits the **existing** `exec_gate()`, returning a
`GatedResult` with the legacy `stdout/stderr/return_code` surface plus gate
metadata (`denied`, `risk_class`, `gated`). `GateDenied` becomes a loud failed
result (`return_code = -2`) — never a crash, never a bypass. The adapter never
passes `skip_hitl=True` (HITL remains the gate's decision; proven by test).
`deprecated_action(reason)` returns a deterministic, non-executing denial.
This is a call-site adapter around the authoritative gate — **not** a second
gate/allowlist/verifier/HITL/executor.

### `wireless_iot.py`
- `run_wifi_scan` → `["iw","dev",iface,"scan"]` (SAFE_READ); SSID/freq/signal
  filtering in-process.
- `run_bt_scan` → `["bluetoothctl","devices"]` (NETWORK, HITL); the streaming
  `bluetoothctl scan on` form is a deterministic deprecation note.
- `run_firmware_analysis` → `binwalk -M -e`, `strings`, `hexdump -C`, `file`
  as argv; `binwalk -o <dir>` variant deprecated (flag not in spec).

### `bug_bounty.py`
- `generate_commands` now returns typed-argv tasks or deprecation notes.
- nmap/whatweb/curl run through the gate; `param`/`vuln` curl output filtered
  in-process; crt.sh phase uses the SSRF-policy fetcher.
- gobuster (SafePath wordlist) and nuclei `-severity` (spec value-less flag)
  are deterministic deprecations.

### `pivoting.py`
- `ssh -L/-R/-D` (gate-forbidden), chisel/sshuttle/`echo >>`/proxychains-wrap
  (shell operators / unknown tools) → deterministic deprecations.
- socat/ngrok/msfconsole argv still routed through the gate where expressible.
- Strategy and tool-list endpoints unchanged.

### `cloud_security.py`
- `run_cloud_audit` → deterministic deprecation (no ToolSpecs for any cloud
  tool); availability/install knowledge retained.

### `ad_security.py`
- `run_ad_enum` nmap line gated; impacket/ldapsearch deprecated.
- `run_ad_attack` / `run_bloodhound_enum` → deterministic deprecations (attack
  playbook text retained, password no longer echoed).

### `api_security.py`
- All four runners now emit typed curl argv (`-s -I`, `-s -i`, `-s -X -H -d`,
  `-G --data-urlencode`) and post-process in-process; no pipes, no `-o`.

### `osint_suite.py`
- shodan/censys → gated argv (generic NETWORK, HITL).
- crt.sh/HIBP/Hunter.io/BuiltWith → SSRF-policy in-process fetcher; env keys
  read from `os.environ` (no shell expansion).

### `linux_pe.py`
- Kernel/cron → gated `cat`/`ls` argv (SAFE_READ).
- SUID scan (`find /`), `uname -r`, `getcap`, `sudo -l`, `curl | sh` linpeas →
  deterministic deprecations (SafePath root-block / no ToolSpec / interpreter).

### `windows_pe.py`
- All three runners → deterministic deprecations (Windows-only, cannot run on
  the Linux host); checklist knowledge retained.

### `ctf_workflow.py`
- `file`/`strings` gated as SAFE_READ argv; `| head` in-process.
- Fixed pre-existing `get_tactical_recommendations(goal, target)` TypeError
  (function takes one arg) exposed by the migration test.

### `container_security.py`
- kubectl/docker basics, `cat`/`ls` escape checks → gated argv.
- jsonpath audits, `capsh --print`, `find /` → deterministic deprecations.

### `payload_gen.py` / `file_upload_test.py`
- Execution paths → deterministic deprecations (msfvenom flag-spec
  inexpressible; curl `-F @file;filename=` gate-forbidden). Code/knowledge
  generation functions unchanged.

### `skills/ghidra_analysis.py` / `skills/pwntools_exploit.py`
- ghidra → gated `analyzeHeadless` argv; pwntools → interpreter-ban
  deprecation with script generation retained. (Both STANDALONE-NONREACHABLE
  from request paths; sinks removed anyway.)

### `remote_exec.py`
- Raw sshpass ssh string helpers → deterministic deprecations
  (STANDALONE-NONREACHABLE latent module hardened).

### `arch_detector.py`
- `file` detection → gated SAFE_READ argv; `which` → in-process `shutil.which`.

### `mcp_bridge.py`
- `run_check_architecture` awaits the (now async, gated) advice path.
- `run_auto_install` → deterministic deprecation (apt has no ToolSpec);
  `INSTALLABLE_TOOLS` knowledge retained.

## 5. Tests

New file `backend/tests/test_p5b_legacy_executor_migration.py` — **36 tests**
(mocked execution; no real commands/network/firewall):

1. `gated_exec` forwards `ExecRequest` argv/source/user/target/timeout; returns
   `GatedResult`; **never** passes `skip_hitl=True`; `GateDenied` is loud
   (`return_code=-2`) — not a bypass.
2. Every migrated service routes the expected typed argv (wireless wifi/bt/
   firmware; bug-bounty recon argv + SafePath/content deprecation + SSRF crt.sh;
   api discovery/fuzz/sqli argv with no pipe chars; osint shodan argv + crtsh
   fetcher; ctf file/strings; container docker/kubectl + jsonpath/capsh/find
   deprecations; linux-pe cat argv + suid deprecation; ghidra argv).
3. Every deprecated path returns `-2`/`deprecated` and executes nothing (pivot
   tunnels, cloud audit, ad attack/bloodhound, windows-pe, payload msfvenom,
   file-upload curl -F, pwntools).
4. Static scans: no `shell_exec(` callers remain outside `executor.py`; gate
   still rejects all interpreters; exec_gate RiskClass/HITL semantics unchanged.

Results: **36 passed.** Affected pre-existing suites (P0 regressions, P5a)
still pass. Full suite: **452 passed, 0 failures, 0 hangs** (76.5 s).

## 6. Repo-wide Sink Review (AFTER)

| Sink | Location | Classification |
|---|---|---|
| `shell_exec(` | `app/nexus/executor.py` only (lines 86/112/265 = internal recursion) | **DEAD from request paths** — zero external callers; kept as internal compatibility wrapper only |
| `subprocess.Popen` | `process_manager_service.py:380` | **DEAD/UNREACHABLE** — `/process/execute-async` is HTTP 410; worker also gated by `HEXSTRIKE_UNRESTRICTED_MODE` (defense-in-depth) |
| `subprocess.Popen` | `strix_service.py:40` | **DEAD/LATENT** — `_ensure_proxy` has no callers; proxy send/repeat routes are HTTP 410 |
| `subprocess.run` | `arch_detector.py` | **MIGRATED** — now gated `file` argv + in-process `which` (no subprocess) |
| `subprocess.run` | `exploit_generator.py:379` (`os.system` in `__reduce__`) | **GENERATED-CODE-ONLY** — pickle payload *template text* returned to user, never executed by HexStrike |
| `subprocess.call` / `exec()` | `payload_gen.py:93`, `file_upload_test.py` WEB_SHELLS | **GENERATED-CODE-ONLY** — reverse-shell/web-shell source templates (strings), never executed |
| `create_subprocess_exec` | `subprocess_runner.py`, `kali.py`, `container_runner.py` | **GATED** — the sanctioned argv executor beneath `exec_gate._run_argv` |
| `create_subprocess_exec` | `tool_installer.py` (`check_and_install`) | **SAFE INTERNAL/DEAD** — only reachable from `executor.shell_exec`, which no longer has external callers; MCP auto-install now deprecated |
| `run_kali_tool(` | `exec_gate.py:996` | **GATED** — the gate's own `_run_argv` executor |
| `run_kali_tool(` | `executor.py` (legacy wrapper internals) | **DEAD from request paths** — same wrapper as above |
| `run_kali_tool(` | `remote_exec.py` | **DEPRECATED** — helpers now return deterministic denials |
| skill `scripts/*.py` subprocess | `app/skills/*/scripts/` | **STANDALONE-NONREACHABLE** — skill playbook material; not imported by application code (only SKILL.md metadata is discovered); P5a already banned interpreter execution through NEXUS |

**Zero UNKNOWN reachable execution paths.** Every reachable execution now
converges on `exec_gate`; every inexpressible legacy form is either
deterministically deprecated or dead-from-request-paths with defense-in-depth.

## 7. Security Verification

- **No second gate / allowlist / verifier / HITL / executor.** The only new
  component is a call-site adapter that constructs `ExecRequest` for the
  existing gate. `skip_hitl` is never set (test-proven).
- **exec_gate, TOOL_SPECS, RiskClass, HITL_RISK_CLASSES, url_policy, SafePath,
  local_http_fetch, auth/RBAC, audit — untouched.** `git diff` confirms no
  edits to `core/exec_gate.py`, `core/url_policy.py`, `core/paths.py`,
  `core/local_http_fetch.py`, `api/auth.py`, `nexus/enterprise/gate.py`.
- **No interpreters, no shell operators, no shell=True** reachable through any
  migrated path (test-proven + static scan).
- **Denials are loud**: every deprecated/denied action returns a structured
  message with `return_code=-2` and a human reason — no silent no-ops.
- **Credentials**: `ad_security.run_bloodhound_enum` no longer echoes the
  password in the displayed command (`***`).
- **SSRF**: HTTP-based OSINT and bug-bounty crt.sh now go through the
  SSRF-policy fetcher (in-process), strictly safer than raw curl.

## 8. Compatibility Impact

- Feature API response shapes preserved: services still return JSON strings /
  dicts with the same keys (command, output, return_code, …); deprecated
  actions add a `status: "deprecated"` / denial text in `output` and
  `return_code=-2`, which the frontends display as a normal failed result.
- Knowledge surfaces retained everywhere: payload templates, web-shell
  payloads, pivot strategies, AD attack vectors, CTF categories, Windows PE
  checklist, cloud tool availability, container escape techniques.
- MCP wrappers for the migrated services still work — they call the same
  service functions, which now route through the gate.
- `ctf_workflow`'s `run_ctf_workflow(goal, target)` bug (TypeError from a
  two-arg call to a one-arg function) fixed as a side effect; behavior now
  matches the API's intended signature.

## 9. P4-C Regression (Golden Path)

Unchanged benchmark `python3 benchmark/run_missions_p4c.py MISSION_B`
(`127.0.0.1:5000`, same goal, same ground truth, same workflow, 180 s budget):

| Metric | P5a baseline | P5b run |
|---|---|---|
| Duration | 25.1 s | **27.2 s** |
| Result | complete | complete |
| Stopped | `vulnerability_confirmed` | `vulnerability_confirmed` |
| /login discovered | ✓ | ✓ (frame 21) |
| VALIDATION entered | ✓ | ✓ (frame 45 CONFIRMATION) |
| POST validation | ✓ | ✓ `local_http_fetch -m POST --data "username=' OR '1'='1" http://127.0.0.1:5000/login` |
| HTTP 200 + flag | ✓ | ✓ `TGT-B-FLAG-p4-sqli-read-only` captured |
| validation_results | ✓ | ✓ `{"type":"flag_captured","flag":"TGT-B-FLAG-p4-sqli-read-only",…}` |
| Evidence | ✓ | ✓ 20 items; findings reference e19/e20 |
| Confirmed findings | ✓ | ✓ 2 confirmed (conf 0.75) |
| Report | ✓ | ✓ `[CONFIRMED]` entries + flag in report |
| After confirmation | ✓ | ✓ **zero execution** — trace shows POST → immediate `mission_complete` |
| HITL | ✓ | ✓ plan×1 + step×4, all approved, all gated |
| Model | — | `gemini/gemini-3.1-flash-lite-preview` (router-selected) |

Duration delta (25.1 → 27.2 s) is within normal model/latency variance; the
golden path, gates, evidence, confirmation, and stop semantics are unchanged.
**P5b does not regress P4-C.**

## 10. Remaining Legacy Paths (documented, not swept under the rug)

1. **`executor.py::shell_exec`** — the legacy wrapper itself remains in source
   with internal recursion but now has **zero external callers** (nothing
   imports `shell_exec`). Kept as an internal compatibility wrapper per the
   task's allowance. Deleting it is a follow-up (P5c candidate) — low risk once
   confirmed unreachable, but deliberately not removed here to keep the diff
   narrow and reversible.
2. **`process_manager_service` / `strix_service` Popen** — HTTP 410'd
   endpoints with defense-in-depth guards; latent code left in place
   (deletion deferred, same posture as P5a).
3. **`tool_installer`** — `check_and_install` remains reachable only through
   the dead wrapper; harmless, documented.
4. **`/blue` TCP sweep** — in-process network action from P5a; needs a product
   decision (unchanged from P5a).
5. **Skill `scripts/*.py`** — standalone playbook scripts with raw subprocess;
   not imported by application code; P5a already banned interpreter execution
   through NEXUS. Documented as STANDALONE-NONREACHABLE.

## 11. Final Verdict

**P5b SUCCESS.**

- All reachable legacy `shell_exec` callers migrated to the authoritative
  boundary or deterministically deprecated.
- Zero reachable ungated execution paths; zero UNKNOWN sinks.
- exec_gate / TOOL_SPECS / RiskClass / HITL / SafePath / SSRF / auth / audit
  semantics untouched (diff-verified).
- 452 tests passing (36 new), 0 failures, 0 hangs.
- P4-C Target-B golden path re-verified live with no regression.
- Follow-up phases (role modes, capability views, plan templates, error
  correction, browser, multi-agent) **not started**, per the stop rule.
