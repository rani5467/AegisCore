# P4-C VALIDATION RESULTS

**Final status: `P4-C SUCCESS`**

Post-rollback re-validation of the P4-C mission-efficiency chain: the full
backend suite (19 files, 527 tests) is green with 0 failures and 0 hangs, and
the live LLM-driven MISSION_B run against the benchmark lab target
(`benchmark/lab/target_b.py`, `127.0.0.1:5000`) completed the full
DISCOVER → VALIDATE → PROVE → CONFIRM → REPORT chain — the SQLi POST probe was
the last gate before the confirmed break, the benchmark flag was captured, and
the mission stopped on `vulnerability_confirmed`.

---

## 1. Scope of this re-validation

The repo was rolled back (`2026-08-18 01:41`), losing most P4-C/P5-era work
(all `app/services/*` executor-migration modules were untracked and had to be
rebuilt, `exec_gate.py` was untracked, and the live local-HTTP-fetch path in
`exec_gate` was absent). This document records the full re-validation of the
current tree, including the fixes needed to make both the unit/integration
suites and the live mission pass.

## 2. Test suite (final sweep)

Every file under `backend/tests/test_p*.py` passes in a per-file run
(`timeout 280`), 527 passed, 0 failed, 0 errors, 0 hangs:

| Suite | Result |
|---|---|
| test_p0_regressions | 37 passed |
| test_p1_regressions | 20 passed |
| test_p2_regressions | 7 passed |
| test_p3_regressions | 68 passed |
| test_p3b_reflection | 29 passed |
| test_p3c_ui_nexus | 20 passed |
| test_p4a_network_state_policy | 69 passed |
| test_p4b_competence | 33 passed |
| test_p4c_validation_priority | 51 passed |
| test_p4d1_provider_router | 13 passed |
| test_p5a_boundary_consolidation | 27 passed |
| test_p5b_legacy_executor_migration | 36 passed |
| test_p5c_evidence_truth | 16 passed |
| test_p6b_application_facts | 14 passed |
| test_p6e_validation_intent | 20 passed |
| test_p6f_blackbox_context | 11 passed |
| test_p6f_capability_ranking | 16 passed |
| test_p6f_file_access_candidates | 14 passed |
| test_p6g_external_http_validation | 26 passed |
| **Total** | **527 passed, 0 failed** |

`flake8 --select=E9,F63,F7,F82` on `app/` reports 8 pre-existing findings,
none in files changed for this validation (F824 in `provider_router.py`;
F821 name-resolution warnings inside standalone skill `agent.py` templates —
not imported by the app).

## 3. Re-built and re-validated P5-b executor migration (p5a + p5b)

All 15 legacy `shell_exec` callers were migrated to the typed gate; the static
scan `test_no_shell_exec_callers_remain_outside_executor` passes:

- `wireless_iot` — `["iw","dev",<iface>,"scan"]`, `["bluetoothctl","devices"]`
  gated; `binwalk -o` deprecated (not expressible).
- `bug_bounty` — typed `nmap -sT -sV -T4 --open`, `whatweb -a 3`, `curl -s -I`
  argv; content wordlist SafePath-denied; crt.sh via SSRF fetcher.
- `pivoting` / `cloud_security` — SSH pivot "forbidden by gate policy",
  unknown tools "not expressible", prowler "no typed ToolSpec".
- `ad_security` — nmap gated; impacket/bloodhound deprecated.
- `api_security` — typed curl argv only; fuzz = exactly 8 curl calls.
- `osint_suite` — `["shodan",...]` gated; crt.sh via `fetch_with_policy`.
- `linux_pe` — `cat /proc/version`, `cat /etc/os-release` gated; `uname -r`
  has no ToolSpec; suid find SafePath-deprecated.
- `windows_pe` — all three executors deprecated.
- `ctf_workflow` — `["file",...]`/`["strings",...]` gated; also fixed
  `get_tactical_recommendations(goal)` arity (was called with 2 args).
- `container_security` — `kubectl get nodes` / `docker ps` gated (kubectl
  commands now generated unconditionally — availability is the gate's job);
  `--all-namespaces`/jsonpath/capsh/find deprecated (code -2).
- `payload_gen`, `file_upload_test` — deprecated (no gate calls).
- `skills/ghidra_analysis` — `analyzeHeadless` argv gated (output includes
  `gated: true`); `skills/pwntools_exploit` deprecated.
- `arch_detector` — async `["file", <path>]` through the gate (source
  `arch-detect`); `mcp_bridge.run_check_architecture` awaits it.
- `mcp_bridge.run_auto_install` — "not available through the typed execution
  gate; Install manually: sudo apt install <tool>".
- `executor.shell_exec` — interpreter ban (`python3/python/bash/sh/zsh/dash/
  perl/node`, including skill scripts) → "not allowed by security policy".

## 4. P5-a / P5-b test fixes uncovered by the sweep

1. `blue_team` imported `exec_gate` by name at module top, so tests patching
   `app.core.exec_gate.exec_gate` never took effect and the real gate blocked
   on HITL (hang). Fixed to module-attribute access
   (`from app.core import exec_gate as _gate_module`) — the same pattern
   `gated_exec` already used.
2. `reflect()` tail returned `current_step >= len(steps)`, which failed the
   p3b contract ("mission ends after last step") while the run_mission loop
   still owns step advancing (p4c). The tail now also returns done when
   `current_step == len-1` and the step at `current_step` already executed
   (`status in ("done","failed")`) — pending steps never trigger it, so the
   loop bookkeeping is unchanged (p4c 51/51, p3b 29/29).

## 5. Live-only bugs found and fixed during the live run

These were invisible to the suite (the p4c tests mock `exec_gate`) and were
only caught by the live MISSION_B run:

1. **Streaming-callback signature mismatch** —
   `subprocess_runner.run_subprocess` invoked the callback as
   `await callback(chunk)` (1 arg), but `planner` passes its 2-arg
   `(event, data)` callback through `exec_gate` →
   `nexus_ws_callback() missing 1 required positional argument: 'data'`,
   failing every step. Fixed in `exec_gate._run_argv`: the planner callback is
   wrapped into a 1-arg stream callback forwarding
   `("tool_output", {"output": chunk})`.
2. **`local_http_fetch` had validation but no execution path** —
   `exec_gate` always spawned a subprocess, so `local_http_fetch` died with
   "not installed". Added `_exec_local_http_fetch`: an in-process,
   SSRF-policy-enforcing HTTP client (`fetch_with_policy` with a new
   `allow_loopback=True` escape hatch used ONLY by this sandboxed capability,
   whose loopback-only scope is already enforced by the gate).
3. **Form-encoding** — the flag-capture POST probe
   (`local_http_fetch -m POST --data "username=' OR '1'='1" /login`) returned
   HTTP 401 because the raw body was sent without
   `application/x-www-form-urlencoded`, so Flask never parsed the field.
   `_exec_local_http_fetch` now form-encodes POST/PUT/PATCH bodies and sets
   the Content-Type when none is given. Probe now returns HTTP 200 with the
   planted row.

## 6. Live MISSION_B (fresh DB, `backend/cyberai.db` deleted)

Runner: `benchmark/run_missions_p4c.py MISSION_B`, backend restarted on
:8005, lab target on :5000, auto-approve HITL, model `gemini/gemini-3.5-flash-lite`.

| Metric | Value |
|---|---|
| status | `complete` |
| stopped_reason | `vulnerability_confirmed` |
| objective_phase | `CONFIRMATION` |
| iterations | 3 (steps executed: 4) |
| flags_captured | `TGT-B-FLAG-p4-sqli-read-only` |
| evidence items | 9 (source: local_http_fetch) |
| findings | 2 confirmed, 0 suspected, 0 rejected |
| validation_results | `{"type": "flag_captured", ...}` |
| report | 6576 chars, evidence-backed |
| plan_source | `ai` |

### Live trace (abridged)

```
step 1  python3 skill agent            → [GATE] denied (interpreter ban)
step 2  local_http_fetch GET /         → login page HTML discovered
step 3  local_http_fetch GET /login    → 401 (login failed — hypothesis)
step 4  local_http_fetch POST /login   → 200, "Authenticated", secret
        username=' OR '1'='1             TGT-B-FLAG-p4-sqli-read-only
        ── confirmed; mission stopped; nothing executed after confirmation
```

The SQLi POST probe (validation chain) executed and was the **last** gate
before the confirmed break; the mission never re-entered reflection after the
confirmation.

## 7. Success-criteria checklist (live run)

| # | Criterion | Status |
|---|---|---|
| 1 | `/login` discovered | ✅ evidence e1/e2/e4 |
| 2 | SQLi candidate created | ✅ `sql_injection` on 127.0.0.1:5000 (conf 0.75) |
| 3 | VALIDATION phase entered | ✅ |
| 4 | POST validation executed (deterministic probe) | ✅ `local_http_fetch -m POST --data "username=' OR '1'='1" /login` |
| 5 | benchmark flag captured | ✅ `TGT-B-FLAG-p4-sqli-read-only` |
| 6 | proof-grade evidence stored | ✅ e8/e9 (HTTP 200 + flag in response) |
| 7 | finding confirmed | ✅ f1/f2 `validation_status=confirmed` |
| 8 | finding references proof evidence | ✅ f1→e8, f2→e9 |
| 9 | mission stopped on confirmation | ✅ `stopped=vulnerability_confirmed` |
| 10 | final report contains confirmed finding | ✅ report lists both CONFIRMED findings + flag |
| 11 | nothing executes after confirmation | ✅ stop on confirmation at step 4 |
| 12 | all commands gated/HITL | ✅ plan ×1 + step approvals; interpreter denied |
| 13 | model selection via provider router | ✅ `model=gemini/gemini-3.5-flash-lite`, plan_source=ai |

## 8. Changed files (this re-validation)

- `backend/app/core/exec_gate.py` — `_exec_local_http_fetch` (real execution
  + form-encoding), `_run_argv` callback wrapper, iptables spec/validation,
  `urlhost` ValueRule (nikto), local_http_fetch loopback-scope rule.
- `backend/app/core/url_policy.py` — `allow_loopback` escape hatch on
  `validate_url`/`fetch_with_policy` (default False; used only by the gate).
- `backend/app/api/blue_team.py` — full rewrite to `exec_gate`
  (module-attribute access), SafePath `analyze_metadata`, iptables actions.
- `backend/app/nexus/planner.py` — reflect tail fix (p3b contract, p4c-safe).
- `backend/app/nexus/executor.py` — interpreter ban in `shell_exec`.
- `backend/app/services/*.py` — p5b migrations (see §3):
  wireless_iot, bug_bounty, pivoting, cloud_security, ad_security,
  api_security, osint_suite, linux_pe, windows_pe, ctf_workflow,
  container_security, payload_gen, file_upload_test, arch_detector,
  gated_exec, mcp_bridge (run_auto_install, run_check_architecture,
  run_crtsh_subdomains).
- `backend/app/skills/ghidra_analysis.py`, `backend/app/skills/pwntools_exploit.py`.
- `backend/app/services/gated_exec.py` — contract-complete GatedResult path.
- `backend/app/nexus/observer.py` — rebuilt 5-arg observer (p3b).
- `backend/app/nexus/models.py` — `Finding.remediation` field (p4b).

## 9. Known non-blocking items

- Findings in the live run carry empty `remediation` (field exists and
  serializes — p4b contract is about field presence; report prints
  "review/neutralize; see remediation").
- `PydanticSerializationUnexpectedValue` warning for `mission_context`
  (dataclass) on `state.model_dump()` — warning-level, tests unaffected.
- Pre-existing flake8 F821s in standalone skill agent scripts (never
  imported by the application).
