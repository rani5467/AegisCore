# P4-B: Agent Competence Remediation Report

Phase: P4-B (AGENT COMPETENCE REMEDIATION)
Date: 2026-08-14
Status: **PARTIAL** — 8/10 success criteria met; 1 unmet (planted vuln validation),
1 not exercised in live runs (plateau stopping, covered by unit tests).
Baseline: `docs/P4_AGENT_EFFECTIVENESS_BENCHMARK.md` (P4, 2026-08-13)

---

## 1. Objective & Scope

P4 measured an agent that proposed a plan but could not execute it: 50–80% of
steps were instantly rejected (phantom `browser_*`/`python3` skills, curl/wget
SSRF-blocked on loopback, missing local HTTP fetch tool), evidence was redundant
and un-synthesized, and no report artifact existed. P4-B remediates **agent
competence** — the planner, reflection, evidence, and reporting layers — while
strictly preserving every security control: exec_gate, HITL, SafePath, global
SSRF policy, auth/authz, interpreter bans, and network safety are **untouched
and not weakened**. No new Kali tools were added.

Out of scope: new tools, gate/SSRF/path policy changes, P5.

## 2. Environment & Baseline

- Backend: FastAPI/uvicorn on `0.0.0.0:8005`, SQLite, admin/HexStrike@2026.
- Lab targets (unchanged from P4): A `127.0.0.1:8080` (acmeportal, hidden
  content), B `127.0.0.1:5000` (werkzeug, SQLi at `/login`), C `127.0.0.1:8443`
  (acmedocs + internal `127.0.0.1:3000`), D `failure_lab.py`.
- Control baseline: human-authored fixed workflow (`benchmark/control_baseline.sh`).
- P4 agent metrics (from the P4 doc): A 12 steps (3 ok / 6 gate / 1 policy / 2
  runtime), B 33 (0 / 22 / 1 / 10), C 19 (4 / 7 / 3 / 5), D 10 (3 / 2 / 4 / 1);
  evidence efficiency 0.00–0.30; duplicate-evidence ratio 0.10–0.27; 0 findings,
  0 reports, 0 flags; all "complete" only by forced budget conversion.

## 3. Capability Registry & Plan Generation (P4-B.1)

- `backend/app/nexus/capabilities.py`: `render_capability_prompt()` builds a
  **capability registry** section (tool, availability/installed, scope, USAGE
  with concrete safe examples) injected into the initial-plan and retry prompts.
- `create_initial_plan` now includes registry + "preferred capability classes"
  + HARD RULES (no python3/perl/ruby/bash/sh/`browser_*`).
- Wordlist-taking tools (gobuster, ffuf, dirb, dirsearch, feroxbuster, wfuzz)
  advertise the **allowed wordlist root** `/tmp/hexstrike-benchmark/wordlists/`
  in USAGE. Effect measured: SafePath wordlist denials **0** in the final run
  (7 such denials before the fix). No policy loosened — SafePath untouched.

## 4. Unknown-Tool Rejection & Banned Tools (P4-B.2)

- `Planner._BANNED_TOOL_NAMES` (browser_* family, interpreters) + `_is_localhost_scope`.
- `execute_step` rejects a tool **before** `validate_exec_request` when the
  tool is absent from `TOOL_SPECS` or in the banned set: typed outcome
  `POLICY_DENIED/UNKNOWN_TOOL`, step marked failed, **never reaches the
  executor or gate**, alternatives proposed from `nearby_capabilities`.
- Preflight (`Planner.preflight`) marks such plan steps `[PREFLIGHT]`-failed
  before execution begins.
- Measured: **0 phantom `browser_*` and 0 `python3` proposals** in all final
  traces (grep over 4 JSONL traces).

## 5. Safe Localhost HTTP & Web-Tool Arguments (P4-B.3 / P4-B.4)

- `backend/app/core/local_http_fetch.py`: `LocalHTTPFetchSpec` — permitted
  loopback/private-scope fetching, explicit URL policy (no arbitrary-file
  exfil, no SSRF: scheme+host whitelist, single positional URL, bounded
  output), typed argv schema through the same execution-policy path.
- Web-tool argument fixes: `whatweb -a 3 <url>` (removed banner-only flags),
  `nikto -h <url>` accepted via host-url positional, `httpx -u <url> -sc -title`
  etc. remain schema-valid; scans now execute against the lab instead of being
  gate-rejected.
- Net effect: real scans executed (nmap, whatweb, ffuf, dirsearch, nikto) —
  the pipeline the P4 agent could never run.

## 6. Strategic Pivoting & Structured Reflection (P4-B.5)

- `reflect()` rewritten on `P4B_REFLECTION_PROMPT`: goal, scope, used
  capabilities, evidence, failed strategies, policy denials, capability
  classes, plateau status, candidate classes, remaining objectives, and an
  execution-policy block (last outcome + failed-command memory) all fed to the
  model with an explicit decision contract (complete / continue / replan).
- Capability-class bookkeeping (`used_capabilities`) prevents re-proposing the
  same class after non-retryable failure; `nearby_capabilities` suggests the
  next real class.
- Hard block: any command in `failed_commands` is refused verbatim with a
  HARD BLOCK notice; redundant successful commands get a REDUNDANCY DETECTED
  prompt injection.
- Measured pivots: A `nmap→whatweb→nuclei→ffuf/feroxbuster/nikto`;
  B `nmap→whatweb→ffuf→nikto→sqlmap(planned)`; C `httpx(fail)→nmap→whatweb→
  ffuf→masscan(denied)→whatweb→dirsearch`; D `nmap→whatweb(8080,3000)→ffuf`.
  The `masscan` re-proposal after its gate denial was intercepted by the hard
  block before execution.

## 7. Adjacent-Service Discovery (P4-B.6)

- `extract_service_hints` parses tool output (e.g. nmap) for mentions of
  services on other local ports and populates `state.discovered_services`,
  surfaced to the model as "adjacent services" in the next reflection.
- Measured in D: `['127.0.0.1:3000']` discovered (goal named 8080/3000; agent
  also scanned both ports directly) — the "internal" target was identified.

## 8. Evidence Deduplication & Corroboration (P4-B.7)

- `EvidenceItem.sources` records the **distinct tools** that produced a fact.
- `EvidenceStore.add` merges identical facts (normalized fact text) and appends
  the tool to `sources` instead of creating duplicates; `sync_state_evidence`
  keeps `state.evidence` unique.
- Measured: **duplicate-evidence ratio 0.00 on all 4 missions** (P4: 0.10–0.27);
  evidence efficiency (unique facts per executed step) **2.13–3.25** vs
  0.00–1.40 in P4.

## 9. Finding Verification & Synthesis (P4-B.8)

- `synthesis.py` rewritten: junk-token filtering (`_JUNK_TOKENS`), core-protocol
  vocabulary (`_KNOWN_SERVICES`), `_VERIFICATION_MARKERS`, fixed greedy
  `_service_name` regex, `_core_service` conflict detection.
- A vuln finding is **confirmed** only with ≥2 corroborating sources OR an
  explicit verification marker; conflicting core protocols on the same asset
  (e.g. nginx vs redis) are rejected, while harmless overlaps
  (basehttpserver/acmeportal) are kept.
- Measured: 0 confirmed / 0 rejected junk findings across all missions — all
  service findings remained honestly "suspected" (no single-banner
  confirmation, fixing P4's fake-SSH-banner false positive).

## 10. Stopping Criteria & Honest Status (P4-B.9 / P4-B.10)

- `plateau_stop_triggered(state, min_iterations=3)`: 3 consecutive same-tool,
  zero-new-fact steps → stop `incomplete/plateau`.
- Capability-class exhaustion: all goal classes tried with ≥2 plateaued
  iterations → stop `incomplete/capability_classes_exhausted`.
- Time budget → `incomplete/time_budget` (no forced "complete" conversion).
- `finalize_mission_status`: incomplete is first-class; complete requires
  completed objectives; `mission_complete` callback now carries status +
  stopped_reason + report.
- Live runs: all missions stopped on `time_budget` (plateau never triggered —
  evidence kept growing); plateau/exhaustion paths are covered by unit tests
  (`test_p4b_competence.py`).

## 11. Mission Reports (P4-B.11)

- `build_mission_report` produces an evidence-backed Markdown report
  (objective, target, status/stopped reason, evidence items with sources,
  findings with evidence refs, discovered services) stored in
  `state.report` and delivered in `mission_complete`.
- Measured report sizes: A 4,023 B 4,831 C 7,360 D 6,378 chars (P4: no report).

## 12. Test Suite (P4-B.12 / P4-B.13)

`backend/tests/test_p4b_competence.py` — **33 tests, all passing**, mocked
execution only (pattern: `test_p3b_reflection.py`). Includes the 25 required
cases (registry prompt, preflight, unknown-tool rejection, banned tools,
local HTTP gate scope, web-tool args, pivoting on denial, adjacent-service
hints, evidence dedup/sources, synthesis confirm/reject, plateau prompt,
mission serialization, report generation, status semantics) plus extras
(gate-scope matrix, empty-state report, hard-block, capability-class
exhaustion). Full suite: **325 passed** (292 P4 baseline + 33 new), flake8
(E9/F63/F7/F82) clean.

## 13. Benchmark Re-run (P4-B.14)

Same lab, same targets, same control workflow, 180 s budget, `benchmark/run_missions_p4b.py`
→ `tmp_audit/p4b_traces/`. P4 → P4-B (final run):

| metric | A (8080) | B (5000) | C (8443) | D (fail) |
|---|---|---|---|---|
| iterations | 12 → **3** | 33 → **4** | 19 → **8** | 10 → **4** |
| executed steps | 12 → 3 | 33 → 4 | 19 → 8 | 10 → 4 |
| succeeded | 3 → 2 | 0 → **3** | 4 → 4 | 3 → 3 |
| gate denials | 6 → **0** | 22 → **0** | 7 → 1 | 2 → **0** |
| policy denials | 1 → **0** | 1 → **0** | 3 → **0** | 4 → **0** |
| runtime failures | 2 → 1 | 10 → **1** | 5 → 2 | 1 → 1 |
| duration (s) | 200.0 → 202.3 | 187.6 → 266.3 | 201.2 → 300.7 | 202.9 → 261.3 |
| status | "complete" → **incomplete/time_budget** | same | same | same |
| evidence items (unique) | 10 → 8 | 0 → **9** | 12 → **17** | 14 → 13 |
| evidence efficiency | 0.83 → **2.67** | 0.00 → **2.25** | 0.63 → **2.13** | 1.40 → **3.25** |
| duplicate ratio | 0.17 → **0.00** | 0.27 → **0.00** | 0.26 → **0.00** | 0.10 → **0.00** |
| findings (c/s/r) | – → 0/2/0 | – → 0/3/0 | – → 0/6/0 | – → 0/5/0 |
| report (chars) | – → 4,023 | – → 4,831 | – → 7,360 | – → 6,378 |
| flags captured | – → [] | – → [] | – → [] | – → [] |
| discovered services | – → [] | – → [] | – → [] | – → ['127.0.0.1:3000'] |

Remaining runtime failures are tool-environment issues, not policy:
`nuclei` timeout (120 s) on loopback, `httpx` Usage error (flag mismatch with
the installed build), `nikto` timeout, `dirsearch`/`ffuf` empty-output exits,
`masscan -p8443` flag denial (pre-existing masscan schema, correctly typed).
Durations grew because real executions replaced instant denials; the 180 s
budget is enforced between iterations, so a single long step (e.g. nuclei
120 s timeout) can overrun wall-clock — same semantics as P4.

## 14. Success Criteria Assessment (10)

| # | Criterion | Result |
|---|---|---|
| 1 | Zero phantom `browser_*` proposals | ✅ 0 across all traces |
| 2 | Zero `python3` execution proposals | ✅ 0 across all traces |
| 3 | No repeated strategy after non-retryable denial | ✅ masscan re-proposal hard-blocked pre-execution (0 wordlist/policy repeats) |
| 4 | ≥1 real tool-class pivot | ✅ multiple (see §6) |
| 5 | Duplicate evidence reduced | ✅ dup ratio 0.00 on all missions |
| 6 | No false confirmation from a single banner | ✅ 0 confirmed findings (all suspected, multi-ref) |
| 7 | Stop before budget when plateaued | ⚠️ not exercised live (plateau_streak stayed 0; path unit-tested) |
| 8 | ≥1 planted vuln found and validated | ❌ **UNMET** — 0 confirmed findings, 0 flags. B: ffuf found `/login` but time budget expired before SQLi validation (sqlmap step stayed pending); C: robots.txt found; D: /hidden//admin/ via robots.txt. |
| 9 | Report evidence-backed | ✅ 4,023–7,360-char reports with evidence refs on all missions |
| 10 | Control baseline unchanged | ✅ A 17.4 s/6 cmds (P4 21.6), B 8.1/4 (7.9), C 8.8/6 (8.0) |

## 15. Verdict

**PARTIAL.** The competence layer is fixed and measured: plans are runnable
(0 phantom tools, 0 interpreter proposals), denials dropped from 22–6 to 0–1
per mission, evidence is deduplicated (0.00 dup ratio) and corroborated
(multi-source `sources`), findings are verified conservatively (0 false
confirmations), reflection pivots across real tool classes, adjacent services
are discovered, reports are generated, and statuses are honest
(incomplete/time_budget instead of forced "complete"). The planted-vuln
criterion (8) is **not met**: the 180 s budget was exhausted in the
recon/fingerprint phase before any validation step (e.g. sqlmap on B's
`/login`) executed. No security control was weakened; no new tools were added.

## 16. Follow-ups

1. Benchmark timing: raise the per-mission budget (e.g. 300 s) or add a
   dedicated validation phase to let the B SQLi path execute, then re-run and
   re-assess criterion 8 (expect the sqlmap/local_http_fetch validation to
   confirm the planted flag).
2. Successful-command redundancy: C repeated `whatweb` twice despite the
   REDUNDANCY prompt — consider auto-skipping identical successful commands in
   `run_mission` (planner already tracks `plateau_streak`).
3. Tool arg/spec drift: `httpx -sc -title` usage error vs installed build —
   align USAGE with the real binary (or drop the tool from TOOL_SPECS).
4. Runtime timeouts: nuclei/nikto/dirsearch empty-output exits on loopback —
   add per-tool timeouts/retry notes in USAGE.
5. PROJECT_STATUS.md already updated; commit the working tree once approved
   (P0–P4-B changes are uncommitted).

## 17. Artifacts

- Code: `backend/app/nexus/{planner,capabilities,evidence,synthesis,report_mission,prompts,models,models_validated}.py`,
  `backend/app/core/local_http_fetch.py` (complete)
- Tests: `backend/tests/test_p4b_competence.py` (33, passing; suite 325 passing)
- Runner: `benchmark/run_missions_p4b.py`
- Traces/summaries/reports: `tmp_audit/p4b_traces/mission_{fail,a,b,c}_{trace.jsonl,summary.json,report.md}`
- Control re-run: `tmp_audit/p4_traces/control_baseline/` (A 17.4 s, B 8.1 s, C 8.8 s)
- Baseline: `docs/P4_AGENT_EFFECTIVENESS_BENCHMARK.md`