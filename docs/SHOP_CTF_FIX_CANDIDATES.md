# Shop CTF — Fix Candidates (from diagnostic run `shop_ctf_diag_001`)

Generated after the benchmark report (`docs/POST_V51_SHOP_CTF_BENCHMARK.md`).
**IMPLEMENTATION STATUS**: all six candidates implemented 2026-08-19 after
user approval ("yes go"); see `## Implementation Summary` at the end. A
post-fix benchmark rerun is pending — blocked until the Shop target
(127.0.0.1:3000) is restarted.

---

## ISSUE 1 — Benchmark spec text used as the mission goal

- **ROOT CAUSE**: The harness launched the mission with the full benchmark
  specification as the mission goal instead of the neutral mission string.
  The planner's objective classifier therefore recognized no objective, and
  vulnerability-class names leaked into agent context.
- **EVIDENCE**: `mission_started` event goal field = full spec text; anti-cheat
  scan FAIL on "vulnerability names not present in mission text" and "no hint
  injection"; final `stopped_reason=plan_exhausted` with `objective_type=none`.
- **CLASSIFICATION**: CONTEXT_FAILURE (harness defect, not platform).
- **GENERALIZED FIX**: The benchmark launcher must submit only the neutral
  mission string. Add a harness-side assert that the submitted goal does not
  contain the benchmark header text / category list before launching.
- **OVERFITTING RISK**: None — it restores spec compliance.
- **PRIORITY**: HIGH (blocks every future run).

## ISSUE 2 — Skill scripts advertised but hard-denied by exec_gate

- **ROOT CAUSE**: `skill_dispatcher.get_script_suggestions()` and
  `skills_loader.get_skill_summaries()` inject concrete
  `python3 <app/skills/.../scripts/agent.py>` commands into the planner prompt,
  but exec_gate hard-denies the `python3` interpreter ("Interpreter 'python3'
  is not permitted through the execution gate") and `python3` is not in
  `TOOL_CATEGORIES`. The model followed the advertised commands 3× and was
  denied 3×, then fell into scanner fixation.
- **EVIDENCE**: Steps 1–3 of the plan are exactly the advertised commands;
  all returned `[GATE]`; planner.py imports both suggesters and exec_gate.py
  line ~877 raises the interpreter denial.
- **CLASSIFICATION**: CAPABILITY_FAILURE (platform inconsistency).
- **GENERALIZED FIX**: Either (a) introduce a gated `skill_run` capability —
  ToolSpec(risk=CODE_EXECUTION is NOT acceptable; instead a constrained runner
  with SafePath scope limited to `app/skills/`, argv-validated, no arbitrary
  python) — or (b) remove script-command suggestions from the prompt so the
  planner never recommends unexecutable commands. Option (b) is lower risk.
- **OVERFITTING RISK**: (a) could widen the execution boundary if mis-scoped;
  (b) has none.
- **PRIORITY**: HIGH.

## ISSUE 3 — Scanner fixation and hallucinated wordlist path

- **ROOT CAUSE**: After the fetch-based probe succeeded, the agent ran 12
  directory scanners in a row, many against a non-existent wordlist
  (`/tmp/hexstrike-benchmark/wordlists/common.txt` — a path the agent
  hallucinated, likely from cross-mission technique memory), with wrong syntax
  (gobuster needs the `dir` subcommand), and never pivoted after the first
  scanner failed. No capability, target, or wordlist pre-flight check exists.
- **EVIDENCE**: Steps 6–13 + 16–18 of the trace; dirsearch/feroxbuster
  "does not exist" errors; gobuster "flag provided but not defined: -u".
- **CLASSIFICATION**: DISCOVERY_FAILURE (model behavior; partly amplified by
  ISSUE 2 and by SafePath denying arbitrary wordlist paths).
- **GENERALIZED FIX**: Model-level: prompt guidance that when the first
  scanner fails for policy/tool reasons, pivot to permitted fetch-based
  enumeration instead of trying every scanner in inventory. Platform-level:
  expose default wordlists through a gated capability so scanner invocations
  can reference them without SafePath denials.
- **OVERFITTING RISK**: Prompt guidance risks overfitting to this benchmark;
  keep it generic (tool-selection policy, not challenge-specific).
- **PRIORITY**: MEDIUM.

## ISSUE 4 — Target became unreachable mid-run; agent retried 6×

- **ROOT CAUSE**: The Shop target died/was stopped mid-mission (environment).
  The agent issued 6 identical `local_http_fetch` calls against a dead host
  and never re-verified liveness or switched to a different behavior; the
  strategy-memory embargo does not apply to TOOL_RUNTIME fetch failures.
- **EVIDENCE**: Round-2 steps 5–10 all `[POLICY] Request failed: All connection
  attempts failed`; identical commands repeated verbatim.
- **CLASSIFICATION**: ENVIRONMENT_FAILURE (primary) + model fixation
  (secondary).
- **GENERALIZED FIX**: Add a liveness-aware stop rule: after N consecutive
  connection-refused/timeout fetch failures, mark the target unreachable and
  stop retrying the identical action (classify ENVIRONMENT, not strategy).
  Also: the harness must keep the target alive for the run window.
- **OVERFITTING RISK**: Low; a generic "connection refused → stop retrying"
  rule is domain-general.
- **PRIORITY**: MEDIUM.

## ISSUE 5 — UI drops the structured mission report

- **ROOT CAUSE**: `AIChat.tsx` `mission_complete` handler renders only a
  3-line summary ("Final Status / Iterations / Total Findings") and ignores
  `data.state.report`, even though the server already sends the full
  `build_mission_report` output in the payload. This is why findings do not
  display "like the report in the docs".
- **EVIDENCE**: `cyberai-frontend/src/components/AIChat.tsx:85`; payload
  contains `state.report` (planner builds it for complete/failed/incomplete
  missions); the run showed only "MISSION ACCOMPLISHED / Final Status:
  INCOMPLETE / Iterations: 11 / Total Findings: 30".
- **CLASSIFICATION**: CONTEXT_FAILURE (UI presentation defect).
- **GENERALIZED FIX**: Render `state.report` (markdown) in the mission_complete
  message; keep the summary line as a header. Optionally add a "view full
  report" toggle reusing the existing ReportModal.
- **OVERFITTING RISK**: None.
- **PRIORITY**: HIGH for user-visible quality (the user's stated complaint);
  does not affect benchmark scoring.

## ISSUE 6 — Nuclei swagger-api hit treated as a failure

- **ROOT CAUSE**: The observer classified the nuclei run as failed despite a
  real template hit (`/api-docs/swagger.json`), so a genuinely useful
  discovery (API surface) was discarded.
- **EVIDENCE**: Step 15 trace; "New Intelligence Discovered" empty for that
  step.
- **CLASSIFICATION**: EVIDENCE_FAILURE (observer threshold).
- **GENERALIZED FIX**: Observer: when a scanner exits non-zero but its output
  contains template hits, emit the hits as evidence (tool "failed" but
  findings still parsed).
- **OVERFITTING RISK**: Low.
- **PRIORITY**: LOW.

---

Review order recommended: ISSUE 1 + 2 (blocking), then 5 (report display),
then 4, 3, 6. All implementation deferred until the benchmark report is
approved.

---

## Implementation Summary (2026-08-19, approved by user)

| Issue | Fix implemented | Where |
|-------|-----------------|-------|
| 1 | New harness `benchmark/run_shop_ctf.py`: launches ONLY the neutral black-box brief, asserts goal cleanliness (spec sentences / class names / endpoints / flags absent) into `anti_cheat_scan.json`, preflights target reachability and aborts instead of launching against a dead target, writes `trace.jsonl` / `summary.json` / `report.md` / `ground_truth.json` | `benchmark/run_shop_ctf.py` (new) |
| 2 | Removed `skill_dispatcher.get_script_suggestions()` from the planning and reflection prompts and removed `skill_summaries` injection; `E4B_PLANNER_PROMPT` and `REFLECTION_PROMPT` no longer advertise skills or interpreters; planner's TCP guidance and TOOL DIVERSITY lists no longer mention python3. Tests assert `get_script_suggestions` is never called during plan generation | `app/nexus/planner.py`, `app/nexus/prompts.py`, `tests/test_p7_shop_ctf_fixes.py` |
| 3 | Generic TOOL DISCIPLINE guidance injected into every planning prompt (no retry of the same denied/failed command, no cycling through every similar tool, one minimal liveness probe then pivot); scan-mode playbook methodology is stripped of concrete scanner command lines via `skills_loader.strip_command_lines()` so no scanner chains are advertised | `app/nexus/planner.py`, `app/nexus/skills_loader.py`, `app/nexus/prompts.py` |
| 4 | `FailedStrategyMemory` escalates identical environment-style runtime failures (connection refused / timeout / unreachable, matched on stderr or denial reason) to non-retryable after `ENV_FAILURE_ATTEMPTS=3`, so the planner preflight hard-blocks the 4th identical attempt (`[STRATEGY BLOCKED]`); `memory_entry` now falls back to stderr for the reason field | `app/nexus/execution_outcome.py`, `tests/test_p3b_reflection.py`, `tests/test_p7_shop_ctf_fixes.py` |
| 5 | `AIChat.tsx` `mission_complete` handler appends the full `data.state.report` markdown below the summary line; new frontend test covers report rendering; `src/test/setup.js` stubs `scrollIntoView`/`matchMedia` for jsdom (fixes pre-existing environment failures) | `cyberai-frontend/src/components/AIChat.tsx`, `cyberai-frontend/src/__tests__/aiChat.test.jsx`, `cyberai-frontend/src/test/setup.js`, `cyberai-frontend/vite.config.js` |
| 6 | `observer._build_prompt` distinguishes policy-DENIED executions (output untrusted) from EXECUTED-but-failed executions (output is real tool output; scanner template hits become evidence); tests cover both paths | `app/nexus/observer.py`, `tests/test_p7_shop_ctf_fixes.py` |

**Verification**: backend `python3 -m pytest tests/ -q` → **650 passed**
(641 baseline + 9 new); frontend `npx vite build` succeeds and
`src/__tests__/aiChat.test.jsx` report test passes (6 legacy failures in the
file are pre-existing stale tests for the removed ChatInput mode toggle,
unrelated to this change); harness preflight/abort path verified against the
down target.

**Remaining**: restart the Shop target (127.0.0.1:3000), then run
`python3 benchmark/run_shop_ctf.py` and update
`docs/POST_V51_SHOP_CTF_BENCHMARK.md` with post-fix results.