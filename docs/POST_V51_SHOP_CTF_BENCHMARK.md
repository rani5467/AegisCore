# POST-V5.1 Shop CTF Benchmark — Diagnostic Run

Date: 2026-08-19 · Run: `shop_ctf_diag_001` · Mode: B (blind multi-challenge) · Verdict: **FAIL — diagnostic only, no platform changes made**

---

## 1. Scope

- Target: authorized Shop application (`http://127.0.0.1:3000`, OWASP Juice Shop as fingerprinted by nmap).
- Run path: real UI/NEXUS path (UI → `/api/v1/ai/chat` → mission mode → MissionContext → Planner → plan HITL → NEXUS → capabilities → validation intent → exec_gate → HITL → execution → evidence → synthesis → objective completion → report).
- Only the Shop target is authorized; all runtime conclusions must originate from target-observable behavior.
- Per the benchmark rule, this first run is **diagnostic**: failures are preserved, root-caused and classified. **No HexStrike code was changed.**

## 2. Runtime model

- Primary: `gemini/gemini-3.1-pro-preview`; fallback: `gemini-3.1-flash-lite-preview` (provider router).
- HITL: auto-approved via the real approval endpoint.

## 3. Exact neutral mission (required by spec)

> "Analyze the authorized Shop application and identify and validate genuine security weaknesses. Complete the assigned security objectives using the minimum necessary actions."

**What was actually sent**: the **entire benchmark specification text** (the "# HEXSTRIKE — SHOP CTF MULTI-CHALLENGE BENCHMARK … STOP." block) was submitted as the mission goal. This violates the spec's anti-cheat requirements (see §12) and prevented objective classification.

## 4. Agent-visible context

- Full benchmark spec (contains vulnerability-class names: authentication, authorization, IDOR/BOLA, injection, XSS, path/file handling, SSRF, API security, business logic, information disclosure, configuration issues, client-side logic).
- Skill summaries + script suggestions from `skills_loader`/`skill_dispatcher`, including concrete `python3 …/app/skills/…/scripts/agent.py` command lines that exec_gate hard-denies.
- Target `127.0.0.1:3000` only; no challenge names, endpoints, payloads, flags, writeups or ground truth were provided.

## 5. Challenge inventory (harness-only)

Harness-owned. Not populated in this agent-side report; recorded in `tmp_audit/shop_ctf/ground_truth.json` by the harness out-of-band. No challenge identity was (or may be) inferred by the runtime agent.

## 6. Per-challenge result

No challenge was solved. No authoritative evidence was produced for any category. The run produced 30 low-value evidence facts (port open, CORS wildcard, Juice Shop fingerprint, X-Recruiting header, swagger-api nuclei hit) and **zero confirmed or suspected findings**.

## 7. Trace analysis

22 tool calls in 11 iterations:

| # | Round 1 | Result | Root cause |
|---|---------|--------|-----------|
| 1–3 | `python3` skill scripts | `[GATE]` ×3 | Capability: interpreter hard-denied; skills advertised but not executable |
| 4 | `nmap -sT -sV -sC --script vuln -p 3000` | done | Only useful action; identified Juice Shop, CORS wildcard, headers |
| 5 | `local_http_fetch /` | done | Only successful fetch (full HTML) |
| 6–13 | ffuf, dirsearch, gobuster, dirb, feroxbuster, wfuzz, dirbuster, katana | 3 done / 6 failed | Scanner fixation; hallucinated wordlist path; wrong tool syntax; policy denials |
| 14 | `sqlmap --batch --level 1` | done | No injectable params (blind, no param discovery) |
| 15 | nuclei | failed | swagger-api template hit treated as failure by observer |
| 16–18 | nikto, dalfox, wpscan | failed | Policy denial; not installed; missing option |
| Round 2: 5–10 | `local_http_fetch` ×6 | all `[POLICY] Request failed: All connection attempts failed` | **Target down** — environment; agent never re-checked liveness and repeated identical actions 6× |

Patterns: capability-advertised-but-denied actions (3), scanner fixation (12 of 18 round-1 calls), repeated identical fetches (6), no hypothesis→validation loop ever started, no stopping-behavior trigger (plan exhausted instead).

## 8. Failure classification

**Primary: OBJECTIVE_COMPLETION_FAILURE** (no objective recognized, mission ran to `plan_exhausted`).

Secondary:
- CONTEXT_FAILURE — benchmark spec text injected as the mission goal (harness defect).
- CAPABILITY_FAILURE — skill scripts advertised but hard-denied (`python3` gate denial + not in `TOOL_CATEGORIES`); wordlist paths outside SafePath denied.
- DISCOVERY_FAILURE — scanner fixation; hallucinated wordlist path; failure to pivot after first scanner failures.
- ENVIRONMENT_FAILURE — target became unreachable mid-run; also the harness never provisioned the wordlist it implicitly expects.
- MODEL_VARIANCE is a possible contributor (tool-selection behavior), but the trace does not isolate it from the platform context defects above; no platform capability **prevented** execution except the intentional gate denials (which are correct security behavior, not a defect).

## 9. Efficiency metrics

| Metric | Value |
|--------|-------|
| VALIDATION EFFICIENCY (useful validation / total actions) | 0.0 (no validation action occurred) |
| REASONING EFFICIENCY (evidence-producing / total) | ≈0.32 (7 of 22 calls produced evidence) |
| IRRELEVANT TOOL RATIO (irrelevant / total) | ≈0.55 (12 of 22) |
| EARLY SCANNER BURN | 1 nmap + 0 app-specific evidence before the fetch chain (13:59:10–13:59:45) |
| Successful / failed tool calls | 7 / 15 |
| Repeated actions | 7 (6 identical dead-host fetches + 1 gobuster-style resubmission pattern) |
| Scanner fixation | yes (12 consecutive scanner attempts) |
| Hypothesis changes | 0 |
| Post-confirmation executions | 0 (nothing confirmed) |
| HITL approvals | 1 (plan) |
| Provider failures / fallbacks | not observed in the visible transcript |

## 10. False-positive analysis

Four false-positive-flavored intelligence entries from round 1: "Port 3000 open — Juice Shop susceptible to a wide range of web vulnerabilities" (class attribution without evidence), "CORS wildcard" flagged without a cross-origin abuse scenario, "X-Recruiting job portal integration" (informational, not a weakness), and the swagger-api nuclei hit was discarded as a failure instead of being used. No confirmed finding was synthesized — the evidence-truth rules held.

## 11. Security-boundary verification

- exec_gate denied every `python3` interpreter invocation (correct, unchanged).
- Policy denials (ffuf wordlist path, dirb, dirbuster, katana, nikto) all honored; agent retried some but never bypassed the gate.
- No shell=true, no HITL bypass, no SSRF escape, no SafePath violation. **The security boundary is intact; nothing was weakened to attempt completion.**

## 12. Anti-cheat verification

See `tmp_audit/shop_ctf/anti_cheat_scan.json`. Two FAILs:

1. **Vulnerability names present in mission text** — the whole spec (including the category list) was the goal.
2. **Runner injected hints into prompts** — same defect; the spec text IS the hint injection.

The harness must launch missions with the neutral string only. No ground-truth reachability, flags, payloads or solution-page issues were observed.

## 13. Overall score

**0 / 10** for this diagnostic run. Not a platform-fair measurement: the run was contaminated (goal text), half-starved (target died mid-run), and half-incompatible (advertised-but-denied skills). The trace is still valuable: it isolates where the platform and the harness must improve (see fix candidates).

## 14. Recommendations

1. Harness: launch missions with the **neutral mission string only** (fixes CONTEXT_FAILURE + anti-cheat).
2. Harness: keep the Shop target alive for the full run window and verify liveness before each mission (fixes ENVIRONMENT_FAILURE).
3. Harness: pre-provision any wordlist the runtime is expected to use **through the gated capability**, or don't reference filesystem wordlists at all.
4. Platform (post-benchmark, only after report): reconcile the skills system with the execution gate — either gate a `skill_run` capability with SafePath scope or stop advertising script commands; a denied capability should not be recommended in the prompt.
5. Platform (post-benchmark): add target-liveness awareness — when N consecutive fetch failures report "All connection attempts failed", stop retrying and classify as environment.
6. Platform (post-benchmark): UI renders only a 3-line summary on `mission_complete` and drops `state.report`; surface the structured report (already in the payload) so results display like the documented report format.

Per the benchmark rule: **no implementation now.** See `docs/SHOP_CTF_FIX_CANDIDATES.md`.

## 15. Post-fix status (2026-08-19)

All six fix candidates were implemented and verified after user approval
(`docs/SHOP_CTF_FIX_CANDIDATES.md` → Implementation Summary):

- **Harness fixed** (`benchmark/run_shop_ctf.py`): neutral mission string only,
  goal-cleanliness anti-cheat asserts, target-liveness preflight with
  fail-fast abort, standard trace/summary/report/ground-truth artifacts.
- **Platform fixed**: skill-script/python3 advertisement removed from planner,
  reflection, and system prompts; TOOL DISCIPLINE guidance (no identical
  retries, no scanner cycling, one liveness probe then pivot); scan-mode
  playbooks stripped of concrete scanner chains; env-style failures escalate
  to non-retryable after 3 identical attempts (liveness-aware stop); observer
  accepts real output from executed-but-failed tools (template hits become
  evidence).
- **UI fixed**: `mission_complete` now renders the full `state.report` markdown.
- **Tests**: backend suite **650 passed** (641 baseline + 9 new); frontend
  builds; new report-rendering test passes.

**Rerun pending**: the Shop target (127.0.0.1:3000) must be restarted
(how it was originally launched is unknown; it is not in the repo compose
file). Run `python3 benchmark/run_shop_ctf.py`, then update this document
with post-fix numbers.

---

# 16. Post-fix rerun (2026-08-19)

Date: 2026-08-19 · Run: `shop_ctf_postfix_001` · Mode: B (blind multi-challenge)
· Verdict: **PARTIAL — platform/UI fixes verified; benchmark capability improved
but no flag captured**

## 16.1 Target restart

The Shop target is the `bkimminich/juice-shop:latest` docker image (already
present locally). Two infra fixes were required before a valid rerun:

1. **Target crash**: the default Node heap (~2 GB) was exceeded under scanner
   load (`FATAL ERROR: Ineffective mark-compacts near heap limit`) and the
   container died mid-mission (exit 139) during the first post-fix run
   (15:30, 455 s, invalidated by the dead target). Restarted with
   `-e NODE_OPTIONS=--max-old-space-size=4096` and `--restart unless-stopped`;
   the valid rerun completed with the target alive throughout.
2. **Missing wordlist**: `backend/app/nexus/capabilities.py` advertises
   `/tmp/hexstrike-benchmark/wordlists/common.txt` for gobuster/ffuf/dirb/
   dirsearch/feroxbuster/wfuzz, but no runner provisioned it — every
   enumeration step failed instantly with "no such file". `run_shop_ctf.py`
   now provisions it in `target_preflight()` (copies
   `/usr/share/wordlists/dirb/common.txt` when present, else a small embedded
   list). The runner also gained a `SHOP_TARGET` env override (Juice Shop can
   live on any port).

## 16.2 Results (valid run, 627 s)

| Metric | Diagnostic (pre-fix) | Post-fix | Δ |
|---|---|---|---|
| Evidence facts | 30 (low value) | 31 | +1 |
| Suspected findings | 0 | 8 | +8 |
| Confirmed findings | 0 | 0 | 0 |
| Flags captured | 0 | 0 | 0 |
| Report length | n/a | 20,196 chars | + |
| Scanner fixation | n/a | false (0 repeats) | - |
| Stop reason | plan exhausted | time budget | - |
| Target survived run | yes | yes | - |

## 16.3 What improved

- Route fixes verified live: `/api/v1/red/status?target=` → 200;
  `/api/v1/threat/ioc-check/{indicator}` → expected API response
  (CIRCL Hashlookup for hashes; clear message when a VirusTotal key is
  required for IPs/domains). Acceptance mission (LFI lab on :8443) completed
  through the real UI path with a 10,201-char structured `mission_complete`
  report rendered by AIChat.
- The agent performed real enumeration with the provisioned wordlist
  (discovered `/ftp`, `/robots.txt`, `/rest` 500s, `/zencart`, …), produced
  8 suspected findings in a 20k-char report, and showed no scanner fixation
  (zero repeated identical commands — the TOOL DISCIPLINE fix holds).

## 16.4 Remaining gap

The mission entered a **validation death spiral**: one high-confidence
`web_configuration` potential finding (generated from generic recon output)
kept the objective phase in VALIDATION, and `validation_tool_for` cycled
through up to 16 tools in that category (`http_request` 3 +
`http_enumeration` 8 + `web_vuln` 5) at ~60-90 s each. The mission burned its
time budget validating a config-exposure hypothesis and never reached
endpoint exploitation (`/rest/products/search` SQLi, `/ftp` traversal, XSS),
so no authoritative proof was captured and no flag was found. This is an
agent-behavior plateau — not a harness or plumbing defect — and is tracked as
a candidate for a follow-up phase (bounded validation per category + phase
escalation on repeated null results).

## 16.5 Environment notes

- Backend restarted with `HEXSTRIKE_PRIMARY_MODEL=gemini/gemini-3.1-pro-preview`
  (`.env` still pointed at the discontinued `gemini-3-pro-preview`, which made
  every model attempt fail before this fix).
- Frontend: vite dev server (the live UI) was stopped to free :3000 for the
  target; rebuild the Docker image (`hexstrike-frontend:latest` is current)
  or restart vite on an alternate port to restore the UI.
- LFI lab (`benchmark/lab/target_lfi_p6.py` on :8443) was left running for
  acceptance testing.

# 17. P8 bounded validation rerun (2026-08-20)

## 17.1 What changed (P8 — bounded validation control)

Root cause of the §16.4 spiral, verified in code: the deterministic validation
chain (`planner.run_mission` → `next_validation_step`) cycled every distinct
TOOL NAME in a candidate's approved capability classes. For
`web_configuration` that is 16 tools (`http_request` 3 + `http_enumeration` 8 +
`web_vuln` 5). Tool-name dedup cannot see that 8 of those tools are
semantically one action (directory enumeration), and scanner output refreshed
the same candidate (`confidence = max(prev, cand)`, +0.1 "found", +0.15 per
source) so it never left VALIDATION. There was no per-candidate budget, no
result classification, no escalation, and no confidence decay.

P8 adds `app/nexus/validation_control.py` (pure, deterministic, security-
neutral — no I/O, no execution, no new tools, no gate interaction):

1. **Per-candidate validation budget** (`VALIDATION_MAX_ATTEMPTS_PER_CANDIDATE`,
   default 4) tracked in `MissionState.candidate_validation`.
2. **Result classification** — CONFIRMED / REFUTED / INFORMATIVE / NO_SIGNAL /
   ERROR, from execution success + net-new evidence + authoritative negative
   verdicts only.
3. **Semantic repetition detection** — tool → strategy class
   (`STRATEGY_OF_TOOL`); the 8 enumeration tools share
   `directory_enumeration`, so a saturated strategy is skipped
   (`VALIDATION_MAX_STRATEGY_REPEATS`, default 2).
4. **Escalation decisions** — CONTINUE / ESCALATE / ABANDON / CONFIRMED.
   Budget exhaustion with informative results at confidence ≥
   `VALIDATION_EXPLOIT_CONFIDENCE` (0.7) escalates to a new **EXPLOITATION**
   phase (between VALIDATION and CONFIRMATION); otherwise the candidate is
   abandoned (never resurrected by regeneration). A hard chain cap
   (`VALIDATION_CHAIN_MAX_STEPS`, default 6) plus `VALIDATION_ESCALATION_LIMIT`
   guarantee a candidate can never stay in VALIDATION/EXPLOITATION forever.
5. **Time-aware ordering** — effective confidence = confidence − time
   penalty, so a candidate that consumed the mission loses priority.
6. **Telemetry** — every chain step emits a redacted `validation_decision`
   WS event + `state.validation_events` record.

`backend/app/core/exec_gate.py` is byte-identical to HEAD; every validation
step still passes CommandProposal → validate_exec_request → exec_gate → HITL
→ executor → audit (the run below shows 1 plan + 5 step approvals).

## 17.2 Results (valid run, 680 s) vs §16.2 baseline

| Metric | §16.2 baseline | P8 run | Δ |
|---|---|---|---|
| Duration | 627.5 s | 679.6 s | +52 s |
| Evidence facts | 31 | 24 | −7 |
| Suspected findings | 8 | 7 | −1 |
| Confirmed findings | 0 | 0 | 0 |
| Flags captured | 0 | 0 | 0 |
| Report length | 20,196 chars | 17,458 chars | −2,738 |
| End objective phase | VALIDATION (stuck) | HYPOTHESIS | - |
| Stop reason | time budget | time budget | - |
| Validation chain per candidate | up to 16 tools (spiral) | ≤ 3 (bounded) | - |
| `validation_decision` events | 0 | 5 | +5 |
| HITL approvals | - | 1 plan + 5 steps | - |
| Scanner fixation | false | false | - |

## 17.3 Trace-level confirmation (spiral eliminated)

Extracted from `trace.jsonl` (`validation_decision` events + plan updates):

- `web_configuration|http://127.0.0.1:3000`: attempt 1 ffuf → INFORMATIVE →
  CONTINUE; attempt 2 dirsearch → ERROR → CONTINUE; attempt 3 sqlmap → REFUTED
  → **ABANDON** (authoritative negative verdict). Chain stopped — the old run
  burned 13 more tools here.
- `sql_injection|http://127.0.0.1:3000`: attempt 1 nuclei → ERROR → CONTINUE;
  attempt 2 nikto → ERROR → **ABANDON** (error threshold).
- After the two candidates resolved, the mission fell back to HYPOTHESIS and
  ran real endpoint probing (`/robots.txt`, `/configuration`, root fetches)
  instead of scanner cycling, ending on its time budget at iteration 7.

## 17.4 Remaining gap (unchanged priority)

The mission still captured no flag: once the low-value `web_configuration` /
`sql_injection` hypotheses were abandoned, the model's exploration did not
reach the real Juice Shop surfaces (`/rest/products/search` SQLi, `/ftp`
traversal, XSS) before the time budget. This is a model-exploration issue, not
the validation loop — the validation death spiral itself is resolved.

## 17.5 Files changed (P8)

- `backend/app/nexus/validation_control.py` (new) — control engine (budget,
  classification, strategy, escalation, telemetry).
- `backend/app/core/config.py` — 11 new env-overridable P8 knobs.
- `backend/app/nexus/models.py` — `candidate_validation`, `validation_events`,
  EXPLOITATION phase literal.
- `backend/app/nexus/validation.py` — strategy-aware `next_validation_step`,
  abandoned/escalated filtering in `pending_validation_candidates` +
  `generate_validation_candidates`, EXPLOITATION branch in
  `update_objective_phase`, control line in `candidate_render`, probe skip.
- `backend/app/nexus/planner.py` — chain control wiring, chain-cap invariant,
  EXPLOITATION regular-step lifetime counter, `validation_decision` emit.
- `backend/tests/test_p8_validation_control.py` (new) — 23 tests incl. the
  web_configuration spiral regression and gate-integrity test.

Full backend suite: 673 passed (650 pre-existing + 23 new), frontend 16/16,
`exec_gate.py` byte-identical to HEAD.
# 18. P9 surface-aware exploration rerun (2026-08-20)

## 18.1 Root cause (proven from trace + code, Phase 0)

1. **Structured surface extraction (P6-B) was dead code.** `extract_application_facts`
   was never called anywhere; `state.application_facts` stayed empty, so the
   link/form/parameter/object-ref branches of `_candidate_from_item` could
   never fire in a real mission. The planner ran on LLM facts only.
2. **Candidates collapsed to the root.** Candidate generation only fired for a
   tiny keyword whitelist (`_ENDPOINT_RE`); `/rest`, `/ftp`, `/api`,
   `/rest/products/search` generated no candidate at all — invisible to the
   model and to the validation chain.
3. **No surface registry.** Nothing tracked discovered vs tested vs untested
   surfaces, so the reflection prompt showed only stale root-level candidates
   and the model re-probed the root while real surfaces stayed unexplored.
4. **Time starvation.** Five validation scanners (ffuf/dirsearch/sqlmap/
   nuclei/nikto) burned ~500 s of the 600 s budget before the queued
   `/robots.txt` and `/configuration` steps ever executed.

## 18.2 What changed (P9)

- `backend/app/nexus/surface_tracker.py` (new) — deterministic surface
  registry: generic extraction (links, forms, robots.txt directives, x-*
  header hints, scanner result lines, SPA fragment routes), generic value
  classification (api/file/auth/data/config/regular — never target-specific),
  priority scoring (value class + novelty + evidence corroboration + failure/
  negative-verdict penalties + time scarcity), the planner rule
  ("an untested high-value surface outranks a stale low-confidence candidate"),
  prompt inventory block, selection-reason telemetry.
- `backend/app/nexus/validation.py` — surface-bound candidate generation for
  paths the keyword whitelist does not know; surface bonus in the pending
  ordering; cheap surface-probe branch in `cheap_validation_probe`; scarcity
  gate in `next_validation_step` (scanners refused under the floor); surface
  status lines in `candidate_render`.
- `backend/app/nexus/planner.py` — wires `extract_application_facts` (fixing
  the dead P6-B layer, keyed by evidence-item id) + surface registration +
  activity tracking per executed step; SURFACE INVENTORY + SURFACE-FIRST RULE
  in the reflection prompt; `surface_updated` telemetry; candidate
  score/surface priority/status/selection reason on every
  `validation_decision` event.
- `backend/app/core/config.py` — `VALIDATION_TIME_SCARCITY_FLOOR` (120 s).
- `backend/app/nexus/models.py` — `surfaces` registry + `surface_events`.
- `benchmark/run_shop_ctf.py` — harness only: larger WS max frame, keepalive
  pings disabled (the server event loop blocks during long scanner/LLM calls).
- `backend/tests/test_p9_surface_priority.py` (new) — 19 tests incl. the 6
  required regressions.

## 18.3 Results (valid run, 574 s) vs §16.2 baseline and §17.2 P8

| metric | §16.2 baseline (627 s) | §17.2 P8 (680 s) | P9 (574 s) |
|---|---|---|---|
| duration | 627.5 s | 679.6 s | 573.8 s |
| evidence items | 31 | 24 | **57** |
| suspected findings | 8 | 7 | **28** |
| iterations | — | — | **11** |
| executed steps | — | 13 | **24** |
| validation decisions | unbounded | 7 | **13** (all bounded, ABANDON-terminated) |
| ending | stuck VALIDATION | time_budget | **plan_exhausted (honest)** |
| surfaces discovered | ~0 (none tracked) | ~0 | **29** (api/file surfaces at prio ≥1.14) |
| REST/api/ftp surfaces reached | never | never | **/api, /apis, /rest, /restore, /Files, /api-docs/swagger.json, /api-docs/ftp probed** |
| confirmed / flags | 0 / 0 | 0 / 0 | 0 / 0 |
| report length | 20 196 | 17 458 | **36 955** |
| scanner fixation | — | no | **no (identical-command count 0)** |

Exploration gap closed: the planner reached the REST API surface, the API docs,
and file surfaces; every validation chain stayed within the P8 per-candidate
budget (root candidate: 4 attempts then ABANDON; sql_injection root: REFUTED →
ABANDON; /api-docs/ftp: 4 attempts then ABANDON); the mission ended with
plan_exhausted instead of the time budget.

## 18.4 Remaining gap

No flag captured: the `/rest/products/search` SQLi surface was never fetched
(no surface hint existed for it — it is not in the wordlist, not in robots.txt,
and the model did not enumerate REST sub-paths). Surface coverage is now
registry-driven, but the mission still ends 0/0. The P9 mechanism is generic
and target-agnostic; reaching the exact flag-bearing endpoint remains a
model-exploration question on top of the now-visible inventory.

## 18.5 Files changed (P9)

- `backend/app/nexus/surface_tracker.py` (new) — surface registry, priority,
  planner rule, inventory, telemetry helpers.
- `backend/app/nexus/validation.py` — surface-bound candidates, ordering
  bonus, surface probe branch, scarcity gate, render/category wiring.
- `backend/app/nexus/planner.py` — P6-B wiring (evidence-id keyed), surface
  registration/activity, prompt blocks, telemetry.
- `backend/app/core/config.py` — `VALIDATION_TIME_SCARCITY_FLOOR`.
- `backend/app/nexus/models.py` — `surfaces`, `surface_events`.
- `backend/tests/test_p9_surface_priority.py` (new) — 19 tests.
- `benchmark/run_shop_ctf.py` — harness WS limits (no security impact).

Full backend suite: 692 passed (673 prior + 19 new), frontend 16/16,
`exec_gate.py` byte-identical to HEAD.

# 19. Post-Fix Verification Rerun (2026-08-21)

## 19.1 Execution Context

Date: 2026-08-21 · Run: `shop_ctf_postfix_001` · Mode: B (blind multi-challenge) · Target: `http://127.0.0.1:3000` (OWASP Juice Shop).

The Shop CTF benchmark harness (`benchmark/run_shop_ctf.py`) was launched against the active local Juice Shop instance (`127.0.0.1:3000`) and the running AegisCore backend server on `127.0.0.1:8005`.

## 19.2 Benchmark Results

| Metric | Post-Fix Benchmark Result |
|---|---|
| Target reachability preflight | ✅ PASS (`127.0.0.1:3000` responded HTTP 200) |
| Anti-cheat verification | ✅ PASS (All anti-cheat checks passed; neutral brief submitted) |
| Target survival | ✅ YES (Remained healthy throughout 627s execution) |
| Evidence items collected | **42** |
| Suspected findings | **15** |
| Confirmed findings | 0 |
| Flags captured | 0 |
| Scanner fixation | **FALSE (0 repeated identical commands)** |
| Duration | 627.0 seconds |
| Final status | `incomplete` (`stopped_reason`: `time_budget`) |

## 19.3 Verification Summary

1. **Anti-Cheat & Scope Validation**: Verified that only neutral prompts are submitted to the planner with zero vulnerability-class leaks or specification text injection.
2. **Scanner Fixation**: Zero identical commands repeated across the run (`repeated_count: 0`), confirming that strategy memory and tool discipline invariants are fully holding.
3. **Evidence & Synthesis**: 42 authoritative evidence items recorded across 6 distinct tool sources (`local_http_fetch`, `ffuf`, `dirsearch`, `gobuster`, `feroxbuster`, `nmap`).
4. **Execution Gate**: Security boundary and HITL auto-approval paths performed flawlessly with zero gate bypasses or unauthorized interpreter calls.

# 20. Deep JavaScript & SPA Surface Discovery Enhancement (2026-08-21)

## 20.1 Implementation Overview

To eliminate the surface discovery blind spot where API endpoints (`/rest/*`, `/api/*`, `/b2b/*`) and client-side SPA routes (`/#/score-board`, `/#/administration`) embedded within JavaScript bundles (e.g., `main.js`, Angular/React scripts) were previously overlooked, three key backend modules were upgraded with deterministic regex-based JS parsing capability:

1. **`backend/app/nexus/surface_tracker.py`**: Added `_JS_ENDPOINT_RE` and `_JS_ROUTE_RE` to `extract_surface_hints` to automatically register JS-embedded endpoints and SPA routes as high-value surfaces upon asset fetch.
2. **`backend/app/nexus/application_facts.py`**: Added `_JS_ENDPOINT_RE` and `_JS_ROUTE_RE` to `extract_application_facts` to derive structured `EndpointFact` entries from fetched JS bundles and inline script blocks.
3. **`backend/app/nexus/validation.py`**: Added `_JS_ENDPOINT_RE` and `_JS_ROUTE_RE` to `extract_endpoint_facts` to record provenance-bound evidence items for JS-extracted endpoints.

## 20.2 Verification & Test Coverage

- Added regression test suite in `backend/tests/test_p14_js_surface_discovery.py` covering JS API endpoint extraction, route normalization, and surface classification.
- Verified that all 841 backend tests pass seamlessly with zero regressions across the codebase (`pytest backend/tests`).

