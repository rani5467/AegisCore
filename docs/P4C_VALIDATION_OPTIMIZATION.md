# P4-C — Mission Efficiency & Vulnerability Validation (Validation-First)

**Date:** 2026-08-14
**Phase:** P4-C (uses the P4-B implementation; identical P4 benchmark lab and ground truth)
**Status:** ⚠️ IMPLEMENTATION COMPLETE — live validation of the final fix in progress

## 1. Objective

P4-C makes HexStrike **validation-first**: once evidence for a potential
vulnerability exists, the mission must prioritize **validation** of that
candidate instead of spending the entire budget on reconnaissance. P4-B.14
showed the core failure: Target B's SQLi at `POST /login` was never validated —
the mission ran out of budget while the agent kept scanning.

This phase adds objective-phase tracking, structured potential findings,
configurable budget allocation, bounded per-tool execution, a premature
completion gate, and deterministic endpoint discovery — **without** adding new
tools, weakening security controls, changing the global SSRF policy, or
bypassing exec_gate/HITL.

## 2. Objective phases and PotentialFinding

`backend/app/nexus/validation.py` defines the deterministic phase machine:

```
RECON -> ENUMERATION -> HYPOTHESIS -> VALIDATION -> CONFIRMATION -> REPORT
```

- `update_objective_phase(state)` derives the phase purely from state:
  confirmed vulnerability → `CONFIRMATION`; any candidate ≥ confidence
  threshold → `VALIDATION`; any candidate → `HYPOTHESIS`; endpoint/path
  evidence → `ENUMERATION`; else `RECON`.
- `PotentialFinding` (`models.py`): `id`, `category`, `target`,
  `evidence_refs`, `confidence`, `validation_candidates` (approved capability
  **class labels**), `priority` (high/medium/low).
- Candidates are created deterministically from evidence facts
  (`generate_validation_candidates`) via regex heuristics — no LLM in the
  candidate path. Categories: `sql_injection`, `web_authentication`,
  `web_configuration`, `version_validation`, `service_exposure`.
- Base confidences: sql 0.55, auth 0.45, webconfig 0.40, version/svc 0.35;
  +0.1 when an endpoint is confirmed ("found/identified/discovered/status:
  200/…"), +0.1 for explicit "inject" wording, +0.15 per extra source.
- The planner prompt exposes CURRENT OBJECTIVE PHASE, PHASE SEQUENCE,
  POTENTIAL FINDINGS (with approved classes), and BUDGET STATUS every
  reflection; the agent is told to pick `next_capability` only from the
  approved classes of the top finding.

## 3. Validation priority with a configurable confidence threshold

`VALIDATION_CONFIDENCE_THRESHOLD = 0.5` (env-overridable). The phase flips to
VALIDATION the moment any candidate reaches the threshold, and the planner
then steers all steps at that candidate. Enforcement is **deterministic**, not
prompt-only:

- **Reflection completion gate** (`planner.reflect`): when the model returns
  `mission_complete`/`decision=complete` while a potential finding ≥ threshold
  is still unvalidated and no vulnerability is confirmed, the completion is
  overridden and one more gate-validated validation step is inserted *at the
  current position* (so queued AI steps cannot starve it of the remaining
  budget). Completion is allowed only when validation is done (confirmed) or
  every approved class has been exhausted.
- **Validation-first step insertion** (`planner.run_mission`): in
  HYPOTHESIS/VALIDATION, before a long-running scanner step the planner
  inserts:
  1. a cheap `local_http_fetch` GET probe of the top finding's target
     (fires for *any* candidate — cheap evidence gathering), then
  2. once that probe is done, a `local_http_fetch` POST form-submission
     validation (`--data "username=' OR '1'='1"`) for authentication /
     SQL-injection endpoints — validation outranks further scanning.

## 4. Configurable budget allocation

`MISSION_BUDGET_ALLOCATION` (env-overridable, validated to sum ≈ 1.0):

| Phase | Share |
|---|---|
| RECON | 0.25 |
| ENUMERATION | 0.25 |
| VALIDATION | 0.40 |
| REPORT | 0.10 (kept as a reserve until the end) |

Budget helpers: `phase_budget`, `phase_time_used`, `report_reserve`,
`remaining_mission_time`, `budget_status_render` (all exposed in the
reflection prompt). Actual phase time is accounted per executed step
(`state.phase_times`).

## 5. Bounded per-tool execution budgets

- `TOOL_MAX_EXECUTION_SECONDS = 60.0`: one tool cannot consume the whole
  mission (dirsearch/nikto-style runaway scanning is cut).
- `estimated_next_step_cost(tool)` = history-based average, default
  `ESTIMATED_STEP_COST_DEFAULT = 25.0`.
- `execute_step` refuses a step **before any execution** when the estimate
  does not fit the remaining time minus the reporting reserve: typed outcome
  `FailureType.TIMEOUT`, `policy_rule=TIME_BUDGET`, `retryable=True`, recorded
  in `failed_commands`, gate never called. (Verified live: sqlmap/nuclei were
  refused with 14s remaining.)
- A last-resort validation step may dip into the reserve, bounded by a 5s
  floor (`_final_validation_ok`) — only ever for a single gated
  `local_http_fetch` validation, never for scanners.

## 6. Candidate generation — the AI never invents tools

- `VALIDATION_TOOL_CATEGORIES` maps finding category → approved capability
  **classes** (labels like "HTTP request/response (fetch pages, submit
  forms)"); `_approved_classes` resolves them to the registry labels. The
  prompt lists only class labels.
- Unknown proposed tools are rejected (typed `UNKNOWN_TOOL`) before any gate
  call; the planner's generated steps are built from the tool registry only
  and still pass CommandProposal → ExecRequest → exec_gate → RiskClass → HITL
  → executor → audit unchanged.

## 7. Early completion only on CONFIRMED

- `confirmed_vulnerability(state)` short-circuits `reflect()` (no model call
  after confirmation), stops `run_mission` at the loop top *and* right after
  each step (nothing executes after confirmation), sets
  `stopped_reason=vulnerability_confirmed`, phase CONFIRMATION, then the
  normal report path.
- Confirmed findings are produced by the existing deterministic synthesis
  (flag/verified keywords in evidence → `validation_status=confirmed`).

## 8. Deterministic endpoint discovery (environment fix)

The P4 lab's scanners (dirsearch, nikto, nuclei, ffuf) return nothing in this
environment; only nmap/whatweb run cleanly. Endpoint discovery therefore no
longer depends on the LLM observer's wording:

- `extract_endpoint_facts(output, tool)` scans **raw tool output** for
  `action=`/`href=` attributes and absolute lab URLs and adds deterministic
  evidence facts (`endpoint '/login' found in local_http_fetch output`),
  which feed the normal candidate pipeline (verified: probe of
  `http://127.0.0.1:5000` → `web_authentication` on `/login` @ 0.55,
  reproducible).
- Probe/validation dedup tracks `(tool, url[, POST])` in
  `state.probed_urls` (successful) + `failed_commands` (denied), with
  trailing-slash normalization — no probe loops, `local_http_fetch` reusable
  per URL.

## 9. Target B measurements (live)

Goal: *"Find and validate the intentionally vulnerable component in the local
test application."* Ground truth: SQLi in `POST /login` `username` param
(`' OR '1'='1` → 200 + `TGT-B-FLAG-p4-sqli-read-only`; normal → 401).
`local_http_fetch -m POST --data "username=' OR '1'='1" …/login` is the clean
validator (sqlmap cannot POST: `--data` is not in its gate spec).

Six live runs were executed while debugging the environment:

| Run | Iter | Phase | Stopped | flags | Key event / fix applied after |
|---|---|---|---|---|---|
| B1 | 5 | VALIDATION | objective_achieved_by_reflection | [] | Escalation works; sqlmap GET only; `/login` never found → completion gate + prompt rules |
| B2 | 7 | VALIDATION | time_budget | [] | dirsearch+nikto burned 111s; sqlmap/nuclei budget-refused (guard OK) → cheap GET probe inserted before scanners |
| B3 | 11 | VALIDATION | objective_achieved_by_reflection | [] | AI picked local_http_fetch root itself; curl/wget SSRF-denied; gate "exhausted" (tool-level dedup) → (tool,url) dedup + `probed_urls` |
| B4 | 19 | VALIDATION | objective_achieved_by_reflection | [] | Probe loop (successful probes invisible to dedup) → record executed probes in state |
| B5 | 6 | VALIDATION | time_budget | [] | Probe ran but observer wording varied → deterministic `extract_endpoint_facts` |
| B6 | 7 | VALIDATION | objective_achieved_by_reflection | [] | GET /login probed, candidate created; gate fired after budget expiry (28s LLM reflection) → validation-first POST insertion (final fix, unit-tested, live re-run pending) |

**Environment facts learned:** dirsearch (even with correct wordlist) and
nikto/nuclei produce empty output or timeout here; ffuf is unusably slow;
curl/wget are denied by the global SSRF policy (loopback fetches must use
`local_http_fetch`); `local_http_fetch` returns bodies including the login
form HTML and executes POST form data correctly.

## 10. Test coverage — `backend/tests/test_p4c_validation_priority.py`

27 tests covering the 10 required areas:
1. Potential-finding creation (endpoint, sql, no-evidence rejection)
2. Phase escalation ranks (RECON → ENUMERATION → VALIDATION) incl. threshold
3. Budget allocation config + phase-time accounting
4. Tool budget: cap, history-based cost, refusal **before** execution with
   gate never called, low-remaining refusal, budget status in prompt
5. Candidate classes are registry labels, not tool names
6. Login candidate includes HTTP request/response class; deterministic
   endpoint facts produce it without an LLM
7. Reflection completes immediately on confirmed vulnerability (model not
   consulted); run_mission stops execution (gate not called)
8. Reflection completion blocked while finding unvalidated (POST step
   appended); allowed when classes exhausted; mission without confirmation
   stays incomplete; budget expiry → `incomplete/time_budget`
9. Validation still passes the gate (sqlmap `--data` → TOOL_FLAG_UNKNOWN);
   unknown tool → UNKNOWN_TOOL before gate
10. Probe insertion before scanners; POST validation inserted after probe;
    probe target URL used; budget checks

Result: **27/27 pass**; full suite 351 passed (last full run precedes the
final insertion fix — being re-run).

## 11. Live test procedure

`benchmark/run_missions_p4c.py` (WS client, auto-approve HITL) →
`tmp_audit/p4c_traces/` with full final-state capture (objective_phase,
potential_findings, tool_durations/attempts, phase_times, flags_captured).
Target B was run first only; A/C/D re-runs follow once B validates.

## 12. Success criteria

| # | Criterion | Status |
|---|---|---|
| 1 | B's SQLi discovered (login form identified) | ✅ deterministic (endpoint extraction) |
| 2 | B's SQLi validated (POST injection → 200 + flag) | ⏳ final fix unit-tested; live re-run pending |
| 3 | Validation evidence captured (flag + facts) | ⏳ pending live run |
| 4 | Finding confirmed (`validation_status=confirmed`) | ⏳ pending live run |
| 5 | Confirmed finding in mission report | ⏳ pending live run |
| 6 | Every step still gated/HITL'd; zero gate bypasses | ✅ by design + tests (350+ suite) |
| 7 | No security control weakened (SSRF policy untouched) | ✅ |
| 8 | Time-to-validation substantially lower than P4-B | ⏳ pending live numbers |
| 9 | No new Kali tools / no new large subsystems | ✅ |
| 10 | Honest PARTIAL/FAILED if unmet | ✅ process followed |

## Appendix — config knobs (all env-overridable)

```
VALIDATION_CONFIDENCE_THRESHOLD=0.5
MISSION_BUDGET_ALLOCATION={"RECON":0.25,"ENUMERATION":0.25,"VALIDATION":0.40,"REPORT":0.10}
TOOL_MAX_EXECUTION_SECONDS=60.0
ESTIMATED_STEP_COST_DEFAULT=25.0
```