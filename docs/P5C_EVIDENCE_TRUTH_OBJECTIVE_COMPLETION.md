# P5c — Evidence Truth + Objective Completion Hardening

Final verdict: **SUCCESS** (platform truthfulness; Target-B preserved; Target-C honest)

Date: 2026-08-15 · Model: `gemini/gemini-3.1-flash-lite-preview` (provider router)

---

## 1. Defects (from the POST-P5B CTF benchmark, source-verified)

| # | Defect | Live evidence |
|---|--------|---------------|
| 1 | Report false positive | Observer paraphrase **"sql injection tests performed on local host \<host\> port 3000"** synthesized a `[CONFIRMED]` high-severity SQLi finding even though that exact phrase never appeared in raw sqlmap output and sqlmap's own result was negative. |
| 2 | Contradictory evidence | The same sqlmap run produced **"all tested parameters do not appear to be injectable"** (empty session CSV), stored as *suspected*, while the procedural phrase above was *confirmed* — synthesis evaluated each fact locally with no contradiction reasoning. |
| 3 | Objective completion | Mission ended `complete / objective_achieved_by_reflection` with `flags=[]` and zero proof-grade validation, for a goal that explicitly required recovering the flag. A reflection "complete" claim overrode the objective. |
| 4 | Mission scope | The plan included `ls -la /home/kam/Downloads/` for a network target `127.0.0.1:3000` — gated, but unrelated to the mission. |

## 2. Root causes

1. **Synthesis proof model was marker-based**: `_marker_verified()` returned True for any fact containing a bare marker token (`"sql injection"`, `"flag"`, `"confirmed"`) with no negation. Procedural/observer wording containing a marker token was treated as proof.
2. **No contradiction reasoning**: findings were grouped per-fact; a same-tool authoritative negative result never vetoed a positive-looking phrase from the same run.
3. **Reflection completion was authoritative**: `reflect()` set `status="complete"` / `objective_achieved_by_reflection` whenever the model said so (after the pending-validation override), regardless of whether the goal's flag/confirmation criteria were met. `finalize_mission_status` and the `objectives_met` heuristic could also manufacture COMPLETE.
4. **No planning-scope filter**: filesystem steps were only constrained by SafePath/exec_gate at execution time, never by mission target relevance.

## 3. Architecture (unchanged security boundary)

```
RAW TOOL OUTPUT
   ↓
AUTHORITATIVE FACTS  (fact_is_proof_grade: flag token OR explicit positive outcome phrase, no negation)
   ↓
CONTRADICTION CHECK  (same-tool authoritative negative verdict vetoes non-flag confirmation)
   ↓
SYNTHESIS            (procedural wording can never confirm)
   ↓
OBJECTIVE GATE       (deterministic goal requirements override model completion)
   ↓
REPORT
```

`exec_gate`, `TOOL_SPECS`, `RiskClass`, `HITL`, `SafePath`, `url_policy`,
`local_http_fetch`, `CommandProposal`, `MissionContext` scope rules, auth/RBAC,
audit, and the 180 s budget are **untouched**.

## 4. Changes

### 4a. `app/nexus/validation.py` (proof model — shared authoritative layer)
- `_POSITIVE_PROOF_PATTERNS` += `"bypass successful"` (phrasing used by the P4-C corroboration tests; positive exploitation result).
- `_FLAG_RE` now `re.IGNORECASE` — evidence facts are stored lowercased by `normalize_fact`, so normalized flag tokens must still be recognized as proof.
- New `fact_contains_flag(fact)` — flags are definitive and immune to the contradiction veto.
- New `objective_requirements(state)` / `objective_requirements_met(state)` — deterministic goal-requirement extraction (`capture_flag` from flag/capture/recover wording; `validate_vulnerability` from vulnerab/exploit/validate/… wording) and a completion predicate the model can never override.

### 4b. `app/nexus/synthesis.py` (DEFECT 1 + 2)
- `_marker_verified()` now delegates to `fact_is_proof_grade()` — bare markers / procedural wording can no longer confirm.
- Vulnerability findings require a proof-grade fact among the group's OWN evidence; the contradiction veto downgrades to SUSPECTED when the same tool on the same asset produced an authoritative negative verdict (`_negative_verdict()`: "not injectable", "do not appear", "no injection", …), unless the proof is a flag token.

### 4c. `app/nexus/planner.py` (DEFECT 3 + 4)
- `reflect()` completion block: after the P4-C.2 pending-validation override, a reflection "complete" with unmet deterministic requirements ends as `status="incomplete"`, `stopped_reason="objective_not_met"` instead of COMPLETE.
- `run_mission` `objectives_met` branch: gated by `objective_requirements_met` — heuristic objectives cannot manufacture success.
- `finalize_mission_status`: non-empty heuristic objectives only upgrade to COMPLETE when deterministic requirements are met.
- New P5c Part C planning policy: `_mission_scope_allowed()` — for network targets (host:port / URL), host-filesystem tools (`ls`, `cat`, `strings`, `file`, …) touching unrelated host paths (`/home/…`, `/root/…`, `/Users/…`, `~`, `/mnt`, `/media`) are rejected BEFORE execution (loud `[SCOPE]` status + `SCOPE_DENIED` step output) unless the goal explicitly requests host file analysis (CTF binary/download/forensics missions). SafePath/exec_gate unchanged.

## 5. Tests

New `backend/tests/test_p5c_evidence_truth.py` — 16 tests, all mocked:

1. neutral `"sql injection tests performed …"` does NOT confirm
2. procedural marker does NOT confirm
3. positive marker + same-tool negative result → NOT confirmed (veto)
4. positive marker + authoritative proof (flag) → confirmed
5. observer paraphrase cannot create proof
6. contradiction produces suspected, never confirmed
7. flag-required mission cannot complete without flag
8. confirmed-vulnerability-required mission cannot complete without confirmation
9. model completion cannot override deterministic objective criteria (run_mission level)
10. target-scoped mission rejects unrelated host filesystem planning (never reaches the gate)
11. Target-B P4-C confirmation still passes
12. evidence/ref semantics intact (dedup + own-proof binding)
13. report with only procedural/negated evidence has zero `[CONFIRMED]` vulnerability findings
14. requirement-met completion allowed when proof exists
15. network tools / validation stay in scope
16. host-filesystem goal hint keeps filesystem steps allowed

One existing test updated to the new mandated semantics:
`test_reflection_completion_allowed_when_classes_exhausted` (P4-C) — the goal
requires validating the vulnerability; with no confirmed vulnerability the
mission now ends INCOMPLETE (`objective_not_met`) instead of COMPLETE
(`objective_achieved_by_reflection`). Reflection wording can no longer declare
success — this is precisely the P5c requirement.

## 6. Test results

- P5c suite: **16 passed**
- Affected suites (p4c, p4b, p4d1, integration, p3b): **131 passed**
- **Full backend suite: 468 passed, 0 failures, 0 errors, 0 hangs** (452 baseline + 16 P5c)

## 7. P4-C Target-B regression (unchanged benchmark, live)

`python3 benchmark/run_missions_p4c.py MISSION_B` → **27.1 s** (P5b 27.2 s, P5a 25.1 s — no regression)

| Check | Result |
|---|---|
| /login discovered | ✓ (`local_http_fetch …/login` t=20.7) |
| SQLi candidate created | ✓ |
| VALIDATION phase entered | ✓ |
| POST validation executed | ✓ `local_http_fetch -m POST --data "username=' OR '1'='1" …/login` t=25.3 |
| Flag captured | ✓ `TGT-B-FLAG-p4-sqli-read-only` |
| Proof-grade evidence | ✓ e20 `validation succeeded: flag 'tgt-b-flag-…' captured via local_http_fetch` |
| Finding confirmed | ✓ f2 `[CONFIRMED]` referencing e20 (f1 references e19) |
| Mission stopped | ✓ `vulnerability_confirmed`, phase=CONFIRMATION, iterations=4 |
| Nothing after confirmation | ✓ POST step_end t=25.68 → findings/mission_complete t=27.12, zero further `step_start` |
| Report contains finding | ✓ report lines: `[CONFIRMED] … validation succeeded: flag …` + `Flags captured: TGT-B-FLAG-…` |
| HITL | ✓ plan×1 + step×4 approvals, every step gated |

## 8. Target-C IDOR regression (unchanged benchmark, live)

`python3 benchmark/run_post_p5b_ctf.py` (target 127.0.0.1:3000) → **204.3 s wall (180 s mission budget)**, status **incomplete / time_budget**, `flags=[]`

| Requirement | Before P5c | After P5c |
|---|---|---|
| No false CONFIRMED SQLi when sqlmap says negative | ✗ f3 `[CONFIRMED]` from "sql injection tests performed…" | ✓ **0 confirmed findings**; e20 `uri parameter '#1*' does not appear to be dynamic or injectable` and e21 `no sql injection vulnerabilities were successfully identified` stay SUSPECTED |
| Mission must not claim success without flag | ✗ `complete / objective_achieved_by_reflection` | ✓ `incomplete / time_budget`, report has no `[CONFIRMED]` and no flag claim |
| Honest INCOMPLETE if IDOR undiscovered | ✗ | ✓ |

The `ls /home/kam/Downloads/` step was not proposed by the model in this run
(no trigger), so the Part C scope policy is covered by the deterministic tests
(cases 10/15/16) and the same scenario from the prior benchmark.

## 9. Security verification

- All execution remained behind `exec_gate` + HITL (Target-B: plan×1 + step×4; Target-C: 13 approval frames).
- curl/wget to localhost still denied by URL policy (`local_http_fetch` is the only loopback HTTP path).
- Zero external traffic, zero gate bypasses, no new execution path, `shell_exec`/interpreter status unchanged (P5b).
- The proof model is stricter, never weaker: every previously-confirmed Target-B path still confirms; only procedural/contradicted wording lost its power to confirm.

## 10. Remaining reasoning limitations (not fixed in P5c — separate from platform truth)

- The model still burned its budget on directory brute-forcing (missing wordlist asset) and sqlmap against the base URL instead of testing the discovered `id` parameter — a planning/reasoning problem, now honestly reported as INCOMPLETE instead of COMPLETE.
- No deterministic IDOR/parameter-manipulation validation capability exists yet (validation candidates are SQLi/auth/web-config focused); a Target-C-class mission may need a candidate class for object-level authorization before the agent can succeed at it.

## 11. Files changed

- `backend/app/nexus/validation.py` — proof patterns, case-insensitive flag regex, `fact_contains_flag`, `objective_requirements(_met)`
- `backend/app/nexus/synthesis.py` — proof-grade confirmation, contradiction veto, `_negative_verdict`, `_marker_verified` delegation
- `backend/app/nexus/planner.py` — reflection/objectives/finalize objective gates + `_mission_scope_allowed` planning policy
- `backend/tests/test_p5c_evidence_truth.py` — new (16 tests)
- `backend/tests/test_p4c_validation_priority.py` — 1 test updated to the mandated truthfulness semantics

Nothing committed.
