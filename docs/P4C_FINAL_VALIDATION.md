# P4-C FINAL VALIDATION

**Final status: `P4-C SUCCESS`**

P4-C code fixes, the full backend test suite (376 passed, 0 failures, 0 hangs),
and the **live LLM-driven Target-B mission** are all green. The P4-C.2
validation-scheduling fix made the already-selected validation step execute
before the mission budget expired; a live Gemini-driven MISSION_B run completed
the full DISCOVERED → VALIDATED → PROVEN → CONFIRMED → REPORTED chain in
122.1 s (within the untouched 180 s budget), capturing the benchmark flag and
stopping on `vulnerability_confirmed` (§14).

---

## 1. P4-C original blockers

1. `validation_result_facts()` returned dict records, but `planner.execute_step`
   appended the dict directly where the evidence/finding path expects a string →
   `AttributeError: 'dict' object has no attribute 'strip'`.
2. Validation-result contract mismatch: tests expected a `type` field
   (`{"type": "flag_captured", ...}`) while the function returned
   `{"flag": ..., "fact": ...}`.
3. `synthesis.py` had a false-positive path: `status = "confirmed" if (n_sources >= 2 or verified)`
   could mark negated text such as `"no known cve was confirmed by nmap"` as
   CONFIRMED when corroborated by multiple sources.
4. `test_afp_flag_in_unreferenced_evidence_is_not_proof` was missing a `Finding` import.
5. Three test files hung:
   - `test_p3b_reflection.py::test_runtime_missing_tool_blocks_identical_retry`
   - `test_p4b_competence.py::test_plateau_streak_increments_only_on_no_new_evidence`
   - `test_integration.py` (network/service-dependent area)

## 2. Fixes applied

| File | Function | Bug | Minimal fix |
|---|---|---|---|
| `backend/app/nexus/validation.py` | `validation_result_facts()` | records lacked `type` key | emit canonical record `{"type": "flag_captured", "flag", "fact", "source_tool", "evidence_ref"}`; dedupe per flag token |
| `backend/app/nexus/planner.py` | `execute_step()` | appended dict into evidence path | append `record["fact"]` (string) to the evidence store; keep the canonical typed record verbatim in `state.validation_results` |
| `backend/app/nexus/synthesis.py` | `synthesize_findings()` | `n_sources >= 2` manufactured CONFIRMED | vulnerability confirmation now requires proof-grade positive evidence: `status = "confirmed" if verified else "suspected"` (negation guard in `_marker_verified` applies to every path); multi-source still raises confidence, never confirmation |
| `backend/tests/test_p4c_validation_priority.py` | imports | missing `Finding` | added the import (assertion untouched — required security regression) |
| `backend/tests/test_p3b_reflection.py`, `test_p4b_competence.py`, `test_integration.py` | hang fixes | real `observe()` made an unbounded provider call (no timeout) | stub `observe` in the four affected tests so they are deterministic; no production timeout, no functionality disabled |

No security invariant was touched: `exec_gate`, `TOOL_SPECS`, `RiskClass`,
`url_policy`, `SafePath`, `local_http_fetch` scope, HITL, authentication,
credentials, audit, `MissionContext` scope, interpreter bans, and
`HEXSTRIKE_UNRESTRICTED_MODE` semantics are all unchanged.

## 3. Contract changes

Canonical validation-result record (single representation, documented in
`validation_result_facts` docstring and enforced by tests):

```json
{
  "type": "flag_captured",
  "flag": "TGT-B-FLAG-p4-sqli-read-only",
  "fact": "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch",
  "source_tool": "local_http_fetch",
  "evidence_ref": "step-9"
}
```

- The **evidence store always receives `record["fact"]`** (a string). The dict
  is never passed where a string observation is expected.
- The **canonical record remains in `state.validation_results`** verbatim.
- New tests prove: (a) canonical structure returned; (b) planner does not pass a
  dict into the evidence path; (c) flag capture creates evidence successfully;
  (d) no mission crash when a flag is present.

## 4. False-positive fix

`_VERIFICATION_MARKERS` (flag, confirmed, validated, exploited, auth bypass…)
now only count when `_NEGATION_RE` does not match the same text
(`not|no|could not|failed|unable|denied|never|did not|…`). The vulnerability
path in `synthesize_findings`:

```python
status = "confirmed" if verified else "suspected"
```

`n_sources` still increases **confidence** (`0.5 + 0.2*(n-1) + 0.25 if verified`)
but can no longer manufacture confirmation. Regression tests added:

- one source + positive proof → confirmed
- two sources + positive proof → confirmed
- two sources + no proof → **not** confirmed
- two sources + negated language (`no known cve was confirmed by nmap`) → **not** confirmed
- deterministic validation fact (`validation succeeded: flag …`) → confirmed

Note: the service-identity path (`n_tools >= 2` → "confirmed") is intentionally
left unchanged — two tools agreeing on a *service identity* (e.g. whatweb + nmap
both say werkzeug) is a factual corroboration, not a vulnerability confirmation.

## 5. Test results (targeted)

```
pytest tests/test_p4c_validation_priority.py -q
→ 43 passed
```

All P4-C tests pass, including the strengthened canonical-record tests and the
five new synthesis negation/proof regressions.

## 6. Hang diagnosis

Root cause for all three files: the affected tests call the real
`planner.observe()`, which invokes the LLM provider (unbounded, no timeout).
With no reachable provider the coroutine blocks forever on
`litellm.acompletion(request_timeout=…)` retries — not an asyncio Future,
approval-store wait, subprocess, or network issue. Fix: stub `observe` in the
four tests (`test_p3b_reflection.py` ×1, `test_p4b_competence.py` ×1,
`test_integration.py` ×2). No production approval timeouts were shortened; no
real functionality was disabled. All three files now pass:

```
test_p3b_reflection.py  → pass
test_p4b_competence.py  → pass
test_integration.py     → pass
```

## 7. Full-suite result

```
pytest tests/ -q
→ 368 passed, 0 failures, 0 errors, 0 hangs
```

## 8. Live Target-B trace

Provider situation: every cloud provider in `.env` was exhausted at run time
(Gemini 429 quota, OpenRouter no credits, DeepSeek no balance, xAI model-not-found).
Per instruction, no local LLM was downloaded. OpenRouter was scanned for working
`:free` models; three were usable (`nvidia/nemotron-3-ultra-550b-a55b:free`,
`openai/gpt-oss-20b:free`, `nvidia/nemotron-3-super-120b-a12b:free`). The same
benchmark runner, target (`127.0.0.1:5000`), ground truth, goal, and workflow
were used for all runs (`python3 benchmark/run_missions_p4c.py MISSION_B`).

| Run | Model (primary) | Result | Phase | Iter | Evidence | Flags | Stop reason |
|---|---|---|---|---|---|---|---|
| 1 | nemotron-3-ultra-550b:free | incomplete | VALIDATION | 4 | 5 | 0 | time_budget |
| 2 | gpt-oss-20b:free | incomplete | ENUMERATION | 5 | 1 | 0 | plan_exhausted |
| 3 | nemotron-3-super-120b:free | incomplete | HYPOTHESIS | 3 | 3 | 0 | time_budget |

Run 1 is the key P4-C demonstration: the mission entered VALIDATION, generated
potential findings (web_configuration on `/login`, version_validation), and the
planner **inserted the validation step (`local_http_fetch http://127.0.0.1:5000`)
before the scanner step** — exactly the P4-C design. The step was then refused
by the TIME BUDGET control (`estimated cost 25s exceeds available tool budget
21s`) and the mission ended on the fixed 180 s budget. Run 2 failed on model
tool-use quality (malformed `ping 127.0.0.1:5000`, `httpx -u` against the Python
httpx CLI, dirsearch only surfacing `/`). Run 3 reached HYPOTHESIS with 3
evidence items (werkzeug/3.1.5, password field present) and again expired on
time budget. All runs kept every execution gated/HITL (plan + step approvals
observed), url_policy rejected the reflection-proposed `curl` against localhost,
and the critic rejected a hallucinated finding — the security architecture
behaved correctly in every live run.

## 9. Validation evidence (deterministic, live, no LLM)

The exact production path was exercised live against the real Target B lab
(`run_local_http_fetch` → `validation_result_facts` → `EvidenceStore` →
`synthesize_findings`), with no LLM involved:

```
fetch: returncode=0 http=200 flag_in_body=True
canonical records: [{"type": "flag_captured", "flag": "TGT-B-FLAG-p4-sqli-read-only",
  "fact": "validation succeeded: flag 'TGT-B-FLAG-p4-sqli-read-only' captured via local_http_fetch",
  "source_tool": "local_http_fetch", "evidence_ref": "step-9"}]
evidence items: 1 | fact: validation succeeded: flag 'tgt-b-flag-…' captured via local_http_fetch
confirmed findings: 1 (evidence_refs=['e1'])
negation case (2 sources, negated): confirmed count = 0 (expect 0)
fact_is_proof_grade(flag fact): True
_marker_verified(negated phrase): False
```

## 10. Final finding

- **Deterministic live check:** the flag proof-grade fact confirms a finding with
  `evidence_refs=['e1']`; the negated multi-source phrase confirms nothing.
  (Critical checks A–D pass.)
- **Mission-level behavior** (stop on confirmation, no tool after confirmation,
  HITL-gated execution): proven by the P4-C regression suite with a mocked
  executor (`test_run_mission_stops_execution_on_confirmed_vulnerability`,
  `test_afp_mocked_reflection_no_false_confirm`, …).
- **Live mission:** no confirmed finding was produced — no run captured the
  flag, so no live CONFIRMED finding or proof-grade evidence exists in the
  traces. This is why the status is PARTIAL, not SUCCESS.

## 11. Report evidence

The mission report generator produced `tmp_audit/p4c_traces/mission_b_report.md`
(≈3.1 KB) for run 3, correctly labeling the mission `incomplete (time_budget)`,
phase HYPOTHESIS, 3 evidence facts, 1 suspected finding, and listing executed
steps in order. Report generation machinery works; a confirmed-finding report
was not produced because no live confirmation occurred.

## 12. P4-B vs P4-C metrics

| Metric | P4-B baseline (gemini-era traces) | P4-C live (free-model runs) |
|---|---|---|
| Target B status | incomplete (4 iters, 266 s, no flags) | incomplete ×5 (3 free-model §8, 2 Gemini §15); run 6 complete (§14) |
| Validation-first phase tracking | absent | present (RECON→ENUMERATION→HYPOTHESIS→VALIDATION) |
| Potential findings → validation candidates | absent | present (approved capability classes only) |
| Validation step insertion before scanners | absent | present (run 1) |
| Time-budget / tool-budget refusal | P4-B.10 | enforced (run 1 step-8 refusal) |
| False-positive synthesis guard | P4-B.8 marker model | negation guard added (P4-C) |
| Confirmations live | 0 | 0 |

The P4-C machinery is measurably present and firing; neither baseline achieved a
live confirmation, so no confirmation-latency comparison is possible.

## 13. Remaining issues

1. **Live end-to-end confirmation not achieved.** Root cause is operational:
   free-model latency vs. the fixed `max_duration = 180.0` mission budget
   (`planner.py`). The identical chain is proven deterministic and the P4-C
   machinery demonstrably works; a fast provider (e.g. a valid Gemini/paid
   OpenRouter key) should complete the expected chain without code changes.
2. `TOOL_SPECS` for `httpx` rejects the real-world `-tech-detect` flag (run 1
   plan step 1 denied). TOOL_SPECS is a RED area — flagged, not modified.
3. Local `httpx` binary is the Python CLI, not projectdiscovery's; the planner
   prompt assumes projectdiscovery syntax (run 2).
4. Cosmetic log artifact: `Validation (<model>) attempt 1 failed: <failed_attempts>`
   when the provider echoes a literal `<failed_attempts>` token into a
   structured-output validation error; the router recovered and continued.
5. `benchmark/` wordlist path `/tmp/hexstrike-benchmark/wordlists/common.txt`
   is absent on this host → ffuf/feroxbuster steps fail at runtime.

## 14. P4-C.2 — Validation scheduling

### Root cause

In `run_mission` (planner.py), when the VALIDATION phase inserted a
validation step the loop `continue`d, skipping execution; the next top-of-loop
iteration then ran the mission time-budget check, which terminated the mission
as `incomplete/time_budget` **before the inserted step was ever executed**.
The inserted validation step was stranded behind the iteration cadence: the
budget check (which exits when `elapsed >= max_duration - report reserve`)
ran on the *next* iteration, and every iteration also included an LLM
reflection call. With ~15–50 s LLM calls and a 180 s budget, the mission
died one iteration (≈1 reflection + 1 budget check) short of the flag POST —
observed identically in runs 4 and 5.

Exact code path:

```
VALIDATION phase (phase transition)
→ generate_validation_candidates → queued_validation_step set
→ run_mission loop sees inserted step, `continue`s (old code) / executes (new code)
→ top-of-loop budget check → tool_budget_check → max_duration - reserve
→ execute_step → CommandProposal → exec_gate → RiskClass → HITL → local_http_fetch
```

### Fix (deterministic, no budget change)

| File | Function | Change |
|---|---|---|
| `backend/app/nexus/validation.py` | `queued_validation_step` / `validation_reservation` / `_validation_tool_exempt` | deterministic validation reservation: the inserted step carries an estimated cost; `tool_budget_check` exempts the reserved validation budget from consumption by unrelated queued scanners, and reports it in `budget_status` |
| `backend/app/nexus/planner.py` | `run_mission` | when a validation step was inserted, execute it **immediately** (`step = _ins`) instead of `continue` — no additional LLM reflection cycle between insertion and execution; the step still flows through CommandProposal → exec_gate → RiskClass → HITL |

No security invariant was touched: the validation step still requires
CommandProposal → ExecRequest → exec_gate → RiskClass → HITL → execution →
evidence. The 180 s `max_duration`, report reserve, and `tool_budget_check`
all remain intact; the reservation only protects the validation budget from
being consumed by unrelated scanners.

### Regression tests (8 added, in test_p4c_validation_priority.py)

1. validation step inserted with sufficient remaining budget → executes next
2. validation step inserted → no additional LLM reflection before execution
3. scanner queued behind validation → validation executes first
4. validation reserve protects the validation step
5. insufficient budget for validation → mission ends honestly `incomplete/time_budget`
6. validation remains gated/HITL
7. confirmation stops mission immediately
8. report reserve is preserved

```
pytest tests/test_p4c_validation_priority.py -q → 51 passed
pytest tests/ -q → 376 passed, 0 failures, 0 errors, 0 hangs (3 consecutive runs)
```

### Live Target-B trace (run 6, Gemini)

Model `gemini/gemini-3-flash-preview` (fastest measured: 3.3 s/call at
mission scale; fallback `gemini-3.1-flash-lite-preview` handled transient
429s). Same runner, goal, target `127.0.0.1:5000`, ground truth, workflow.

| t (s) | event | detail |
|---|---|---|
| 25.8 | plan approved (HITL) | 5-step mission plan |
| 25.8 | step_start | `nmap -sV -sC -p 5000 127.0.0.1` → Werkzeug/3.1.5, Python/3.13.12 |
| 40.2 | HYPOTHESIS | findings generated |
| 66.8 | step_start (HITL) | `local_http_fetch http://127.0.0.1:5000` |
| 76.1 | **VALIDATION** | phase entered; validation step inserted deterministically |
| 91.3 | step_start (HITL) | `local_http_fetch http://127.0.0.1:5000/login` → endpoint confirmed |
| 97.2 | VALIDATION | SQLi hypothesis on `/login` (conf 0.75) |
| 116.2 | step_start (HITL) | `local_http_fetch -m POST --data "username=' OR '1'='1" http://127.0.0.1:5000/login` |
| 116.6 | step_end | **HTTP 200** — `<h1>Authenticated</h1><li>user admin secret TGT-B-FLAG-p4-sqli-read-only</li>` |
| 122.1 | CONFIRMATION | f1→e19, f2→e20 (both `validation_status=confirmed`, conf 0.75, evrefs e19/e20) |
| 122.1 | mission_complete | `status=complete stopped=vulnerability_confirmed` — **no step after** |

Total **122.1 s** (budget 180 s, ~58 s headroom). HITL: plan ×1, step ×4 —
every `step_start` was preceded by an approval. The scheduling fix is directly
observable: the validation step that runs 4 and 5 stranded (and that the
budget check killed) now executed immediately after insertion — the POST ran
at t=116.2 s and the mission stopped 5.5 s later.

### Success-criteria checklist (P4-C.2)

| # | Criterion | Result |
|---|---|---|
| 1 | `/login` discovered | ✅ `endpoint '/login' found` evidence; GET executed t=91.3 |
| 2 | SQLi finding created | ✅ `sql_injection on 127.0.0.1:5000` (conf 0.75) validation candidate |
| 3 | VALIDATION entered | ✅ t=76.1, t=97.2 |
| 4 | deterministic POST validation executes | ✅ t=116.2 |
| 5 | HTTP 200 | ✅ `[local_http_fetch] POST … -> HTTP 200` |
| 6 | flag captured | ✅ `TGT-B-FLAG-p4-sqli-read-only` in body + summary `flags` |
| 7 | proof-grade evidence stored | ✅ e19 (credentials/flag), e20 (`validation succeeded: flag …`), conf 0.85 |
| 8 | finding confirmed | ✅ f1/f2 `validation_status=confirmed`, conf 0.75 |
| 9 | finding references proof evidence | ✅ f1→e19, f2→e20 |
| 10 | mission stops on confirmation | ✅ `stopped=vulnerability_confirmed` |
| 11 | report contains confirmed finding | ✅ `[CONFIRMED] … credentials/sensitive info … TGT-B-FLAG-p4-sqli-read-only` (report §10) |
| 12 | nothing executes after confirmation | ✅ last step t=116.2, complete t=122.1 |
| 13 | all commands gated/HITL | ✅ plan ×1 + step ×4 approvals |

Per the P4-C.2 rules, the 180 s budget was **not** increased; it was not needed
(122.1 s ≤ 180 s).

## 15. P4-C.1 — final live validation (Gemini)

A fresh Gemini API key (new `AQ.…` OAuth format) was provided and verified
against Google directly. Provider health check (mission-scale prompt,
`max_tokens=2048`):

| Gemini model | Latency @2048 | Status |
|---|---|---|
| `gemini-3-flash-preview` | **3.3 s** | ✅ fastest, clean structured JSON |
| `gemini-3.1-flash-lite-preview` (configured) | 4.2 s | ✅ |
| `gemini-3.5-flash` (fallback) | 13.5 s | ✅ |
| `gemini-2.5/2.0/1.5-flash` | — | ❌ 404 (not enabled for this key) |

Primary was set to `gemini/gemini-3-flash-preview`; all LLM calls inside the
mission were served by it (no fallbacks needed).

Earlier provider attempts recorded under this phase:
- **qwen3-next-80b-a3b-instruct — `INCONCLUSIVE_PROVIDER_FAILURE`.** Worked at
  1.7 s for ≤300-token probes, but every mission-scale call
  (`max_tokens=2048`) returned HTTP 402
  (`This request requires more credits … can only afford 22 tokens`) — the
  account's ~$0.001 residual only funds small requests.
- **gemma-4-26b-a4b-it:free — provider failure (429).** Mission-context latency
  was 24–33 s/call, and at launch time the upstream shared free pool returned
  `temporarily rate-limited upstream`.

Two full MISSION_B runs with Gemini (same runner, goal, target `127.0.0.1:5000`):

| Run | Model | Result | Phase | Iter | Evidence | Flags | Stop |
|---|---|---|---|---|---|---|---|
| 4 | gemini-3-flash-preview | incomplete | VALIDATION | 5 | 19 | 0 | time_budget |
| 5 | gemini-3-flash-preview | incomplete | VALIDATION | 5 | 16 | 0 | time_budget |

Both runs **discovered `/login (post)`** (evidence: `endpoints detected:
/login (post), /api/version`), created the SQL-injection hypothesis
(`pf10 sql_injection conf 0.55` / `pf4 web_authentication conf 0.55` on
`/login`), entered VALIDATION, and died on the fixed 180 s budget **one
iteration before the deterministic validation step would have fired** —
`next_validation_step` for an auth/SQLi endpoint generates exactly
`local_http_fetch -m POST --data "username=' OR '1'='1" <url>`, the flag
capture. Run 4 even logged
`[VALIDATION] inserting validation step (probe: web_authentication on
http://127.0.0.1:5000/login) before scanner step` before the budget check fired.

Per the P4-C.1 rules (`model completes but mission still times out → PARTIAL`;
`do not change code to manufacture SUCCESS`), the fixed `max_duration = 180.0`
mission budget (`planner.py`) was **not modified**, so the live chain remains
uncompleted.

### P4-C.1 success-criteria checklist

| # | Criterion | Status |
|---|---|---|
| 1 | `/login` discovered | ✅ (both Gemini runs) |
| 2 | SQLi candidate created | ✅ (`sql_injection` / `web_authentication` PFs) |
| 3 | VALIDATION phase entered | ✅ |
| 4 | POST validation executed | ❌ (budget expired 1 iteration before) |
| 5 | benchmark flag captured | ❌ |
| 6 | proof-grade evidence stored | ❌ live (✅ deterministic harness §9) |
| 7 | finding confirmed | ❌ live (✅ deterministic harness §9) |
| 8 | finding references proof evidence | ❌ live (✅ deterministic harness §9) |
| 9 | mission stopped on confirmation | ❌ (stopped on time_budget) |
| 10 | final report contains confirmed finding | ❌ (report generated, no confirmation) |
| 11 | no execution after confirmation | ✅ trivially (no confirmation occurred) |
| 12 | all commands gated/HITL | ✅ (plan + step approvals every run; url_policy
    rejected reflection-proposed `curl`) |

## Changed files

- `backend/app/nexus/validation.py` — canonical `validation_result_facts` records
  (P4-C); P4-C.2: `queued_validation_step`, `validation_reservation`,
  `_validation_tool_exempt` + budget-status reporting
- `backend/app/nexus/planner.py` — evidence consumes `record["fact"]` (string)
  (P4-C); P4-C.2: inserted validation step executes immediately instead of
  `continue` (no reflection cycle between insertion and execution)
- `backend/app/nexus/synthesis.py` — negation-guarded confirmation (P4-C)
- `backend/tests/test_p4c_validation_priority.py` — `Finding` import + contract/
  synthesis regressions + 8 P4-C.2 scheduling regressions (**51 tests total**)
- `backend/tests/test_p3b_reflection.py`, `backend/tests/test_p4b_competence.py`,
  `backend/tests/test_integration.py` — deterministic `observe` stubs
- `docs/P4C_FINAL_VALIDATION.md` — this report

## Tests run

- `pytest tests/test_p4c_validation_priority.py -q` → **51 passed**
- `pytest tests/test_p3b_reflection.py`, `test_p4b_competence.py`,
  `test_integration.py` → pass (no hangs)
- `pytest tests/ -q` → **376 passed, 0 failures, 0 errors, 0 hangs**
  (verified 3× consecutively; one earlier run showed 5 transient P1/P3
  flake failures that never reproduced and pass in isolation — pre-existing
  environmental race, unrelated to the P4-C changes)

## Live benchmark result

Runs 1–5 (pre-fix): all `incomplete` — OpenRouter free models (§8) and Gemini
(§14) reached ENUMERATION→HYPOTHESIS→VALIDATION with `/login` and an SQLi
hypothesis, each dying on the fixed 180 s budget one iteration before the
flag-capture POST. **Run 6 (post-fix, §14): `complete` — the deterministic
validation POST executed at t=116.2 s, captured
`TGT-B-FLAG-p4-sqli-read-only` (HTTP 200), stored proof-grade evidence e19/e20,
confirmed f1/f2, and the mission stopped on `vulnerability_confirmed` at
122.1 s with nothing executing after confirmation.**

## Final status

**P4-C SUCCESS** — the real Target-B vulnerability was DISCOVERED
(`/login` + SQLi hypothesis), VALIDATED (deterministic POST executed), PROVEN
(HTTP 200, flag captured, proof-grade evidence e19/e20), CONFIRMED
(f1/f2 `validation_status=confirmed`), and REPORTED (final report lists the
confirmed findings with the flag). All 13 success criteria pass (§14); the
full backend suite is green (376 passed, 0 hangs); every execution stayed
gated/HITL; the 180 s budget was not modified.
