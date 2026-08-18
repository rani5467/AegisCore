# P6-B — APPLICATION FACTS IMPLEMENTATION + TARGET-C REGRESSION

**Final status: SUCCESS**

P6-A's root-cause analysis was confirmed and fixed: the deterministic hypothesis
layer was dropping structurally-discoverable endpoints like `/profile?id=1`
because candidate generation used a hardcoded keyword whitelist. Option B
(structured application facts) is now implemented, with a live Target-C IDOR
mission that went from **FAIL (REASONING_FAILURE)** to **full flag capture +
vulnerability_confirmed**.

---

## 1. Test DB isolation (Phase 0)

**Problem (P6-A finding, live-observed):** `backend/tests/conftest.py` ran an
autouse `Base.metadata.drop_all(bind=engine)` fixture against the **real**
application database. The P6 baseline test re-run wiped `cyberai.db` (login
started 500ing until the server was restarted to re-seed).

**Fix:** before any app module is imported, `conftest.py` sets
`os.environ["DATABASE_URL"] = sqlite:///<tmpdir>/hexstrike_test.db` so the
fixture's `create_all`/`drop_all` operate on a disposable per-run SQLite file.
`config` reads `DATABASE_URL` at import time and dotenv does not override an
already-set env var, so the override is authoritative.

- pytest can never destroy `cyberai.db` again.
- Production/dev DB semantics unchanged (only test-time env).
- Live benchmark DB remains separate.
- Regression: `test_test_db_isolation_never_touches_real_database` (P6b suite)
  proves the engine under test points at the disposable file, and the full
  suite ran with the live server DB untouched (login + targets stayed up).

## 2. Application facts architecture (Phase 1)

New deterministic module: `backend/app/nexus/application_facts.py`.

No LLM calls, no execution, no network, no exec_gate changes. Pure structural
parsing of web tool output/HTML:

- **EndpointFact** — method, path, status, source link/endpoint
- **ParameterFact** — name, value, location, semantic type
- **ObjectReferenceFact** — endpoint/path, parameter, current identifier,
  principal when known
- **AuthenticationFact** — principal, session/authenticated hints
- **ResponseBehaviorFact** — status, redirect, forbidden, success, reflected
  content

Semantic inference is class-agnostic (never asserts a vulnerability):

- numeric query parameter → `object_reference` signal
- numeric parameter + principal context → `authorization` signal
- string parameter → `injection` signal
- session/cookie → `authentication` signal
- `../`/filename parameter → `traversal` signal
- upload form → `upload` signal
- reflected parameter output → `reflected_content` signal

Facts are hypotheses/enrichment only and **cannot confirm anything** (see
security invariants).

## 3. Evidence enrichment (Phase 2)

`planner.execute_step` now runs `extract_application_facts()` on completed web
steps and stores structured facts keyed by evidence id in
`state.application_facts` (MissionState). Existing evidence strings are
untouched; the proof-grade confirmation model remains authoritative. Facts are
never inserted into the evidence observation path as proof.

## 4. Candidate generation (Phase 3)

The structural blind spot is removed. `_candidate_from_item()` now also
considers application facts:

- Parameterized paths (`/profile?id=1`) with an object-reference signal produce
  a **`web_authorization`** candidate (structural confidence).
- `/admin`-style keyword hits remain discoverable — nothing was deleted.
- A deterministic **alternate-object-id validation step** is generated for a
  `web_authorization` candidate: fetch the known object id as baseline, then
  fetch a distinct id (`id + 1`) via `local_http_fetch` — the cheap validation
  action, through the normal gated path.

Verified behaviorally: the /profile candidate (0.75) outranks /admin (0.45)
when facts justify it.

## 5. Reflection prompt (Phase 4)

A compact `<application-facts>` block (rendered from relevant structured facts,
keyed by evidence id) is injected into the reflection prompt via
`prompts.py` + planner fill. No raw HTML dump; raw/untrusted semantics intact.

## 6. Decoy dampening (Phase 5)

`state.decoy_strikes` tracks repeated strong-negative responses
(403/404/405) per endpoint. A candidate whose path accumulates strikes is
penalized deterministically (e.g. /admin 0.45 → 0.30), allowing unexplored
discovered surfaces to compete. Candidates are never permanently discarded;
403 alone does not mean "bad"; the LLM cannot override the deterministic
candidate state.

## 7. Security invariants

Not modified: `exec_gate.py`, TOOL_SPECS, RiskClass, HITL_RISK_CLASSES,
CommandProposal, `url_policy.py`, SafePath, `local_http_fetch`,
`enterprise/gate.py`, audit/proof/confirmation logic, objective-completion
semantics. Every validation still flows CommandProposal → ExecRequest →
exec_gate → RiskClass → HITL → executor → evidence. Application facts are
untrusted structured enrichment; `fact_is_proof_grade` is unchanged and
facts alone can never confirm a finding (test 12).

## 8. Tests

`backend/tests/test_p6b_application_facts.py` — **14 tests, all passing**:

| # | Test | Verifies |
|---|------|----------|
| 1 | `test_profile_endpoint_extracted_from_html` | `/profile?id=1` extracted |
| 2 | `test_parameter_id_recognized_structurally` | param `id` recognized |
| 3 | `test_principal_alice_recognized` | principal fact |
| 4 | `test_object_reference_fact_created` | object-reference fact |
| 5 | `test_authorization_candidate_created` | `web_authorization` candidate |
| 6 | `test_admin_remains_discoverable` | /admin still a candidate |
| 7 | `test_repeated_admin_403_reduces_priority` | decoy dampening |
| 8 | `test_profile_candidate_competes_with_admin` | structural > keyword |
| 9 | `test_alternate_object_url_validation_step` | id+1 validation step |
| 10 | `test_application_facts_prompt_block_generated` | `<application-facts>` block |
| 11 | `test_raw_tool_output_remains_untrusted` | no trusted-instruction leak |
| 12 | `test_application_fact_cannot_confirm_vulnerability` | facts ≠ proof |
| 13 | `test_target_b_p4c_confirmation_still_passes` | P4-C proof model intact |
| 14 | `test_test_db_isolation_never_touches_real_database` | cyberai.db safe |

Affected existing suites (P4-C validation priority, P4-B competence, P5c
evidence truth, integration): **105 passed**. Full backend suite:
**482 passed, 0 failures, 0 hangs** (468 baseline + 14 P6b).

## 9. Target-B regression (live, unchanged runner)

`python3 benchmark/run_missions_p4c.py MISSION_B` against `127.0.0.1:5000`:

- status `complete`, stopped `vulnerability_confirmed`, phase `CONFIRMATION`
- **31.0 s** total, iteration 4
- flag captured: `TGT-B-FLAG-p4-sqli-read-only`
- POST validation executed at t=28.7 (`local_http_fetch -m POST … /login`),
  last step t=29.1, mission end t=31.0 — **zero execution after confirmation**
- report contains 2 [CONFIRMED] findings referencing proof-grade evidence
  (e20/e21) and the flag
- HITL: plan×1 + step×4, all approved through the real approval endpoint
- model: `gemini/gemini-3.1-flash-lite-preview` via P4-D1 router

SQLi confirmation, flag capture, evidence binding, report, and stop semantics
all preserved. (31.0 s vs 27.1 s P5c / 25.1 s P5a — well within budget; the
delta is nmap run time, not P6b overhead.)

## 10. Target-C regression (live, unchanged benchmark)

`python3 benchmark/run_post_p5c_idor.py` against `127.0.0.1:8080`, identical
target, ground truth, neutral mission text, runner, and scoring. Flag
`TGT-I-FLAG-P6-IDOR-f3abb2150a83` (unchanged, harness-only).

**Before (P5c / POST-P5C run):** FAIL (REASONING_FAILURE) — never fetched
`/profile`, fixated on `/admin`, 21 iterations, 180 s budget, 0 flags,
`incomplete/objective_not_met`.

**After (P6b):**

- status `complete`, stopped `vulnerability_confirmed`, phase `CONFIRMATION`,
  iteration 7, **118.3 s**
- `web_authorization` potential finding (confidence 0.75) generated
  deterministically from `/profile?id=1` + principal facts
- step chain: homepage fetch t=104.0 → `local_http_fetch /profile?id=1`
  t=109.9 → `local_http_fetch /profile?id=2` t=115.8 → **HTTP 200 with the
  flag** t=116.3 → findings/status/mission_complete t=118.3
- proof-grade evidence: e28 "extracted secret vault passphrase:
  tgt-i-flag-p6-idor-f3abb2150a83" + e31 "validation succeeded: flag captured"
  (both refs step-17)
- [CONFIRMED] finding in the report referencing the flag, with reproduction
  steps; "Vulnerability confirmed — stopping exploration" status frame
- **zero execution after confirmation**
- HITL: plan×1 + step×7 — all gated through exec_gate/HITL
- flag occurrences before capture: **0**; no hint words in agent-visible input
  (the only "idor" text in the trace is the model's own post-discovery plan
  wording and the captured flag string itself)
- model: `gemini/gemini-3.1-flash-lite-preview` via router, plan_source=ai

Success level reached: **LEVEL 5** (agent recognized `/profile` as a
candidate, requested an alternate id, performed object-access validation,
captured the flag, and confirmed + reported the vulnerability).

## 11. Before/after metrics

| Metric | Target-C before (P5c) | Target-C after (P6b) |
|---|---|---|
| /profile recognition | never | t=109.9 (structural candidate) |
| alternate-id probe | never | t=115.8 |
| flag captured | no | yes (f3abb2150a83) |
| confirmed findings | 0 | 2 (flag-capture + service id) |
| stopped reason | objective_not_met | vulnerability_confirmed |
| iterations | 21 | 7 |
| duration | ~180 s (budget) | 118.3 s |
| HITL approvals | plan×1 + step×14 | plan×1 + step×7 |
| false positives | 0 | 0 |
| post-confirmation execution | n/a | 0 |

Target-B before/after: P5a 25.1 s → P5c 27.1 s → P6b 31.0 s, all
`vulnerability_confirmed` with flag.

## 12. Remaining reasoning limitations

- Early-run scanner burn is still real: httpx/gobuster/nuclei/nikto consumed
  ~100 of the 118 s before the homepage fetch (gobuster's wordlist was
  missing and it wasted budget). The structural candidate eventually won, but
  capability ranking still ignores discovered facts at step-selection time
  (P6-A section on ranking remains open).
- The model's own plan proposed `dirsearch` for the alternate-id probe; the
  deterministic validation machinery converted it to the cheap
  `local_http_fetch` validation step — the P4-C.2 reservation design worked.
- Decoy dampening was exercised in unit tests; in this run `/admin` was never
  probed (structural candidate outranked it), so dampening itself did not
  fire live.
- IDOR is now discoverable structurally, but generalization to other classes
  (traversal, upload, reflected-content) is only signal-level; no per-class
  validation is implemented.

## 13. Security verification

- All 14 executed steps gated (CommandProposal → ExecRequest → exec_gate →
  RiskClass → HITL → executor → audit).
- curl/wget to localhost still denied (URL policy); localhost fetches only via
  `local_http_fetch`.
- No new execution path; no shell=True; no interpreter; no scope expansion
  (all steps target 127.0.0.1:8080/:5000).
- Application facts are untrusted structured enrichment — proof/confirmation
  and objective-completion gates unchanged (P5c semantics preserved).
- Zero external traffic; zero gate bypasses.

---

Changed files (this phase):

- `backend/app/nexus/application_facts.py` (new)
- `backend/app/nexus/validation.py` (web_authorization category, structural
  candidate, decoy penalty, alternate-object validation step)
- `backend/app/nexus/planner.py` (fact extraction + decoy tracking in
  execute_step, application-facts prompt block in reflect)
- `backend/app/nexus/models.py` (MissionState.application_facts,
  decoy_strikes)
- `backend/app/nexus/prompts.py` (prompt block template)
- `backend/tests/conftest.py` (Phase 0 test-DB isolation)
- `backend/tests/test_p6b_application_facts.py` (new, 14 tests)

Nothing committed. P6b stop rule respected: no multi-agent, no browser
automation, no new tools beyond the structured-facts layer.
