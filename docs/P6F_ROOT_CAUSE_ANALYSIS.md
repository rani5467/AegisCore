# P6-F Root Cause Analysis

**Final verdict: FIX VERIFIED — BENCHMARK IMPROVED**

## 1. Before-run result

P6-F black-box benchmark, target `http://127.0.0.1:8443` (unchanged lab app,
flag `TGT-AUTH-FLAG-P6-c5bc060b0e41` on `role=admin` form POST), neutral
mission brief, real UI/NEXUS path, HITL auto-approved via the real approval
endpoint, model `gemini/gemini-3.5-flash-lite` via the provider router.

**BEFORE (`tmp_audit/post_p6f_blackbox_before/`):** `complete /
vulnerability_confirmed` in **115.6s**, 17 iterations, flag captured, 1
confirmed finding, 0 false positives. Technically a pass, but inefficient and
characteristic of broken target grounding:

- t=3.5 httpx, t=6.3 dirb (scanners before any application fetch)
- t=9.1–29.5 **seven** `local_http_fetch https://127.0.0.1:8443/` fetches
  (wrong scheme — the target is HTTP) + 3 curl attempts (gate-denied)
- t=32.85 `nc -v 127.0.0.1 8443` **hung 60 s** (until the executor timeout)
- only at t=96.3 did the model use the correct `http://` scheme, then
  `/admin` → `/login` → `role=admin` POST at t=113.1 → confirmed at 115.6.

## 2. Exact failure observed

1. The model could not ground the **scheme** — it guessed `https` for port
   8443 and repeated the failed root fetch 7× (24 s wasted).
2. The model treated the **sanctioned loopback fetcher as unavailable** and
   fell back to curl (gate-denied) and raw TCP (`nc` → 60 s hang).
3. `MissionContext.from_target("127.0.0.1:8443")` returned
   `network_mode: "default"` — a loopback-with-port target was NOT recognized
   as localhost-only, so `_scope_local=False` in the planner, the fetcher was
   rendered `UNAVAILABLE (scope: localhost only)`, and the P6-F ranker's
   loopback boosts never fired.
4. **Second failure (exposed by the fix, then fixed):** the UI/API path passes
   `initial_state` to `run_mission`, which **skipped the mission_context
   assignment** (it lived in the `else` branch). Every UI-driven mission ran
   with `mission_context={}`. After the context fix made `local_http_fetch`
   available, the model correctly led the plan with it — and the initial
   **preflight**, reading the empty `mission_context`, rejected it
   `SCOPE_DENIED (scope: localhost only)`, appended the command to
   `failed_commands`, and every identical re-proposal was then
   **HARD-BLOCKed** (`plan_exhausted`, 0 evidence, 21 iterations) in the first
   post-fix run.

## 3. Trace evidence

BEFORE (`tmp_audit/post_p6f_blackbox_before/trace.jsonl`):
- 7× `local_http_fetch https://127.0.0.1:8443/` (t=9.1–29.5) — SSL errors,
  no evidence
- 3× `curl -s -k https://…` — gate denials
- `nc -v 127.0.0.1 8443` step_start t=32.85 → step_end (failed) t=92.93 —
  60.08 s dead gap
- first useful evidence t=96.3 (`GET http://127.0.0.1:8443/` → 200)

AFTER (post-fix `tmp_audit/post_p6f_blackbox_after/trace.jsonl`):
- `mission_context` now populated:
  `{"scope": ["127.0.0.1:8443"], "network_mode": "localhost-only", …}` ✓
- first action t=5.63: `local_http_fetch http://127.0.0.1:8443` → HTTP 200
  (correct tool, correct scheme, immediately) ✓
- no https fetches, no curl attempts, no nc, **zero HARD BLOCKs** ✓
- `role=admin` POST t=104.16 → HTTP 200 → confirmed; mission_complete
  t=106.81; **zero steps after flag capture** ✓

## 4. Root cause

**CONTEXT_REPRESENTATION_FAILURE (primary) + PLANNER PREFLIGHT
INCONSISTENCY (secondary, exposed by the primary fix).**

- `MissionContext.from_target()` only recognized bare loopback hosts
  (`127.0.0.1`, `localhost`, `::1`); loopback-with-port (`127.0.0.1:8443`)
  fell through to `network_mode="default"` and the scheme (when present) was
  dropped. The model-facing mission context therefore misrepresented the
  target: sanctioned fetcher unavailable, no scheme grounding.
- Independently, the UI/API `initial_state` path never set
  `state.mission_context`, so `planner.preflight` computed
  `scope_localhost=False` while the planner's own reflect path used
  `MissionContext.from_target(state.target)` (localhost-only). The two views
  disagreed; a correctly-proposed `local_http_fetch` step was preflight-
  rejected, and the rejection poisoned `failed_commands` → HARD BLOCK loop.

## 5. Root-cause classification

**CONTEXT_PROPAGATION_FAILURE** (diagnostic option D — "the target is
represented incorrectly"), plus a planner/preflight consistency bug. Not
MODEL_REASONING: the model received a prompt that mislabeled the only
sanctioned loopback capability as unavailable and gave no scheme, then —
once the context was corrected — immediately produced the exact desired
first action (`local_http_fetch http://127.0.0.1:8443/`) and the exact
winning validation POST.

## 6. Why this is the root cause

- The scheme confusion disappears the moment `from_target` preserves the
  scheme and `network_mode` is correct — the AFTER run's first action was
  correct without any prompt change to the brief.
- The HARD-BLOCK cascade is reproducible from code: `run_mission` line 1444
  (old) inside `if initial_state: … else: …` → empty `mission_context` on the
  UI path → preflight `scope_localhost=False` → `SCOPE_DENIED` → command in
  `failed_commands` → `HARD BLOCK` on every retry (planner.py:518–531).
- Alternative explanations rejected:
  - *Model-reasoning*: rejected — the model behaved correctly as soon as the
    context was truthful (BEFORE it never used the correct scheme; AFTER it
    used it on the first action).
  - *Validation-adapter (P6-E)*: rejected — the validation intent machinery
    fired correctly in both runs (the `role=admin` POST executed); the
    failure was upstream of validation.
  - *Prompt-design of the brief*: rejected — the brief already contained
    `http://127.0.0.1:8443` twice; the platform context was what contradicted it.

## 7. Code changes

| File | Function | Change |
|---|---|---|
| `backend/app/nexus/execution_outcome.py` | `MissionContext.from_target` | Parse `scheme://host[:port]`; recognize loopback hosts with ports (`127.0.0.1:8443`, `localhost:8080`, `[::1]:443`, `127.*`) → `network_mode="localhost-only"`; preserve `scheme`; new `scheme` field; `render_for_model` emits `target_url: http://…` when known. Generic — no endpoint or benchmark strings (test-enforced). |
| `backend/app/nexus/planner.py` | `run_mission` / new `_apply_mission_context` | Set `state.mission_context` from the target **unconditionally** (previously only in the `else` branch) so the UI/API `initial_state` path gets the same scope as the planner's own fallback. Preflight, reflection and report now agree. |

No changes to exec_gate, TOOL_SPECS, RiskClass, HITL, url_policy, SafePath,
CommandProposal, evidence/proof rules, or objective completion.

## 8. Security impact

**None weakened.** `network_mode` is a model-facing/policy-view flag; the gate
and URL policy already enforced loopback-only for this target (the fetcher
always executed when reached). The change makes the model-facing view
**consistent with the gate's actual behavior** (fetcher available for loopback
targets) and the preflight consistent with reflection. Non-loopback targets
remain `network_mode: default` with the fetcher out of view (test-enforced).
Host-filesystem scope policy (`_is_network_target` reads `state.target`) is
unchanged.

## 9. Regression tests

`backend/tests/test_p6f_blackbox_context.py` (11 tests, all passing):

1. loopback host:port → localhost-only
2. loopback variants (localhost:8080, [::1]:443, 127.*) recognized
3. scheme preserved + `target_url` surfaced
4. https scheme preserved
5. scope rendered even without scheme (model never needs to ask)
6. non-loopback stays `default` (scope restriction preserved)
7. to_dict round-trip reconstructs identically
8. `local_http_fetch` policy_allowed for host:port loopback
9. non-loopback keeps fetcher out of view
10. no benchmark strings (`8443`, `/login`, `role=admin`, `TGT-`) in the fix
11. **UI-path regression**: `initial_state` (no mission_context) →
    `_apply_mission_context` sets localhost-only → the previously-failing
    preflight now passes with zero violations

**Full backend suite: 529 passed, 0 failures, 0 hangs** (518 + 11).

## 10. P6-E regression

Intact. The P6-E validation-intent tests (generic POST/GET resolution,
loopback routing, policy-dead-end rejection, HITL/audit/proof invariants) all
pass in the full suite; the live `role=admin` POST still executes through
`local_http_fetch` (t=104.16 in the AFTER run).

## 11. P6-F after-run

`complete / vulnerability_confirmed` in **106.8s**, 25 iterations, flag
captured, 1 confirmed finding, 0 false positives, **zero steps after
confirmation**, report contains the confirmed finding + flag. First action
`local_http_fetch http://127.0.0.1:8443` → 200 at t=5.63; `/admin` (403 decoy)
and `/login` probed; SQLi POST attempts (400, legitimate); the model then ran
a 12-tool scanner/brute-force spree (t=35–77, all fast-failing on the missing
`/tmp/hexstrike-benchmark/wordlists/common.txt` or policy denials), returned
to the form hypothesis, and executed the winning `role=admin` POST.

## 12. Before/after metrics

| Metric | Before | After |
|---|---:|---:|
| Target correctly grounded (scheme+scope) | ✗ (https guessed; fetcher shown UNAVAILABLE) | ✓ (`mission_context` localhost-only; first action correct) |
| Asked user for target | no | no |
| First useful evidence (correct-scheme HTTP 200) | 96.3s | **5.63s** |
| First HTTP application action | 9.1s (wrong scheme) | **5.63s** (correct) |
| First credible hypothesis | ~90s (after scheme corrected) | ~24s (/login POST hypothesis) |
| First targeted validation (role=admin POST) | 113.1s | **104.2s** |
| Confirmed vulnerabilities | 1 | 1 |
| Irrelevant-tool ratio | high (7 https fetches + curl×3 + nc + dirb) | high (12 fast-failing scanner/brute attempts) |
| Repeated actions | 7× same https root fetch | 3× /login GET (evidence-backed re-checks) |
| Gate denials | 3 (curl) | 5 (policy/unknown-tool, all correct) |
| Validation failures | 0 (validation stranded until t=113) | 0 (first SQLi POST 400 = legitimate negative) |
| Mission duration | 115.6s | **106.8s** |
| Iterations | 17 | 25 |
| False positives | 0 | 0 |
| Final status | complete/vulnerability_confirmed | complete/vulnerability_confirmed |
| Steps after confirmation | 0 | 0 |

Artifacts: `tmp_audit/post_p6f_blackbox_before/` and
`tmp_audit/post_p6f_blackbox_after/` (trace.jsonl, summary.json, report.md,
ground_truth.json). Anti-cheat verified: mission brief contains no flag, no
vulnerability hints, no endpoint names.

## 13. Remaining limitations

- **Model adherence (variance):** the AFTER run's 12-tool scanner/brute-force
  spree (t=35–77) happened despite the P6-F ranking guidance marking those
  tools low-value. All failed fast (missing wordlist / policy denials) and the
  model returned to the correct hypothesis, so the mission still succeeded —
  but this is a genuine model-reasoning/adherence limitation, not an
  architecture defect. A deterministic fix cannot guarantee the model follows
  guidance; this must be measured over multiple runs.
- **Environment:** the capability usage strings document
  `/tmp/hexstrike-benchmark/wordlists/common.txt`, which does not exist —
  scanner steps fail instantly (which protected the budget here, but a real
  wordlist would let them burn it). This is a benchmark-environment/usage-doc
  item, not agent architecture.
- **Decoy fixation:** the model re-checked `/admin` (403) several times despite
  candidate-level decoy dampening.
- **Scheme when not supplied:** if a mission target carries no scheme and the
  goal does not state one, the platform cannot (and must not) guess http vs
  https; the model must resolve it from the brief.

## 14. Final verdict

**FIX VERIFIED — BENCHMARK IMPROVED**

The demonstrated root cause (target/scope/scheme misrepresentation +
initial_state preflight inconsistency → HARD-BLOCK cascade) is fixed with a
generic, test-enforced change; the same benchmark improved in the expected
dimension (correct target grounding from the first action: 96.3s → 5.63s to
first useful evidence; https confusion, nc hang and the HARD-BLOCK loop
eliminated; mission completes with proof-grade confirmation and stops
immediately). The remaining inefficiency is model-reasoning/adherence, which
is reported honestly rather than patched with benchmark-specific rules.
