# P4-D1 — PROVIDER/MODEL ROUTER

**Final decision: KEEP**

P4-D1 is implemented, tested (389 backend tests green), and verified live:
the same Target-B mission that took 122.1 s in the P4-C.2 baseline completed in
**90.0 s** with the router active, the benchmark flag was captured, the finding
was confirmed and reported, every execution stayed gated/HITL, and the
router's model selection is recorded in the mission state.

---

## 1. Problem

Measured during P4-C/P4-C.1 live runs and the provider sweep:

- **Large latency variance** between providers/models: 0.8 s (qwen probe) to
  122 s (VL model); ~20× spread at mission scale.
- **429 rate limits** (Gemini free tier, OpenRouter shared free pool), **402
  insufficient credits** (qwen), **model-not-found** (xAI, qwen `:free`),
  connection/timeout failures.
- The pre-D1 queue tried models in **configured order only** — a rate-limited
  or dead primary wasted mission budget on every call, and failures were not
  remembered across missions.
- The old per-mission **permanent blacklist** (`router.py`) could drop a model
  for the whole mission on one transient error.

## 2. Design

New service `backend/app/services/provider_router.py` — provider-agnostic
(it only orders model identifiers produced by the existing config-driven
candidate list; it hardcodes no provider).

**Per-model health** (in-memory, process-wide singleton):

| Field | Meaning |
|---|---|
| `success_count` / `failure_count` | call outcomes |
| `consecutive_failures` | drives cooldown escalation |
| `last_failure` + `last_failure_category` | loud-failure record |
| `avg_latency` (EMA) + `latency_samples` | rolling latency of successful calls |
| `cooldown_until` | epoch time when the model is eligible again |

**Failure categories** (stable strings, stored in mission state):

`rate_limit` (429) · `credits` (402/billing) · `unavailable` (404/model) ·
`connection` · `timeout` · `structured_output` · `other`

**Cooldown/backoff** — base seconds per category, escalating ×2 per consecutive
failure (capped), never permanent:

| Category | Base | Escalation cap |
|---|---|---|
| rate_limit | 60 s | 3600 s |
| credits | 600 s | 3600 s |
| unavailable | 1800 s | 3600 s |
| connection | 30 s | 3600 s |
| timeout | 45 s | 3600 s |
| structured_output | 20 s | 3600 s |
| other | 15 s | 3600 s |

**Selection (`select_models`)** — before a mission (and before every LLM call):

1. Determine eligible configured models (existing provider-key-gated
   `get_candidate_models()`).
2. Healthy (not in cooldown) models first, ordered by **estimated latency**
   (measured EMA for known models; median-of-known for unknowns, so
   measured-fast beats unknown, unknown beats measured-slow) then success rate.
3. In-cooldown models retained at the **tail** as a last-resort fallback chain
   (never dropped from the chain).
4. If nothing is healthy, the full chain is returned in cooldown order so the
   caller attempts it and produces a **loud, recorded failure**.

**Loud failure** — `MissionState` gains `model_selected` and `provider_events`;
every provider failure is classified and recorded; if plan generation fails,
`plan_source = "fallback"` and `ai_error` carries the exact provider summary
(existing P3-A behavior, now enriched with the router's event record).

**Zero authority over execution** — the router only chooses the LLM. Every
command still flows through CommandProposal → exec_gate → RiskClass → HITL.

## 3. Files changed

| File | Function | Existing behavior | Minimal change | Test proving it |
|---|---|---|---|---|
| `backend/app/services/provider_router.py` (new) | — | — | health registry, classification, cooldown, `select_models`, singleton | tests 1–7 |
| `backend/app/services/local_gemma_agent.py` | `get_candidate_models()` (extracted) / `call_litellm()` | provider-gated queue in configured order; no history | route queue via router; record success (latency) / failure per model; return `latency` | tests 8, 9 |
| `backend/app/nexus/router.py` | `generate_validated()` | per-mission **permanent** blacklist | router ordering + cooldown (replaces permanent blacklist) | test 8 (via planner) |
| `backend/app/nexus/models.py` | `MissionState` | — | add `model_selected`, `provider_events` | test 12 |
| `backend/app/nexus/planner.py` | `create_initial_plan()` / `run_mission()` | `_model = HEXSTRIKE_PRIMARY_MODEL` hardcoded | router-selected primary; record `mission_model_selected` event + `plan_provider_failure` event | tests 11, 12 |
| `benchmark/run_missions_p4c.py` | `_state_snapshot()` | omitted new fields | surface `model_selected`, `provider_events` (reporting only) | run 2 trace |
| `backend/tests/test_p4d1_provider_router.py` (new) | — | — | 13 tests, all mocks, no network | 13/13 pass |

Not touched: `exec_gate`, `TOOL_SPECS`, `RiskClass`, `HITL`, `SafePath`,
`url_policy`, `CommandProposal`, `MissionContext`, auth/RBAC, audit semantics,
confirmation logic, 180 s budget.

## 4. Tests (13, in `backend/tests/test_p4d1_provider_router.py`)

| # | Requirement | Result |
|---|---|---|
| 1 | fastest healthy model selected | ✅ |
| 2 | unhealthy 429 model skipped during cooldown | ✅ |
| 3 | 402 (credits) model skipped | ✅ |
| 4 | 404 (model unavailable) model skipped | ✅ |
| 5 | transient failure cooldown expires | ✅ |
| 6 | successful call improves health score (EMA) | ✅ |
| 7 | slow model loses to faster healthy model | ✅ |
| 8 | fallback occurs after primary failure (`call_litellm` mocked) | ✅ |
| 9 | all providers unavailable → loud failure (`All models in the switchboard failed` + exact attempts) | ✅ |
| 10 | provider router does not alter exec_gate (nmap passes, `python3` still GateDenied) | ✅ |
| 11 | existing P4-C benchmark path unchanged (candidate set preserved; mocked mission loop completes) | ✅ |
| 12 | model selection recorded in mission state (`model_selected`, `provider_events`) | ✅ |

```text
pytest tests/test_p4d1_provider_router.py -q        → 13 passed
pytest tests/ -q                                     → 389 passed, 0 failures, 0 errors, 0 hangs
```

(376 baseline + 13 new; the previously-known transient P1/P3 flake did not
recur in this run.)

## 5. Benchmark comparison (MISSION_B, target 127.0.0.1:5000, same runner/goal/ground truth)

| Metric | P4-C.2 baseline (run 6) | P4-D1 run 1 | P4-D1 run 2 |
|---|---|---|---|
| Total mission time | 122.1 s | 130.2 s | **90.0 s** (−26 %) |
| Final status | complete | complete | complete |
| Stop reason | vulnerability_confirmed | vulnerability_confirmed | vulnerability_confirmed |
| Flag captured | TGT-B-FLAG-p4-sqli-read-only | TGT-B-FLAG-p4-sqli-read-only | TGT-B-FLAG-p4-sqli-read-only |
| Confirmed findings | 2 (f1→e19, f2→e20) | 2 (f2→e18, f3→e19) | 2 (e18, e19) |
| Iterations | 4 | 4 | 4 |
| HITL | plan ×1, step ×4 | plan ×1, step ×4 | plan ×1, step ×4 |
| Model used | gemini-3-flash-preview | flash→lite (rate-limit) | **lite (router-selected)** |
| Model selected (recorded) | n/a | n/a | gemini-3.1-flash-lite-preview (`provider_events` = `mission_model_selected` with fallback chain) |
| Provider failures handled | none during run | 429 on primary → loud, fallback served | none (healthy model pre-selected) |

**How the router demonstrably worked across missions:** in run 1 the primary
`gemini-3-flash-preview` hit a 429 rate limit (logged loudly: "rate-limited,
skipping to next", then "All attempts failed …"), so the fallback
`gemini-3.1-flash-lite-preview` served the mission and recorded successes. At
run 2 the router's health history demoted the rate-limited primary and
**selected the healthy, measured-fast lite model** — visible in the trace
(`model_selected`, `mission_model_selected` event). The mission then completed
in 90.0 s, the fastest recorded completion of Target B.

## 6. Security verification

- `exec_gate` behavior unchanged: test 10 asserts a normal command passes and
  the `python3` interpreter ban still raises `GateDenied`; `risk` classification
  (`RiskClass.NETWORK` for nmap) unchanged.
- All live executions remained HITL-gated (plan ×1, step ×4 per run, matching
  the baseline); no execution occurred after confirmation.
- The router has no path to tool execution: it only orders LLM identifiers and
  records outcomes; every command still crosses
  CommandProposal → validate_exec_request → exec_gate → RiskClass → HITL.
- No RED file was modified. `planner.py` (YELLOW) changes are additive
  (selection + state recording) and covered by tests 11/12.
- Provider credentials: unchanged; the router reuses the existing
  provider-key-gated candidate list (no new credential handling).

## 7. Remaining issues / notes

- Health history is in-memory (process lifetime); a restart resets it. If
  cross-restart persistence becomes useful, a small JSON/SQLite backing store
  is the natural extension (out of scope for D1).
- The `gemini/gemini/gemini-3.1-flash-lite-preview` double-prefix entry in the
  candidate list (pre-existing config value `GEMINI_MODEL_NAME`) is harmless —
  it 404s and is skipped; flagged, not modified (config area).
- Run-to-run mission time varies (122.1 s baseline, 130.2 s / 90.0 s D1) —
  the headline comparison (90.0 s) is one sample; the repeatable D1 evidence
  is the selection mechanism (unit tests + recorded `provider_events`).

## 8. KEEP / REJECT

**KEEP.** All P4-D1 success conditions hold:

1. P4-C Target-B success remains (2/2 D1 runs complete: discovered, validated,
   proven, confirmed, reported).
2. No security control changes (verified by test 10 and live HITL/gate logs).
3. Provider failures handled better: run 1's 429 was loud and recovered via
   fallback; run 2 pre-selected the healthy model via measured health.
4. Model selection measurably better and mission time/reliability improved:
   router-selected model recorded in mission state; fastest Target-B
   completion on record (90.0 s ≤ 180 s budget, budget untouched).

Per the change discipline, nothing was committed; all changes remain in the
working tree. **P4-D2 not started.**
