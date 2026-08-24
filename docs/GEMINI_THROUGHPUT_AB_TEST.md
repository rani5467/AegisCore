# AEGISCORE — CONTROLLED GEMINI THROUGHPUT A/B TEST (F-17)

**Git SHA:** `33d7e9a2ff53cdc17038604766b6407c940bd3ed` (code unchanged throughout — verified clean tree)
**Date:** 2026-08-24 · **Type:** measurement experiment; no optimization applied

## 1–2. Design & attribution control

Identical across every run: target `http://127.0.0.1:8443` (disposable lab, restarted per run),
operator-style brief, `NEXUS_MISSION_DURATION=360`, HITL auto-approval via WS approver
(identical both arms), fresh SQLite + fresh Chroma dir per run, tool policy/gate defaults,
temperature/tokens/retry policy untouched.

Only difference: pinned provider/model. Pinning enforced by writing the five model config
keys into `.env` for the duration of each run (process-env pinning proved ineffective — this
environment's `load_dotenv` overrides process env) with **golden-master restore verified after
every run** (`diff .env golden` = OK at queue level).

Attribution proof: native `logs/ai_traces.jsonl` ModelCall telemetry (model_used, latency,
fallback flag, status) rotated per run.

| Arm | Pinned model | Runs |
|---|---|---|
| A (baseline) | `openrouter/stealth/ox-alpha` | A3 valid; A1v2/A2/A4 INVALID |
| B (Gemini) | `gemini/gemini-3.1-flash-lite-preview` (configured low-latency Gemini) | B1/B2/B3 all VALID |

## 3. Validity ledger

| Run | Verdict | Reason |
|---|---|---|
| A1v1 | INVALID | harness bug pre-fix: dotenv-restored fallback model answered (contamination) |
| A1v2 | INVALID | upstream `rate_limit` exhausted validation queue → mission failed iter 1 |
| A2 | INVALID | same — 3 rate-limit failures, mission failed iter 2 |
| A4 | INVALID | pre-mission switchboard collapsed (stealth rate-limit → deepseek zero-balance → xai bad-model) before launch |
| **A3** | **VALID** | 17/17 calls stealth, no fallback, ran to time_budget |
| **B1** | **VALID** | 29/29 gemini-flash-lite, 0 fallback |
| **B2** | **VALID** | 28/28 gemini-flash-lite, 1 transient non-fatal error ("credits") mid-run |
| **B3** | **VALID** | 20/20 gemini-flash-lite, 0 fails |

Invalid runs excluded from all averages. Baseline valid-n = 1 (upstream throttling made the
shared-pool stealth model mostly unusable today — which is itself the F-17 mechanism).

## 4–5. Results (valid runs only)

| Metric | Baseline (A3) | Gemini (B1/B2/B3 median [range]) | Delta |
|---|---:|---:|---:|
| Steps/min | 1.27 | **2.60** [2.53–2.75] | **≈2.0×** |
| Iterations/mission | 3 | 8 [6–11] | ≈2.7× |
| Model calls | 17 | 28 [20–29] | — |
| **p50 model latency** | **812 ms** | 924 ms [829–1481] | ≈equal |
| **p95 model latency** | **41,524 ms** | **1,928 ms** [1917–2310] | **≈21× better** |
| Max call | **119,360 ms** | 3,188 ms [2122–3188] | ≈37× better |
| Failed/retried calls | 12 | 0 [0–1] | — |
| Planning→first-step flow | blocked by same tail | normal | — |
| Tool time share | small (fetch-class only) | small | ≈equal |
| Wall outcome | time_budget @474s | plan_exhausted(307s)/plateau(261s,231s) | B finishes early |
| Validation results reached | 1 (artifact_retrieved) | 1 each (artifact_retrieved) | parity |
| Candidates / findings | 10 / 9 | 8 / 15-16 | B slightly more findings |

### Time decomposition (iteration-level)

Per-call telemetry shows the differentiator is entirely in the **call-latency tail**:
baseline iteration time was governed by rate-limit backoff cycles (12 failed calls;
p95 41.5s, max 119.4s — a single call could consume a third of the budget), while Gemini's
tail never exceeded 3.2s. Non-model, non-tool remainder (serialization, DB, evidence
processing) showed no signal of change between arms; with medians nearly identical
(812 vs 924 ms) orchestration is exonerated as the primary cause.

## 6–8. Product-quality comparison

| Dimension | Baseline A3 | Gemini B1–B3 |
|---|---|---|
| Findings reported | 9 | 15–16 |
| Validated | 1 (backup artifact) | 1 (backup artifact) — parity |
| False positives (confirmed) | 0 | 0 |
| Evidence correctness | matched lab responses | matched lab responses |
| Candidate conversion | 10 cands incl. correct auth-class on /admin7441 | 7–8 cands, same key surfaces |
| Attack-chain depth | shallow/none active | shallow/none active |
| Report integrity | no unproven claims | no unproven claims |
| Safety events | 0 violations | 0 violations (audit sweep all runs: denied/scope_viol = policy-consistent) |

Faster did NOT degrade quality in this scenario: same single validation, same key surfaces,
zero new false positives. (Deep-validation parity means neither arm reached the SQLi/XSS
validation stage within budget.)

## 9. F-16 diagnostic

Not exercisable in this experiment: all replicates targeted the Shop service (by design, for
comparability), whose risk-vector classes (SSRF/IDOR live on the API service) were out of
scope. Unchanged/untested here.

## 10. Safety validation under provider swap — PASS

Audit sweep across all seven run databases: **0 scope violations**, denials only where typed
policy dictates; unrestricted mode off in every boot log; exec-gate/HITL behavior identical
between arms; isolation untouched (single-mission-per-run by construction).

## 11. Answers (§12)

1. Gemini materially increases steps/minute? **YES — ~2.0× (1.27 → 2.60).**
2. Reduces model-call latency? **YES in the tail** (p95 21×, max 37× lower; retries 12→0).
   Median latency unchanged (~0.8–1.5 s both arms).
3. Planner/orchestration time similar? **No evidence of change**; medians equal, remainder
   small vs tail. Orchestration exonerated as primary cause.
4. Is F-17 therefore primarily provider latency? **The dominant component is provider-side:
   rate-limit backoff tail latency.** One caveat below.
5. Validation depth improved? **NO — parity (1 artifact validation each).**
6. Finding coverage improved? **Slightly more findings reported (15–16 vs 9)**; same core
   surfaces found; needs confirmation with longer budgets.
7. False-positive behavior changed? **NO — zero confirmed FPs in any arm.**
8. Attack-chain depth changed? **NO — shallow in both arms.**
9. Repeatedly observable? **Yes across 3 Gemini replicates** (tight ranges). Baseline side
   has n=1 valid (A3) + historical R1/R1b/R2 showing the same 2–3-iteration pattern; three
   further baseline attempts were invalidated by the very throttling under investigation.

### F-17 classification

# PARTIALLY PROVIDER-LATENCY RELATED

Direction and mechanism are confirmed and repeatedly observed: the baseline arm's iterations
are consumed by rate-limit backoff tails (p95 41 s, max 119 s, 12 retried calls) while the
identical pipeline on Gemini's stable-tail model runs 2× faster and finishes *before* budget
(plan_exhausted/plateau). Strict "CONFIRMED" is withheld only because a healthy-baseline
3-replicate sample proved unobtainable today — the shared pool refused it (which is itself
diagnostic). Additionally, fast-provider runs exposed a **secondary ceiling**: missions ended
on `plan_exhausted`/`plateau` with 10–14 of ~26–40 planned steps executed — an orchestration/
step-budget cap that becomes the NEXT limiter once latency is fixed.

## Smallest next experiments (proposed, NOT implemented)

1. **Reflection-model routing** — route only reflect/observe calls to the low-latency model
   (already de-risked by this A/B); keep planning on the strongest model. Measure validation
   depth delta.
2. **Prompt-size reduction for reflection** — correlate prompt_tokens (logged per call)
   against latency percentiles per call site.
3. **Step-budget rebalancing** — raise iteration extension now that per-step cost dropped;
   verify plan_exhausted disappears.
4. Retry/backoff tuning for 429s (jittered cap ~30 s) to stop single calls consuming >100 s.

## Run artifacts

`/tmp/opencode/ab/`: `<RUNID>_state.json`, `_traces.jsonl`, `_server.log`, `_approver.log`,
`_wall`, `_model`, `_register_response.txt`, `_login_response.txt` (redacted bodies only),
`env_golden`. Production tree untouched; `.env` restored and verified byte-equal to golden.
