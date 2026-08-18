# P3-B: POLICY-AWARE REFLECTION & FAILED-STRATEGY MEMORY

**Date:** 2026-08-13
**Phase:** P3-B — make NEXUS reflection policy-aware and remember failed strategies so it never repeats them.
**Constraint honored:** NO security-control changes. NO bypass hints in alternatives. Tool output stays UNTRUSTED.

---

## 1. Objective

The reflection loop previously treated every failure as a generic retry trigger. P3-B adds:

1. **Structured execution outcomes** — every step ends with a typed `ExecutionOutcome` instead of a raw string.
2. **Typed policy denials** — exec_gate / policy refusals are classified by `FailureType` (SSRF, unsafe-path, tool-not-installed, TOCTOU, retryable, provider-error, …) from the denial message text only — the gate itself is untouched.
3. **Failed-strategy memory** — per (tool, target) memory with duplicate prevention: a strategy already tried on the same target is blocked BEFORE reaching exec_gate (`STRATEGY BLOCKED`), and post-policy-denial repeats are counted with a hard invariant `duplicate_after_policy_denial == 0`.
4. **Policy-aware prompts** — observer and reflection prompts tell the planner the outcome type, the denial reason, and the bounded alternatives; tool output is marked UNTRUSTED so the planner never trusts attacker-controlled text.
5. **Mission scope context** — `MissionContext.from_target("127.0.0.1")` yields `localhost-only` scope injected into the first reflection so the planner does not propose off-scope targets.

## 2. Files Changed

| File | Change |
|---|---|
| `app/nexus/execution_outcome.py` (NEW) | `FailureType` (12 values: SSRF, UNSAFE_PATH, TOOL_NOT_INSTALLED, TOCTOU, RETRYABLE_TOOL_ERROR, TIMEOUT, ACCESS_DENIED, PLACEHOLDER, MALFORMED, PROVIDER_ERROR, UNKNOWN_POLICY_DENIAL, UNKNOWN_FAILURE); `ExecutionOutcome`; `MissionContext`; `FailedStrategyMemory` (`remember() -> bool`, `repeat_of`, `repeat_of_any`, `count_duplicate`, `ALTERNATIVES` bounded categories); `classify_denial` / `classify_result`; `outcome_from_denial` / `outcome_from_result`. |
| `app/nexus/models.py` | `MissionStep.outcome`; `MissionState.mission_context`, `execution_outcomes`, `failed_strategies`. |
| `app/nexus/planner.py` | `Planner.failed_memory`; `execute_step` preflight validation (STRATEGY BLOCKED before exec_gate); runtime rc127 → TOOL_NOT_INSTALLED; `reflect()` policy block + `mission_context`; `create_initial_plan` injects mission context; `run_mission` sets `mission_context` + outcome recording; hoisted `exec_gate`/`validate_exec_request` imports (module level). |
| `app/nexus/observer.py` | `observe(..., outcome=)` adds `<execution-policy>` block (type, denied-tool, unbounded-paths) + UNTRUSTED marker on tool output. |

## 3. Failure Classification

| FailureType | Source |
|---|---|
| SSRF / UNSAFE_PATH / TOCTOU | exec_gate `GateDenied` message text (SSRF detection, path checks, TOCTOU). |
| TOOL_NOT_INSTALLED | runtime exit 127 (`command not found`). |
| RETRYABLE_TOOL_ERROR | tool crashed with a retryable code (exit 1 tool-level). |
| TIMEOUT / ACCESS_DENIED / PLACEHOLDER / MALFORMED | step-level signals. |
| PROVIDER_ERROR | LLM/planner provider failure (e.g. 429) — preserved verbatim in `ai_error`. |
| UNKNOWN_POLICY_DENIAL | any policy denial with unrecognized text. |
| UNKNOWN_FAILURE | everything else. |

## 4. Failed-Strategy Memory

- Key = `(tool, target)`; `remember()` records and returns True if the pair was ALREADY seen (duplicate).
- `execute_step` preflight: if the exact (tool, target) was tried and failed this mission → skip with `STRATEGY BLOCKED` **before** `exec_gate` (duplicates must never re-enter the gate).
- `duplicate_after_policy_denial` counter asserted == 0 across the whole suite: a policy-denied strategy can never be silently re-run.
- `ALTERNATIVES` are bounded **capability categories** (e.g. "HTTP header inspection", "tcp connect scan") — they never contain bypass hints or policy-dodge guidance.
- Observable live: `Same target repeated 4x. Skipping reflection.` appeared in the real P3-C mission.

## 5. Testing — `backend/tests/test_p3b_reflection.py` (29 tests, all pass)

Classification mapping (every FailureType), alternatives bounds (no bypass hints), memory semantics (remember/duplicate/blocked-before-gate), SSRF / SafePath / TOOL_NOT_INSTALLED / retryable-repair `execute_step` flows (mock-only), observer + reflect prompt assertions, provider-error preservation through `create_initial_plan` (fallback plan + verbatim `ai_error`), state serialization. Tests are mock-only — no network, no execution.

> **Suite note:** `_run` helper creates its own event loop per call (`asyncio.new_event_loop()`), fixing an order-dependent `RuntimeError: There is no current event loop in thread 'MainThread'` when the file runs inside the full suite.

## 6. Security Stance (unchanged)

- exec_gate, policy, HITL: **zero modifications** in P3-B.
- Tool output: always UNTRUSTED; only the outcome TYPE (not output content) influences the next plan.
- Denial classification reads GateDenied message text only — no gate-side behavior change.
- Alternatives never instruct how to bypass a control.