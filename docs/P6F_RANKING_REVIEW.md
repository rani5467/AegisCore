# P6-F — RANKING REVIEW (design note, before implementation)

## 1. Current ranking diagnosis (source-verified)

`get_capabilities()` / `render_capability_prompt()` in
`backend/app/nexus/capabilities.py` rank candidate capabilities with exactly
three inputs:

1. **goal-keyword → category** (`matching_categories`): the mission goal string
   is scanned for keywords (`http`, `web`, `login`, `admin`, `sql`, …) which
   select preferred categories.
2. **usable** (`installed and policy_allowed`).
3. **tool name** (tie-break).

The reflection prompt (`P4B_REFLECTION_PROMPT`, rendered in
`planner.py::reflect`) and the initial plan prompt both call
`render_capability_prompt(state.goal, scope_localhost=…)` — **goal string only**.

### What the current ranking DOES NOT consider

| State that exists | Considered today? |
|---|---|
| `objective_phase` (RECON…REPORT) | ❌ |
| `application_facts` (endpoints, params, object refs, principal, signals) | ❌ |
| `potential_findings` (category, target, validation_candidates) | ❌ |
| `validation_results` / pending validation | ❌ |
| `tool_attempts` / `tool_durations` (duplication, cost) | ❌ |
| `failed_strategies` (repeated failures) | ❌ |
| policy denials (curl/wget dead-end vs `local_http_fetch`) | ❌ |
| remaining mission budget / report reserve | ❌ |
| `candidate_decoy_hits` (403/404 dead ends) | ❌ |

## 2. Measured inefficiency (live traces)

- **Target-C (IDOR):** homepage fetched at t≈35, `/profile?id=1` visible in the
  page; agent still ran gobuster/nuclei/nikto/httpx scans before touching
  `/profile`. The cheap discriminating GET existed; scanners outranked it
  purely because the goal string contains "web".
- **P6D (Authentication):** `/login` + hidden `role=user` form discovered;
  agent burned ~35s on nmap/httpx/nuclei and later proposed brute-force
  (hydra/medusa/john/hashcat) before the model's form-POST hypothesis. A cheap
  form POST validation existed the whole time.
- The P4-B.2 goal-keyword layer has no notion of "a hypothesis already exists —
  run the cheapest discriminating test."

## 3. Planned architecture

New pure module `backend/app/nexus/capability_ranking.py` (no LLM, no I/O, no
exec, no network):

```
MissionState
   │
   ▼
build_rank_context(state)         # deterministic snapshot
   │
   ▼
score_capability(cap, ctx)        # 10 weighted dimensions
   │
   ▼
rank_capabilities(caps, ctx)      # reorder, keep reasons
   │
   ▼
render_capability_prompt_stateful(state, …)
   → reordered <available-capabilities>
   → compact <ranking-guidance> block (prefer/avoid + one-line rationale)
```

Dimensions (all derived from generic structure, never endpoint names):

1. **BASE_RELEVANCE** — existing goal-keyword category match (preserved).
2. **PHASE_FIT** — phase→category preference (RECON favors discovery;
   VALIDATION/CONFIRMATION favors `http_request`; REPORT stops execution).
3. **FACT_RELEVANCE** — application-fact signals map to capability classes:
   `object_reference`/`authorization_candidate` → http_request;
   `injection_candidate` → http_request + web_vuln;
   `authentication_signal`/`session_context` → http_request (form POST beats
   brute force, so credential_cracking is *penalized*);
   `traversal_signal` → http_request + file_read; `reflected` → http_request.
4. **FINDING_RELEVANCE** — `VALIDATION_TOOL_CATEGORIES[pf.category]` (reused
   from validation.py) boosts the classes that can validate the current
   potential finding.
5. **VALIDATION_PRIORITY** — phase ≥ HYPOTHESIS with pending candidates:
   strong boost to `http_request` / `local_http_fetch`.
6. **COST_PENALTY** — measured (`tool_durations`/`tool_attempts`) else static
   estimate per tool (local_http_fetch ≈ 2s … hashcat ≈ 60s).
7. **DUPLICATE_PENALTY** — `tool_attempts[tool]` counts against.
8. **FAILURE_PENALTY** — repeated `failed_strategies` entries per tool.
9. **POLICY_DENIAL_PENALTY** — loopback scope: curl/wget are policy dead-ends
   (−6), `local_http_fetch` is the sanctioned alternative (+2). Does **not**
   alter url_policy or the gate.
10. **SCANNER_BURN_PENALTY** — when strong facts/findings exist, expensive
    broad scanners (nuclei, nikto, ffuf, gobuster, dirsearch, hydra, medusa,
    john, hashcat) lose rank to the cheap discriminating test.

**Anti-overfit rules:** no endpoint names, no `role=admin`, no benchmark
strings, no `if category == web_authentication` payloads. Signals/categories
only. The LLM still chooses; the platform supplies a better decision space.

## 4. Integration

- `planner.py::reflect` (the live decision point) switches to the stateful
  renderer. The initial-plan prompt keeps the goal-only view (no facts exist
  yet at planning time — identical output).
- Everything downstream (CommandProposal → ExecRequest → exec_gate → RiskClass
  → HITL → argv executor → audit → evidence) is untouched. Ranking only
  reorders the menu the model sees.

## 5. Test plan (mocked, no live calls)

16 tests in `backend/tests/test_p6f_capability_ranking.py`: recon default,
object-ref beats scanners, form-beats-bruteforce, validation-phase boost,
cost penalty, failure penalty, duplicate penalty, policy-denial swap, budget
reserve, report reserve, scope mismatch, no-hardcoded-endpoints, no benchmark
strings, registry subset (gate path intact), plus existing-suite regression
(suite-wide).

## 6. AB test

Unchanged benchmarks Target-B / Target-C / P6D, same runner, same ground
truth, same model router. Primary metric: **time-to-validation**. Secondary:
scanner count before validation, irrelevant-tool ratio, denials, duration,
confirmation + flag + report correctness.
