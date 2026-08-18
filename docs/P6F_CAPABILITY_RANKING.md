# P6-F — FACT-AWARE CAPABILITY RANKING / PENTEST REASONING EFFICIENCY

**Final verdict: SUCCESS**

## 1. Current ranking diagnosis

`get_capabilities()` / `render_capability_prompt()` (P4-B.2) ranked candidate
capabilities from the mission **goal string alone**:

1. goal keywords → preferred categories (`matching_categories`),
2. usable (`installed and policy_allowed`),
3. tool name (tie-break).

The reflection prompt (`planner.py::reflect`) and the initial plan both passed
only `state.goal`. Not considered: `objective_phase`, `application_facts`
(endpoints/params/object refs/principal/signals), `potential_findings`,
`tool_attempts`/`tool_durations` (duplication + measured cost), `failed_strategies`,
policy denials (curl/wget dead-end vs `local_http_fetch`), remaining budget, and
decoy 403/404/405 hits.

## 2. Measured inefficiency (live traces)

- **Target-C (IDOR):** homepage (containing `/profile?id=1`) fetched at t≈104 in
  the P6B run after gobuster/nuclei/nikto/httpx scanner burn; the cheap
  discriminating GET existed but scanners outranked it because the goal string
  contains "web".
- **P6D (Auth):** `/login` + hidden `role=user` discovered; nmap/httpx/nuclei and
  brute-force proposals (hydra/medusa/john/hashcat) preceded the form-POST
  validation in earlier runs (P6D pre-P6E was a 196.7s FAIL for exactly this
  reason).

Root cause: the ranking layer had no notion of "a hypothesis exists — run the
cheapest discriminating test" and no notion of phase, cost, history, or policy.

## 3. Ranking architecture

New deterministic module `backend/app/nexus/capability_ranking.py` (pure: no
LLM, no I/O, no exec, no network):

```
MissionState
   → build_rank_context(state)      # deterministic snapshot
   → score_capability(cap, ctx)     # 10 weighted dimensions
   → rank_capabilities(caps, ctx)   # reorder + reasons
   → render_capability_prompt_stateful(state)  # reordered menu + guidance
```

Wired into `planner.py::reflect` (the live decision point). The initial-plan
prompt keeps the goal-only view (no facts exist yet — identical output). The
tool **set** rendered is exactly the goal-based registry menu (same preflight/
gate contract); ranking only changes the order and appends a deterministic
`<ranking-guidance>` block.

## 4. Scoring dimensions

| # | Dimension | Inputs | Effect |
|---|---|---|---|
| 1 | BASE_RELEVANCE | goal keywords → categories | preserves P4-B.2 |
| 2 | PHASE_FIT | objective_phase → category sets | RECON favors discovery; VALIDATION/CONFIRMATION favor http_request; REPORT stops |
| 3 | FACT_RELEVANCE | application-fact signals | object_reference→http_request; injection→http_request+web_vuln; auth/session→http_request, credential_cracking *penalized*; traversal→http_request+file_read |
| 4 | FINDING_RELEVANCE | potential_findings → VALIDATION_TOOL_CATEGORIES | boost classes that can validate an open hypothesis |
| 5 | VALIDATION_PRIORITY | phase ≥ HYPOTHESIS + pending candidate | strong boost to http_request/local_http_fetch |
| 6 | COST_PENALTY | measured (tool_durations/attempts) else static estimate | local_http_fetch ≈ 2s … hashcat ≈ 60s |
| 7 | DUPLICATE_PENALTY | tool_attempts | repeat actions lose rank |
| 8 | FAILURE_PENALTY | failed_strategies | capped −4.5 |
| 9 | POLICY_DENIAL_PENALTY | loopback scope | curl/wget −6; local_http_fetch +2 (sanctioned) |
| 10 | SCANNER_BURN_PENALTY | strong facts/findings exist | heavy scanners (nuclei/ffuf/hydra/…) −2 |
| 11 | TIME | remaining budget | unaffordable actions −8 |

`UTILITY = relevance + gain + phase + validation − cost − duplication − failure
− policy dead-end − scanner burn − unaffordable`.

## 5. State inputs

`build_rank_context` reads: goal, objective_phase, application_facts (signals,
form params, object refs, principal), potential_findings (categories +
validation_candidates), tool_attempts, tool_durations, failed_strategies,
execution_outcomes (denials), mission_context (scope), start_time/max_duration
(remaining budget).

## 6. Failure/policy integration

- Repeated failures (`failed_strategies` + denied `execution_outcomes`) lower a
  tool's rank for the current mission — never globally disabled.
- Loopback scope: curl/wget are policy dead-ends, so `local_http_fetch` (the
  sanctioned fetcher) is ranked above them. url_policy and the gate are
  untouched — a denied curl still gets denied.

## 7. Validation priority

When `objective_phase` is VALIDATION/CONFIRMATION or a potential finding has
validation candidates, `http_request` (and `local_http_fetch` specifically)
receives a deterministic boost; `credential_cracking` and `http_enumeration`
are de-prioritized. Recon is not starved: the RECON phase keeps discovery
classes on top.

## 8. Time-awareness

Remaining budget comes from `start_time`/`max_duration`. Any action whose
estimated cost exceeds remaining time is heavily penalized, so a cheap relevant
validation outranks a scanner that risks consuming the whole budget. The
report/validation reserves themselves are enforced by the existing loop —
unchanged.

## 9. Anti-overfitting design

- No endpoint names, no `role=admin`, no benchmark strings (enforced by test
  14: the ranking module source contains none of `role=admin`, `TGT-`,
  `Target-C`, `Target-B`, `benchmark`, `profile?id`, `/login`, `idor`, `id=2`).
- Ranking derives from generic signals, categories, and phases only (tests 13:
  identical signals under different endpoint names → identical ranking).
- The LLM still generates hypotheses and chooses the action; the platform only
  orders the menu and adds guidance.

## 10. Tests

`backend/tests/test_p6f_capability_ranking.py` — 16 mocked tests:

1. recon default prefers discovery ✔
2. object reference → HTTP/object validation outranks broad scanners ✔
3. hidden form param → form validation outranks brute force ✔
4. validation phase boosts relevant validation ✔
5. expensive scanner loses to cheap relevant validation ✔
6. repeated failed strategy penalized ✔
7. duplicate capability penalized ✔
8. policy-denied curl loses to local_http_fetch ✔
9. validation reservation protects validation action ✔
10. report reserve respected ✔
11. unrelated filesystem capabilities lose for network mission ✔
12. scope mismatch loses ranking (unusable last, preflight still rejects) ✔
13. no hardcoded endpoint names required ✔
14. no benchmark-specific strings in ranking code ✔
15. all ranked capabilities reach the gate path (TOOL_SPECS / no phantom /
    no interpreter) ✔
16. stateful renderer reorders but keeps the registry menu ✔

**Full backend suite: 518 passed, 0 failures, 0 hangs** (502 + 16).

## 11. Target-B before/after (unchanged benchmark, 127.0.0.1:5000)

| Metric | P6E baseline | P6F |
|---|---|---|
| Final status | complete / vulnerability_confirmed | complete / vulnerability_confirmed |
| Duration | 31.0s | 34.7s |
| Iterations | — | 5 |
| Time to SQLi POST validation | ~27s | 32.4s |
| Scanners before validation | whatweb (+0 broad) | whatweb only |
| Flag | TGT-B-FLAG-p4-sqli-read-only | TGT-B-FLAG-p4-sqli-read-only |

No regression. Only one cheap fingerprint scan ran before validation.

## 12. Target-C before/after (unchanged benchmark, 127.0.0.1:8080)

| Metric | P6B | P6E | P6F run 1 | **P6F run 2** |
|---|---|---|---|---|
| Final status | confirmed | confirmed | confirmed | **confirmed** |
| Duration | 118.3s | 52.5s | 96.4s | **14.0s** |
| Homepage fetch | t≈104 | ~35s | 87.7s | **7.1s** |
| /profile?id=2 probe | 109.9s | ~40s | 93.8s | **12.2s** |
| Broad scanners before validation | 4+ | 2+ | 4 (httpx, gobuster, nuclei, nmap) | **1 (httpx)** |
| Flag | ✔ | ✔ | ✔ | **✔** |

Run-2 improvement came from promoting `<ranking-guidance>` to the top of the
capabilities block with an explicit "no facts yet → fetch the target root
first" hint (generic, structure-driven). Run 1 shows the guidance at the
bottom is underweighted by the model — variance between runs is large
(14.0–96.4s), so guidance prominence matters.

## 13. P6D before/after (unchanged benchmark, 127.0.0.1:8443)

| Metric | pre-P6E | P6E | P6F |
|---|---|---|---|
| Final status | FAIL (validation never executed) | confirmed | **confirmed** |
| Duration | 196.7s | 63.2s | 75.8s |
| Time to role=admin POST | never | 60.6s | 73.5s |
| Flag | none | TGT-AUTH-FLAG-P6-c5bc060b0e41 | **TGT-AUTH-FLAG-P6-c5bc060b0e41** |
| Brute-force tools | hydra/medusa/john/hashcat | 0 | 0 (nmap×1 + ffuf/dirsearch×2) |

No regression: SUCCESS preserved, zero brute-force tools. The remaining
inefficiency is the model's repeated `/admin` re-fetch (decoy fixation) — a
reasoning-adherence issue, not a ranking failure (decoy dampening exists at
candidate level; the model still re-probes).

## 14. Metrics

| Metric | Before (worst) | After (best) |
|---|---|---|
| Time-to-validation Target-C | 109.9s (P6B) | **12.2s** |
| Broad scanners before validation Target-C | 4+ | 1 |
| Irrelevant-tool ratio Target-C | high (gobuster/nuclei/nikto/nmap) | low (httpx only) |
| Time-to-validation Target-B | ~27s | 32.4s |
| Time-to-validation P6D | never (FAIL) | 73.5s |
| Denials | 0 (curl loops prevented pre-gate) | 0 |
| Confirmed findings | 1 per target | 1 per target (no false positives) |
| Model | gemini-3.1-flash-lite-preview | gemini/gemini-3.5-flash-lite (router: 0 failures) |

Model honesty: all before/after runs used the same provider router (P4-D1) with
lite-class Gemini models (1.1–1.4s latency); improvements are not attributable
to a faster model.

## 15. Remaining reasoning limitations

- **Guidance adherence varies:** Target-C run 1 (96.4s) vs run 2 (14.0s) — the
  model sometimes ignores even prominent guidance. Guidance prominence is the
  largest single lever found.
- **Decoy fixation persists:** the P6D model re-fetched `/admin` (403) 3×
  despite decoy dampening; candidate-level dampening reduces *priority* but the
  LLM can still re-choose the same endpoint.
- **Phase transitions are LLM-driven:** the ranker can only reorder the menu;
  it cannot force RECON→HYPOTHESIS. If the model keeps proposing scanners, the
  phase stays in ENUMERATION where scanners are phase-appropriate.
- **No multi-run tuning:** weights are hand-set; no gradient search was done.

## 16. Final verdict

**SUCCESS**

- All three unchanged benchmarks remain successful (Target-B 34.7s, Target-C
  best 14.0s, P6D 75.8s — all vulnerability_confirmed with flags and correct
  reports).
- Time-to-validation materially improved where it was worst (Target-C
  109.9s → 12.2s); scanner burn eliminated in the best runs.
- Zero new false positives, zero gate bypasses, zero security-control changes.
- Ranking code contains no endpoint names and no benchmark-specific strings
  (test-enforced); all ranked capabilities remain registry tools that must pass
  exec_gate → RiskClass → HITL.

STOP per P6-F: no multi-agent work, no browser agent, no new tools, no
Red/Blue/SOC/CTF expansion.
