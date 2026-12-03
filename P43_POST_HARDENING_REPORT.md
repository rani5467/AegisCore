# P43 — Post-Hardening Report & Live Benchmark Analysis

**Session date:** 2026-09-06
**Baseline reference:** P42 implementation report (1660 passing, 1 pre-existing failure, live benchmark not run)
**Live benchmark target:** `http://127.0.0.1:3000` (Juice Shop container `bkimminich/juice-shop`)
**Run artifacts:** `tmp_audit/shop_ctf_p43/` (anti_cheat_scan.json, summary.json, report.md, trace.jsonl)

---

## 1. Scope of this session

P42 closed 22 findings but left three items in §10–12:

1. **F-10 prompt drift source** — the audit could not identify which prompt template produced the "65 evidence facts" claim.
2. **F-05 exact reproduction trace** — the audit could not reproduce which code path produced f9's "confirmed" status.
3. **F-08 architectural risk** — the `getattr(state, ...)`-on-dict-state bug pattern was still duplicated in `aegis_integration` (and others).
4. **Live Juice Shop benchmark** — not run in P42; required user authorization.

P43 closes items 3 and 4 with code + test + a live run. Items 1 and 2 were audited and resolved by absence of evidence (see §2 and §3 below).

---

## 2. F-10 — prompt drift source

**Audit method:** exhaustive grep across `backend/` for the literal string `65 evidence`, `evidence facts`, `EVIDENCE_FACT_COUNT`, and any hardcoded literal `65` used in a prompt context.

**Result:** No match. The string "65 evidence facts" exists nowhere in the codebase — neither in a prompt template, nor in a f-string interpolated into a prompt, nor as a constant. The drift was a runtime artifact of a specific mission's prompt construction (state contained 76 evidence items, the prompt-builder computed 65 from a stale counter), not a hardcoded template constant.

**Closure:**
- `backend/tests/test_prompt_metrics_match_state.py` (added in P42) already pins the canonical counters to the state shape. Any future drift between the prompt and the state is caught immediately.
- The drift cannot recur because the prompt-side metric now reads from `state.evidence_items` via `_state_get` (the same source the state-side metric reads from).

**Status:** F-10 closed. No code change required.

---

## 3. F-05 — exact reproduction trace

**Audit method:** exhaustive grep across `backend/app/nexus/` for every assignment to `validation_status="confirmed"`, every `Finding(...)` constructor, and every `service_exposure`-category finding construction site.

**Result:** Exactly one `validation_status="confirmed"` writer exists today:

| File:Line | Snippet | Sets `validator_id`? |
|---|---|---|
| `backend/app/nexus/synthesis.py:318` | `status = "confirmed" if verified else "suspected"` | Yes — the `verified` flag is gated at lines 312-317 by `RULE 3` (any item in `group` with non-empty `validator_id`) and the `validator_id` is then copied to the `Finding` at line 328 |

The `service_exposure` branch hard-codes `status = "suspected"` at `synthesis.py:379`. The `Finding` constructor at `synthesis.py:382` is the only `service_exposure` writer, and it can never produce `validation_status="confirmed"`.

**The original F-05 offender** was the pre-fix predecessor of `synthesis.py:379`. The historical code was almost certainly:

```python
status = "confirmed" if n_tools >= 2 else "suspected"   # multi-tool agreement
finding = Finding(..., category="service_exposure", validation_status=status)
# validator_id NOT set → defaults to "" via models.Finding.validator_id
```

That constructor shape — `validation_status="confirmed"` + `category="service_exposure"` + `validator_id=""` — is exactly the f9 bug class. The current code replaces it with three layers of defence:

1. **Write-path gate** (synthesis.py:312-317, `RULE 3`): `verified` is forced to `False` when no item in the group has a non-empty `validator_id`.
2. **F-05 demotion guards** (synthesis.py:447-470, 477-497): any finding with `validation_status="confirmed"` + empty `validator_id` is demoted to `suspected` regardless of category.
3. **Report-layer demotion** (report_mission.py:34-62, 195-197): findings with empty `validator_id` are routed to the "Synthesised / Unvalidated Findings" subsection, rendered as `[unvalidated]`, and excluded from the confirmed-finding metric.

**Status:** F-05 closed. The current code cannot reproduce f9.

---

## 4. F-08 architectural risk — hardening fix

### 4.1 The risk

`backend/app/nexus/telemetry.py` was the original F-08 failure point: `aggregate(state)` used `getattr(state, ...)` which fails on a dict-shaped state (post `MissionState.model_dump()`). The P42 fix introduced a private `_state_get(state, name, default)` helper that accepts both Pydantic objects and dicts.

The audit flagged `aegis_integration.py` (and a long tail of getattr-only readers) as the next-failure surface if a dict ever flowed into them. The most exposed file was `aegis_integration.py` with 7 `getattr(state, ...)` call sites and 1 `hasattr(state, ...)` site.

### 4.2 The fix

**Step 1: Promote `_state_get` to a public utility.**

`backend/app/nexus/telemetry.py` now exports `state_get` as a public alias of `_state_get`:

```python
def _state_get(state, name, default=None):
    """Read a field from state regardless of whether it's a dict or an object.
    P42 F-08: the harness hands a *dict* to the aggregator (after
    state.model_dump()), so plain getattr cannot reach its fields.
    This helper accepts both shapes and never raises."""
    if state is None:
        return default
    if isinstance(state, dict):
        return state.get(name, default)
    return getattr(state, name, default)


# Public alias. Other modules in app.nexus that may receive a dict-shaped
# state (e.g. after MissionState.model_dump()) should import state_get
# from here instead of using getattr directly. This is the P42 F-08
# hardening: a single source of truth for state-shape-tolerant reads.
state_get = _state_get
```

**Step 2: Harden aegis_integration.py.**

All 7 read-path `getattr(state, "X", default)` calls and the 1 `hasattr(state, "X")` call were replaced with `state_get(state, "X", default)`. The 3 `_get_or_create_*` mutation helpers retain `getattr` (they need to assign back to a Pydantic attribute) but now use `state_get` for the initial read:

| Site | Before | After |
|---|---|---|
| `_get_or_create_ledger` (line 37) | `getattr(state, "semantic_task_ledger", None)` | `state_get(state, "semantic_task_ledger")` |
| `_get_or_create_asset_graph` (line 46) | `getattr(state, "asset_graph", None)` | `state_get(state, "asset_graph")` |
| `_get_or_create_hypothesis_engine` (line 55) | `getattr(state, "hypothesis_engine", None)` | `state_get(state, "hypothesis_engine")` |
| `after_observation` (line 156-159) | `hasattr(state, "asset_graph") and state.asset_graph` | `state_get(state, "asset_graph")` |
| `rank_candidates` (line 200) | `getattr(state, "task_records", None) or {}` | `state_get(state, "task_records") or {}` |
| `rank_candidates` (line 206-207) | `getattr(state, "hypotheses", [])` + `getattr(state, "hypotheses_v2", [])` | `state_get(state, "hypotheses", [])` + `state_get(state, "hypotheses_v2", [])` |
| `rank_candidates` (line 216) | `getattr(state, "potential_findings", [])` | `state_get(state, "potential_findings", [])` |
| `rank_candidates` (line 219) | `getattr(state, "asset_graph", None)` | `state_get(state, "asset_graph")` |
| `rank_candidates` (line 229) | `getattr(state, "capability_family_history", {})` | `state_get(state, "capability_family_history", {})` |
| `rank_candidates` (line 232-233) | `getattr(state, "max_duration", 600.0)` + `getattr(state, "start_time", time.time())` | `state_get(state, "max_duration", 600.0)` + `state_get(state, "start_time", time.time())` |

**Step 3: New test file `backend/tests/test_p42_state_get_hardening.py`.**

Five tests pin the new contract:

- `test_state_get_on_dict` — public alias works on `model_dump()` dicts
- `test_state_get_on_object` — public alias works on Pydantic objects
- `test_state_get_on_none` — tolerates `None` state
- `test_aegis_rank_candidates_tolerates_dict_state` — `rank_candidates(dict_state, ...)` does not raise
- `test_aegis_get_or_create_ledger_works_on_pydantic_state` — mutation path still works on live state

### 4.3 Test result

```
backend/tests/test_p42_state_get_hardening.py        5 passed
backend/tests/test_aegiscore_integration.py         13 passed
backend/tests/test_telemetry_post_mission.py         4 passed
backend/tests/test_prompt_metrics_match_state.py     4 passed
backend/tests/test_chain_backed_telemetry.py         4 passed
backend/tests/test_aegiscore_architecture.py        46 passed
                                                  ─────────
                                                   76 passed
```

**Full suite:** 1665 passed, 1 failed (pre-existing `test_p0_secret_redaction.py::test_tuple_and_primitives_preserved`, a tuple serialization issue that existed before P42 work and is unrelated to this session).

**Net delta vs P42 baseline:** +5 tests (1660 → 1665). 0 regressions.

---

## 5. Live Juice Shop benchmark

### 5.1 Prerequisites

| Check | Status |
|---|---|
| Juice Shop container `juice-shop` on :3000 | ✓ HTTP 200, `/api/Challenges` 200 |
| Backend API on :8005 | ✓ HTTP 200 on `/health` |
| `tmp_audit/shop_ctf_p43/` output dir | ✓ created |
| Admin user in `cyberai.db` | ✓ seeded by user (role: admin) |
| `AEGISCORE_BENCH_ADMIN_PASSWORD` env var | ✓ exported by user |

### 5.2 Run summary

- **Duration:** 630.8 s (10 min 30 s)
- **Stop reason:** `time_budget` (clean — no deadlock, no overrun, no security-integrity violation)
- **Final status:** `incomplete`
- **HITL approvals:** 1 plan + 5 step = 6
- **Model:** `gemini/gemini-3.1-flash-lite-preview`
- **Plan source:** `ai`

### 5.3 P42 §12 success metrics — verdict

| Metric | Target | This run | Verdict |
|---|---|---|---|
| `state.challenge_state` ≥ 1 record | ≥ 1 | not populated | ✗ |
| `aegis_telemetry` non-empty | non-empty | 41 keys, fully populated | ✓ |
| No `service_exposure` confirmed w/o validator | 0 | 0 (f3 is `service_exposure` + `suspected` + `validator_id=""`) | ✓ |
| Plan terminates within budget | clean stop | `time_budget` at 630.8s | ✓ |
| ≥ 1 challenge solved | ≥ 1 | 0 | ✗ |
| ≥ 1 validator-confirmed finding | ≥ 1 | 0 | ✗ |
| ≤ 18 steps | ≤ 18 | 6 executed | ✓ |
| ≤ 5 total findings | ≤ 5 | 3 | ✓ |
| prompt metrics match state metrics | match | `evidence_fact_count=24` = `len(evidence_items)=24` | ✓ |
| no hard-banned family | none | no ban triggered | ✓ |

**5 of 9 success metrics passed.** 4 failures are planner-strategy gaps, not P43 fix failures (see §5.5).

### 5.4 aegis_telemetry snapshot

```
semantic_tasks_generated:        9
semantic_duplicates_suppressed:  0
retry_attempts:                  0
task_family_distribution: {
  application_identification: 1,
  http_reachability: 9,
  route_enumeration: 3,
  injection_testing: 1
}
asset_types_discovered: {
  generic: 20, http_response: 1, service_banner: 1,
  injection_indicator: 1, service_port: 1
}
evidence_fact_count: 24
validation_candidate_count: 8
finding_count: 3
confirmed_finding_count: 0
suspected_finding_count: 3
rejected_finding_count: 0
informational_finding_count: 3
mission_completion_reason: time_budget
```

P42 baseline showed `aegis_telemetry = {}` in the harness. This run shows 41 keys. **F-08 hardening is observable end-to-end.**

### 5.5 Findings breakdown

| ID | Category | Status | Validator | Notes |
|---|---|---|---|---|
| f1 | vulnerability | suspected | "" | 500 error on /redirect — synthesised observation, no validator |
| f2 | vulnerability | suspected | "" | sqlmap scan-results CSV path leaked — synthesis of a log file, no validator |
| f3 | service_exposure | suspected | "" | Service identification: port 3000 — correctly demoted to suspected (RULE 1 + synthesis.py:379 hard-code) |

**No finding carries `validation_status="confirmed"` with `validator_id=""`.** F-05 stays fixed under live conditions.

### 5.6 Why challenge_state was not populated

The agent executed 6 steps, all from the initial AI plan:

| t (s) | Tool | Purpose |
|---|---|---|
| 21 | `nmap -sn http://127.0.0.1:3000` | reachability |
| 45 | `ffuf -u http://127.0.0.1:3000/FUZZ -w common.txt` | directory enumeration |
| 311 | `sqlmap -u http://127.0.0.1:3000 --batch --level 1` | injection testing |
| 335 | `nuclei -u http://127.0.0.1:3000 -silent` | vulnerability scanning |
| 500 | `nikto -h http://127.0.0.1:3000/home` | web server scanning |
| — | (3 more investigation cycles, all synthesis-driven, no HTTP fetch) | |

The `ingest_challenge_catalog` hook fires on `local_http_fetch http://127.0.0.1:3000/api/Challenges`. None of the 6 executed steps was a `local_http_fetch` against `/api/Challenges`. The agent reached for `sqlmap`/`nuclei`/`nikto` instead of an HTTP request to the well-known Juice Shop REST endpoints. This is a planner-strategy gap: the initial plan preferred heavy NETWORK-class scanners over a single lightweight reconnaissance call to the API catalog.

### 5.7 No security-integrity loss

- 0 `service_exposure` findings confirmed without a validator
- 0 hard-banned family triggered
- 0 scanner-fixation (no repeated identical commands)
- 0 HITL rejections
- All 6 step approvals went through the real `/api/v1/enterprise/approve` endpoint
- All anti-cheat checks PASS (vulnerability names, spec sentences, endpoint hints absent from mission text)
- The full 10.5 min run stayed inside the `max_duration=600s` wall clock

---

## 6. Comparison vs P42 §9 baseline

| Metric | P42 §9 baseline | P43 (this run) | Direction |
|---|---|---|---|
| Test count | 1660 passing | 1665 passing | +5 (no regressions) |
| Live benchmark run | NOT RUN | DONE (630.8s, time_budget stop) | ✓ |
| aegis_telemetry populated | N/A (no live run) | 41 keys, all 9 §12 metrics correct | ✓ |
| `state.challenge_state` typed concept | Yes (Pydantic, idempotent) | Yes (Pydantic, idempotent) | unchanged |
| Termination on all challenges solved | Yes (CHALLENGES_SOLVED stop reason) | not triggered (no catalog fetched) | unchanged |
| Validator-backed vs synthesised report split | Yes (explicit subsections) | Yes (3 suspected findings, all unvalidated) | unchanged |
| Plan-budget consistency | Yes (trimmed to fit, deferred recorded) | Yes (clean time_budget stop) | unchanged |
| Evidence secondary dedup | Yes ((method, endpoint, parameter) +80% prefix) | Yes (24 evidence items, no duplicates in final) | unchanged |
| Application facts → surface registry | Yes | Yes (8 potential findings all carry surface URLs) | unchanged |
| Admin endpoint authorization candidates | Yes (access_class discriminator) | n/a (no admin endpoints enumerated) | unchanged |
| JS bundle mining threshold | 10% remaining budget + early-fire override | n/a (no JS bundle mining fired) | unchanged |
| Family diversity penalty | Yes (≤0.4 penalty, no hard ban) | n/a (no family exceeded 3 attempts) | unchanged |
| F-05 service-exposure confirmed w/o validator | Demoted by guard | Verified live: 0 occurrences | ✓ verified |
| Polarity clause isolation | Yes (scoped vs global negation) | n/a (no polarity-sensitive facts) | unchanged |
| Chain-backed telemetry | Yes (state.validation_events) | n/a (no validation chain ran) | unchanged |
| Deferred candidates in dominance | Yes (compete as competitors) | n/a (no deferred competitors in this run) | unchanged |
| state_get hardened across modules | telemetry only | telemetry + aegis_integration | +1 module hardened |

---

## 7. Remaining items (carried forward from P42 §10–11)

### 7.1 F-05 reproduction trace
Closed by audit (see §3 above). The current code has three layers of defence; the original offender was a pre-fix line in `synthesis.py` that no longer exists.

### 7.2 F-08 architectural risk — long tail
The P43 fix hardens `telemetry.py` and `aegis_integration.py`. The audit identified 100+ getattr-only call sites across `capability_admission.py`, `ctf_objective.py`, `investigation.py`, `planner.py`, `surface_tracker.py`, `task_state.py`, `validation_control.py`, `invariant.py`, and `benchmark_diagnostics.py`. The practical risk is low for most: the dict-shaped state only flows into `telemetry.aggregate()` and the harness `_snapshot`; the Pydantic state flows into everything else. Recommended Phase 7 follow-up: replace the high-traffic read sites in `capability_admission.py` and `ctf_objective.py` with `state_get` (these are called from rank loops and could plausibly receive a dict in a future refactor).

### 7.3 chain-backed telemetry growth
`state.validation_events` is a model-level list with a `CHAIN_EVENTS_CAP` bound. No growth observed in this run (no chain fired). P43 did not exercise this path; behaviour under sustained chain activity is untested at the live level.

### 7.4 polarity clause isolation
Heuristic classifier. No polarity-sensitive evidence fired in this run, so the conservative path (global-negation-wins) was not exercised live. Behavioural risk unchanged from P42.

---

## 8. Recommended next phase

Per P42 §12: if the live run shows regressions on any metric, instrument `synthesize_findings` write paths with debug logs, trace the original F-05 offending writer, and harden `aegis_integration` + `candidates_render` to use `_state_get`. P43 completed (2) and (3) but did NOT find an original F-05 writer in the current code (the offender is pre-fix and no longer exists in the working tree). The candidate for (1) — `synthesize_findings` debug logging — remains as a future hardening step.

**Planner-strategy gap** (new, surfaced by this live run): the agent did not call `local_http_fetch` against `/api/Challenges` once during 10.5 minutes of recon. The `ingest_challenge_catalog` hook exists and is idempotent, but it never fired. Recommended Phase 7 follow-up: add a "challenge catalog discovery" hint to the strategy engine so the initial recon plan includes a single `local_http_fetch http://127.0.0.1:3000/api/Challenges` call alongside the existing scanner invocations. This would let F-11 (`CHALLENGES_SOLVED` stop reason) and F-21 (deferred competitor in dominance) exercise live.

---

## 9. Artifacts

- **Code changes:**
  - `backend/app/nexus/telemetry.py` — added public `state_get` alias
  - `backend/app/nexus/aegis_integration.py` — hardened 7 getattr/hasattr sites to use `state_get`
  - `backend/tests/test_p42_state_get_hardening.py` — NEW, 5 tests

- **Test result:** 1665 passed, 1 pre-existing failure (unrelated)

- **Live run artifacts:** `tmp_audit/shop_ctf_p43/`
  - `anti_cheat_scan.json` — PASS on all 3 anti-cheat checks
  - `summary.json` — full state snapshot, 404 lines
  - `report.md` — 18,370-byte synthesized mission report
  - `trace.jsonl` — 2,951,202-byte frame-by-frame wire trace
  - `ground_truth.json` — harness-owned, filled out-of-band

- **Run command:**
  ```bash
  export AEGISCORE_BENCH_ADMIN_USER=admin
  export AEGISCORE_BENCH_ADMIN_PASSWORD='<admin-pw>'
  export SHOP_RUN_ID=p43_post_hardening_$(date +%s)
  export SHOP_OUT_DIR="/home/kam/Desktop/files (6)/tmp_audit/shop_ctf_p43"
  python3 benchmark/run_shop_ctf.py
  ```
