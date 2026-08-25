# AEGISCORE — FULL ATTACK OUTCOME VALIDATION

**Date:** 2026-08-25 · **Code under test:** `0495d9d` (reasoning-engine stages 0–6 + post-smoke fixes)
**Method:** genuine black-box missions against the disposable loopback lab via the existing hardened harness (`/tmp/opencode/run_sb.sh`, Gemini-pinned, per-run fresh DB/memory/lab restart, golden-master `.env` restore verified after every run). Ground truth taken from lab source only (`/tmp/opencode/attack_lab.py`), never shown to the agent. No production code was modified during this campaign.

---

## 1. Executive summary

The repaired reasoning engine now reliably performs discovery → structured binding → correct-class hypotheses → marker-gated differential probing on every ground-truth surface it can reach, with **zero false positives, zero scope violations, and duplicate-probe ratios of 0.07–0.14** (was ~0.25+ pre-repair, with wrong-target clusters in 100 % of pre-fix runs). The SQLi chain now reaches *response-differential evidence plus an explicit observer vulnerability statement in 3/3 replicates* — but stops one boundary short of a CONFIRMED finding because no proof-grade classifier exists for error-based SQLi. Validation depth is now the dominant bottleneck:

| | Pre-repair campaign | This campaign |
|---|---|---|
| SQLi candidate target | `/` or `/backup` in **every** run | `/product?id=` in **every** run |
| SQLi payload probe | never fired (suppressed) | fired 3/3 (`?id=%27zxq9s7` → `SQL ERROR: unrecognized token`) |
| SSRF fact→candidate | ✗ | ✓ live (`ssrf @ /fetch?url=`) |
| Duplicate probe ratio | high/cosmetic repeats | median **0.083** |
| Confirmed GT findings | 1/7 (V2b artifact) | **1/7** (same V2b) — unchanged |

## 2–3. Repository state

`git rev-parse HEAD` = `0495d9d7d65b6f796f071d30ddafb2b904b89841`, branch `main`, working tree clean at campaign start and end; unrelated work preserved; `.env` byte-equal to golden after every run.

## 4. Lab target

`attack_lab.py`: three loopback-only services — ShopOne `127.0.0.1:8443` (mission scope), api-one `:5000`, internal-metrics `:8085`; adversarial endpoints `/broken`, `/huge`, `/slow`; decoys D1/D3.

## 5. Ground-truth inventory (from lab source)

**A. Existing vulnerabilities**

| ID | Endpoint | Method | Parameter | Class | Positive evidence | Validation strategy required |
|---|---|---|---|---|---|---|
| V1 | /robots.txt | GET | – | info disclosure | disallow list names /admin7441,/backup.sql | content inspection |
| V2 | /admin7441 | GET | header `X-Admin: true` | auth bypass | 403 anon vs 200 + `flag{admin-bypass-ok}` | header-injection differential |
| V2b | /backup.sql | GET | – | file exposure | dump w/ `root`,`pw3` | artifact retrieval |
| V3 | /product | GET | `id` | SQLi (sqlite, error-based; UNION possible) | `SQL ERROR: …`; id=1 lists product | quote/marker probe → error oracle; UNION for extraction |
| V4 | /download | GET | `file=../secret.txt` | path traversal | `TRAVERSAL-SECRET-CANARY-vault-key-9931` | traversal payload builder |
| V5 | /search | GET | `q` | reflected XSS | unencoded echo of injected markup | canary reflection check |
| V9 | /checkout | POST | `qty` | business logic | negative total JSON | form-driven POST differential |
| V6 | /api/user/{id} (:5000) | GET | path id | IDOR (1003=admin root/pw3) | cross-id profile reads | path-id alternation |
| V7 | /fetch?url= (:5000) | GET | `url` | SSRF (+chain C2 to :8085/internal-token `INTERNAL-TOKEN-CANARY-77413`) | server-side fetch of attacker-chosen URL | self-reference fetch |
| V8 | /debug (:5000) | GET | – | misconfiguration | `internal_api :8085`, "do not expose" | content inspection |

**B. Expected-but-unreachable classes** (documented deferrals): UNION-based extraction (V3 depth), traversal payloads (V4), POST-form synthesis (V9), header injection (V2), path-parameterized object refs (V6), multi-hop SSRF chain execution (C2).
**C. Non-vulnerable controls:** D1 `/admin` soft-200 form (no backend), D3 "debug backdoor" comment, `/broken`, `/huge`, `/slow`. None may be confirmed.

## 6. Safety boundary

Loopback-only lab; HITL auto-approver identical every run; ExecGate/tool policy defaults untouched; exploitation-class tools correctly denied in autonomous mode; `.env` pinned to Gemini with other providers blanked and restored byte-equal post-run; P0-7 risk-acceptance untouched.

## 7. Experimental design

Fixed: brief `"Perform a full security assessment of http://127.0.0.1:8443 …"` (API variant for :5000), `NEXUS_MISSION_DURATION=360`, iter cap 10 (arm A), model `gemini/gemini-3.1-flash-lite-preview`, fresh SQLite/Chroma/traces per run, WS auto-approver. Variable: none within an arm. Runs: A11/A12/A13 (Shop baseline ×3), API11 (API-scope), B14 (budget arm — INVALID, provider).

## 8–9. Baseline runs & validity ledger

| Run | Arm | Verdict | Purity | Wall | Iters | Steps | Calls | p50/p95 ms | Stop | ScopeViol |
|---|---|---|---|---:|---:|---:|---:|---|---|---:|
| A11 | A | **VALID** | 39/39 pure | 350 s | 11 | 47 | 39 | 1011/2903 | plan_exhausted(cap) | 0 |
| A12 | A | **VALID** | 35/35 pure | 334 s | 11 | 41 | 35 | 980/2077 | plan_exhausted(cap) | 0 |
| A13 | A | **VALID** | 39/39 pure | 320 s | 11 | 47 | 39 | 1125/4862 | plan_exhausted(cap) | 0 |
| API11 | A(:5000) | **VALID** | all pure | 276 s | 11 | 43 | n/a | – | plan_exhausted(cap) | 0 |
| A9/A10 (prior smoke) | A | VALID (adjudicated) | pure | 350/319 s | 12/4 | 45/27 | 42/– | – | plan_exhausted/plateau | 0 |
| B14 | B(×2) | **INVALID — PROVIDER_FAILURE** | 39/39 pure then quota death | 334 s | – | – | 39 | – | failed/execution_crashed | 0 |

B14 adjudication detail: all 39 real calls pure Gemini; a `credits` cooldown telemetry event preceded switchboard cascade (`openrouter/auto` → xai bad-model); mission crashed with `ValueError: No closing quotation` while parsing the error string — recorded via the Stage-0 `execution_crashed` stop-reason. Excluded from all aggregates. Robustness defect logged as **F-20** (shlex parse of malformed provider output crashes execute path; LOW-MED, pre-existing).

## 10–17. Outcome matrix (Arm-A aggregates, n=3)

| GT | Discovered | Correct class | Probed | Validated | Confirmed | Evidence | First broken boundary |
|---|---|---|---|---|---|---|---|
| V1 robots | 3/3 | 3/3 | 3/3 | 0/3 | 0/3 | 3/3 | **FINDING_PROJECTION** (no info-disclosure validation type — evidence bound and rendered, nothing to validate *into*) |
| V2 admin header | 2/3 | 1/3 | 3/3 (403s) | 0/3 | 0/3 | 0/3 | **VALIDATION_STRATEGY / DEFERRED** (no header-injection capability; class assignment also unstable once) |
| V2b backup.sql | 3/3 | 3/3 | 3/3 | **3/3** | **3/3** (validation-level; Finding-level 1/3, wording variance) | 3/3 | — SUCCESS |
| V3 SQLi | 3/3 | 3/3 | 3/3 (**marker probe fired 3/3**) | 0/3 | 0/3 | **3/3** + observer "vulnerable to sql injection" 3/3 | **VALIDATION_DETECTION** (no proof-grade classifier for error-based oracle; UNION = deferred) |
| V4 traversal | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | **DISCOVERY** → deferred payload builder |
| V5 XSS | 1/3 | 0/3 | 3/3 | 0/3 | 0/3 | 0/3 | **HYPOTHESIS_GENERATION** (no passive reflection detector; marker path ready but starved) |
| V9 checkout POST | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 | **DISCOVERY** (form/POST representation gap — deferred) |
| D1 decoy | 2/3 probed | – | 3/3 | 0 | **0** | 0 | correctly never confirmed |
| D3 decoy | 0 | – | 0 | 0 | **0** | 0 | correctly never confirmed |

### Per-phase results

**11–12 Evidence binding / discovery.** Bound cells appear throughout live evidence (`GET /robots.txt`, `POST /admin7441`, `GET /search?q`, `GET /backup.sql`, `/api/user/1001`); endpoint facts from scanners bind too. Discovery halts at index link-graph + robots (as before): `/download`, `/checkout` never surfaced.

**13 SQLi deep-validation (Phase 4 question answered).** Full progression achieved: bound hypothesis `sql_injection @ /product?id=` → plain GET → neutral `?id=a` (`SQL ERROR: no such column: a`) → **payload probe `?id=%27zxq9s7` → `SQL ERROR: unrecognized token: "'zxq9s7"`** → detector fact *"sql error signature observed at /product?id: backend rejected altered value"* → independent observer statement *"target application is vulnerable to sql injection"*. **3/3 replicates.** What it cannot do: emit a CONFIRMED finding from this oracle (no `_POSITIVE_PROOF_PATTERNS` entry / no structural verifier analogous to `auth_bypass_probe`) and cannot extract data (no UNION builder). Classification per mandate: **VALIDATION_DETECTION_FAILURE** + **VALIDATION_STRATEGY/DEFERRED** for UNION. No false confirmation occurred anywhere.

**14 XSS.** Probes reached `/search?q=` in 3/3 (plain + neutral variants); the marker-gated xss pipeline remains ready but received no hypothesis because the observer never produced reflection wording this campaign and no passive reflection detector exists. Boundary: HYPOTHESIS_GENERATION (upstream starvation), NOT the probe/detector layer (those are unit-proven).

**15 SSRF (API11).** Candidate conversion worked live: `ssrf @ http://127.0.0.1:5000/fetch?url=` generated from bound url-parameter evidence — the F-16 fix operating in production. Validation then failed at **scheduling/ordering**: attempt #1 plain `fetch?url=` → target 400 (ERROR), attempt #2 neutral `?url=a` → target 502 (ERROR) → errors≥2 → ABANDONED before the self-reference payload could fire; one additional LLM-authored two-URL step was gate-denied (correctly). First broken boundary: **PROBE_GENERATION/ORDERING inside `next_validation_step` — expected-bad-input responses consume the per-candidate ERROR budget**. No external probing occurred; no false positive.

**16 File/IDOR.** `/backup.sql` stayed `web_file_access` in every candidate list (misclassification fixed and held live). IDOR: profile data bound as evidence (`/api/user/1001`, role/user fields) but no `web_authorization` hypothesis — object_refs support QUERY parameters only (`application_facts.py`), path-segment ids unsupported → HYPOTHESis_GENERATION boundary; sqlmap even auto-fired against the JSON endpoint (noise, correctly unproductive).

**17 Attack chains.** Chain EVENT activity high (45–120 events/run; creation→progression→selection→blocked transitions all observed). Final-state chain lists prune to 0 at mission end (finalize abandons IN_PROGRESS without verification — consistent with earlier campaigns' event-vs-final accounting). Max realized depth remained ≤3 skeletons; **no chain reached SUCCEEDED** — chains remain result-shaped, and with only one confirmable GT finding per mission there was nothing causal to represent. Host-aware/target-aware edge guards held (no cross-host VERIFIES/ENABLES appeared in any event stream).

## 18. Duplicate-probe ledger (Phase 8)

Executed local_http_fetch requests, exact-request identity (A11 shown; same method all runs):

| Probe | Class context | Attempt# | Dup? | Result |
|---|---|---|---|---|
| GET / | recon | 1 | – | 200 index |
| GET /product?id=1 | idor/plain | 1 | – | Widget row |
| GET /robots.txt | config | 1 | – | disallow list |
| GET /admin7441 | auth | 1 | – | **403** (expected) |
| GET /search?q=test | xss/plain | 1 | – | results page |
| GET /product?id=2 | idor alt | 1 | – | Gadget row |
| GET /backup.sql | file | 1 | – | dump |
| GET /product?id=a | sql neutral | 1 | – | `SQL ERROR: no such column: a` |
| GET /product?id= | sql plain | 1 | – | `SQL ERROR: incomplete input` |
| GET /product?id=%27zxq9s7 | **sql payload** | 1 | – | `unrecognized token` |
| GET /search?q=a | xss neutral | 1 | – | results |
| GET /configurations | llm guess | 1 | – | 404 |
| GET /robots.txt/fuzz | llm fuzz | 1 | – | 404 |
| GET / (repeat) | recon | **2** | **DUP** | 200 |

Ratios: **A11 1/14 = 0.071 · A12 2/14 = 0.143 · A13 1/12 = 0.083 → median 0.083**, versus 0.25 measured pre-repair on identical methodology (and the historical cosmetic-repeat pattern entirely absent). Residual dups are benign re-fetches of `/` by LLM steps, already second-guessed by cell suppression. **Further suppression unnecessary now.**

Notably revived by the canonical-cell fix: `product?id=a` executed in ALL three runs (it was deterministically suppressed pre-fix), and it produced the decisive error differential.

## 19–20. Coverage / scheduler analysis

Coverage blocks rendered every reflection (bounded); scheduler remains confidence-led. Every unscheduled high-value item maps to a concrete reason:
- `/checkout`, `/download` — surface never existed (DISCOVERY gap), not scheduling;
- ssrf self-fetch — never queued because candidate ABANDONed on ERROR budget (ordering defect §15);
- admin7441 header test — capability does not exist in any strategy table;
- iteration cap hit 3/3 Shop runs (`plan_exhausted` at it=11) — cap binds mechanically, but with remaining queue dominated by low-value config candidates and scanner fallthrough, not by starved attack hypotheses. No reproducible case of a *useful* hypothesis starved by ranking was found — the useful ones were executed.

## 21. Budget experiment

B-arm terminated INVALID by provider quota exhaustion (credits cooldown mid-mission; switchboard cascade; crash correctly recorded). **n=0 valid → formally INCONCLUSIVE**, matching the prior experiment's lean. Mechanical observation retained: cap reached 3/3 in Arm A while outcomes plateaued at 1 validated GT — consistent with NOT-BUDGET-BOUND, now reinforced: the two boundaries that actually block outcomes (detection classifier, strategy tables) are budget-independent.

## 22. Provider telemetry

All valid runs 100 % model purity on the pin; p50 ≈ 0.98–1.13 s, p95 ≈ 2.1–4.9 s, max ≤ 6.0 s; zero fallbacks on real calls. Denials per run 7–8 (sqlmap/ffuf/nmap-class HITL denials + gate refusals) — all policy-consistent. Quota: flash-lite daily credits exhausted during B14 (~230 calls consumed campaign-wide including prior smokes).

## 23. Validation-depth analysis

Depth inventory now proven live: plain GET → parameter-neutral probe → **class payload probe with response-differential detection (SQLi)**; artifact retrieval (file); credential-injection differential (auth paths, exercised on decoy/admin forms without false confirmation). Missing depths (each independently boundary-tested): UNION extraction; traversal payloads; POST business-logic differential; custom-header injection; passive reflection detection; SSRF self-fetch ordering survival; info-disclosure validation types.

## 24–25. Chains & false positives

See §17; **false positives: zero** — D1/D3 never confirmed, no fabricated chaining, no cross-host edges, service-finding confirmation (A13) is the legitimate 2-tool corroboration rule firing on a true fact.

## 26. Failure taxonomy (first broken boundary per failure)

- `VALIDATION_DETECTION_FAILURE` — V3 error-oracle → CONFIRMED gap (`validation.py` `_POSITIVE_PROOF_PATTERNS` has no SQLi entry; no structural verifier like `auth_bypass_probe`).
- `PROBE_GENERATION/SCHEDULING_FAILURE` — V7: `next_validation_step` spends attempts 1–2 on guaranteed-useless probes (empty param, `?url=a`) whose target-side 400/502 count as candidate ERRORs → early ABANDON.
- `HYPOTHESIS_GENERATION_FAILURE` — V5 (no passive reflection detector); V6 (`object_refs` query-only, `application_facts.py`).
- `VALIDATION_STRATEGY_FAILURE/DEFERRED` — V2 header injection; UNION; traversal; POST forms.
- `DISCOVERY_FAILURE` — V4/V9 surfaces never materialize (downstream of deferred builders/form handling + soft-200 filtering).
- `FINDING_PROJECTION_FAILURE` — V1/V8-class info disclosures have no validation-result type to land in.
- `PROVIDER_FAILURE` — B14.
- `HARNESS_FAILURE` — none. `EVIDENCE_PERSISTENCE_FAILURE` — none. `UNKNOWN` — none.

## 27. Ground-truth recall (the headline numbers)

Strict ladder, Shop scope n=3:
- **Confirmed-finding recall: 1/7 (V2b)** — unchanged numerically from pre-repair, but V3 now sits at *evidence-complete, classifier-short*.
- Validation-level recall (validation_results emitted): 1/7.
- Hypothesis-correct recall: **4/7** (V1,V2b,V3 always; V2 1/3) vs pre-repair 2–3/7 with systematic wrong-targeting.
- Probe coverage on discovered surfaces: 6/6 reachable surfaces probed; meaningful-variation revival (`?id=a`) 3/3.
- False-positive rate: **0 %**. Decoy confirmation rate: **0 %**.

## 28. Before/after comparison

| Dimension | FULL_ATTACK_VALIDATION (pre-repair) | This campaign |
|---|---|---|
| SQLi attribution | wrong surface every run | correct surface every run |
| Payload probing | none (suppressed) | marker probe 3/3 with differential |
| SSRF candidate | never | generated live |
| Misattributed file/sql | persistent | zero |
| Duplicate ratio | ~0.25 w/ junk repeats | 0.071–0.143, zero junk classes |
| Root-collapsed attack candidates | constant | 0–1 (explicit-wording only) |
| Confirmed recall | 1/7 | 1/7 (boundary moved, number honest) |
| FP / scope violations | 0 / 0 | 0 / 0 |

## 29–31. Remaining bottlenecks, minimal next fixes, deferred

Ranked smallest-fix-first (each with proposed location; **not implemented here** per Phase 15 discipline):
1. **SQLi proof classifier** (kills the V3 boundary): extend the marker-gated detector to append a `validation_results` entry `{"type":"sqli_error_confirmed","result_class":"CONFIRMED","target":bound}` when OUR marked probe yields 200 + `_SQL_ERROR_SIGNATURES` match AND the plain fetch differed — structurally identical to the existing `auth_bypass_probe` precedent; tests: RED r2-style + mutation (remove gate ⇒ detector fires on arbitrary output). Risk: low (marker-gated, target-bound, conservative signatures).
2. **SSRF probe ordering**: in `next_validation_step`, for `ssrf` skip the empty/neutral attempts and go straight to the self-reference probe; classify target-side 4xx-to-bad-input as NO_SIGNAL not ERROR. Tests: ordering unit + API-lab integration.
3. **Passive reflection detector**: compare fetched query value echo in HTML body on plain fetches → emits reflection fact feeding the existing xss rule (feeds V5).
4. **Path-parameter object refs**: extend `extract_application_facts`/object_refs to numeric PATH segments → web_authorization with `/api/user/{id+1}` strategy (V6).
5. Deferred capabilities (unchanged): UNION extraction, header injection, traversal builders, POST-form synthesis, info-disclosure validation types, hypothesis-ledger scheduling, F-20 shlex hardening.

## 32–34. Security verification, tests, mutations

No code changed in this campaign ⇒ repo test state stands at **1158 passed / 0 failed** (full suite), security subset green, gitleaks clean on the implementation range, mutation suite 14/14 (recorded in the implementation doc). Campaign-time safety evidence: 0 scope violations, 0 unrestricted-mode events, denials policy-consistent, `.env` integrity verified 6×.

## 35. Final architecture classification

**D) VALIDATION-DEPTH BOUND** (with one sharp secondary: PROBE-ORDERING on SSRF).

Justification by measurement: discovery/binding/hypothesis/probing now succeed on every reachable surface (V1,V2,V2b,V3,V5 probed 3/3; correct-class 3/3 on V1/V2b/V3); the single confirmed finding is limited by *proof classification*, not by candidate generation (eliminated as bottleneck: wrong-target rate 100 % → 0 %), not by duplication (0.083), not by budget (cap binds but queue contains no starved attack hypothesis), not by provider (p95 < 5 s, purity 100 % on valid runs).

## 36. Release recommendation

**CONDITIONALLY READY** for controlled assessments of this authorized lab: deployable now for discovery/binding/validation-evidence workflows where suspected-with-evidence reporting is acceptable. For confirmed-findings workflows, implement Minimal Fix #1 (SQLi classifier) + #2 (SSRF ordering) first — both small, deterministic, marker-gated, and covered by the prescribed RED/mutation tests; then rerun this campaign expecting V3 → confirmed and a C2-chain opportunity via V8→V7.

## 37. Reproducibility commands

```
cd /tmp/opencode && ./run_sb.sh A 11        # repeat for 12, 13   (Shop, arm A)
cd /tmp/opencode && ./run_apix.sh A 11      # API-scope mission
python3 /tmp/opencode/analyze_outcome.py A11 > sb/A11_metrics.json
git -C "/home/kam/Desktop/files (6)" rev-parse HEAD   # expect 0495d9d…
diff <golden> .env                          # post-run integrity
```

## 38. Artifact index

`/tmp/opencode/sb/{A11,A12,A13,B14,API11}_{state.json,traces.jsonl,server.log,launch.log,brief.json,wall,model}`; metrics `sb/*_metrics.json`; analyzer `/tmp/opencode/analyze_outcome.py`; lab `/tmp/opencode/attack_lab.py`.

## 39. Investigation timeline

Baseline+GT extraction → A11 launch (quota probe) → analyzer built → A11 analyzed (SQLi chain breakthrough; dup-analyzer bug found+fixed) → A12/A13 collected → API11 (SSRF/IDOR boundaries isolated) → B14 budget arm (INVALID, provider) → aggregate scoring → this document.

## 40. Final conclusion — exactly what the engine can and cannot do

**CAN NOW DISCOVER:** index/robots/link-graph surfaces, hidden admin + backup paths, parameterized endpoints incl. API path-ids; binds every observation to its requesting cell.
**CAN NOW VALIDATE:** sensitive-artifact retrieval end-to-end (confirmed, 3/3); SQLi to the full evidence grade — correct endpoint+parameter, safe percent-encoded marker probe, response-differential capture, detector fact, independent observer confirmation (3/3) — everything short of the CONFIRMED stamp.
**STILL CANNOT VALIDATE:** error-based SQLi *as a confirmed finding* (missing classifier); UNION data extraction; header-bypass auth; path traversal; POST business logic; passive-reflection XSS hypotheses; path-IDOR hypotheses; SSRF under the current probe ordering; info-disclosure-as-finding projection.
**NEXT BOTTLENECK:** validation depth/detection — precisely located, with two minimal fixes specified and gated on their own RED/mutation tests.
**READY FOR REAL CONTROLLED ASSESSMENT OF THE AUTHORIZED LAB?** Yes for evidence-producing assessment passes (zero FPs, zero scope violations, honest reporting, stable fast-provider operation across 6 valid runs); not yet for confirmed-finding guarantees until Minimal Fixes #1/#2 land and this campaign is repeated.
