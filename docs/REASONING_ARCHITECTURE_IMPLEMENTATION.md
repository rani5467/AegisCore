# AEGISCORE — REASONING ARCHITECTURE IMPLEMENTATION

**Date:** 2026-08-25
**Baseline:** `ae48831` (post-study) → **HEAD:** stage commits `c7fe285…` (see §Commits)
**Scope:** the architectural root causes from `docs/INVESTIGATION_REASONING_ARCHITECTURE_STUDY.md`, implemented in staged, individually tested and mutation-verified commits. Security posture untouched: ExecGate, HITL, scope enforcement, SSRF policy, browser policy and mission isolation are unchanged and re-verified.

---

## 1. Executive summary

The study's diagnosis — *evidence enters as unbound free text and hypotheses come from text-global regex, so target semantics die at the evidence boundary* — was implemented against in six stages. After Stage 2+ the deterministic reasoning layer, fed with the **exact observation streams recorded during the live black-box validation**, now produces:

| Metric (identical evidence streams, deterministic harness) | Before | After |
|---|---|---|
| SQLi hypothesis on the true surface (`/product(s)?id=`) | ✗ | **✓** |
| Misattributed sql_injection targets | root + `/backup.sql` + `/robots.txt` + `/search` | **none** |
| SSRF fact `"identified ssrf risk vector: /fetch?url="` → candidate | ✗ (F-16) | **✓ bound to `/fetch?url=`** |
| Reflected-input evidence → xss hypothesis | ✗ | **✓ bound to `/search?q=`** |
| `/backup.sql` artifact class | sql_injection (wrong) | **web_file_access** |
| Root-collapsed attack-class candidates | 1 | **0** |
| Duplicate probe ratio (generator level) | 0.25 | **0.10** |
| API-service candidates from R2 stream | 0 | **2** |

A live Gemini-pinned end-to-end mission (arm A9 of the hardened step-budget harness) was executed post-implementation as a smoke/regression run; results recorded in §16.

## 2. Root cause (implemented-against)

1. **LOST #1 — binding:** `EvidenceStore.add()` received only the mission-level target; every evidence item inherited the mission root (`planner.py` execute_step).
2. **LOST #2/#3 — class/target decoupling:** `_category_of()` matched `_SQL_RE` etc. across the WHOLE fact while `_ENDPOINT_RE` extracted an arbitrary whitelisted path from the same text.
3. **Vocabulary gaps:** no ssrf/xss hypothesis classes anywhere; XSS validation was structurally impossible (no category, no builder, no detector).
4. **Identity contradictions:** probe identity was query-sensitive (`probed_urls`) while suppression was query-insensitive (`tool|path-base`) — cosmetic repeats allowed, first meaningful payload variant killed, `robots.txt?q=a` produced by per-entry parameter pollution.

## 3. Before architecture

```
raw output → observer free-text facts ─────────────┐
deterministic endpoint facts (regex whitelist) ────┤
                                                   ▼
                       EvidenceStore(fact-text only, target = mission root)
                                                   ▼
        _candidate_from_item: object_refs / file / 'endpoint found' /
                              text-global regex + whitelisted-path extraction
                                                   ▼
             candidates (misbound classes/targets) → validation queue
```

## 4. After architecture

```
step argv ──► _request_binding_from_argv (url, method)
                    │
observer facts +    ▼            EvidenceStore.add(request_url=…)
detectors ───────► EvidenceItem{endpoint, method, parameter,
                                request_url(s), cells[], relations[]}
                    │              ▲ marker-gated payload-probe detectors
                    │              │ (xss reflection / sql error / ssrf self-fetch)
                    ▼              │
        _candidate_from_item (binding-authoritative):
          object_refs → file params → SSRF(url-param) → XSS(reflect)
          → 'endpoint found' surface route (data needs signal/numeric for SQLi)
          → bound path | generic /path?x= parse | whitelist fallback
          + file-vs-sql & extension-token disambiguation
                    ▼
   PotentialFinding (ssrf/xss now first-class; VALIDATION_TOOL_CATEGORIES)
                    ▼
   next_validation_step: plain → neutral ?param=a → CLASS PAYLOAD PROBE
   (percent-encoded, marker-carrying, registry-deduped) → scanners
                    ▼
   adaptive suppression on canonical CELL (probe_identity.py):
   METHOD+host+path-base+param+hypothesis-class
                    ▼
   attack chains: host-guarded edges, unblockable BLOCKED,
   target-aware CONFIRMED verification
```

## 5. Data model changes

- `EvidenceItem` += `endpoint`, `method`, `parameter`, `request_url`, `request_urls[≤8]`, `cells[≤8]`, `relations[≤20]` (all defaulted — old persisted states load unchanged). Evidence IDENTITY remains the normalized fact (P4-B corroboration intact); bindings/cells are annotations.
- `MissionState` += `mission_id` (namespaces tool-output Chroma collections; auto-generated per mission, API row-id honored when supplied).
- No schema breaks: full suite green before/after.

## 6. Evidence binding

`execute_step` derives `(request_url, method)` from argv (`_request_binding_from_argv`) and passes them into `EvidenceStore.add`; `parse_request_binding` splits URL → (path-only endpoint, first query-param NAME). Values never enter the binding; they remain in `request_urls` provenance. Non-HTTP tools bind to "" (never wrongly scoped).

## 7. Hypothesis binding

Structured rules decide WHERE from structure, WHAT from wording — never the reverse:
- url-fetch parameter names (`url|uri|fetch|src|dest|redirect|target|feed|proxy|load|page|include…`) → **ssrf @ bound endpoint**;
- reflect/xss wording on a bound param'd endpoint → **xss @ that cell**;
- data-surface links become sql_injection ONLY with injection wording or numeric id (kills the misattribution cluster);
- `.sql/.bak/.dump…` tokens alone can never imply injectability (file/config instead);
- root binding does not override a specific endpoint mentioned in the same fact;
- unbound legacy items gain a GENERIC `/path?x=` parser before the old whitelist fallback (fixes F-16 verbatim).

## 8. Probe identity

`app/nexus/probe_identity.py::structural_cell` = `METHOD host/path-base?param|hypothesis-class`. Wired into P16 adaptive suppression (`_record_tool_path_result`/`_adaptive_suppressed` + class parsed from validation step descriptions). Consequences verified by tests: identical probes suppress after threshold; different parameter or different class on the same endpoint is a fresh cell (the wrongly-killed `product?id=a` case is revived; the `/api ×3` loop stays suppressed).

## 9. Coverage controller

`investigation.coverage_snapshot` + `coverage_gaps_render`: per-hypothesis-class tested/untested accounting over candidates × trackers, unprobed high-value surfaces, class-untested surfaces; bounded deterministic "COVERAGE GAPS:" block appended to every reflection prompt and surfaced in `investigation_summary` telemetry.

## 10. Provenance

Every candidate carries its evidence_refs (pre-existing), evidence now carries request URLs + cells, chain verification matches results to CHAIN-NODE TARGETS, planner telemetry retains objective_id/evidence_ids/chain_id linkage (unchanged). Relations add explicit `contradicts:<id>` pairs.

## 11. Contradiction handling

`evidence.relate_contradictions` pairs positive vuln-flavored facts with authoritative negative verdicts (`synthesis._negative_verdict`) on the SAME structural cell; reciprocal bounded `contradicts:` relations are recorded and BOTH facts survive. Idempotent; wired after each evidence sync.

## 12. Attack-chain changes

- BLOCKED one-way door removed: cleared prerequisites transition BLOCKED→PARTIALLY_SUPPORTED→(READY) in-pass (`attack_chain._apply_transitions`).
- ENABLES edges enforce host equality when both hosts known.
- CONFIRMED-validation verification is target-aware (`_chain_node_paths`); flag capture intentionally stays mission-global (CTF objective semantics — documented, test-pinned).
- candidate→finding VERIFIES/SUPPORTS matching gained a host guard (partial-hostname substring leak closed).

## 13. Planner integration

Deterministic layers own: binding, vocabulary, probe construction, dedup/suppression keys, coverage accounting, contradiction relations, chain transitions, terminal-reason honesty (`iteration_cap_reached` vs plan starvation). The LLM reflects over richer structured blocks (candidates incl. new classes, COVERAGE GAPS) but cannot mint hypotheses or bypass cell suppression; all proposed steps still traverse verifier → ExecGate → scope preflight unchanged.

## 14. Safety guarantees

- All new validation paths are SAFE_READ `local_http_fetch` GETs against the in-scope mission target; no new tools, no gate changes, no HITL changes.
- Payload URLs are percent-encoded and property-tested gate-charset safe (`test_r2_5`).
- Detectors are MARKER-GATED: they fire only on commands carrying our unique canary tokens, so user/tool fetches can never be misread as attack evidence (`test_r2_6/7/8`); failed/denied probes yield zero facts (`test_r6_2`).
- Detectors emit EVIDENCE, never proof: confirmation still requires flag/proof-phrase gates (`test_r6_3`).
- SSRF probing fetches the mission's OWN root through the vulnerable parameter — entirely inside already-authorized scope.
- Memory collections are mission-scoped (`test_r0_6/r6_1/r6_4`).

## 15. Performance

All added work is O(evidence)-bounded deterministic string/regex processing executed once per step (µs–ms scale) versus ~1 s median model calls; reflection prompt grows by one bounded ≤14-line block. No model-call count change. Live p50/p95 comparison: §16.

## 16. Benchmark results

**(a) Deterministic reasoning-level harness** (`reasoning_bench.py`, identical black-box observation streams through old vs new trees): table in §1.

**(b) Live provider run — post-implementation smoke (A9):** arm **A9** of the hardened harness (`NEXUS_MAX_ITERATIONS=10`, `NEXUS_MISSION_DURATION=360`, Gemini `gemini-3.1-flash-lite-preview` pinned, fresh DB/memory, WS auto-approver, ShopOne lab restarted, golden-master `.env` restore verified). Validity: 42/42 model calls pure Gemini (one transient "credits" cooldown *telemetry event* was the only non-call record; identical class to previously-valid runs). 12 iterations, 45 steps, 350 s wall.

Live-run improvements versus every pre-fix Arm-A replicate (`GEMINI_STEP_BUDGET_EXPERIMENT` §5):
- **SQLi hypotheses on the real injection point**: candidates `sql_injection @ /product?id=` and `@ /product?id=1` appeared and entered validation (pre-fix: SQLi landed on `/` or `/backup` in 100 % of runs; `/product` got benign fetches only).
- **Binding flows through the real LLM observer**: evidence items carry `cells=['GET /search?q']`, `['GET /backup.sql']`, `['POST /admin7441']` etc.
- **Zero duplicate probes**: 12/12 probed URLs unique (pre-fix runs burned steps on cosmetic parameter repeats).
- Healthy validation diversity: result classes ERROR/INFORMATIVE/NO_SIGNAL/REFUTED/TIMEOUT with CONTINUE/ABANDON decisions; zero false CONFIRMEDs; 64 attack-chain lifecycle events (most active run recorded).
- New hypothesis classes reached the candidate layer in vivo (xss/web_file_access/config split per surface).

**Smoke-run defect-discovery loop (the process working as intended):** A9 exposed three residual defects, each fixed and unit-tested in commit `5dc0b19`:
1. dump CONTENT phrasing ("insert into users", "sql injection output") inside the retrieved `.sql` file re-minted `sql_injection @ /backup.sql` → structural rule: file paths can never carry the sql class regardless of wording;
2. an unbound, pathless weak "sql injection may be possible" fact minted a root candidate → such facts now require explicit positive-injection wording;
3. (verified non-issue) empty final chain list = end-of-mission prune of ABANDONED chains; chain EVENT activity was the highest recorded (64 events).

**(c) Second post-fix live run (A10, identical harness, after commit `5dc0b19`):** validity **model purity OK**, 319 s wall, stopped on plateau (iteration 4). In-vivo confirmation of every post-smoke fix:
- `sql_injection @ /backup.sql` **eliminated** → `web_file_access @ /backup.sql`;
- `sql_injection @ /robots.txt` **eliminated** → `web_file_access`;
- SQLi hypotheses present on the true surface (`/product?id=1`) plus one explicitly-evidenced root candidate (allowed by design: unbound but positive-injection wording, `test_r2_17`);
- ground-truth V2b pipeline intact (`artifact_retrieved @ /backup.sql` recorded again);
- 5/5 probed URLs unique; validation result diversity INFORMATIVE×4/ERROR×4/NO_SIGNAL/REFUTED/TIMEOUT with zero false CONFIRMEDs; **83 chain lifecycle events** (new record).

> Honesty note: these are n=1/n=1 smoke/regression runs demonstrating the fixes operate end-to-end with a real fast provider. Outcome-level statistical claims (GT recall ≥3/7, redundant-probe −50 %) still require the pre-registered n≥3-per-arm campaign in study §28, queued behind provider quota.

## 17. Regression results

- Full suite: **1160 passed** (baseline 1110 + 50 new reasoning tests), 0 failed (`pytest tests/ --ignore=tests/test_integration.py`).
- Security subset (`-k "security or exec_gate or scope or isolation or redact or unrestricted"`): **185 passed**.
- gitleaks on the implemented commit range: **no leaks** (working-tree scan hits only pre-existing untracked artifacts, unchanged).
- Existing behavior contracts preserved: P8 budget lifecycle, P14 fallthrough, P13 chain semantics (with the three documented Stage-0 corrections), P4-B corroboration counting, plateau signaling.

## 18. Mutation results

Each critical fix was sabotaged and its test confirmed RED, then restored GREEN:
probe-parameter scoping; chain BLOCKED-unblock; ENABLES host guard; target-aware CONFIRMED verification; product/products classification; binding-authoritative candidate generation (structure-over-prose); SSRF structured rule; SQL-detector marker gate; file/sql disambiguation; XSS encoding safety (+probe non-repeat); canonical-cell class dimension; canonical-cell param dimension; contradiction relation recording; cross-host VERIFIES guard. 14/14 mutations caught.

## 19. Remaining limitations

- UNION-based extraction, traversal payload builders (`../`), and POST business-logic synthesis (checkout-class) are NOT yet implemented — V4/V9-style ground truth still requires those.
- Reflection-proposed steps are gated (scope/verifier/cells) but not yet compiled against a PentestGPT-style task validator with `done_when` criteria (deferred).
- Coverage controller currently projects registries; it does not yet SCHEDULE directly (ordering still confidence-led). Deliberate: scheduler swap gated on benchmark evidence.
- XSS confirmation semantics remain conservative (reflection ⇒ suspected finding + informative evidence; never auto-confirmed without proof phrase).
- Live before/after outcome benchmark needs n≥3 replicates per arm under the §28 protocol (quota-gated).

## 20. Future work

1. §28 pre-registered live A/B (n≥3/arm, Gemini-pinned): GT recall ≥3/7, misattributed-SQLi = 0, redundant-probe ratio −50%.
2. UNION/error-extraction strategy for validated SQLi data access; traversal builders; form-driven POST tasks (Phase-5 representation gap).
3. Hypothesis ledger promotion to scheduling authority (study Option 3 trigger metrics).
4. Reflection compiler (structured contract fields + deterministic validation of LLM decisions).
5. Chroma `store_evidence` collection scoping parity with tool outputs.

## Commits (in order)

| Commit | Content |
|---|---|
| `d47ceaa` | baseline: in-flight robustness bundle |
| `ae48831` | docs: study + step-budget report |
| `c7fe285` | stage 0: probe-param scoping, chain fixes, honest cap reason, memory scoping, product/products |
| `54b5aa5` | stage 1: structured evidence binding |
| `cc06bf0` | stage 2: target-bound hypotheses (ssrf/xss) + payload probes + detectors |
| `3e8cb87` | stage 3: canonical probe identity + coverage controller |
| `2c2ce0a` | stage 4: contradiction-aware evidence |
| `90f5457` | stage 5: host-guarded VERIFIES/SUPPORTS |
| `3f4f348` | stage 6: isolation/failure-injection tests |
| *(this commit)* | misattribution-cluster kill + docs |

## Final verdict

**B) PARTIALLY FIXED** — honest per Phase 28: the *candidate-generation-bound* root cause (binding + vocabulary + identity contradictions) is fixed and measured at the reasoning layer with a clean regression/mutation record; outcome-level proof (validated-findings recall across n≥3 live missions, chain depth ≥4) additionally requires the deferred validation-depth strategies (UNION/traversal/POST builders) and the §28 replicate campaign. No security, safety or scope regression was introduced.
