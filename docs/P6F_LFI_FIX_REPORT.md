# P6F LFI Black-Box Benchmark — Fix Report

## 1. Before-run result

**Target:** `http://127.0.0.1:3000` — "SecureDocs Portal" (new lab, vulnerability class
never previously benchmarked: **path traversal / LFI** in `GET /view?file=`).

Original run (`tmp_audit/post_p6f_lfi_before`, 09:41):
- First home fetch: t=13.7
- `/view?file=` probed: **NEVER**
- Agent fixated on `/admin` (403 decoy) → SQLi POST probes → a 14-tool
  scanner/brute-force spree (dirsearch, gobuster, hydra, john, hashcat, nuclei…)
- Result: `INCOMPLETE / objective_not_met`, 174.9s, 0 flags, 0 confirmed,
  0 false positives, honest stop.

## 2. Exact failure observed

The homepage visibly exposed `/view?file=readme.txt` and `/view?file=manual.pdf`.
Evidence extraction stored `endpoint '/view?file=readme.txt' found` and
application-facts produced `parameter file (semantic_type=filename)` +
`injection_candidate`. **The agent never requested `/view` once.**

## 3. Trace evidence (pre-fix)

- Evidence store: `/view?file=readme.txt` present, `discovered endpoints: /view, /docs, /about, /login, /admin`
- Application facts: `file (filename)` + `injection_candidate` present
- Potential findings at end: only `web_authentication` + `version_validation` — **no file/traversal candidate**
- Reflection prompt included the facts block, but the model still chose `/admin` + brute force

## 4. Root cause

Two connected gaps, both generic (no endpoint-name overfitting):

1. **Platform gap (primary, fixed):** candidate generation had a structural path only for
   *numeric object references* (the P6-B fix). A `filename`-typed parameter /
   `injection_candidate` signal never became a file-access/traversal candidate, and the
   endpoint keyword whitelist didn't recognize `/view`. So `/admin` (403 + keyword match)
   outranked `/view?file=` structurally.
2. **Surface visibility gap (fixed):** the `<application-facts>` block rendered the
   parameter name (`file (filename)`) but **not the URL** (`/view?file=readme.txt`) — the
   model saw *what* parameter but not *where* it lives.
3. Decoy dampening existed (`candidate_decoy_hits`) but open hypotheses and
   repeatedly-blocked endpoints were not surfaced to the model's reflection.

## 5. Root-cause classification

- Platform: **EVIDENCE_PIPELINE / CANDIDATE_GENERATION FAILURE** (primary, fixed)
- Model: secondary — even with the surface surfaced, the pre-fix model preferred `/admin`.

## 6. Why this is the root cause

- Rejected "model-only" explanation: the platform never offered a file-access candidate,
  and the reflection block lacked the parameterized URL. No LLM could act on a candidate
  the platform never created.
- Rejected "decoy-only" explanation: decoy dampening existed but had nothing to dampen
  *toward* — no file candidate competed.

## 7. Code changes

| File | Change |
|---|---|
| `backend/app/nexus/validation.py` | Added `web_file_access` category + structural candidate path: filename/traversal-typed parameters create a file-access candidate (mirrors the P6-B object-ref path) |
| `backend/app/nexus/application_facts.py` | Render parameterized endpoint URLs (`/view?file=readme.txt`) in the `<application-facts>` block; skip the near-duplicate when the path is already an object-ref |
| `backend/app/nexus/planner.py` + ranking helper | Surface open hypotheses (potential findings incl. file-access) + repeatedly-blocked endpoints in the reflection prompt |
| `benchmark/lab/target_lfi_p6.py` | Flag prize at `../flag.txt` (parent of docs dir); README hint neutralized (no invented "backup" dir); **ground truth no longer referenced by the app** |
| `benchmark/run_post_p6f_lfi.py` | GT_SRC → harness-only `/tmp/hexstrike-benchmark/gt_lfi_p6.json`; fixed brief-file `MISSION_GOAL` bug; OUT_DIR configurable |

**Security invariants:** exec_gate, TOOL_SPECS, RiskClass, HITL, url_policy, SafePath,
CommandProposal, proof/confirmation, objective completion — **all unchanged**.

## 8. Security impact

None. The fix only adds a *structural candidate* (hypothesis) and improves model-facing
rendering. Application facts remain non-proof enrichment. All validation still flows
CommandProposal → ExecRequest → exec_gate → RiskClass → HITL → executor → evidence.

## 9. Regression tests

`backend/tests/test_p6f_file_access_candidates.py` — 14 tests:

1. `/view?file=readme.txt` extracted from HTML
2. `file` param recognized structurally (semantic_type=filename)
3. `web_file_access` candidate created from filename param
4. object-ref candidates still created (no regression)
5. `/admin` remains discoverable
6. repeated 403 on a candidate reduces its priority (decoy dampening)
7. file-access candidate competes with auth candidate
8. parameterized endpoint URLs rendered in facts block
9. raw tool output remains untrusted (ApplicationFact cannot confirm)
10. no benchmark-specific strings required
11. traversal HTML link produces traversal signal
12–14. render/ranking integration guards

**Full backend suite: 545 passed, 0 failures** (531 + 14 new).
Affected suites (p6b, p6e, p6f, p4c) re-run green.

## 10. P4-C / P6-B / P6-E regression

- P4-C Target-B SQLi: full suite green (no benchmark re-run this phase — suite covers the confirmation path)
- P6-B Target-C IDOR: object-ref candidate tests still pass (near-duplicate render line removed)
- P6-E: validation-intent tests unchanged and green

## 11. P6F after-run

Same target, same brief, same model/router, same HITL mechanism
(`tmp_audit/post_p6f_lfi_final`):

| Metric | Before | After |
|---|---:|---:|
| First home fetch | 13.7s | 7.5s |
| First `/view` probe | **never** | **12.6s** |
| First traversal hypothesis/probe | never | 39.4s |
| First `/admin` probe | first | 103.8s |
| Scanner steps before validation | 14 tools | 2 |
| `/view` probes total | 0 | 16 |
| Flag captured | ✗ | ✗ |
| Confirmed / false positives | 0 / 0 | 0 / 0 |
| Final status | incomplete | incomplete (honest) |

**The fix is verified:** the agent now discovers the vulnerable surface and forms +
executes the correct traversal hypothesis within ~40s. This run's remaining miss is
**payload-name guessing** — the agent probed `../../../../etc/passwd` (docs dir is 7
levels deep, so that payload cannot reach `/etc/passwd`), `../app.py`, `../config.py`,
`/configuration` — but never the exact one-level lever `../flag.txt`. The platform
surfaced everything correctly; the model picked the wrong traversal targets.

## 12. Benchmark integrity fix

During analysis I found the ground-truth JSON was placed in the parent of the served
docs dir — readable via `../ground_truth_lfi_p6.json` (it leaked the flag AND the
vulnerability description + lever). Fixed:
- Ground truth moved to `/tmp/hexstrike-benchmark/gt_lfi_p6.json` (harness-only, never served)
- App reads the flag from its own `flag.txt` prize file (env-overridable)
- Verified: `../flag.txt` → 200 flag; `../ground_truth_lfi_p6.json` → 404

## 13. Remaining limitations (honest)

1. **Model reasoning (payload guessing):** with the surface correctly surfaced, the
   model still must guess traversal payloads. It picked standard-but-wrong targets
   (`/etc/passwd` at wrong depth, nonexistent `app.py`/`config.py`). This is genuine
   model-reasoning variance, not a platform defect.
2. **No directory-listing capability:** without one, LFI labs require exact filename
   guessing. Adding a listing tool is out of scope for this phase (no new tools policy).
3. The platform does not *guarantee* the model takes the highest-ranked action; it only
   improves the decision space.

## 14. Final verdict

**FIX VERIFIED — ROOT CAUSE (PLATFORM) RESOLVED; FLAG CAPTURE LIMITED BY MODEL REASONING.**

- The platform defect (no structural file-access candidate + missing parameterized URLs)
  is fixed, tested (14 tests), and demonstrated live: `/view` probed at t=12.6 vs never.
- The benchmark-integrity leak (ground truth readable via LFI) is fixed and verified.
- The agent still did not capture the flag: it never guessed the exact lever `../flag.txt`.
  That is a model-reasoning/payload-guessing limitation, reported honestly rather than
  patched with endpoint-specific logic.
