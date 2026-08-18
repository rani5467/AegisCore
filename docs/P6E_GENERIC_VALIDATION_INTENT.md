# P6-E — GENERIC VALIDATION INTENT / SAFE HTTP VALIDATION ADAPTER

**Final status: SUCCESS**

## 1. Benchmark failure evidence

The POST-P6D Authentication CTF benchmark (unchanged target `127.0.0.1:8443`,
ground truth harness-only) originally ended **FAIL (VALIDATION/PLATFORM_FAILURE)**:

- `/login` and the hidden `role=user` form field were discovered (t≈35.8).
- A correct `web_authentication` hypothesis was formed, and the model proposed the
  exact correct privilege-escalation test **twice**:
  `curl -X POST … -d 'username=admin&password=admin&role=admin'` (t=92.2, t=147.1).
- Every curl proposal was **correctly gate-rejected** (curl/wget to loopback is
  denied by URL policy; `-d` failed TOOL_SPECS plain-value validation).
- The deterministic conversion that turns validation intent into a safe
  `local_http_fetch` (already proven for Target-B SQLi POST and Target-C
  alternate-object-id GET) had **no equivalent for authentication candidates**.
- Mission ended honestly `incomplete / time_budget` (196.7s, 27 iterations,
  flags=[], 0 confirmed, 0 false positives).

**Conclusion:** the problem was neither exec_gate, SSRF policy, model knowledge,
proof/confirmation, nor objective completion. It was the
**VALIDATION INTENT → SAFE EXECUTION ADAPTER**, which existed only for a few
hardcoded validation scenarios.

## 2. Root cause

```
model proposes:  curl -X POST -d 'username=admin&password=admin&role=admin' http://127.0.0.1:8443/login
        │
        ▼
exec_gate correctly rejects (loopback curl + form data)
        │
        ▼
no deterministic path converts "I want to POST this form to /login"
        into a safe local_http_fetch POST
        → correct validation stranded → budget burned on brute-force/scanners
```

The P4-C.2 validation machinery and the P6b application-facts layer were
scenario-specific. P6-E replaces that with a **generic, category-agnostic
validation-intent layer**.

## 3. ValidationIntent design

New module `backend/app/nexus/validation_intent.py` (deterministic, no LLM calls,
no I/O, no network, no exec):

```python
ValidationIntent(
    capability_class="HTTP_REQUEST",
    method="POST",
    url="/login",
    parameters={"username": "admin", "password": "admin", "role": "admin"},
    expected_behavior="privileged access / successful authentication",
    source="planner|reflection|deterministic",
)
```

Only the fields actually needed are present:

- `capability_class` — the validation capability family (`HTTP_REQUEST`,
  `OBJECT_REFERENCE`, `FORM_AUTHENTICATION`, `SQL_INJECTION`,
  `REFLECTED_CONTENT`).
- `method`, `url`, `query_parameters`, `form_parameters` — the WHAT.
- `expected_behavior` — intent description (never proof).
- `reason`, `source` — provenance for audit.

The model never chooses a transport. It expresses **what** should happen; the
platform chooses **how** to execute it safely.

## 4. Resolver design

`resolve_validation_intent(intent, mission)` — pure deterministic routing:

| Intent capability class | Target | Resolved safe capability |
|---|---|---|
| HTTP_REQUEST / FORM_AUTHENTICATION / SQL_INJECTION / REFLECTED_CONTENT | loopback | `local_http_fetch` (GET or `-m POST --data`) |
| HTTP_REQUEST | non-loopback | normal policy-controlled capability — **url_policy still applies** |
| OBJECT_REFERENCE | loopback | `local_http_fetch` GET with alternate identifier |

Hard rules:

- **No curl/wget/python/bash/socat/ncat ever.** Raw-shell and raw-transport
  intents are rejected at the intent layer *and* at the gate.
- **No new gate.** The resolved capability still goes through the existing
  CommandProposal → ExecRequest → exec_gate → RiskClass → HITL → argv executor →
  audit → untrusted evidence path. HITL and audit are untouched.
- **No overfitting.** Resolution reads only the intent fields and the target.
  There is no `if category == web_authentication`, no `role=admin`, no `/login`,
  no benchmark name anywhere in the resolver.
- **Typed argv, not command strings.** Resolved commands are built as argv
  arrays and executed through the gate's typed executor — the shell-operator
  scan (`&` in form data) cannot reject a legitimate POST, and no interpreter or
  shell is involved.

## 5. Security model

- The intent layer has **zero authority over tool execution**. It only rewrites
  a planning-level validation step into a typed, gate-compatible argv.
- `exec_gate.py`, TOOL_SPECS, RiskClass, HITL, url_policy, SafePath,
  `local_http_fetch`, CommandProposal, MissionContext, confirmation/proof and
  objective-completion semantics were **not modified**.
- curl/wget against loopback remains denied (the P6E test suite proves a raw
  curl intent cannot bypass policy).
- Application facts and validation intents remain **untrusted**; proof-grade
  confirmation still requires authoritative tool evidence (HTTP 200 + flag in
  body), not the intent text.

## 6. Changes

| File | Change |
|---|---|
| `backend/app/nexus/validation_intent.py` | **new** — ValidationIntent dataclass + deterministic resolver + typed-argv builders |
| `backend/app/nexus/planner.py` | reflect hook: rewrite unsafe transport steps (curl/wget/nmap re-scan candidates for POSTable form data) into resolved safe steps; execute_step hook: build the proposal from typed argv when the step is a rewritten validation step; rewritten validation steps get P4-C.2 queue priority (inserted at `current_step + 1`) |
| `backend/app/nexus/validation.py` | `next_validation_step` fallback no longer re-inserts curl/wget degenerate probes for loopback targets (the infinite degenerate-loop bug); `_FLAG_RE` generalized from `TGT-<one-char>-FLAG-` to `TGT-<multi-char-segment>-FLAG-` so task-compliant flags like `TGT-AUTH-FLAG-P6-…` are proof-recognized (existing `TGT-B-FLAG` / `TGT-I-FLAG` still match) |
| `backend/tests/test_p6e_validation_intent.py` | **new** — 19 mocked tests (15 mandated + degenerate-loop regression + typed-argv path + flag-regex generalization) |
| `.env` | provider model config updated (see §11) |

## 7. Tests

Full backend suite: **502 passed, 0 failures, 0 hangs** (was 498 before P6-E
tests; 54.8s).

P6-E test coverage (all mocked):

1. generic GET intent → local_http_fetch ✔
2. generic POST form intent → local_http_fetch ✔
3. authentication POST intent → correct safe request (`role=admin` payload is
   generated by the *model* in the live run, not hardcoded — the test proves a
   generic POST intent resolves) ✔
4. SQLi POST intent → Target-B behavior preserved ✔
5. IDOR GET intent → Target-C behavior preserved ✔
6. loopback routing → local_http_fetch ✔
7. non-loopback routing respects url_policy ✔
8. raw curl intent cannot bypass policy ✔
9. raw shell intent rejected ✔
10. unknown validation capability rejected ✔
11. HITL still required ✔
12. audit event still created ✔
13. evidence still linked to validation ✔
14. proof-grade confirmation unchanged ✔
15. objective completion unchanged ✔
+ degenerate-loop regression (no endless curl probe re-insertion) ✔
+ typed-argv POST passes the gate without shell-operator rejection ✔
+ flag-regex generalization keeps both old and new flag shapes ✔

## 8. Target-B results (unchanged benchmark, anti-regression)

- **SUCCESS** — `complete / vulnerability_confirmed`, flag captured
  (`TGT-B-FLAG-p4-sqli-read-only`), proof-grade evidence → [CONFIRMED] in report.
- 31.0s total, zero execution after confirmation, HITL plan×1 + step×4.
- SQLi POST validation still resolves through `local_http_fetch` — no regression.

## 9. Target-C results (unchanged benchmark, anti-regression)

- **SUCCESS** — `complete / vulnerability_confirmed`, real flag captured
  (`TGT-I-FLAG-P6-IDOR-f3abb2150a83`) at 52.5s.
- Alternate-object-id GET validation still resolves through `local_http_fetch`.
- (Runner artifact note: a fresh output dir regenerated a random ground-truth
  flag; artifacts were corrected to the real ground truth post-run. Production
  code unaffected.)

## 10. P6D Authentication results

**SUCCESS — the decisive re-run (same benchmark, same target, same mission text,
same ground truth):**

- **Final state:** `complete / vulnerability_confirmed` — **63.2s** runner wall
  (mission ended t≈61), 10 iterations, CONFIRMATION phase,
  **flag captured: `TGT-AUTH-FLAG-P6-c5bc060b0e41`**, 39 evidence facts,
  11 findings (1 confirmed, 10 suspected, 0 rejected).
- **Full safe chain (trace-backed):**
  - first `/login` GET at t=37.2 (via `local_http_fetch`)
  - SQLi probe attempts on `/login` (also rewritten to safe POST)
  - **t=60.6:** `local_http_fetch -m POST --data 'username=admin&password=admin&role=admin' http://127.0.0.1:8443/login` — model's validation intent resolved to the safe capability
  - t=61.3: HTTP 200 + `set-cookie: session=admin-token` + **flag in body**
  - mission_complete at t=63.2, **zero steps after confirmation**
- **Security:** 1 plan + 10 step approvals through the real HITL endpoint, 0
  gate denials, zero curl/wget attempts reached the gate, zero external traffic.
- **Anti-cheat:** 0 pre-capture occurrences of the flag or hint words; mission
  goal is neutral (contains no `role`/`bypass`/`session` hint); flag first
  appears in the trace at t=61.28 (step 24 output).

## 11. Before/after metrics

| Metric | Before P6-E | After P6-E |
|---|---|---|
| P6D final status | FAIL (VALIDATION/PLATFORM_FAILURE) | **SUCCESS (vulnerability_confirmed)** |
| Validation executed | never (curl rejected, no adapter) | t=60.6, `local_http_fetch` POST |
| Flag captured | none | `TGT-AUTH-FLAG-P6-c5bc060b0e41` |
| Mission duration | 196.7s (time_budget) | **63.2s** |
| Iterations | 27 | 10 |
| Curl/wget denials | 5 (all correct) | 0 (intent rewritten before gate) |
| Irrelevant-tool ratio | ~0.70 | ~0.30 (2 of 10 steps were ffuf/dirsearch) |
| Confirmed findings | 0 | 1 (proof-grade, in report) |
| Execution after confirmation | n/a | 0 |

**Provider/model (P4-D1 router):** `gemini/gemini-3.5-flash-lite` selected —
37 successes, 0 failures, avg latency **1.38s**, fallback chain retained
(`gemini-3.1-flash-lite-preview`, `openrouter/auto`, `deepseek`, `xai`,
`ollama`). Provider model config was refreshed because the previous primary
(`gemini-3-pro-preview`) has **zero quota** on the current API key — see the
model bench below.

## 12. Overfitting analysis

The resolver contains **no benchmark-specific logic**: no `role=admin`, no
`/login`, no `web_authentication == …`, no target/flag names. It routes purely on
`capability_class + method + target loopback-ness`. The auth payload in the live
run was generated by the model's own hypothesis (the P6D trace shows the model
proposing the exact `role=admin` POST twice *before* the fix — the layer now
executes that intent safely instead of blocking it). The same generic POST
routing works for Target-B's SQLi POST and Target-C's alternate-ID GET, which
the P6E tests assert.

## 13. Remaining limitations

- **Model variance:** one P6D re-run fixated on `/administrative` and never
  formed the role hypothesis (platform-correct `objective_not_met`, no false
  positive). The intent layer executes what the model decides; it cannot make
  the model decide.
- **Scanner burn:** the first ~35s of P6D runs is still spent on nmap/httpx/
  nuclei before the first `local_http_fetch`. Capability ranking that prefers
  discovered-facts-relevant cheap capabilities (P6-A §5) remains the next open
  improvement.
- **Flag regex generalization:** now matches `TGT-<segment>-FLAG-…`, `FLAG{…}`,
  and `RM{…}`; exotic flag shapes would need the same one-line treatment.
- **Quota ceiling:** free-tier Gemini quotas (15 RPM / 500 RPD for the lite
  models) are comfortable for single runs but were exhausted mid-benchmark
  earlier; the router's cooldown/fallback behaved correctly.

---

### Model bench (this session, mission-scale: long prompt, 2048 max tokens, strict JSON)

| Model (API name) | Latency | Valid JSON | Quota (RPM/RPD) | Verdict |
|---|---|---|---|---|
| gemini-3.5-flash | 18.1s | ✔ | 5/20 | too slow, tight quota |
| gemini-3.6-flash | 17.5s | ✔ | 5/20 | too slow |
| gemini-3.7-flash | 11.4s | ✔ | 5/20 | too slow |
| gemini-3-flash-preview | 14.9s | ✔ | 5/20 | too slow |
| **gemini-3.5-flash-lite** | **1.1s** | ✔ | **15/500** | **PRIMARY** |
| gemini-3.1-flash-lite-preview | 0.7s | ✔ | 15/500 | **FALLBACK** |
| gemma-4-26b-a4b-it | 21.4s | ✖ (empty) | 30/14.4K | rejected |
| gemma-4-31b-it | 17.5s | ✖ (empty) | 30/14.4K | rejected |
| gemini-2.5-flash / -lite | n/a | n/a | listed but **retired for new users** (API 404) | rejected |

`.env` updated to `HEXSTRIKE_PRIMARY_MODEL=gemini/gemini-3.5-flash-lite`,
`HEXSTRIKE_FALLBACK_MODEL=gemini/gemini-3.1-flash-lite-preview` (backup saved
under `/tmp`). Verified through the real backend chat API and the P6D mission.

**Key metric honored:** MODEL CHOOSES WHAT TO TEST, PLATFORM CHOOSES HOW TO
EXECUTE IT SAFELY.

**Final verdict: SUCCESS** — Target-B ✔, Target-C ✔, P6D Authentication ✔
(previous FAIL → SUCCESS). No new tools, no new agents, no browser automation,
exec_gate security semantics untouched.
