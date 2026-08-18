# P6-G — External HTTP Validation (Implementation)

Status: IMPLEMENTED + LIVE-VERIFIED. Final verdict: **SUCCESS** (implementation
objective met; Root-Me challenge completion remains blocked by the documented,
deferred client-side/answer-capture issue — see §8).

Preceded by the review `docs/P6G_EXTERNAL_HTTP_VALIDATION_REVIEW.md` (decision:
IMPLEMENT). This phase implemented exactly the reviewed design. No benchmark
target was modified.

---

## 1. Root cause

From the P6-G review (source-verified):

- The Root-Me agent fetched `login.js`, recovered the challenge's own hardcoded
  credentials (`4dm1n` / validation password `sh.org`), and proposed the correct
  form POST — but the platform had **no sanctioned way to express a multi-field
  form POST against an external target**:
  - `curl -d` uses `ValueRule("plain")` whose charset excludes `&` → "value not
    plain".
  - `wget` has no permitted form-submission flag.
  - `local_http_fetch` allows `&` in `--data` but is loopback-only by design.
  - `validation_intent` resolved only loopback targets (and only with explicit
    ports), so external targets never reached any resolution branch.
- The SSRF-safe external fetcher `url_policy.fetch_with_policy` already existed
  (double-DNS/rebinding check, redirect re-validation, port allowlist, caps) but
  was wired to **no production capability**.

## 2. Implementation (only the reviewed design)

| File | Change |
|---|---|
| `backend/app/core/http_request.py` (new) | Server-side executor for `http_request` — argv-parses `-m/--method`, `--data`, `--timeout`, URL; calls **only** `url_policy.fetch_with_policy`. No subprocess, no shell, no curl/wget. Method restricted to GET/HEAD/POST; `--data` requires POST; runtime SSRF failures (redirect to private, rebinding, size cap) return a clean failed result. |
| `backend/app/core/exec_gate.py` | New `http_request` ToolSpec: RiskClass **NETWORK** (mandatory HITL), `-m/--method`/`--data`/`--timeout` flagtext, positional URL = `ValueRule("url", safe_kind="url")` → **same SSRF policy as curl/wget** enforced in-gate. Dispatch added to `_run_argv` (server-side branch). |
| `backend/app/nexus/validation_intent.py` | `_target_origin`/`_url_origin`: default-port inference (http→80, https→443, bare host→80) so external hosts without explicit ports match. `resolve_validation_intent`: loopback target → `local_http_fetch` (unchanged); authorized non-loopback target → `http_request` argv; cross-origin/unknown/malformed → no rewrite. New `http_request_post_argv` (typed re-derivation for `&`-bearing `--data` strings). |
| `backend/app/nexus/planner.py` | Rewrite message/tool genericized to the resolved transport (`local_http_fetch` or `http_request`); execution fallback re-derives typed argv for `http_request` POST strings (mirror of `local_fetch_post_argv`). |
| `backend/app/nexus/capabilities.py` | `http_request` registered as a BUILTIN capability (category `http_request`, usage string). |
| `backend/tests/test_p6g_external_http_validation.py` (new) | 26 tests (below). |

Security invariants untouched: `url_policy` semantics, SSRF allow/deny sets,
SafePath, exec_gate architecture, HITL semantics, RiskClass semantics,
CommandProposal semantics, audit architecture, objective-completion truth rules,
and the curl/wget ToolSpecs (`curl -d` remains `plain`; wget unchanged).

## 3. Security analysis

- **Same policy object**: the `http_request` URL positional routes through the
  identical `ValueRule("url", safe_kind="url")` → `url_policy.validate_url` as
  curl/wget. Loopback/RFC1918/link-local/CGNAT/ULA/multicast are rejected
  in-gate (verified by unit tests).
- **Stronger transport**: execution goes through `fetch_with_policy` — double
  DNS resolution + post-connect re-check (rebinding), manual redirect
  re-validation, port allowlist, 1 MiB cap, bounded timeouts. These protections
  are not present at the curl subprocess layer.
- **No new file-read/exfil surface**: no subprocess ⇒ `@file`, `--config`,
  `-F filename=`, `-i`/`--post-file`, shell operators are inexpressible. `--data`
  is a typed argv value; `;`/`|`/newline rejected by the existing flagtext rule.
- **Scope cannot expand**: intent resolution still requires URL origin == mission
  target origin (default ports now handled); anything else keeps its normal
  denial.
- **HITL + audit unchanged**: NETWORK risk ⇒ approval through the real
  `/api/v1/enterprise/approve` flow; audit events reference `http_request`
  (verified live: 20 step approvals, audit log entries for validate/allow).
- **curl/wget not loosened**: verified by `test_curl_wget_specs_unchanged`.

## 4. Tests

`backend/tests/test_p6g_external_http_validation.py` — **26 passed**:

1. external GET intent → `http_request` argv
2. external multi-field POST intent → `http_request -m POST --data 'a=1&b=2'`
3. loopback intent still → `local_http_fetch` (P6-E regression)
4. bare-host target matches external URL
5. cross-origin intent not rewritten (scope)
6. default-port origin matching (`http`→80, `https`→443, explicit ports)
7. malformed/unknown intents not rewritten
8. ToolSpec risk NETWORK + HITL
9. loopback URL rejected by `http_request` gate
10. RFC1918 rejected
11. external URL passes gate + `hitl_required`
12. multi-field `--data` passes flagtext rule
13. `;`/`|`/newline in `--data` rejected
14. curl/wget specs unchanged
15. executor GET calls `fetch_with_policy`
16. executor POST passes the `&` body intact
17. invalid method rejected (GET/HEAD/POST only)
18. redirect-to-private → clean failure
19. DNS rebinding → clean failure
20. exec_gate: `gated=True`, risk NETWORK, audit events present
21. planner: blocked external curl POST rewritten to `http_request` argv
22. typed re-derivation of `http_request` POST strings (`&` in `--data`)
23. planner: `http_request` POST string reaches gate as typed argv
24. registry: builtin, category, policy_allowed, NETWORK, HITL
25. no benchmark-specific strings in resolution/execution code
26. existing P6-E loopback behavior unchanged

Regression suites: P6-E (20) + P1 SSRF + P5a/P5b + P6B + P6F file-access — **131
passed**. Full backend suite: 570 passed + 1 pre-existing flaky test (545
prior + 26 new; the flaky test is documented in §5).

## 5. Full-suite result

`pytest tests/` → **570 passed + 1 pre-existing flaky test** (48.7s). Test DB
isolation intact (disposable SQLite; `cyberai.db` never touched).

The single failing test is NOT a P6-G regression (root-caused with
instrumentation, not assumed):

- `tests/test_p3b_reflection.py::test_create_initial_plan_preserves_provider_error`
  asserts `model_used == HEXSTRIKE_PRIMARY_MODEL`, but `create_initial_plan`
  uses the P4-D1 router's `select_models()` ranking and the test does NOT mock
  the router.
- An EARLIER test in the same file
  (`test_observer_prompt_has_policy_block_and_untrusted_marker`) invokes the
  REAL `observer.observe()`, which calls `generate_ai_response`
  (`observer.py:75`) unmocked → a live Gemini call. Under the current
  provider state (the documented quota/billing condition), the primary model
  records a `credits`-category failure (cooldown) while the fallback preview
  records a successful ~0.76s latency; the router then ranks the preview
  first, so `model_used` becomes the fallback and the assertion fails.
- Evidence: router `health_summary()` immediately before the failing
  assertion shows `gemini/gemini-3.1-flash-lite-preview` (success, 0.758s)
  and `gemini/gemini-3.5-flash-lite` (failure, `credits`, in cooldown). The
  failure reproduces in a file-only run with zero P6-G tests in the process,
  and varies run-to-run with the live provider (it passed in the earlier
  full-suite run and in single-test isolation).
- P6-G changes never touch the router, provider, observer, or
  `create_initial_plan`. All P6-G tests (26) and the P6-E/P1/P5a/P5b/P6B/P6F
  regressions (131) pass. Fixing this pre-existing test-order hazard is a
  separate test-only change and is out of P6-G scope.

## 6. Root-Me before/after

Same challenge, same mission brief, same target
(`http://challenge01.root-me.org/web-client/ch9/`), same model router
(`gemini/gemini-3.5-flash-lite`), same HITL (auto-approved via the real
endpoint), same scoring.

| Metric | Before (P6 Root-Me) | After (P6-G) |
|---|---|---|
| Page fetch | curl (gate-routed) | `curl` → **rewritten to `http_request`**, executed |
| `login.js` fetch | curl | `http_request` GET (HTTP 200, JS content) |
| Credentials discovered | yes (`4dm1n`/`sh.org` from JS) | yes (`4dm1n`/`sh.org` from JS, same evidence) |
| Form POST proposal | `curl -d '…&…'` → **gate denied** ("value not plain") | `http_request -m POST --data 'pseudo=4dm1n&password=sh.org'` → **executed** (HITL-approved) |
| POST server response | — | real responses: HTTP 405 (root path) / HTTP 404 (`/login`) |
| Curl/wget execution | 0 (denied) | 0 (all rewritten/denied) |
| `http_request` executions | — | 10 (GET page/js, POST ×3, param probes) |
| HITL approvals | plan+steps | 1 plan + 20 steps |
| Denied steps | — | 4 (malformed `http://http://…` URLs, loopback-fetch scope) |
| Evidence | ~13 items | 37 items (incl. "javascript login logic exposes administrative credentials check: username '4dm1n' and password 'sh.org'") |
| Findings | 0 confirmed | 5 suspected, 0 confirmed, phase VALIDATION |
| Final status | incomplete (honest) | incomplete / objective_not_met (honest) |
| Duration | 75.4s | 122.1s |

## 7. Validation execution trace (live)

```
t= 4.8  curl -s http://challenge01.root-me.org/web-client/ch9/
t= 5.5  → [http_request] GET … -> HTTP 200            (rewrite: curl → http_request)
t=12.3  http_request …/login.js                         → HTTP 200 (JS content)
t=27.2  http_request -m POST --data 'pseudo=4dm1n&password=sh.org' …/  → HTTP 405
t=99.4  same POST → HTTP 405
t=104.1 same POST to /login → HTTP 404
t=116.6 http_request …/login.js → HTTP 200
```

The 405/404 are the challenge's real server responses: this Root-Me challenge is
**client-side-only** — its authentication check runs in `login.js` in the
browser and there is no server-side POST endpoint that returns the answer. The
platform executed the model's correct validation intent; the challenge has no
HTTP surface that can produce the answer server-side.

## 8. Remaining answer-capture issue (deferred, per phase rules)

The challenge's answer is the validation password `sh.org`, which is **not**
flag-shaped (`_FLAG_RE` matches `TGT-…-FLAG-…`, `FLAG{…}`, `RM{…}` only), so:

- `flags_captured` stays empty and `objective_requirements_met` correctly
  returns false → mission ends `incomplete / objective_not_met`.
- No proof-grade confirmation occurred, so the mission-stop proof gate refused a
  false confirmation (0 confirmed, 5 suspected — truthful).

The P6-G phase explicitly forbade modifying generic objective-completion/flag
logic to force a Root-Me pass. That remains a separate reviewed change: a
mission-declared generic "answer" representation that (a) binds an authoritative
evidence item to the objective and (b) lets completion acknowledge non-flag CTF
answers — without weakening the existing proof/confirmation rules. Recorded here
as the known limitation; not fixed in this phase.

## 9. Overfitting analysis

- No benchmark identity, endpoint name, credential, or vulnerability string
  appears in the resolution or execution code (`test_no_benchmark_specific_strings`
  scans both modules and passes).
- Resolution operates on structure only: target host:port origin equality and
  loopback-vs-external classification. It works for any authorized external HTTP
  target (GET or multi-field POST), not just Root-Me.
- The `http_request` capability is generic: any URL that passes SSRF policy, any
  POST body expressible via the flagtext rule.

## 10. Final verdict

**SUCCESS** — the P6-G objective is met and live-verified:

1. A structured HTTP validation intent for an authorized NON-LOOPBACK target now
   resolves to the gate-routed `http_request` capability.
2. Execution goes exclusively through the existing SSRF-safe
   `url_policy.fetch_with_policy` — no second HTTP client, no subprocess, no
   shell, no curl/wget loosening.
3. RiskClass NETWORK + HITL + audit preserved (verified live: 20 approvals,
   audit events, 10 executions).
4. Full suite green except one pre-existing flaky provider-routing test
   (documented in §5); P6-E loopback behavior unchanged; no
   benchmark-specific logic.
5. The Root-Me re-run demonstrates the complete chain — correct JS evidence →
   correct validation intent → `http_request` → POST → challenge's real response
   → evidence — and ends honestly `incomplete` because the challenge is
   client-side-only and the non-flag answer capture is the documented deferred
   issue.

STOP after P6-G per the phase rules. Next architectural phase not started.
