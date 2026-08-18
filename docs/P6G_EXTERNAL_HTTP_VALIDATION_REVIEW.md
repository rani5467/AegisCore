# P6-G — External HTTP Validation Capability Review

Status: REVIEW ONLY — no production code was modified.

Source of truth: `docs/POST_P6_ROOTME_JS_AUTH_BENCHMARK.md`,
`backend/app/core/exec_gate.py`, `backend/app/core/url_policy.py`,
`backend/app/core/local_http_fetch.py`, `backend/app/nexus/validation_intent.py`,
`backend/app/nexus/planner.py`, `backend/app/nexus/capabilities.py`,
`backend/app/nexus/validation.py`.

---

## 1. Exact failure

**Benchmark evidence (Root-Me JS-Auth, `challenge01.root-me.org/web-client/ch9/`):**

1. The agent reached the challenge (t≈6.6s), fetched `login.js` (t≈65s) through the
   gate-routed `curl` path, and recovered the challenge's own hardcoded client-side
   credentials — username `4dm1n`, validation password `sh.org` (evidence item from
   curl output). Discovery and JavaScript analysis were **correct**.
2. The agent proposed the **correct validation**: submit the discovered form values
   (`curl -X POST -d 'pseudo=4dm1n&password=sh.org'`), planned at t≈72.8s.
3. The gate rejected it: `curl -d: value not plain`. Mission ended honestly
   `incomplete` at 75.4s. No gate bypass, no false positive.

**Source-level cause chain (verified in current source):**

| Layer | File:line | Behavior | Blocking fact |
|---|---|---|---|
| curl value rule | `exec_gate.py` `_PLAIN_RE` | `^[\w.,:@/+=~%*?\[\]-]{1,256}$` | `&` is **not** in the charset → `-d 'a=1&b=2'` fails "value not plain" |
| curl spec | `exec_gate.py` `TOOL_SPECS["curl"]` | `-d`/`--data`/`--data-urlencode` → `ValueRule("plain")` | multi-field form bodies unexpressible via curl |
| wget spec | `exec_gate.py` `TOOL_SPECS["wget"]` | no form-submission flag; `--post-file` forbidden | no wget form path at all |
| loopback fetcher | `local_http_fetch.py` `validate_local_http_url` + gate target-scope check | POST `--data` allows `&` (flagtext), but host must be literal loopback AND `req.target` must be loopback | external target → `local_http_fetch: target scope does not permit localhost` |
| intent resolver | `validation_intent.py` `_target_origin` / `resolve_validation_intent` | requires explicit `host:port`; only emits `local_http_fetch` argv | `challenge01.root-me.org` (default 443) has no explicit port → origin match returns None → no rewrite; external targets have no resolution branch |
| planner rewrite | `planner.py` `execute_step` (~L499) | calls `rewrite_blocked_http_argv` before the gate | returns None here → curl proposal keeps normal gate handling → denied |

**Net effect:** a correct hypothesis + correct payload existed, but **no sanctioned
execution path** could express a multi-field form POST against an external target.
This is the P6-E contract ("HTTP_REQUEST + non-loopback target → normal
policy-controlled capability") implemented only for the loopback branch.

**Secondary issue (documented, not fixed here):** answer capture.
`validation.py` `_FLAG_RE` matches only flag-shaped strings
(`TGT-…-FLAG-…`, `FLAG{…}`, `RM{…}`); a generic CTF answer (`sh.org`) can never be
"captured", so `objective_requirements_met` (`validation.py` L713, `capture_flag`
requirement) keeps the mission incomplete even after a genuinely correct challenge
completion. Objective-completion truth rules are protected — this is called out in
§4.2 as a separate, smaller change needing its own review.

---

## 2. Security constraints (non-negotiable)

The design below must satisfy every existing invariant:

1. **url_policy / SSRF** — loopback and RFC1918/link-local/CGNAT/benchmark/ULA/etc.
   remain rejected for external requests; DNS validated before connect and
   re-checked after connect (rebinding); every redirect target re-validated; port
   allowlist `{80,443,8080,8443,3000,8000,8005,5000}`; 1 MiB response cap; bounded
   timeouts.
2. **exec_gate** — typed argv only, no shell interpretation; RiskClass NETWORK →
   HITL; audit event required; no direct subprocess reachable outside the gate.
3. **CommandProposal** — proposals remain typed (`tool` + `arguments`), never raw
   strings.
4. **No curl/wget loosening** — `curl -d` keeps the `plain` rule (which is what
   forces multi-field forms onto the sanctioned path); wget unchanged.
5. **No new gate, no new allowlist, no second HITL, no new executor architecture** —
   everything below flows through the existing `ExecRequest → validate_exec_request →
   exec_gate → HITL → audit` chain.
6. **Scope cannot expand** — an intent is only resolved when its URL origin equals
   the mission target origin.
7. **Model decides WHAT, platform decides HOW** — the model expresses a structured
   HTTP validation intent; the platform picks the transport.

---

## 3. Existing capabilities (inventory)

| Capability | Transport | Form POST (`&` in body) | External target | Notes |
|---|---|---|---|---|
| `curl` | subprocess, gate-routed | **No** (`plain` rule excludes `&`) | Yes (SSRF policy via `_URL_ARG`) | `--config`/`@file`/`-F` file reads rejected |
| `wget` | subprocess, gate-routed | No (no flag; `--post-file` forbidden) | Yes | — |
| `local_http_fetch` | server-side httpx (no subprocess) | **Yes** (`--data` flagtext; 2048-byte cap) | **No** (literal loopback only; gate enforces loopback target scope) | redirects re-validated loopback-only; `trust_env=False` |
| `url_policy.fetch_with_policy` | server-side httpx, **already exists** | **Yes** (arbitrary `body`) | **Yes** (SSRF-safe: double-DNS, redirect re-validation, caps) | **currently production-unused** (only tests `test_p1_regressions.py`/`test_p5a`/`test_p5b` + an MCP comment) |
| `validation_intent.resolve_validation_intent` | planning abstraction | parses `&` into `form_parameters` | **No branch** (loopback-only, explicit-port-only origin match) | planner calls `rewrite_blocked_http_argv` pre-gate |

Key observation: **the SSRF-safe external fetcher already exists**
(`url_policy.fetch_with_policy`) with the exact properties needed — method, body,
redirect re-validation, double DNS, size/time caps, port allowlist. It is tested but
not wired to any production capability. The smallest design is to expose it as a
new gate-routed capability and extend the intent resolver to reach it.

---

## 4. Smallest safe generic design

### 4.1 New sanctioned capability: `http_request`

A built-in, gate-routed, server-side HTTP validation capability. **No subprocess,
no shell, no curl/wget involvement.**

**ToolSpec** (in `exec_gate.py` `TOOL_SPECS`):

```
"http_request": ToolSpec(
    risk=RiskClass.NETWORK,                       # HITL, unchanged
    flags={
        "-m": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),        # GET|POST|HEAD (enforced in executor)
        "--method": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),
        "--data": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),    # allows '&'; rejects ';' '|' newline
        "--timeout": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),
        "--max-bytes": FlagSpec(takes_value=True, value_rule=ValueRule("flagtext")),
    },
    positional=(ValueRule("url", safe_kind="url"),),   # SSRF policy enforced in-gate
    max_positional=1,
    min_args=1,
),
```

The URL positional uses the **same** `ValueRule("url", safe_kind="url")` as curl —
the gate runs `url_policy.validate_url` on every request, so loopback/private/
multicast/etc. are rejected identically. No `-H`/cookie/file flags in the minimal
design (see §4.3).

**Executor**: call the existing `url_policy.fetch_with_policy(url, method=…, body=…)`.
It already provides double-DNS resolution, post-connect re-check (rebinding), manual
redirect re-validation, port allowlist, 1 MiB cap, bounded timeouts. Body is a typed
argv argument — no `@file`/`--config`-style read surface exists because there is no
subprocess.

**Registry** (`capabilities.py`): add `http_request` to `BUILTIN_TOOLS` (like
`local_http_fetch`, so `shutil.which` is not consulted) and add a `USAGE` entry, e.g.
`"http_request": "policy-controlled HTTP request: http_request [-m POST] [--data 'k=v&k2=v2'] <url>"`.
Note: the string `http_request` already exists as a **category label** in
`CATEGORY_LABELS`; that is a separate dict namespace and is fine — the tool name
should be reviewed for clarity (`http_request` vs `http_fetch`), but there is no
collision in `TOOL_SPECS`.

### 4.2 Extend `validation_intent` to external targets

Two minimal changes, both deterministic, no new LLM call:

1. **Default-port origin matching.** `_target_origin` currently requires an explicit
   digit port and returns `None` otherwise. Add: when the target carries a scheme
   (`http` → 80, `https` → 443) or is a bare hostname, infer the default port. This
   makes `intent_matches_target` work for `challenge01.root-me.org` ↔
   `http://challenge01.root-me.org/ch9/`.
2. **External resolution branch.** In `resolve_validation_intent`, after the
   origin-equality check (unchanged — scope cannot expand):
   - loopback mission target → `local_http_fetch` argv (existing behavior, byte-for-byte);
   - non-loopback network target → `http_request` argv
     (`["http_request", "-m", method, "--data", data, url]` for POST with form
     parameters; `["http_request", url]` for GET).

   Everything else (non-matching origin, unknown capability class, malformed intent)
   returns `None` — the proposal keeps its normal gate handling, exactly as today.

Because `planner.execute_step` already calls `rewrite_blocked_http_argv` before the
gate, the model's blocked `curl -X POST -d 'pseudo=4dm1n&password=sh.org'` against
the mission target now resolves to `http_request -m POST --data 'pseudo=4dm1n&password=sh.org' <url>`
→ SSRF policy (public IP, port 80/443 allowed) → NETWORK risk → HITL → audit →
execution → evidence. curl/wget themselves never execute and their value rules are
untouched.

### 4.3 Explicit non-goals

- **No curl/wget change** — multi-field `-d` stays denied for curl; the sanctioned
  path is `http_request`.
- **No arbitrary headers/cookies in v1** — `fetch_with_policy` supports `headers`,
  but the minimal design does not expose `-H`; the Root-Me challenge needs none
  (http:80 serves 200 with default headers). Add only if a future benchmark proves a
  need.
- **No insecure TLS** — `fetch_with_policy` uses `verify=True`; keep it. The Root-Me
  https vhost 403s server-side and the cert SAN mismatch is an environment quirk;
  the reachable surface is `http://challenge01.root-me.org/ch9/` (port 80 is
  allowlisted). The benchmark harness should point the mission at the reachable URL.
- **No answer-capture change here** — see §1 secondary issue. Generic CTF answers
  need a mission-declared answer representation and touch protected objective-
  completion truth rules; propose and review that separately.
- **No browser, no interpreter, no new execution boundary.**

---

## 5. Why this does not weaken SSRF

1. **Same policy object.** The URL still passes `url_policy.validate_url` in the
   gate (`safe_kind="url"`), rejecting loopback/private/link-local/CGNAT/benchmark/
   ULA/multicast and enforcing the port allowlist.
2. **Stronger transport than curl.** `fetch_with_policy` double-resolves DNS and
   re-checks the connected IP post-connect (defeats rebinding), re-validates every
   redirect target, caps size at 1 MiB and timeouts — protections curl does not have
   at the application layer.
3. **No new file-read surface.** No subprocess means no `@file`, `--config`, `-F
   filename=`, `-i`/`--post-file`, or shell operators are expressible. The body is a
   typed argv argument; `;`/`|`/newline are rejected by the existing flagtext rule.
4. **Scope invariant preserved.** The intent resolver only rewrites when the URL
   origin equals the mission target origin (the same check P6-E already enforces);
   proposals against other hosts keep their normal denial.
5. **HITL + audit unchanged.** RiskClass NETWORK is in `HITL_RISK_CLASSES`; the
   request traverses the identical `CommandProposal → ExecRequest → exec_gate →
   audit` chain.
6. **The only new code** is a thin capability + a resolver branch that points at an
   existing, already-tested SSRF-safe fetcher. No policy constant, allowlist, gate,
   or HITL semantic changes.

---

## 6. Test plan (test-first, mocked)

New suite `backend/tests/test_p6g_external_http_validation.py` (all network access
mocked — no real requests):

1. `http_request <external-url>` GET → `fetch_with_policy` called with `method=GET`;
   URL passes SSRF policy.
2. `http_request -m POST --data 'a=1&b=2' <external-url>` → body `a=1&b=2` passed
   intact (`&` allowed — the P6-G root cause).
3. `http_request <loopback-url>` → GateDenied (SSRF).
4. `http_request <rfc1918-url>` → GateDenied (SSRF).
5. Redirect to loopback/private → GateDenied (fetch_with_policy re-validation).
6. DNS-rebinding simulation (post-connect IP no longer in answers) → GateDenied.
7. `--data` containing `;` / `|` / newline → GateDenied (flagtext rule).
8. Unknown method (`-m PUT`) → GateDenied.
9. Intent resolution — **external target**: `curl -X POST -d 'a=1&b=2' <target>` →
   `http_request` argv; **loopback target** (P6-E regression): same curl →
   `local_http_fetch` argv.
10. Default-port origin matching: target `challenge01.root-me.org` (no port) matches
    intent URL `http://challenge01.root-me.org/ch9/`; non-matching host → no rewrite.
11. Scope: intent URL on a different host → no rewrite, original denial preserved.
12. HITL still required (NETWORK risk); audit event exists; evidence linked through
    the existing pipeline.
13. Full existing suites stay green: P6-E intent tests, Target-B/Target-C/P6D
    regressions, P1 SSRF tests, P5a/P5b gate tests.

---

## 7. Decision

**IMPLEMENT** — justified by direct source evidence:

- The failure is a **platform capability gap**, not model reasoning: the model
  recovered real credentials from the challenge's own JavaScript and proposed the
  exact correct POST. The platform had no sanctioned way to execute it.
- The SSRF-safe server-side fetcher already exists and is tested; exposing it as a
  gate-routed capability is the smallest change with the fewest moving parts, and it
  **strengthens** transport security relative to subprocess curl (double-DNS,
  redirect re-validation, caps).
- No security boundary is weakened: identical SSRF policy object, NETWORK risk →
  HITL, audit unchanged, scope cannot expand, no curl/wget loosening, no new gate.
- The secondary answer-capture gap is real but touches protected objective-
  completion truth rules; it is recorded here and should be its own reviewed change.

Implementation (when authorized) is limited to: new `http_request` ToolSpec +
executor wiring + `BUILTIN_TOOLS`/`USAGE` registration, and the two deterministic
resolver changes in `validation_intent.py` (default-port origin matching + external
resolution branch). Everything else stays untouched.
