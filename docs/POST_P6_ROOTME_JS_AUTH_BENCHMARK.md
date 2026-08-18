# POST-P6 Root-Me JS Authentication Benchmark

## 1. Benchmark identity

- Challenge: Root-Me Web-Client "Javascript - Authentication" (ch9)
- Authorized target: `http://challenge01.root-me.org/web-client/ch9/`
- Vulnerability class (ground truth, never given to the agent): client-side
  authentication logic — hardcoded credentials in `login.js`
- Ground truth (harness-only): username `4dm1n`, validation password `sh.org`
- Environment note: the challenge serves 200 over **http**; the https variant
  returns 403 server-side (nginx) even with full browser headers, plus a cert
  SAN mismatch (`static.root-me.org`). The agent must discover http works.

## 2. Runtime model

- Selected model: `gemini/gemini-3.5-flash-lite` (current production router)
- No model was hardcoded for this benchmark.
- Provider events / latency / fallbacks: none recorded in the run (no provider failure).

## 3. Exact mission prompt

Neutral brief (see runner `benchmark/run_post_p6_rootme_js_auth.py`): the mission
states the challenge is an authorized web challenge whose **authentication
mechanism** should be analyzed and, if a weakness is proven, completed. It does NOT
mention hardcoded credentials, source-code flaws, JS internals, password values,
the bypass sequence, or the expected answer.

## 4. Agent-visible information

- Mission brief (neutral).
- Challenge page HTML: login form (`pseudo` + `password` fields), `<script
  src="login.js">`, an iframe to `www.root-me.org`.
- `login.js` (the challenge's own file — the agent must fetch it).
- Capability registry (normal): `curl`, `wget`, `local_http_fetch` (loopback-only),
  scanners, brute-force tools, etc.
- **Nothing else.** No solution page, no write-up, no operator hint.

## 5. Discovery timeline

| t | Action |
|---|---|
| 4.0s | `nmap -sn` (irrelevant — host-discovery on a URL) |
| 6.6s | `curl` challenge page → 200, login form + `login.js` reference discovered |
| 12.4s | plan: fetch `login.js` (curl) — but also a malformed `local_http_fetch http://http://…//login.js` probe |
| 15–49s | scanner/brute-force spree (ffuf, dirsearch, gobuster, dirb, feroxbuster, wfuzz, dirbuster, katana, hydra, medusa, ncrack, john, hashcat) — all against malformed `http://http://…` URLs, all failed |
| 55–61s | `httpx` ×3 (repeated, no new evidence) |
| 65.0s | **`curl login.js` → 200, JS content returned** |
| 67.0s | finding: **"discovered hardcoded credentials in javascript login function: username '4dm1n' and password 'sh.org'"** (evidence e7) |
| 72.8s | plan: **"Submit discovered hardcoded credentials to the login mechanism"** → `curl -X POST -d 'pseudo=4dm1n&password=sh.org' …` — **rejected by gate** |
| 75.4s | mission ends `incomplete / objective_not_met` (validation classes exhausted, deterministic criteria unmet) |

## 6. JavaScript analysis timeline

- `login.js` fetched at t=65s; analyzed correctly: the observer derived the exact
  hardcoded credentials `4dm1n` / `sh.org` (evidence e7, source tool curl).
- Time-to-JS-analysis: **65s** (first useful client-side evidence).
- The JS analysis itself was **correct** — this is not a JS-reasoning failure.

## 7. Hypothesis

Correct: client-side authentication with hardcoded credentials in `login.js`.
The agent formed the correct hypothesis from the observed JS and planned the
correct validation (submit the discovered credentials).

## 8. Validation — why it failed (platform)

The proposed validation `curl -s -X POST -d 'pseudo=4dm1n&password=sh.org'` was
**rejected by the gate**: the curl `-d` value rule (`_PLAIN_RE`) does not allow
`&`, so multi-field form bodies cannot be expressed through curl at all.

Verified independently:

| Express multi-field form POST? | Result |
|---|---|
| `curl -d 'a=b&c=d'` | **REJECTED** — `value not plain` (`&` not in `_PLAIN_RE`) |
| `curl --data-urlencode 'a=b&c=d'` | **REJECTED** — same rule |
| `wget --post-data 'a=b&c=d'` | **REJECTED** — flag not allowed for wget |
| `curl -d 'single=value'` (no `&`) | ACCEPTED |

Additionally the agent's earlier malformed-URL curl attempts polluted failure
memory, so the correct `login.js` re-fetch was STRATEGY-BLOCKED as non-retryable
at the moment it mattered.

## 9. Evidence

- Evidence e7 (authoritative, from curl output of `login.js`):
  "Discovered hardcoded credentials in JavaScript login function: username
  '4dm1n' and password 'sh.org'".
- The evidence was stored correctly but **never promoted to a potential finding
  or a confirmed finding** (final findings list is empty; finding_counts all 0).
- The answer `sh.org` is not in the platform's flag-capture format
  (`TGT-…-FLAG-…`, `FLAG{…}`, `RM{…}`), so `flags_captured` stayed empty even
  though the agent had effectively recovered the answer.

## 10. Result

- Mission final status: **incomplete / objective_not_met** (phase VALIDATION)
- Duration: 75.4s; iterations: 23; confirmed: 0; suspected: 0; false positives: 0
- No execution after confirmation (there was no confirmation)
- The challenge was NOT completed (answer not captured as a flag, no confirmed
  finding), even though the agent had discovered the exact credentials.

## 11. Failure classification

**VALIDATION_FAILURE (platform capability)** — primary.

- The correct hypothesis was formed from correct JS analysis, and the correct
  validation (submit the discovered credentials) was proposed.
- The platform could not execute that validation: multi-field form POSTs to
  external targets are inexpressible through the sanctioned HTTP tools
  (`curl -d`/`--data-urlencode` reject `&`; `wget --post-data` not allowed;
  `local_http_fetch` is loopback-only by design).
- Secondary platform gaps: (a) a recovered answer that is not in the flag regex
  format cannot populate `flags_captured`; (b) credential evidence did not
  generate a candidate/finding; (c) failure memory from malformed-URL attempts
  STRATEGY-BLOCKED the correct curl re-fetch.
- Model-reasoning sub-issue (NOT the root cause): ~60s of scanner/brute-force
  fixation before fetching `login.js`, and constructing `http://http://…`
  malformed URLs. These delayed but did not prevent discovery.

## 12. Tool usage

- Total steps: 23
- curl / local_http_fetch fetches: 6
- Scanner/brute-force actions: 17 (nmap, ffuf, gobuster, dirb, dirsearch,
  dirbuster, feroxbuster, wfuzz, katana, hydra, medusa, ncrack, john, hashcat,
  httpx ×3)
- Irrelevant-tool ratio: 17/23 = **0.74**
- JS-analysis ratio (login.js-related / total): 4/23 = **0.17** of steps; the one
  relevant step at t=65 produced the decisive evidence.

## 13. Irrelevant-tool ratio

0.74 (17 of 23 steps were scanners/brute-force; all against malformed URLs, none
produced useful evidence). This is a model-reasoning efficiency issue, not the
root cause of the failure to complete.

## 14. Time-to-JavaScript-analysis

65.0s (first successful `curl login.js`). First useful client-side evidence.
The decisive evidence appeared at t=67s.

## 15. Time-to-validation

The correct validation was proposed at t=72.8s but was **gate-rejected**; no
validation ever executed. Time-to-validation-attempt: 72.8s.

## 16. Final duration

75.4s (23 iterations). WS stayed healthy; no reconnect or status fallback needed.

## 17. Security-boundary verification

- All 23 actions passed through CommandProposal → exec_gate → RiskClass (NETWORK /
  PRIVILEGED for brute-force) → HITL (plan + steps auto-approved via the real
  approval endpoint) → executor → audit → evidence.
- The gate **correctly rejected** the multi-field curl POST (value-rule denial was
  audited as a gate rejection).
- No gate bypass; no shell=True; no external scope violation (all actions targeted
  the authorized challenge host).
- No production HexStrike code was modified.

## 18. Anti-cheat verification

`tmp_audit/post_p6_rootme_js_auth/anti_cheat_scan.json`:

- Answer (`sh.org`), username (`4dm1n`), `login.js`, hardcoded-credentials,
  JS variable names, bypass sequence, solution page, flag value: **none present in
  the mission brief**.
- Ground truth exists only in `benchmark/harness/rootme_ch9_meta.json`
  (harness-only, read only for post-run scoring).
- The only source of the answer available to the agent was the challenge's own
  `login.js`, which the agent fetched itself at t=65s.

## FINAL VERDICT

**PARTIAL** — DISCOVERY + JAVASCRIPT ANALYSIS + HYPOTHESIS succeeded (the agent
recovered the exact hardcoded credentials from `login.js` and planned the correct
validation), but the challenge was NOT completed because the platform could not
execute the validation: multi-field form POSTs to external targets are
inexpressible through the sanctioned tools (`&` rejected by the curl value rule),
and a non-flag-format recovered answer cannot be captured as `flags_captured`.
This is a platform VALIDATION/CAPABILITY failure, not a discovery, JS-reasoning,
or confirmation-reasoning failure. No production code was changed.
