# AEGISCORE — Post-Remediation Deep Security Validation

**Date:** 2026-08-24 · **Validated SHA:** `4f85420e8a4d50def80acd46e6815787c24c8797`
**Method:** replay of original P0 attacks + whole-class adversarial probing on a live instance,
targeted mutation testing of every critical regression test, multi-mission isolation checks,
scanner pass. Validation was performed in disposable `git worktree`s; the audited branch was
never modified during validation.

## A. EXECUTIVE RESULT

The remediation is **largely real**: every original P0 PoC from the audit now fails against the
fixed tree, and every critical regression test proved capable of detecting removal of its fix
(8/8 mutations caught). However, whole-class adversarial testing surfaced **new high-severity
gaps adjacent to the fixed ones**, so closure is not complete:

| Verdict class | Findings |
|---|---|
| PROVEN CLOSED | P0-4 (SSH authz), P0-5 (unrestricted-mode control), P0-8 (schema drift) |
| PARTIALLY CLOSED | P0-1 (traversal yes, sibling-file read no — F-1), P0-2 (terminal states yes, interrupted/cancelled no — F-9), P0-3 (original primitives yes, awk-coprocess & launcher gaps — F-2/F-3/F-4), P0-6 (URL policy yes, unpinned-JS chain — F-8) |
| OPERATIONAL ACTION REQUIRED | P0-7 (repo clean ✓; credential revocation still PENDING; 84 secret hits remain reachable in git history — F-10) |

**Release status: NOT READY — REMEDIATION INCOMPLETE**
(newly discovered HIGH findings F-1, F-2, F-11 must be remediated before the claim can be made;
P0-7 requires external rotation).

Baseline recorded: working tree clean at `4f85420`; Python 3.13.12, FastAPI 0.115.0,
Starlette 0.38.6, Pydantic 2.13.4, SQLAlchemy 2.0.45, Alembic 1.6.5, uvicorn 0.46.0.
`AEGISCORE_UNRESTRICTED_MODE` absent ⇒ RESTRICTED (no RED-ZONE banner in boot log).
Full suite at validation start: 1089 passed across repeated runs; one transient flake pair
(`test_p1_regressions.py::test_dangerous_wget_arguments_rejected` + one unidentified companion,
not reproduced in 4 subsequent runs; all previously-cached failure names verified green).

---

## B. P0 VERIFICATION MATRIX

Live-instance methodology: dedicated worktree (`/tmp/opencode/wt-val`) with canary fixtures,
uvicorn on `127.0.0.1:8017`, real curl/TestClient traffic. No production code modified.

### P0-1 SPA path traversal — PARTIALLY CLOSED
| Item | Result |
|---|---|
| Original PoC `GET /secret_dir/../outside.txt` | **404** — canary NOT served |
| Original PoC `/a/../../../../../etc/passwd` | **404** |
| Variants (11 more): `%2e%2e/`, `%2e%2e%2f`, `..%2f`, `....//`, `..;/`, backslash, `/assets/../..`, absolute, `//etc/passwd`, symlinked file inside dist, `/./../` | **all contained** (404 or SPA-index fallback; zero canary leaks, zero `/etc/passwd` content) |
| Legitimate routes | `/`, `/dashboard`, `/assets/app.js` → 200 correct bodies |
| **Sibling project files** | **FAIL — F-1**: legacy static root serves any existing non-hidden file under PROJECT_ROOT by exact name |

**F-1 (NEW, HIGH):** `serve_spa` step 2 resolves `PROJECT_ROOT / full_path` and serves it if it
is a file. Proven live: `/backend/canary_sibling.txt` returned planted content; `README.md`,
`install.sh`, `docker-compose.yml`, `exploit_ch13.py`, `seed_admin.py`, `backend/hash.txt` all
served byte-exact (269 B stub verified). In the production tree `cyberai.db` exists at that root
⇒ unauthenticated download of the application database (user hashes, stored evidence).
Hidden files are blocked only by the leading-dot gate. *Smallest fix:* replace the legacy-root
lookup with an explicit allowlist (e.g. `{app.js, style.css}`) or drop the second root entirely.

Regression test `test_p0_spa_traversal.py` covers traversal only (not the sibling class);
mutation M1 confirmed the tests detect removal of both containment layers.

Confidence: HIGH (live reproduction). Remaining risk: F-1 until legacy root is allowlisted.

### P0-2 Mission persistence — PARTIALLY CLOSED
Real lifecycle exercised (real app, real SQLite, real background tasks, deterministic fake
provider per validation rules):
- Successful mission → started, drained, **persisted** with derived fields, redacted state dump,
  report slot; `state.goal` intact ⇒ nothing silently discarded.
- Engine-level failure returns (`status=failed/incomplete/rejected`) persist (unit-proven:
  `test_rejected_early_return_still_recorded`, wrapper probe).
- **Restart durability:** second fresh process opened the same DB file → mission listed, full
  state readable. PROVEN.
- Access control: foreign user list = 0 rows; foreign detail = **403**; admin-only `/missions/all`.
- **F-9 (NEW, MEDIUM):** cancellation (`POST /ai/stop`) and mid-flight interruption leave **no
  trace** — persistence runs only when `run_mission` returns. Wrapper-level crashes likewise
  persist nothing. Requirement "cancellation/failure paths persisted" is not fully met.
  *Smallest fix:* write a status=running row at launch and reconcile to failed/interrupted on
  registry cleanup.

Mutation M6 (discard return value) → wrapper test fails. Confidence HIGH.

### P0-3 Execution-gate interpreters — PARTIALLY CLOSED
73 classification probes + real-dispatch execution proofs:
Closed (DENY confirmed): awk `system()`, `|&`, `-f/--file`, `>`/`>>` writes; sed `s///e`,
bare `e`, `w file`, `-i/--in-place`; env-wrapped interpreters (`sh`, `bash`, `python3`,
`perl`), `LD_PRELOAD`/`PATH`/`BASH_ENV` assignments, `-S`, `-i`, shell metachars in wrapped
args; `--` separator no longer bypasses program scanning; unknown flags rejected or value-checked.

New gaps found by class extension:
- **F-2 (NEW, HIGH):** awk output-coprocess `'{print | "cmd"}'` is classified SAFE_READ and
  **executes** — proven by real gate dispatch creating a marker file (`rc=0`). Only `system(`
  and `|&` are scanned; single-pipe coprocess was missed.
- **F-3 (MEDIUM):** `env /bin/sh` passes validation (risk=NETWORK); dispatch spawned a live
  interactive shell (probe hang = proof). Bare-name interpreters are denied, path-forms are not.
- **F-4 (MEDIUM):** unregistered binaries default to `allow_unknown_args=True` generic spec —
  `stdbuf -o0 awk 'BEGIN{system(...)}'` sails past typed interpreter scanning (HITL barrier
  still applied downstream, observed).
- INFO: `` `id` ``/`$(id)` inside awk program text accepted (inert under argv execve — no
  `shell=True` anywhere in app code); benign `awk -F:` rejected fail-closed (usability note).

Mutations: M2 removed awk/sed scanners → 10 tests fail. Confidence HIGH.

### P0-4 SSH authorization — PROVEN CLOSED
- Out-of-scope destinations denied: direct, sshpass-wrapped, substring confusions
  (`10.0.0.111`, `110.0.0.11`, `0.0.11`) — all DENY; scope-vs-destination normalization exact.
- IPv6 forms (`[::1]`, `::1`, expanded) rejected fail-closed (no accidental admission).
- Remote command portion never treated as authorization scope; raw-command-as-target
  (legacy vuln) impossible — destination parse rejects it.
- Tunneling/option abuse denied: `-o ProxyCommand=…`, `-L`.
- In-scope ssh: ALLOW at validation, **HITL at dispatch proven** (approval store consulted;
  deny propagates as GateDenied).
- Real terminal API path: `ssh …` commands reach the central gate; denials occur (see F-7 for
  the broken response path — authorization itself unaffected).
Mutation M3b (scope membership bypassed) → 6 tests fail. Confidence HIGH.

### P0-5 UNRESTRICTED_MODE — PROVEN CLOSED
Truth table (fresh process each):
absent→restricted · false→restricted · true-noack→restricted(missing_ack) ·
true-wrongack→restricted(stale_ack) · true-validack→ACTIVE(explicit operator path) ·
legacy `HEXSTRIKE_*` var alone→missing_ack · truthy junk→strict-false · expired TTL→ack_expired.
Boot log shows no RED-ZONE banner in restricted mode; gate uses `effective_mode()` (typed
validation stays ON without valid ack). Residual: **F-6 (LOW)** — `/ai/chat` rate limit keys off
the raw flag (120/min while effectively restricted).
Mutation M4 (ack requirement removed) → 4 tests fail. Confidence HIGH.

### P0-6 MCP browser stack / SSRF — PARTIALLY CLOSED
`browser_scope.validate_navigation` battery (9 classes): metadata IP 169.254.x, loopback w/
non-standard port, `file://`, `gopher://`, foreign private, IPv6 literal, hex IP `0x7f000001`,
decimal IP `2130706433`, userinfo@host — **all DENY**. `goto` pins origin post-validation and
rejects port drift; post-load redirect clamp works; `new_tab(url)` validates before pinning.
Identity: `run_tool` uses request-context identity; no hardcoded `"mcp"` attribution remains.
- **F-8 (NEW, MEDIUM–HIGH):** `execute_js` performs NO check when `_pinned_origin is None`;
  its post-check compares the page to itself (always true). Chained with scope-blind
  `get_page_source`/`screenshot`/`click`, a fresh MCP browser session can be JS-navigated to an
  arbitrary host and its contents read — policy bypass chain proven at logic level against
  production code with a deterministic fake page (real-Chromium run unavailable in this env —
  playwright node driver broken; noted as validation limitation).
  *Smallest fix:* require a validated pinned origin before ANY page interaction; add scope
  re-checks to the passive methods.

Mutation M5 (validation neutered) → 3 tests fail. Confidence MEDIUM-HIGH (logic-level proof).

### P0-7 Committed secrets — Repository remediation: PASS / Credential revocation: PENDING
- Tracked tree: no live credentials; former secret files are env-var readers with rotation
  guards; `backend/hash.txt` is a removal stub; remaining grep hits are scanner rules, docs
  (redacted) and UI placeholder text.
- gitleaks: **84 leaks across 25 commits in HISTORY** — old blobs (e.g. `cyberai.env` GCP key)
  remain reachable; history was not rewritten (**F-10, MEDIUM**, decision required: rewrite +
  force-push vs rotation-only).
- Operator rotation of OpenRouter/DeepSeek/Gemini/HexStrike/root-me credentials: **still
  PENDING** — P0-7 must not be reported closed until confirmed externally.

### P0-8 Alembic/schema drift — PROVEN CLOSED
Clean-DB parity (SQLite via suite, **plus real PostgreSQL 18 throwaway instance** on :5433):
upgrade head ⇒ table/column sets **exactly equal** `Base.metadata` (incl. `incidents`,
`alerts.assignee`, `alerts.updated_at`, `missions`); downgrade→base clean; re-upgrade replay
exact. Migration chain `2b12046a75a4 → a1f9c3d24b17 → b7e2d9084f11` applies transactionally on
PG. Mutation M7 (fix revision emptied) → 4 tests fail. Confidence HIGH.

---

## C. TEST-VALIDITY REPORT (mutation testing)

Disposable worktree `/tmp/opencode/wt-mut`; sabotage → targeted test → restore (`git status`
clean afterwards). A test counts only if it FAILED with its fix sabotaged.

| # | Fix sabotaged | Regression test | Result |
|---|---|---|---|
| M1 | SPA gate + resolve containment removed | `test_p0_spa_traversal.py` | **FAILS (2)** ✓ |
| M2 | awk/sed program-content scanners neutralized | `test_p1_exec_gate_interpreters.py` | **FAILS (10)** ✓ |
| M3 | SSH scope-membership check bypassed | `test_p1b_ssh_authorization.py` | **FAILS (6)** ✓ |
| M4 | unrestricted ack gate short-circuited | `test_p1e_unrestricted_hardening.py` | **FAILS (4)** ✓ |
| M5 | browser_scope validation neutered | `test_p1f_mcp_surface.py` | **FAILS (3)** ✓ |
| M6 | mission persistence call discarded | `TestMissionWrapperPersists` | **FAILS (1)** ✓ |
| M7 | drift-fix migration emptied | `test_p8_migration_drift.py` | **FAILS (4)** ✓ (trivial downgrade test stays green — acceptable) |
| M8 | surface template deep-copy reverted | `TestSurfaceTemplateIsolation` | **FAILS (2)** ✓ |

**No critical regression test is vacuous.** Two harness notes: first mutation attempt used a
needle that didn't match the source (corrected); M6's first patch broke syntax (redone cleanly).

## D. INTEGRATION RESULTS

| Area | Result |
|---|---|
| Restart recovery | PROVEN: fresh process reads prior mission rows + full state |
| Multi-mission isolation | Sequential: 50 missions, candidate confidence pinned at 0.60, evidence_refs exactly 1 — Phase-8 fix holds. Concurrent: **BROKEN — F-11** |
| WebSocket/HITL | Approval store consulted and blocking during gated dispatch (observed live wait + deny); full WS reconnect matrix not exercised (limitation) |
| Subprocess | Real gate dispatch executed benign tools end-to-end (`nmap --version` via terminal API); timeout/process-group cleanup not separately stressed |
| DB migration | PG18 + SQLite: upgrade/downgrade/replay exact-parity |
| Provider failover | Not re-exercised (existing p4d1 suite green); no paid APIs used |

**F-11 (NEW, HIGH):** `executor._mission_target` (and `_mission_container_id`) are module
globals set per mission start; two concurrent missions (different users — registry is
per-username) cross-write them. Empirically observed: mission A in flight reading mission B's
target ⇒ scope decisions can be evaluated against the wrong mission's scope.
`reset_model_blacklist()` at each `run_mission` start similarly clobbers shared router state.
*Smallest fix direction:* thread mission id/context through ExecRequest instead of globals.
Related pre-existing pattern: `set_ai_analysis` planner global (same class of issue).

## E. NEW FINDINGS (consolidated)

| ID | Sev | Summary | Status |
|---|---|---|---|
| F-1 | HIGH | Legacy PROJECT_ROOT static root serves any non-hidden project file by exact name (incl. `cyberai.db` in prod tree) — unauthenticated | Open — do not silently patch |
| F-2 | HIGH | awk output-coprocess `print \| "cmd"` executes under SAFE_READ (proven exec) | Open |
| F-11 | HIGH | Concurrent-mission executor-global cross-write breaks scope isolation | Open |
| F-8 | MED-HIGH | Unpinned `execute_js` → navigate+read SSRF chain; passive browser methods scope-blind | Open |
| F-3 | MED | `env /bin/sh` path-form interpreter allowed by classifier (HITL-only barrier) | Open |
| F-4 | MED | Unknown binaries get `allow_unknown_args=True` — launcher-wrap evades typed scanning (HITL-only) | Open |
| F-7 | MED | All exec-gate DENYs on terminal API crash `UnboundLocalError` (broadcast import scoping) — 500 instead of blocked-response, WS alert lost | Open |
| F-9 | MED | Cancelled/interrupted/crashed missions leave no persistence trace | Open |
| F-10 | MED | 84 historical secret blobs reachable in git history; rotations unconfirmed | Open (operator) |
| F-6 | LOW | Rate-limit elevation keyed to raw unrestricted flag, not effective mode | Open |
| F-12 | LOW | Suite not xdist-safe: conftest shares one SQLite file across workers (45 contention errors) | Open (infra) |
| — | INFO | MD5 use in IR/aggregator endpoints (integrity hashing context); baseline doc lists SQLAlchemy 1.4.54, actual runtime 2.0.45; benign `awk -F:` rejected fail-closed | Noted |

## F. SECURITY SCAN RESULTS

- **gitleaks** (installed): tree HEAD — no live secrets; history — 84 findings (F-10).
- **bandit 1.9.4**: skills playbook corpus 1904 findings (reference scripts, out of product
  scope); product core 126 findings — HIGH: 7×B324 MD5 (integrity-hash context, INFO after
  review); MEDIUM: 12×B108 hardcoded /tmp paths, 5×B306 tempfile usage; rest LOW (subprocess
  wrappers, try/except-pass). No injection/secret issues in core beyond items already logged.
- **pip-audit**: unavailable offline (not installed; PEP668 env) — dependency spot-check showed
  current-generation versions (cryptography 46.0.7, urllib3 2.7.0, requests 2.33.1, aiohttp
  3.13.4); `python-jose 3.5.0` has known advisory history — JWT decode pins `algorithms=[HS256]`
  which mitigates the algorithm-confusion class; formal audit still recommended.

## G. FULL TEST MATRIX

| Condition | Result |
|---|---|
| Standard pytest (fresh process, clean DB per conftest) | 1089 passed ×2 runs (one earlier run: 2 unrelated flakes, unreproduced in 4 follow-ups; all names individually green) |
| Randomized global order (`--random-order-bucket=global`) | **1089 passed, 88 s** — order independence |
| Parallel `-n 4 loadgroup` | 1057 pass, 5 fail + 45 errors — all traced to shared-SQLite harness contention (F-12), not product behavior |
| Clean environment (`env -i`) security subset | 95 passed |
| Timing anomalies | none material (suite 88 s randomized vs ~170 s standard) |

## H. RELEASE STATUS

**NOT READY — REMEDIATION INCOMPLETE**

Rationale: original P0 PoCs are dead and the regression net is proven real (8/8 mutations),
but validation produced three HIGH-class open findings (F-1 sibling-file read, F-2 awk
coprocess exec, F-11 concurrent-mission scope cross-write), P0-6/P0-2/P0-3 retain partial gaps
(F-8, F-9, F-3/F-4), and P0-7 credential rotation remains an unconfirmed external action.
Recommended order after this report: F-1 → F-2 → F-11 → F-8 → F-7/F-9 → rotation confirmation.
