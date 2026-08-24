# AEGISCORE — FINAL SECURITY RELEASE GATE

**Validated SHA:** `33d7e9a2ff53cdc17038604766b6407c940bd3ed` · **Date:** 2026-08-24
**Scope:** verification only — no code changes made during this pass. All live proofs ran in a
disposable worktree + local deterministic fake LLM provider (no paid APIs, no real secrets used).

---

## 1. Repository integrity

| Check | Result |
|---|---|
| Current SHA | `33d7e9a2ff53cdc17038604766b6407c940bd3ed` |
| Working tree clean | YES (`git status --porcelain` = 0) |
| Six remediation commits present | ALL: `1f5348b`(F-1) `58e1279`(F-2) `a40fd66`(F-11) `e071b74`(F-8) `cf5b151`(F-7) `33d7e9a`(F-9) |
| Uncommitted security-sensitive modifications | NONE |
| Generated artifacts | 4 ChromaDB binaries under `backend/nexus_memory/` were found modified as a side effect of running the test suite; restored via checkout. Recorded as **F-13** below. |
| Tracked-HEAD secret scan | PASS — see §5 |

## 2. Full test gate

| Run | Result |
|---|---|
| Standard suite (fresh process) | **1110 passed / 0 failed** (186 s) |
| Randomized order (`--random-order-bucket=global`) | **1110 passed / 0 failed** (137 s) |
| Critical security regression suite (15 files: p0/p1/p2/p8/F11/phase7) | **283 passed / 0 failed** |
| Clean-environment subset (`env -i`) | **123 passed / 0 failed** |

No failures to triage.

## 3. HIGH findings re-verified (live proofs at this SHA)

**F-1 — legacy static-root file read: CLOSED (live).**
Traversal PoCs `/secret_dir/../outside.txt`, `/a/../../../../../etc/passwd`, encoded `%2e%2e%2f…`
→ 404. Direct sibling access `/backend/sibling_canary.txt`, planted `/cyberai.db`,
`/README.md`, `/docker-compose.yml` → SPA-index fallback, zero canary content returned.
Hidden `/.env` → 404. Legacy allowlist serves exactly `app.js`; legitimate routes `/`,
`/assets/*` unaffected.

**F-2 — awk coprocess exec: CLOSED (real dispatch).**
`awk '{print | "touch marker"}' /etc/passwd` → GateDenied
(`coprocess pipe construct`), dispatch never executed, **no side-effect file created**.
Benign `awk '{print $1}' /etc/passwd` still executes end-to-end (rc=0, real output).

**F-11 — concurrent-mission context cross-write: CLOSED (live engine path).**
Two concurrent missions (distinct targets) sampled mid-flight through the real
`run_mission` → each observed ONLY its own executor target (cross-writes: 0).
Container context ContextVar equally task-isolated. Router-state note below (§9).

**F-8 — unpinned browser chain: CLOSED.**
Fresh session: `execute_js("location.href='http://169.254.169.254/'")` → `[scope]` denial,
page URL unchanged (navigation prevented, not just unreadable). `get_page_source`,
`screenshot`, `click` all denied pre-pin and off-pin. Pinning remains reachable only through
validated `goto`/`new_tab`.

**F-7 — terminal denial crash: CLOSED (real API).**
`ssh attacker@10.9.9.9 id` → HTTP 200 `{"status":"blocked","output":"⛔ ssh destination …
outside the authorized mission scope"}`. SSRF-policy denial (`curl http://169.254.169.254/…`)
→ blocked, not 500. Zero `UnboundLocalError` occurrences in server log; WS SPV_ALERT
broadcast path executes (broadcast succeeded against connected test clients).

**F-9 — mission lifecycle durability: CLOSED (live, three exit paths).**
Launch → `running` row visible immediately. Supervisor stop → row reconciled
`cancelled/supervisor_stop`. SIGKILL mid-mission → reboot → boot log
`Reconciled 1 mission(s) left running by a previous process`, row
`interrupted/process_restart`. Success path updates the same row (unit-proven, no duplicates).

## 4. Credential rotation status (operator evidence required)

No operator evidence exists anywhere in the repository or environment (checkboxes in
docs/REMEDIATION_BASELINE.md remain unchecked; no confirmation artifact committed).

| # | Credential | Status |
|---|---|---|
| 1 | OpenRouter keys (2 distinct, history) | **NOT CONFIRMED** |
| 2 | DeepSeek key | **NOT CONFIRMED** |
| 3 | Gemini API key | **NOT CONFIRMED** |
| 4 | GCP key (`cyberai.env` history) | **NOT CONFIRMED** |
| 5 | `HexStrike@2026` password | **NOT CONFIRMED** |
| 6 | root-me credentials | **NOT CONFIRMED** |
| 7 | NTLM hash `backend/hash.txt` | **NOT CONFIRMED** |

**P0-7 remains OPEN.** No replacement credential values were accessed or recorded.

## 5. Current-tree secret scan

gitleaks (installed, redacted mode) against an exact export of tracked HEAD content:
80 findings — **all documentation examples inside the third-party skills corpus**
(`curl -H "Authorization: Bearer …"`, AWS's canonical `AKIA…EXAMPLE` doc token, sample JWTs)
and two synthetic redaction fixtures in `tests/test_p17_remaining_fixes.py`.
**Zero live credentials in HEAD/tracked files.** This does NOT imply rotation (see §4).
Historical blobs (84 gitleaks hits across 25 commits) remain reachable — §8.

## 6. Dependency / static checks

| Tool | Scope | Result |
|---|---|---|
| bandit 1.9.4 | product core (excl. skills corpus) | 7×B324 MD5 (integrity-hash context in IR endpoints — accepted with justification); 12×B108 /tmp paths (MEDIUM, tooling norm); rest LOW. **No new HIGH code issues.** |
| pip-audit 2.10.1 | `requirements.txt` (declared app deps) | **0 vulnerabilities** |
| pip-audit 2.10.1 | live Kali system env | 10 CVEs (django 4.2.x ×6, gitpython 3.1.46 ×2, asteval, gdal) — **environment packages, absent from requirements.txt/Dockerfile app deps**; environment hygiene item, not a repo-artifact blocker |
| gitleaks | tree + HEAD | see §5 |
| container/image scan | NOT RUN — no built image present in this environment |

## 7. Production-like smoke test (clean worktree boot, port 8018)

| Check | Result |
|---|---|
| Normal boot from clean config | PASS |
| Boot banner | RESTRICTED — zero RED-ZONE lines; `AEGISCORE_UNRESTRICTED_MODE` defaults off (matrix re-proven in unit suite) |
| Health endpoint | PASS (`operational`) |
| Authentication | PASS (register/login/JWT; stale-token rejection after key rotation observed working) |
| Mission creation + persistence | PASS — `running` row at launch, reconciled on stop/crash/restart |
| Safe tool execution | PASS — `nmap --version` executed via gated terminal, audited |
| Denied dangerous execution | PASS — SSH out-of-scope + metadata-IP curl both graceful `blocked` |
| Browser policy | PASS — F-8 battery above (policy module denies metadata/file/gopher/hex-IP/userinfo classes; validated pin flow works) |
| WebSocket connectivity | PASS — `/ws/{id}?token=…` and `/ws/nexus?token=…` authenticated connect OK; unauthenticated → rejected (403/4001) |
| Shutdown / restart | PASS — SIGKILL + reboot; state reconciled; second boot healthy |
| Database migration state | Schema matches alembic head `b7e2d9084f11` (missions+incidents present). Note: SQLite dev boots use the `create_all` fallback (schema-equivalent, unstamped); production must run `alembic upgrade head` (proven exact-parity on PostgreSQL 18 in prior validation). |

## 8. Historical secret decision

> **UPDATE 2026-08-24 — OPERATOR DECISION: RISK ACCEPTED (PRIVATE/PERSONAL PROJECT).**
> The repository owner has explicitly decided, as owner of this personal/private project,
> NOT to revoke or rotate the historically exposed provider credentials at this time.
> Consequences recorded honestly:
> - the historical credentials REMAIN potentially exposed in Git history (84 findings);
> - provider-side revocation has intentionally NOT been performed;
> - this does NOT mean the credentials are secure;
> - anyone obtaining historical Git objects could potentially USE those credentials while
>   they remain valid;
> - P0-7 is therefore **NOT REMEDIATED** — it is a consciously accepted risk, not a closure;
> - **before public repository publication, third-party access, production deployment, or any
>   environment containing untrusted users, all historically exposed credentials MUST be
>   revoked/rotated and P0-7 must be revalidated.**
>
> History rewrite remains optional hardening and was NOT requested. If chosen later,
> `git filter-repo`/BFG requires: force-push; ALL descendant commit hashes change; every
> clone/fork/mirror must be re-cloned/resynced; signed tags break; external copies may retain
> old objects regardless. Rewrite never substitutes for rotation.

## 9. Medium follow-up classification

| ID | Summary | Classification |
|---|---|---|
| F-3 | `env /bin/sh` path-form interpreter allowed by classifier (HITL barrier applies) | ACCEPTED TECHNICAL DEBT for staging — HITL gate proven; typed deny recommended next sprint |
| F-4 | Unknown binaries get generic `allow_unknown_args=True` spec (launcher-wrap evades typed scanning; HITL barrier applies) | ACCEPTED TECHNICAL DEBT for staging — same rationale; fix direction: default-deny allowlist for unregistered tools |
| F-12 | xdist parallel runs fail from conftest sharing ONE sqlite file across workers | OPEN (test-infra debt; does not affect shipped artifact) |
| F-13 | NEW (this gate): full-suite runs mutate tracked `backend/nexus_memory/**` Chroma binaries (non-hermetic tests) | OPEN (LOW-MED) — point `NEXUS_MEMORY_DIR` at tmp in conftest; restore performed, nothing sensitive introduced |
| INFO | MD5 in IR/aggregator endpoints (integrity hashing); create_all-unstamped dev DBs; baseline doc lists SQLAlchemy 1.4.54 vs runtime 2.0.45 | Noted |

None escalate to release-blocking code fixes: F-3/F-4 are HITL-mitigated classification gaps,
not exploitable unauthenticated paths.

## 10. FINAL SECURITY GATE MATRIX

| Gate | Result | Evidence |
|---|---|---|
| P0-1 traversal/sibling-file | PASS (code) | Live replay §3-F1; 14-variant battery; legacy allowlist |
| P0-2 mission persistence | PASS (code) | Live lifecycle incl. cancel + SIGKILL-restart reconciliation |
| P0-3 interpreter gate | PASS (code) | Coprocess dispatch deny w/o side effects; benign exec intact; 42-test file green |
| P0-4 SSH authorization | PASS (carried) | Prior validation PROVEN; suite green (17 authz tests) |
| P0-5 unrestricted control | PASS (carried) | Truth table 8/8 prior; restricted boot observed twice this gate |
| P0-6 browser/MCP policy | PARTIAL→PASS for HIGH scope (code) | F-8 closed; MED items F-3-classified separately |
| P0-7 committed secrets | **NOT REMEDIATED — RISK ACCEPTED** | Repo clean ✓; provider rotation intentionally not performed — owner risk acceptance for private/personal project (§8) |
| P0-8 schema drift | PASS (carried) | PG18 parity + this-gate schema check vs head b7e2d9084f11 |
| HIGH validation findings (F-1,F-2,F-11,F-8) | ALL CLOSED | §3 live proofs at this exact SHA |
| Regression tests | PASS | 1110/1110 standard; 283 security subset; +21 since validation |
| Mutation verification | PASS (prior gate) | 8/8 original + 4 new-fix sabotages all detected |
| Randomized suite | PASS | 1110/1110 global-random bucket |
| Current-tree secrets | PASS | 80 hits = docs/fixtures only; zero live |
| Dependency/SAST | PASS w/ notes | requirements.txt 0 vulns; bandit core no new HIGH; 10 env CVEs out of repo scope |
| Production smoke | PASS | §7 all rows |
| Credential rotation | **NOT PERFORMED — RISK ACCEPTED** | §8 operator decision (private/personal project) |

## FINAL RELEASE DECISION

# READY FOR PRIVATE/LAB USE — RISK ACCEPTED

**This is NOT "READY FOR PRODUCTION", NOT "READY FOR STAGING", and P0-7 is NOT CLOSED.**

SECURITY CODE STATUS:
- P0-1 PASS
- P0-2 PASS
- P0-3 PASS
- P0-4 PASS
- P0-5 PASS
- P0-6 PASS at the validated scope
- P0-8 PASS
- HIGH findings F-1/F-2/F-11/F-8/F-7/F-9 CLOSED

CREDENTIAL STATUS:
- P0-7 **NOT REMEDIATED**
- Risk explicitly accepted by the repository owner for private/personal use (§8, 2026-08-24)

Basis: every original P0 except P0-7 and every HIGH validation finding is behaviorally
closed at `33d7e9a`, with a green randomized-order mutation-verified suite and a clean
production-like smoke run. The single remaining finding is the historically committed,
provider-side-still-valid credential set, which the owner has consciously accepted for
this project's current private scope.

## ⚠️ MANDATORY FUTURE-RELEASE CONDITION

> **Before public repository publication, third-party access, production deployment,
> or any environment containing untrusted users, all historically exposed credentials
> MUST be revoked/rotated and P0-7 must be revalidated.**

The accepted risk means the credentials are assumed COMPROMISED-but-tolerated inside the
private trust boundary. It does not make them safe, and it expires the moment the
repository or any deployment leaves that boundary.
