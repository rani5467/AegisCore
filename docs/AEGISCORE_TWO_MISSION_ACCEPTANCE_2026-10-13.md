# AegisCore two-mission persistent-memory acceptance

**Result: FAIL — evidence preserved; no claims of validated discovery.**

## Scope and baseline

- Authorized target: `http://127.0.0.1:3000` only. It was reachable, identified as OWASP Juice Shop 20.2.0, and remained in its existing Docker container (`juice-shop-bench`).
- Code revision: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (worktree was already dirty; no revision claim is made beyond this identifier).
- Evaluation database: `/tmp/aegiscore-acceptance-eval.db`, SQLite inode `409833`; migrated from empty to Alembic head `c8e3f1095b22`.
- Evaluated backend processes: PID 679844 (Mission A); PID 683543 (restart verification); PID 684503 (signing-readiness correction). Each used the same evaluation dat
- Authorized target: `http://127.0.0.1:3000` only. It was reachable, identified as OWASP Juice Shop 20.2.0, and remained in its existing Docker container (`juice-shop-bench`).

- Authorized target: `http://127.0.0.1:3000` only. It was reachable, identified as OWASP Juice Shop 20.2.0, and remained in its existing Docker container (`juice-shop-bench`).
- Code revision: `de9a6d- Code revision: `de9a6dabase.
- Effective constraints for Mission A: unrestricted mode false, HITL approval false (existing local configuration), maximum iterations 8, duration 150 seconds, finalization reserve 45 seconds. The production dispatcher and execution gate were used. The application execution path itself was host-process based; this run does not prove execution-container isolation.

## Mission A

The documented authenticated `POST /api/v1/ai/chat` mission interface launched the assessment. One preliminary launch failed before dispatch because the fallback URL parser treated sentence punctuation after a port as part of the port; it created no steps and no target traffic.

The substantive run ID was `de1579924c024e44bed90b5adc5b4e6f`. It was stopped after exceeding its 150-second bound and finalized as `incomplete` with `user_terminated`.

- Actual allow-gated requests: 8 completed requests, all to the authorized target: sitemap, three JavaScript assets, the login route three times, and the root route.
- Other terminal outcomes: one failed `nmap` step; cancelled robots and directory-enumeration steps.
- Evidence items: 6.
- Timing (monotonic state telemetry): startup 12.30s, active execution 108.47s, reflection 16.17s, finalization 0.04s, total 196.33s.
- Persistent rows after finalization: one target profile, one test-ledger entry, zero confirmed-finding rows.

The state contained one finding labelled `confirmed` with four evidence references. This is **not accepted as a confirmed finding**: there were zero validator records, zero valid signatures, and zero durable confirmed-finding rows. The reason recorded during execution was missing production signing configuration. This is a false confirmation / trust-boundary failure, not a discovery.

## Restart and memory check

After stopping PID 679844, a new backend process loaded the same database. The durable profile and completed root-request ledger entry were present. `load_target_memory()` returned the target origin, zero confirmed findings, zero skipped signatures, ten untested families, and no target-fingerprint change.

This proves the profile and ledger survive a process boundary. It does not prove completed-test suppression for the login injection: the only persisted completed signature was for the root configuration request, and the memory loader exposed no skipped signatures without a valid confirmed finding. No timed-out/incomplete ledger item was created, so reassessment eligibility for that class was not demonstrated.

The first restart’s signing secret failed the required 256-bit minimum. A subsequent clean restart used an adequate explicit secret and the validator readiness self-check returned `OK`. No new finding was manufactured after that correction.

## Mission B and acceptance disposition

Mission B was not launched. A compliant login-injection duplicate-skip test requires a durable, signed, evidence-proven confirmed login finding. Mission A produced none, and launching Mission B would not establish the requested duplicate-suppression result. The actual planner therefore was not credited with a skipped login injection, a different-family login test, or new uncovered-family selection.

Focused regression coverage passed: `36 passed` across the persistent-memory and process-boundary suites. Those tests support the intended behavior but do not replace the failed live acceptance evidence.

## Metrics

| Metric | Mission A | Mission B |
| --- | ---: | ---: |
| Distinct durable confirmed findings | 0 | Not run |
| Suspected / rejected / unresolved candidates | 1 in-memory false confirmation; not counted | Not run |
| Duplicate tests skipped before dispatch | 0 | Not demonstrated |
| New endpoints / classes assessed | 6 endpoint paths; configuration and authentication activity | Not demonstrated |
| Independently validated new findings | 0 | Not run |
| Blocked or failed tests | 1 failed; 2 cancelled | Not run |
| Within configured time limit | No (196.33s vs 150s) | Not run |

## Remaining blockers

1. The documented benchmark wrapper explicitly enables unrestricted mode and disables HITL, so it cannot be used unchanged for this restricted acceptance.
2. The live planner can overrun the mission limit while model/provider calls and an in-flight step are active.
3. A finding can be marked confirmed in mission state even when validator signing failed and no durable record exists.
4. The current loader did not convert the completed non-finding ledger entry into a skipped signature; Mission B’s required real duplicate-skip proof remains unavailable.
5. The runtime does not establish host-side execution-container isolation for this workflow.

All values above are redacted summaries. No recovered credentials, tokens, request bodies, or validator secret material are included.
