# V51 POST-P0 HARDENING — STATUS

Date: 2026-08-18 · Branch: main · Baseline commit: 9727ed9

Legend: ✅ GREEN (verified) · 🟡 YELLOW (report-only / residual note) ·
🔴 RED (open defect)

## Phase status matrix

| Phase | Item | Status | Evidence |
|-------|------|--------|----------|
| 0 | Snapshot + change inventory | ✅ | git status: `M backend/app/nexus/planner.py` + untracked docs/tests; P0 helper present; baseline 575 passed |
| 1 | Deep/nested SSH secret-flow audit | ✅ | Leaks found and fixed: `_emit` (nested state, findings list), plan broadcast, approval request, memory persistence, observer prompt, planning prompt |
| 2 | Generic deep redaction helper | ✅ | `app/core/secret_redaction.py`: `redact_sshpass_commands`, `redact_sshpass_argv`, `deep_redact`; 15 unit tests |
| 3 | Model prompt redaction | ✅ | Reflection (existing) + planning + observer prompts redacted; regression tests capture prompt content |
| 4 | WebSocket/callback redaction | ✅ | `_emit` deep-redacts all payloads; tests for mission_complete/findings/step_end; live WS scan clean |
| 5 | Audit/report/persistence | ✅ | Audit argv scrub verified (incl. attached forms); memory store_technique/evidence/tool_output redacted; tests |
| 6 | CWD-independent tests | ✅ | 9 root-level failures fixed via `Path(__file__).resolve()`; root `pytest backend/tests` green |
| 7 | `_generate_fallback_plan()` review | 🟡 | Report-only: duplicate port parsing; fallback python3/tcp_interact/ip steps always gate-denied (safe, but dead when models unavailable); credential-from-goal extraction gated by host allowlist |
| 8 | AI analysis trust boundary | ✅ | `get_ai_analysis()` consumed only as planning-prompt text; 3 tests pin that analysis cannot confirm vulns, expand scope, or bypass the gate |
| 9 | NEXUS end-to-end regression (local lab) | ✅ | In-process mission vs `benchmark/lab/target_b.py` :5000 → complete, flag captured, 16 steps |
| 10 | Execution-boundary review | ✅ | All subprocess sinks classified; zero unknown reachable; no `shell=True` in production |
| 11 | Full test matrix | ✅ | `backend/` 610 passed; root 610 passed (baseline 575 → 610, +35) |
| 12 | Final NEXUS mission (production config) | ✅ | Live server :8005, HITL approval flow exercised (WS broadcast → approve → execute), mission complete, flag captured, broadcasts clean of sshpass material |
| 13 | Hardening doc | ✅ | `docs/V51_POST_P0_HARDENING.md` |
| 14 | Status matrix | ✅ | This file |

## Counts

| Metric | Before | After |
|--------|--------|-------|
| `cd backend && pytest` | 575 passed | **610 passed** |
| root `pytest backend/tests` | 566 passed / 9 failed | **610 passed / 0 failed** |
| Redaction tests | 0 | 35 |
| Secret sinks redacted | plan broadcast, approval, `_emit` (shallow), reflection | + nested callbacks, memory (3 stores), observer prompt, planning prompt, audit argv attached forms |

## Residual notes (YELLOW, no action taken per policy)

1. Historical ChromaDB rows (pre-hardening) may contain raw credential
   material; purge `NEXUS_MEMORY_DIR` to clear. Future writes are redacted.
2. Fallback-plan TCP/CTF steps (`python3 -c`, `tcp_interact`, `ip … ||`)
   are deterministically denied by the gate — safe, but the fallback plan
   cannot progress those goal types.
3. `_generate_fallback_plan()` duplicates port parsing (lines ~139-152);
   harmless, left untouched.

## Invariants preserved (final check)

- Agent → CommandProposal → ExecRequest → validate_exec_request → exec_gate
  → RiskClass → HITL → executor → audit → evidence: **intact**
- exec_gate / validate_exec_request / TOOL_SPECS / RiskClass / HITL /
  url_policy / SafePath / CommandProposal / MissionContext / audit /
  credential isolation / SSRF / objective-confirmation truth: **not weakened**
- No second execution boundary, no `shell_exec`, no `shell=True`, no HITL
  bypass: **verified**
- P7 (model routing rework): **not started**

## Files changed (this pass)

- `backend/app/core/secret_redaction.py` — new: canonical deep redaction
- `backend/app/nexus/planner.py` — `_emit` deep redaction, plan_summary
  redaction, store_technique redaction, planning-prompt redaction,
  `_redact_sshpass_passwords` delegated to canonical helper
- `backend/app/nexus/memory.py` — store_technique / store_evidence /
  store_tool_output redaction
- `backend/app/nexus/observer.py` — tool-output redaction before prompt
- `backend/tests/test_p0_secret_redaction.py` — new: 35 tests
- `backend/tests/test_p0_regressions.py` — CWD-independent paths
- `backend/tests/test_p2_regressions.py` — CWD-independent paths
- `docs/V51_POST_P0_HARDENING.md`, `docs/V51_POST_P0_HARDENING_STATUS.md` — new