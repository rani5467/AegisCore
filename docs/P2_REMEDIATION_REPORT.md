# P2 Remediation Report — HexStrike CyberAI

**Phase:** P2 — baseline test repair, secret hygiene, rate limits, WS hardening, role matrix, startup validation
**Scope:** `backend/app`, `backend/tests`, `cyberai-frontend` (no change needed), repo hygiene files
**Date:** 2026-08-13
**Status:** COMPLETE (in-repo items). Owner actions documented: `/opt/cyberai` decommission (runbook), secret rotation on provider consoles, history scrub (explicitly NOT auto-executed).

---

## 1. Verification Battery

| Check | Result |
|---|---|
| Full suite (`pytest tests/ -q`) | **101 passed, 0 failed, 0 errors** (P2-1 repair removed all 10 pre-existing failures) |
| P0 + P1 + P2 regressions | 37 + 20 + 7 = **64 passed** |
| flake8 fatal set on all P2-edited files | 0 findings |
| App import | OK |
| gitleaks working-tree scan | CLEAN (no full leaked key values remain outside `.git`) |

---

## 2. P2-1 — Baseline Test Repair (full suite now green)

The 10 pre-existing failures were stale paths/authentication in tests (`405/404` + `KeyError: 'access_token'`). Rather than resurrecting the decommissioned unversioned `/api/*` surface, the tests were repaired to the real versioned API — consistent with the P0 decision to move everything behind `/api/v1`.

| File | Fix |
|---|---|
| `tests/conftest.py` | `admin_token` fixture → `/api/v1/auth/login`; **upserts** admin password (`admin123`) instead of create-if-missing (robust against pre-existing rows) |
| `tests/test_auth.py` | `/api/auth/login` → `/api/v1/auth/login`; `/api/health` → `/api/v1/health`; same upsert hardening |
| `tests/test_api_versioning.py` | `test_legacy_endpoints_exist` split: `test_v1_health_exists` (v1 works) + `test_legacy_api_removed` (**asserts `/api/health` → 404**, documenting the decommissioned surface) |
| `tests/test_terminal.py` | paths → `/api/v1/terminal/exec`; empty-command asserts `status == "empty"` |

Root cause of the zombie failures: `app/main.py` auto-created a **random-password admin at import time** (bootstrap), so `existing` was truthy in tests → skip creation → 401. Fixed by the P2-7 bootstrap change (next section); tests additionally made idempotent.

---

## 3. P2-7 — Startup Validation (bootstrap hardening)

`backend/app/main.py:29-51`: the import-time bootstrap now creates the initial admin **only when `DEFAULT_ADMIN_PASSWORD` is explicitly set**; otherwise it logs guidance to run `seed_admin`. Consequences:

- No phantom admin accounts with passwords printed to logs (P0 finding #6 eliminated).
- No random passwords wandering through process env, logs, or shell history.
- Deterministic boots: same env → same accounts.
- Tests: `test_bootstrap_no_random_admin` asserts the import creates no anonymous admin.

(Prior behaviour — `secrets.token_urlsafe(12)` + `logger.warning(... / <password>)` — is removed.)

## 4. P2-4 — WebSocket Token via Header Only

`backend/app/api/ws.py:17-25` and `backend/app/api/nexus_ws.py:41-48`:

- Query-param token (`?token=`) **removed** — no more tokens in server logs/browser history.
- Token accepted only via `Sec-WebSocket-Protocol` header (first protocol value).
- Server now **echoes the subprotocol** on `accept()` (correct RFC handshake; previously never echoed).
- Frontend (`cyberai-frontend/src/services/api.ts:337`) already sent the token via protocols — no client change needed.
- Tests: tokenless → closed 4001; `?token=` → closed 4001; subprotocol token → connected.

## 5. P2-5 — Module Rate Limits

| Router | Policy |
|---|---|
| `app/api/strix_api.py` | `10/minute` on proxy send-request, proxy repeat-request, python execute, python create-session; `60/minute` on all remaining POST endpoints |
| `app/api/process_api.py` | `5/minute` on execute-async, auto-scaling, scale-pool; `60/minute` on all other endpoints |
| (existing from P0/P1) | terminal `30/minute`, ai, auth `5/hour`, red_team nmap `10/minute`, msfvenom `5/minute`; global default `600/minute` (`app/core/rate_limiter.py`) |

Shared slowapi limiter keyed on client IP; 429 with `Retry-After` headers.

## 6. P2-2/P2-3 — Secret Hygiene + CI Secret Scan

### Removal from working tree (CLEAN — verified by greps; full values no longer present)
| Location | Key | Action |
|---|---|---|
| `.env` (untracked) | DeepSeek `sk-33ef…`, Gemini `AIzaSyCq43…`, OpenRouter `sk-or-v1-08eb…` (+ duplicate HEXSTRIKE_CLOUD_API_KEY line) | values **blanked** |
| `DEPRECATED/scratch/test_deepseek.py` | DeepSeek | env-var read with rotation guard |
| `DEPRECATED/scratch/test_gemini.py` | Gemini | env-var read with rotation guard |
| `DEPRECATED/scratch/test_or_deepseek.py` | OpenRouter `sk-or-v1-1691…` (**second, distinct OpenRouter key — new finding**) | env-var read with rotation guard |
| `docs/SECURITY_BRIEFING.md` | full Gemini key at :139-140 | truncated to `AIzaSyCq43…` |
| `README.md`, `ConfigModal.jsx` | — | already placeholders/removed in working tree |

### Rotation (OWNER — cannot be done in the repo)
All three (four incl. second OpenRouter key) key families must be revoked/regenerated on the provider consoles (DeepSeek, Google AI Studio, OpenRouter), then `.env` re-provisioned. **History scrub is deliberately NOT performed** (owner decision): commits `fda72f1/ac8ea29/026c8ca/150c95b/88b4d29` still contain them.

### CI
- `.gitleaks.toml` — allowlist of the redacted documentation forms only.
- `.github/workflows/secret-scan.yml` — gitleaks on every push to `main`, PR, and weekly schedule.
- `.env.sqlite.backup`: already `600` (verified; no sudo available — owner can confirm).

## 7. P2-6 — Role Matrix (all 39 routers audited)

| Layer | Routers | Enforcement |
|---|---|---|
| Router-level `require_user` | ad_security_api, api_security_api, bug_bounty_api, cloud_security_api, collaboration_api, config_router, container_security_api, ctf_workflow_api, decision_api, file_upload_api, linux_pe_api, notes_api, orchestrator_api, osint_api, payload_extras_api, pivoting_api, process_api, report_gen_api, vuln_aggregator_api, vuln_intel, windows_pe_api, wireless_iot_api (22) | every route auth-gated at router level |
| Router-level `require_role("admin")` | automation_api, strix_api (2) | admin-only |
| Endpoint-level | ai, attack_graph, auth (all but public login/register), blue_team, dashboard, enterprise, ghidra, red_team, soc, soc_enterprise, terminal, threat (12) | `get_current_user`/`require_role` per route |
| WebSocket (connection-level) | ws, nexus_ws (2) | `validate_token` per connection (P2-4) |
| Public by design | auth login, auth register (role forced to `analyst`), health | — |

**Zero unprotected module routers.** `red_team` adds `require_admin` on the highest-risk routes (airecon HITL, msfvenom).

## 8. P2-7 — MCP Per-Tool Matrix

The MCP per-tool policy IS the central gate: `mcp_bridge.run_tool` (`app/services/mcp_bridge.py:37`) routes every one of the 216 bridge tools through `exec_gate` (`:52`, source `mcp:<tool>`), which applies the typed per-tool argv schema (TOOL_SPECS ~130 tools), risk-class HITL, and pipe ban. `tests/test_p2_regressions.py::test_mcp_run_tool_gated` proves the routing (mocked gate, asserts argv+source). Any tool not in TOOL_SPECS falls to the generic classification + HITL. `strix`/`process` MCP tools that performed arbitrary code execution remain removed (410) from P0.

## 9. P2-8 — /opt/cyberai Decommission (OWNER)

Legacy root service confirmed live: `cyberai.service` (systemd, active), PID `1293` `cyberai_backend.py`, listening `0.0.0.0:8000` — outside the repo, none of the P0-P2 hardening. Runbook with pre-flight checks, stop/disable/archive sequence, rollback, and verification: `docs/P2_OPT_CYBERAI_DECOMMISSION.md`. **Not executed by this session** (owner action).

## 10. Remaining Owner Actions (post-P2)

1. Rotate all four leaked key families (DeepSeek, Gemini, OpenRouter ×2) and re-provision `.env`.
2. History scrub of commits `fda72f1/ac8ea29/026c8ca/150c95b/88b4d29` (repo is private; needed only if it ever goes public) — needs owner approval + force-push coordination.
3. Execute decommission runbook for `/opt/cyberai`.
4. Configure `SECRET_KEY` (persistent) for production (current: ephemeral warning per `config.py:48`).
5. Run `seed_admin` to create the first real admin (no bootstrap accounts anymore).

## 11. Files Changed (P2)

| File | Change |
|---|---|
| `backend/tests/conftest.py` | v1 login path + upsert admin |
| `backend/tests/test_auth.py` / `test_api_versioning.py` / `test_terminal.py` | repaired to `/api/v1/*` |
| `backend/tests/test_p2_regressions.py` | NEW — 7 tests (WS header auth ×3, MCP gating, rate-limit structure ×2, bootstrap) |
| `backend/app/main.py` | bootstrap gated on `DEFAULT_ADMIN_PASSWORD` |
| `backend/app/api/ws.py`, `nexus_ws.py` | header-only token + subprotocol echo |
| `backend/app/api/strix_api.py` | rate limits (10/60 per minute) |
| `backend/app/api/process_api.py` | rate limits (5/60 per minute) |
| `.env` | leaked key values blanked |
| `DEPRECATED/scratch/test_*.py` | env-var reads, no hardcoded keys |
| `docs/SECURITY_BRIEFING.md` (+report docs) | full keys truncated |
| `.gitleaks.toml`, `.github/workflows/secret-scan.yml` | NEW secret-scan CI |
| `docs/P2_OPT_CYBERAI_DECOMMISSION.md` | NEW owner runbook |
| `docs/P2_REMEDIATION_REPORT.md` | this document |

## 12. Conclusion

All in-repo P2 items are complete: **full test suite green (101/101)**, WS token header-only, module rate limits, working-tree secrets removed, gitleaks CI added, role matrix verified (0 unprotected routers), MCP matrix = exec gate (tested), startup bootstrap hardened. Remaining items are owner actions with explicit runbooks.