# Shop CTF — Deep Scan: Build / Routes / Legacy Audit + Fix Plan

Date: 2026-08-19 · Scope: full frontend↔backend integration audit after the
post-V5.1 fixes appeared to "not fix" the UI. Nothing was removed during this
audit. The plan explicitly preserves all new components and features.

---

## 1. What was verified as WORKING (no action needed)

| Area | Result |
|------|--------|
| Backend build/start | ✅ `uvicorn app.main:app` on :8005 starts clean, login 200 (restarted with new code, pid 303027) |
| Frontend build | ✅ `npx vite build` succeeds (dist rebuilt 14:43, includes report fix) |
| Docker pipeline | ✅ `Dockerfile` (`npm ci` → `vite build` → nginx) and `nginx.conf` (/api/ and /ws/ proxied to backend:8005, SPA fallback) are correct |
| WS event flow | ✅ `/api/v1/ai/chat` → `Planner(callback=ws.nexus_ws_callback)` → broadcast `{"type":"nexus_update","data":{"event","data"}}` to `/ws/{client_id}` (token-validated) → frontend `useApi` → `cyberai:ws` → AIChat renders. Report is built, redacted, and included in `mission_complete` payload |
| Frontend tests (api/useApi) | ✅ 6 passed |
| Backend suite | ✅ 650 passed |

## 2. REAL PROBLEMS FOUND

### P1 — Two broken (legacy, no-v1) API routes → guaranteed 404 in UI
- `cyberai-frontend/src/components/Recon.tsx:49` calls `/api/red/status?target=…`
  → backend only has `/api/v1/red/status` → **404** (Recon screen broken).
- `cyberai-frontend/src/services/api.ts:266` calls
  `/api/threat/ioc-check/${indicator}` → backend only has
  `/api/v1/threat/ioc-check/{indicator}` → **404** (ThreatIntel IOC check broken).
- Verified against live OpenAPI (222 paths): only these two mismatches exist.

### P2 — Running UI is likely a STALE bundle (most probable cause of "it not fix")
- The report-rendering fix exists only in source + `dist/`. If the user runs the
  dockerized frontend, the image bakes its own `dist` at build time → must
  `docker compose build frontend` (or re-run `npm run build` + serve) and
  hard-refresh the browser (cache).
- `getBaseUrl()` defaults to `http://localhost:8005` (overridable via
  `cyberai_cfg` in localStorage) — if the UI host cannot reach :8005 directly
  (e.g. docker without `-p 8005` or nginx-only network), WS + API calls fail.
  Check `cyberai_cfg.apiUrl` in the browser console (`localStorage`).

### P3 — 6 stale frontend tests (pre-existing, unrelated to fixes)
- `src/__tests__/aiChat.test.jsx` tests a "CHAT / MISSION" toggle and
  `onModeChange` prop that **never existed in any committed UI version**
  (checked current TS code and pre-migration JS at `32409c3^`). They fail and
  block `npm test` from being green.

### P4 — Dead / orphaned legacy code (NOT removed — flag only)
- `backend/app/nexus/skill_dispatcher.py`: `get_script_suggestions` no longer
  called anywhere (ISSUE 2 fix). Module is now unused (keep for reference).
- `backend/app/nexus/prompts.py` `E4B_EXPLOIT_PROMPT` (line 150): defined,
  never imported.
- `backend/app/api/nexus_ws.py`: `/ws/nexus` + its `nexus_ws_callback` are a
  parallel broadcast channel; the planner uses `app/api/ws.py`'s callback
  instead. The `/ws/nexus` route is unused by the frontend.
- Orphan components (present, imported nowhere, **keep — they are new
  features, may be wired later**): `AutomationEngine`, `ReportGenerator`,
  `VulnerabilityAggregator`, `RetryButton`, `SkeletonLoader`.
- Legacy `/api/auth/*` + `/api/terminal/*` aliases in `main.py` (harmless).
- Routers registered twice under `/api/v1` (`api_v1.router` + individual
  includes) — merged by FastAPI, no duplicate routes in OpenAPI (harmless).

## 3. FIX PLAN — restructured into 5 phases (approved 2026-08-19)

Ordering rationale: functional fixes first; then deploy and verify the real
UI before anything else can make the fixes "look failed" again; benchmark
only after the deployed stack is verified; stale tests are separate debt;
legacy code stays untouched.

### Phase 1 — Functional fixes
1. Fix the 2 broken routes (P1):
   - `Recon.tsx:49` → `/api/v1/red/status`
   - `api.ts:266` → `/api/v1/threat/ioc-check/`
2. Run targeted frontend tests (api/useApi suites + any tests covering the
   changed files). The 6 stale aiChat tests are NOT a gate here (Phase 4).
3. Build the frontend (`npm run build`).

### Phase 2 — Deployment verification
1. Rebuild the Docker frontend (bakes the new dist) + restart services.
2. Verify `cyberai_cfg.apiUrl` in the browser (default `http://localhost:8005`
   must be reachable from the UI host).
3. Hard-refresh the browser.
4. **Acceptance tests (explicit, after each fix):**
   - Recon status endpoint returns 200
   - IOC check returns the expected API response
   - AI report appears after a completed mission
   - WebSocket remains connected

### Phase 3 — Shop CTF validation
1. Restart Juice Shop on 127.0.0.1:3000.
2. Run `python3 benchmark/run_shop_ctf.py`.
3. Compare against the diagnostic results in `docs/POST_V51_SHOP_CTF_BENCHMARK.md`.
4. Update the benchmark documents with post-fix numbers.

### Phase 4 — Test debt (separate maintenance task)
- Repair the 6 stale `aiChat.test.jsx` tests without removing their intended
  coverage (drive the current UI: textarea + QuickCommands; keep the new
  report-rendering test). `npm test` green is a Phase 4 exit criterion only.

### Phase 5 — Optional architecture cleanup
- Leave orphan/legacy components and modules intact (`AutomationEngine`,
  `ReportGenerator`, `VulnerabilityAggregator`, `RetryButton`,
  `SkeletonLoader`, `skill_dispatcher.py`, `E4B_EXPLOIT_PROMPT`,
  `/ws/nexus`, legacy `/api` aliases) unless a concrete reason appears.
  No deletions.

## 4. Explicitly PRESERVED (new things — not removed)
- All 63 frontend components incl. the 5 orphaned ones (new features).
- Skill playbooks, skills_loader, skill_dispatcher (module kept).
- All V5.1 security boundaries (exec_gate, redaction, objective completion).
- The report-rendering fix in AIChat.tsx and the Shop CTF harness.
- The 2 new backend test files and frontend report test.