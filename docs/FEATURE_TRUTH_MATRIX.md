# AegisCore Feature Truth Matrix

Runtime verification inventory produced during the Phase A2 Reality & Capability Audit against commit `5a8f3989` (and fixes in this revision). All backend HTTP/router checks executed against the real FastAPI `app.main:app` ASGI stack with an isolated SQLite database and real JWT + `Organization` + `Workspace` (`lead`/`owner`) headers.

---

## Summary Metrics

| Dimension | Verified Result |
| :--- | :--- |
| **Total FastAPI Routes (HTTP + WS)** | `300` routes across `45` mounted router modules + root SPA handlers |
| **Frontend API Endpoint References** | `254 / 254` active URL patterns in `cyberai-frontend/src/` match registered FastAPI routes (`0` missing routes) |
| **Parameterless `GET` Runtime Probe** | `100` routes probed: `95` returned `2xx`, `0` returned unexpected `404`, `0` returned `5xx`/exceptions, `5` returned expected security/validation guardrails |
| **Red-Team Binary Probe (`/api/v1/red/tools/status`)** | `46 / 54` security tools detected live on host; `8` optional binaries absent and honestly reported as unavailable |
| **Skill Bundles (`backend/app/skills/`)** | `781` skill directories discovered |

---

## Subsystem Reality Status

| Subsystem / Entrypoint | Status | Verified Behavior & Honest Constraints |
| :--- | :--- | :--- |
| **Auth, RBAC & Multi-Tenant Context** | **Live (DB-backed)** | JWT login (`POST /api/v1/auth/login`), `/api/v1/auth/context`, strict `X-Organization-ID` & `X-Workspace-ID` enforcement via `TenantContext` (`lead`/`owner` vs `analyst`). |
| **`./cyberai` Root CLI & Docker Compose** | **Live (Fixed in A1)** | Fixed build context (`context: .`, `dockerfile: backend/Dockerfile`) and upgraded `./cyberai` with OAuth2 login, `0600` session storage, tenant header forwarding, `tools`, and `ffuf`. |
| **Offensive Tooling (`red_team.py`, `terminal.py`)** | **Live (ExecGate-guarded)** | `46/54` CLI binaries verified live via `/api/v1/red/tools/status`; commands pass through `gated_exec` scope validation, reserved-IP denial (`127.0.0.0/8`), and HITL approval tiers. |
| **CVE & Threat Intel (`threat.py`, `cve_intel.py`)** | **Live / Offline-safe (Fixed in A2)** | **Bug fixed:** `_pin()` returned bare hostname instead of `https://...`, breaking outbound NVD/GitHub calls. Added `_pin_url()` so full pinned `https://` URLs execute properly and degrade cleanly offline (`{"cves": [], "source": "API Unavailable"}`) without fake CVE rows. |
| **Ghidra & Binary RE (`ghidra.py`, `GhidraView.tsx`)** | **Live (`binutils` fallback)** | Automatically falls back cleanly to `binutils` (`objdump`, `readelf`, `nm`, `strings`, `file` — all `true` on host) when `/usr/share/ghidra` is not installed (`engine: "binutils"`). |
| **AI Chat & Decision Engine (`ai.py`, `decision_api.py`)** | **Live / Deterministic fallback** | Routes to configured LiteLLM provider when keys/connectivity exist; uses rule-based `deterministic-fallback` planner offline and explicitly tags `model_used` in response. |
| **SOC, SIEM, Incidents, Audit & Blue Team** | **Live (Tenant-scoped)** | Org-only audit (`GET /api/v1/soc/audit -> 200`), SOC dashboard (`200`), Blue firewall (`200`), and workspace asset views (`200` when whitelist contains valid non-reserved CIDR/IP targets). |
| **MCP Bridge (`/mcp`)** | **Live (Strict-gated)** | Mounted at `/mcp`; disabled (`404`) unless `MCP_BRIDGE_ENABLED=true`, and requires valid JWT + verified workspace membership (`401`/`400` otherwise). |
| **Browser Automation Sidecar** | **Live (Fail-closed)** | Isolated Chromium sidecar (`docker/browser-sidecar`) with shared secret header; `8/8` `test_browser_sidecar.py` checks pass. Live interactive Playwright E2E gate covered in Phase A3. |
| **Legacy / Unwired UI Components** | **Audit Findings** | `AutomationEngine.tsx`, `ReportGenerator.tsx`, and `VulnerabilityAggregator.tsx` call live `200`-OK backend APIs (`automation_api`, `report_gen_api`, `vuln_aggregator_api`) and are scheduled for Track B navigation integration; `SkeletonLoader.tsx` & `RetryButton.tsx` will be integrated across views. `strix/python/*` returns `410 Gone` intentionally (disabled RCE surface, not exposed in UI). `app/api/api_v1.py` is unmounted legacy scaffolding superseded by individual domain routers in `app/main.py`. |

---

## Guardrail Probe Breakdown (`5 / 100` Non-2xx `GET` Responses)

All `5` non-2xx responses during the parameterless `GET` sweep were intentional security or validation controls:
1. `422 /api/v1/red/status` — requires `?target=` query parameter.
2. `410 /api/v1/strix/python/sessions` — arbitrary Python RCE surface permanently disabled.
3. `403 /api/v1/blue/assets`, `403 /api/v1/network/devices`, `403 /api/v1/network/status` — `RESERVED_NETWORK_DENIED` triggered when test workspace whitelist contained loopback `127.0.0.1` (`200 OK` confirmed with non-reserved IP whitelist).
