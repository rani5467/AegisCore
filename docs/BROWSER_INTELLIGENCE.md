# Browser Intelligence (Phase 5)

`browser_observe` is a single, typed, gate-integrated capability that lets a
mission observe one in-scope page with a real headless browser. It is the
Phase-5 replacement for the legacy (phantom) browser MCP tools and a
complement to `local_http_fetch`: it renders the page, collects *metadata
only* (links, API requests, form actions, console errors, cookie
names/storage keys, headers, technologies) and hands a deterministic text
dump to the normal tool pipeline.

## Invocation

```
browser_observe http://host:port/path
```

- One URL per call, HTTP(S) only, validated by the gate (host equality with
  the mission target, port equality, URL policy — no shell operators, no
  query-string exfiltration).
- The step is `SAFE_READ`; it is pre-empted by the planner's `BROWSER_BUDGET`
  guard after the per-mission observation budget is exhausted (pages,
  requests, wall-clock seconds, or observations).

## Scope and privacy

- The CDP driver (`app/services/browser_agent.py`) intercepts *every*
  request — navigation, redirects, and subresources — and aborts anything
  that leaves the observed host. External links are recorded as targets but
  never fetched.
- Cookie **values** and storage **values** never leave the browser; only
  cookie names and storage keys are emitted, capped (16 each).
- The dump is scrubbed for flag/credential/SSH-passphrase patterns before it
  reaches mission state, the evidence store, or the LLM.
- Per-call caps: `BROWSER_MAX_REQUESTS` (60), `BROWSER_MAX_SECONDS` (45),
  `BROWSER_PAGE_TIMEOUT_MS` (15000); per-mission caps:
  `BROWSER_MAX_PAGES` (8), `BROWSER_MAX_DEPTH` (1),
  `BROWSER_MAX_OBSERVATIONS` (40), `BROWSER_MAX_CONSOLE` (12),
  `BROWSER_MAX_STORAGE_KEYS` (16), `BROWSER_MAX_COOKIES` (16). All are
  environment-overridable (`AEGIS_BROWSER_*`).
- No arbitrary JS execution: the driver evaluates only its own fixed
  metadata extraction expressions.

## Data flow

```
planner (BROWSER_BUDGET preflight)
  └─ exec_gate: validate_exec_request (host/port equality, URL policy)
       └─ _exec_browser_observe ──► observe_mission_page() [CDP driver]
            └─ browser dump (text) ──► gate stdout (normal tool output)
                 └─ execute_step: ingest_browser_step(state, step)
                      ├─ parse_browser_dump → BrowserObservation[]
                      │    ├─ evidence store (browser observations)
                      │    ├─ surface_tracker (API surfaces, parameters)
                      │    ├─ application_facts (endpoints, auth, responses)
                      │    └─ target_profile merge (same as local_http_fetch)
                      ├─ objective relevance (browser_dump_hints)
                      └─ browser_telemetry (pages/requests/seconds/…)
```

## Engine (`app/nexus/browser_intelligence.py`)

Pure functions, no I/O:

- `url_in_scope` / `same_origin` / `redirect_allowed` — canonicalization and
  scope checks (external targets drop out of the dump).
- `normalize_page_url` — strips SPA hash fragments (`#/route` → `/route`).
- `parse_browser_dump` / `render_browser_dump` — deterministic
  `[browser]`-prefixed text round-trip with scrubbing.
- `browser_dump_hints` / `browser_dump_facts` — planner reflection inputs.
- `browser_budget_exhausted` / `ingest_browser_step` — per-mission budget,
  dedup (same page+path observed twice → `dedup_skipped`), caps, telemetry.

## Gate (`app/core/exec_gate.py`)

- `TOOL_SPECS["browser_observe"]` — `SAFE_READ`, one raw-URL positional
  (mirrors `local_http_fetch`; no shell interpretation).
- `validate_exec_request` — browser branch: requires mission target, an
  http(s) URL argument, host equality (`.rstrip(".")`, lowercase), and port
  equality when the target declares a port.
- `_exec_browser_observe` — in-process dispatch to the driver; returns
  `returncode 0/1` with the dump on stdout, plus `execution_time`.
- The legacy `browser_execute_js` / `browser_extract_links` / `browser_close`
  MCP tools remain phantom (denied with `PHANTOM_TOOL`).

## Driver (`app/services/browser_agent.py`)

Self-contained CDP client over system Chromium + `websockets` (no Playwright
driver dependency):

- `launch()` — headless, `--no-sandbox`, one temp profile; full interception
  of network/console/storage events.
- `observe_mission_page()` — navigates, collects document metadata + APIs +
  console + storage keys + cookie names, then renders the bounded dump.
- Robustness notes: CDP commands always carry an id (id-less commands are
  silently ignored by Chromium 147); event handlers never await command
  replies (avoids reader-task deadlock); cookies come from the
  `Network.getAllCookies` response, not an event.

## Capabilities (`app/nexus/capabilities.py`)

`browser_observe` is in `BUILTIN_TOOLS`, `TOOL_CATEGORIES` under
`http_fingerprinting`, and has a USAGE entry; `build_capabilities()` exposes
it as a real typed capability (`PHANTOM_TOOLS` untouched).

## Planner (`app/nexus/planner.py`)

- Preflight hook (section 3b): any `browser_observe` step is denied with
  `BROWSER_BUDGET` (decision `denied`) *before* the gate is reached, once
  `browser_budget_exhausted(state)` is true.
- Post-step hook (section 8): `ingest_browser_step` on completion; telemetry
  drives the guard; observations land in state and the evidence store.

## Tests (`backend/tests/test_p12_browser_intelligence.py`)

26 tests: dump parse/render round-trip, scrubbing, scope normalization,
hints/facts, surface + application-facts branches, gate scope rules,
capability registry, telemetry accumulation/dedup, capped state, planner
budget denial (gate never reached), plus regression + security checks.