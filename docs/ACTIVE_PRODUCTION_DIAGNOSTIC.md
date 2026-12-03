# AegisCore Active Production Diagnostic — Pre-change Report

**Date:** 2026-09-10  
**Scope:** `/home/kam/Desktop/files (6)` only.  `/home/kam/Desktop/files (6)/DEPRECATED/` is explicitly excluded from discovery, source analysis, changes, and test conclusions.  This document is the required diagnostic baseline before production-code repairs.

## A. Environment

| Area | Observed state | Classification |
|---|---|---|
| OS | Kali Linux, kernel `6.19.11+kali-amd64` | VERIFIED |
| Python | Python `3.13.12`; FastAPI `0.115.0`, Uvicorn `0.46.0`, SQLAlchemy `2.0.45`, Alembic `1.18.4`, Pydantic `2.13.4` import successfully | VERIFIED |
| AI dependencies | LiteLLM, ChromaDB `1.5.7`, and FastMCP `3.2.3` import successfully | VERIFIED |
| Node | Node `v22.22.2`, npm `9.2.0` | VERIFIED |
| Core tools | nmap, nuclei, ffuf, sqlmap, curl, wget, jq, git, docker, Chromium, and OpenCode are on `PATH` | VERIFIED |
| Missing tools | dalfox and ollama are absent | MISSING SYSTEM TOOL — the capability registry detects binaries through `shutil.which`, but the planner prompt must not make unavailable tools look usable |
| Wordlists | `/usr/share/wordlists/dirb/common.txt`, dirbuster medium list, and `rockyou.txt` exist | VERIFIED |
| Benchmark wordlist | `/tmp/aegiscore-benchmark/wordlists/common.txt` is absent | MISSING WORDLIST / WRONG FILE PATH |
| Nuclei templates | installed under `/home/kam/.local/nuclei-templates`; no template tree at `/root/nuclei-templates` or `/home/kam/nuclei-templates` | ENVIRONMENT / STALE PATH ASSUMPTION |
| Runtime ports | backend listens on `127.0.0.1:8005`; no service was listening on 3000 at inspection time | VERIFIED; target availability is separate from code health |
| Live database | `/home/kam/aegiscore_data/cyberai.db` exists, has the current tables, and was inspected read-only | VERIFIED |

## B. Active architecture verification

| Subsystem | Status | Evidence |
|---|---|---|
| React UI and API client | VERIFIED | `cyberai-frontend/src/App.tsx`, `hooks/useApi.ts`, `services/api.ts` |
| FastAPI routing and SPA serving | VERIFIED | `backend/app/main.py` mounts versioned routers, WS routers, static assets, and SPA fallback |
| JWT and WebSocket authentication | VERIFIED | `api/ws.py` validates a token and negotiates the offered JWT subprotocol |
| AI mission launch and persistence | VERIFIED | `api/ai.py` creates a running record and persists final state through `mission_persistence.py` |
| NEXUS plan/execute/observe/reflect loop | PARTIALLY VERIFIED | `planner.py` implements the loop, but the defined preflight stage is absent from `Planner.execute_step` |
| Typed execution gate | VERIFIED for planner’s normal command path | `planner.py` builds `ExecRequest`, validates it, then calls `exec_gate` |
| Capability awareness | BROKEN | `capabilities.py` detects binaries but advertises a nonexistent benchmark wordlist in valid usage summaries |
| Validation/report truth model | VERIFIED by source | `report_mission.py` separates validator-backed findings from synthesis-only hypotheses |
| Benchmark target preconditions | VERIFIED by source | `benchmarks/run_benchmark.py` refuses to score an unverified Juice Shop target |
| Docker topology | PARTIALLY VERIFIED | Compose maps frontend host port 3000, which conflicts with the default Juice Shop benchmark port |
| Database migration strategy | PARTIALLY VERIFIED | Alembic is present, but application startup also performs `Base.metadata.create_all()` |

## C. Actual mission execution path

```text
AIChat.tsx
  → POST /api/v1/ai/chat
  → api/ai.py creates running Mission row
  → Planner.create_initial_plan()
  → run_mission()
  → HITL plan approval via approval_store + WebSocket
  → Planner.execute_step()
       → command-to-argv conversion
       → capability category check
       → duplicate/budget/session checks
       → ExecRequest
       → validate_exec_request()
       → exec_gate()
       → tool / local HTTP dispatch
  → observation, evidence, hypotheses, validation, reflection
  → deterministic report
  → persist_final_state()
  → mission retrieval API / WebSocket events
```

The normal planner route reaches typed validation, target scope validation, risk classification, HITL, and the audit-aware execution gate.  It does **not** currently call the separate `preflight_check()` routine before the gate.

## D. Execution-boundary audit (initial)

| Execution point | Canonical gate | Initial verdict |
|---|---|---|
| `Planner.execute_step` | yes | protected, but missing preflight invocation |
| planner command chains/pipelines | yes for normal segments | protected by `validate_exec_request`/`exec_gate`; needs focused regression review |
| `skill_runner.execute_skill` | yes at skill launch | skill script internals can execute subprocesses; documented as requiring OS-level isolation |
| MCP `run_tool` | yes | protected before tool use |
| red-team and terminal API routes | yes | call `exec_gate` |
| remote SSH service | yes | builds argv then calls `exec_gate` |
| container runner | no direct gate | infrastructure helper; safe only when reached from a gated caller |
| tool installer | no direct gate | environment-management path; must be treated separately from mission execution |
| static skill scripts | not individually gate-wrapped internally | DESIGN/SECURITY limitation: launching a skill is gated, but arbitrary subprocesses inside a skill need sandboxing to be untrusted-safe |

## E. Problem table

| ID | Problem | Root-cause category | Evidence | Severity | Planned fix |
|---|---|---|---|---|---|
| P01 | Planner bypasses defined preflight checks | REAL CODE BUG | `Planner.execute_step` proceeds from argv normalization to validation/gate without calling `preflight_check` | HIGH | Invoke canonical preflight after argv normalization and convert denial into a persisted, streamed execution outcome |
| P02 | Capability prompt teaches planner a nonexistent temporary benchmark wordlist | WRONG FILE PATH / MISSING WORDLIST | `capabilities.py` usage strings use `/tmp/aegiscore-benchmark/wordlists/common.txt`; path absent; valid system wordlist exists | HIGH | Resolve an available wordlist dynamically; mark wordlist-dependent capabilities unavailable when none exists |
| P03 | Live planner can waste steps on unavailable tools | DESIGN WEAKNESS | `build_capabilities` checks executable binaries but not required tool resources such as wordlists/templates | HIGH | Extend readiness metadata to include required resources and expose only ready capabilities as available |
| P04 | Frontend production port conflicts with Juice Shop benchmark default | PORT / NETWORK CONFLICT | Compose maps frontend `3000:80`; benchmark expects Juice Shop at 127.0.0.1:3000 | MEDIUM | Change configurable frontend host mapping or document a separate default; verify intended topology before edit |
| P05 | Migration authority is ambiguous | DATABASE / MIGRATION ISSUE | `main.py` runs `Base.metadata.create_all()` while Alembic migrations are maintained | MEDIUM | Guard/disable create-all in production and document migration ownership; test only on isolated DB |
| P06 | App launcher forcibly kills port 8005 owner | DESIGN / STARTUP ISSUE | `backend/run.py` invokes `fuser -k 8005/tcp` | MEDIUM | Replace with a clear occupied-port error or restrict behavior to explicit development override |
| P07 | Several referenced paths are environment-specific | ENVIRONMENT / STALE REFERENCE | Nuclei templates actually live at `/home/kam/.local/nuclei-templates`; dalfox and ollama are absent | LOW | Improve readiness reporting; do not create fake tools/templates |
| P08 | Skill scripts can run their own subprocesses after their gated launch | SECURITY / POLICY ISSUE | `skill_runner.py` explicitly documents this limitation and many skill scripts contain subprocess calls | HIGH | Cannot be solved safely with a small source-only change; require sandbox/container policy before treating untrusted skills as safe |

## F. Route consistency, initial high-value routes

| Frontend call | Backend route | Status |
|---|---|---|
| `POST /api/v1/ai/chat` | `api/ai.py` router included by `main.py` | VERIFIED |
| `POST /api/v1/ai/stop` | `api/ai.py` router included by `main.py` | VERIFIED |
| `GET /api/v1/ai/mission/status` | `api/ai.py` router included by `main.py` | VERIFIED |
| `GET /api/v1/missions` and mission detail | `api/mission_api.py`, mounted by `main.py` | VERIFIED backend; frontend exposure still to be audited |
| approval/rejection/credential POSTs | `api/enterprise.py`, mounted by `main.py` | VERIFIED |
| WebSocket `/ws/{client_id}` | `api/ws.py`, mounted by `main.py` | VERIFIED by source; live browser delivery was repaired and previously observed |

## G. Missing capability matrix, initial

| Capability | Referenced | Installed | Required resource ready | Planner-aware | Result |
|---|---|---:|---:|---:|---|
| nmap | yes | yes | yes | yes | ready |
| nuclei | yes | yes | yes, templates under user-local default | partial | ready, path assumptions need cleanup |
| ffuf | yes | yes | no for advertised temp wordlist | no | currently misadvertised |
| dirsearch/gobuster/feroxbuster/wfuzz | yes | varies by tool | no for advertised temp wordlist | no | currently misadvertised where binary exists |
| dalfox | yes | no | n/a | binary-aware only | unavailable in environment |
| Ollama models | optional | no Ollama executable | n/a | binary-aware | unavailable in environment |
| local HTTP fetch | yes | built-in | loopback policy/port required | yes | ready for allowed local targets |
| browser observation | yes | built-in driver dependency | Chromium exists | partial | requires runtime driver verification |

## H. Constraints before repair

- No live database schema/data mutation is authorized or required for diagnosis.
- Missing tools/templates/wordlists will not be fabricated merely to produce green tests.
- No safety gate, approval, scope, or validator requirement will be bypassed.
- All repairs must stay outside `DEPRECATED/` and receive isolated regression coverage.
