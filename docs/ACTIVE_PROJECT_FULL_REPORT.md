# AegisCore Active Project Report

**Scope:** current source tree at `/home/kam/Desktop/files (6)` as inspected on 2026-09-10.  This report deliberately excludes every path under `DEPRECATED/`; those 50 historical files are not part of this assessment.

## 1. Executive summary

AegisCore is a local cybersecurity assessment and operations platform.  Its central product is a human-supervised, AI-assisted mission engine called **NEXUS**.  NEXUS turns a scoped objective into a plan, requests human approval, invokes permitted security capabilities, derives evidence and hypotheses from results, attempts validation, and persists an evidence-backed report.

The product is broader than the mission engine.  It provides a React SOC dashboard and a FastAPI backend for red-team scanning, blue-team/SOC functions, CTF workflows, binary analysis, AD, cloud/container, API, OSINT, privilege-escalation, wireless/IoT, reporting, and automation workflows.

The project has a strong architectural intent: the model may propose work, but it must not directly execute arbitrary shell code or turn unverified observations into confirmed findings.  The most important current limitation is execution quality at the boundaries between AI planning, preflight, typed command admission, installed tool availability, and real target behavior.

## 2. Active codebase inventory

| Area | Active count | Role |
|---|---:|---|
| FastAPI API modules | 41 | REST, WebSocket, domain workflows |
| NEXUS modules | 75 | planning, execution, evidence, validation, telemetry |
| service modules | 49 | provider, subprocess, persistence, MCP, reporting integrations |
| React components | 63 | dashboard and specialized security workflows |
| backend test files | 110 | regression and architecture coverage |
| named Python test cases | about 1,218 | automated behavior coverage |
| skill/playbook files | 4,188 | tool and workflow knowledge assets |
| database models | 8 | users, scans, alerts, incidents, automation, loot, audit, missions |

Primary active roots:

```text
backend/app/api/        HTTP and WebSocket interfaces
backend/app/core/       configuration, auth support, policy, typed execution gate
backend/app/db/         SQLAlchemy session and durable models
backend/app/nexus/      autonomous mission architecture
backend/app/services/   external integrations and operational services
backend/app/skills/     active playbooks / skill assets
backend/tests/          active test suite
backend/benchmarks/     status-aware benchmark harness
cyberai-frontend/src/   React UI
docs/                   active project and operational documentation
```

## 3. Runtime and deployment model

### Local development

The normal local entry point is `backend/run.py`.  It starts Uvicorn with `app.main:app` on `127.0.0.1:8005` and hot reload enabled.  `app.main` serves the built React application, the API, and the WebSocket endpoint from the same backend port.

The frontend can also run separately with Vite on port 3000; Vite proxies `/api` to port 8005.  The production React build is served by FastAPI when `cyberai-frontend/dist` exists.

### Production containers

`docker-compose.yml` contains separate production backend, frontend, and PostgreSQL services.  Production is designed for PostgreSQL; the local deployment normally uses SQLite.  Alembic migrations exist, although the backend also calls `Base.metadata.create_all()` on startup as a fallback.

### Persistent data

The configured live database is outside the repository:

```text
/home/kam/aegiscore_data/cyberai.db
```

This is intentional.  The operations runbook states that the location protects the live database from accidental destructive test activity in the workspace.  Mission records include the final redacted state, report, model selected, timing, findings, and stop reason.

### Important deployment constraint

The production frontend maps host port **3000**, which conflicts with the intended local OWASP Juice Shop benchmark target at `127.0.0.1:3000`.  Do not run both unchanged on the same host.  Either move the frontend host port or use a different Juice Shop port.

## 4. End-to-end architecture

```text
User / browser
  │
  ├── React 19 UI (login, dashboards, chat, approvals)
  │       │ REST + JWT                       │ authenticated WebSocket
  ▼                                       ▼
FastAPI application ─────────────────── event broadcasts
  │
  ├── auth, RBAC, rate limiting, CORS, request logging
  ├── 41 domain routers
  ├── mission persistence API
  └── NEXUS mission launch
          │
          ▼
  AI planning / provider routing
          │
          ▼
  capability admission → preflight → typed ExecGate → HITL approval
          │
          ▼
  approved local tools / local HTTP / optional browser / optional MCP
          │
          ▼
  observation → evidence → hypotheses → validation → report
          │
          ▼
  SQLite or PostgreSQL mission record + UI updates
```

## 5. Frontend architecture

The frontend is React 19, TypeScript, Vite, Tailwind, DOMPurify, Framer Motion, React Flow, and Recharts.

### Core UI flow

1. `useApi.ts` checks `/api/v1/health`, restores the authenticated user, and owns the WebSocket lifecycle.
2. `services/api.ts` attaches the JWT to REST requests and supplies it as the WebSocket subprotocol.
3. `App.tsx` receives WebSocket events and opens approval, sudo, or SSH credential modals when required.
4. `AIChat.tsx` sends objectives to `/api/v1/ai/chat`, renders plan/step/mission events, and allows an active mission to be stopped.
5. The approval modal calls `/api/v1/enterprise/approve` or `/reject` with the exact approval request ID.

### UI domains

The 63 components include SOC/dashboard views, terminal, recon, tool library, SIEM, alerts, network/attack graphs, threat intelligence, incidents, reporting, CTF hub/workflows, Ghidra, bug bounty, process management, cloud/API/container/AD security, OSINT, file upload testing, Linux/Windows PE, pivoting, and wireless/IoT.

### Realtime behavior

The server validates the WebSocket token and negotiates the submitted JWT subprotocol.  This is important: browser WebSocket clients reject an upgrade that does not return the requested subprotocol, and without the connection the HITL modal cannot receive approval events.

## 6. Backend and API architecture

`backend/app/main.py` creates the FastAPI application and performs the following:

- applies CORS, rate limiting, and structured request logging;
- initializes the SQLAlchemy schema fallback and reconciles stale running missions;
- bootstraps an admin account only when the database has no users;
- mounts legacy API aliases, the versioned `/api/v1` routes, WebSocket routes, and the optional MCP endpoint;
- serves compiled frontend assets and provides SPA fallback routing with path-traversal containment.

### API families

| Family | Purpose |
|---|---|
| auth | login, token/session identity, roles |
| ai / missions | chat-to-mission promotion, mission stop, persistent result retrieval |
| enterprise | approval, rejection, sudo and SSH credential hand-off |
| terminal / red team | controlled tool execution and scanner operations |
| blue team / SOC / threat | alerts, firewall, incidents, threat intelligence |
| specialized | AD, CTF, Ghidra, cloud, container, API, OSINT, PE, pivoting, wireless/IoT |
| reporting / automation / collaboration | reports, orchestration, workflow support |
| WebSocket / MCP | live mission stream and optional tool bridge |

## 7. NEXUS mission engine

The central implementation is `backend/app/nexus/planner.py`, supported by a large set of focused modules.  The actual mission state is a Pydantic `MissionState` object in `models.py`.

### Mission lifecycle

```text
objective + target
  → create durable running record
  → create initial structured plan
  → establish target scope and budget
  → request supervisor approval
  → execute admitted steps
  → observe outputs and normalize evidence
  → synthesize hypotheses / candidates
  → run bounded validation
  → reflect, reprioritize, or stop
  → finalize status and stop reason
  → deterministic report and durable persistence
```

### Mission state contains

- goal, target, canonical asset, target scope, and mission ID;
- plan steps, current index, iteration count, time budget, and stop reason;
- raw and normalized evidence;
- findings, hypotheses, potential findings, validator outcomes, and flags;
- surface inventory, strategy, objective, attack-chain, investigation, browser, and validation telemetry;
- redacted final report and selected AI model metadata.

### Reasoning subsystems

| Subsystem | Function |
|---|---|
| planner | creates plans, executes steps, reflects, and controls stop conditions |
| capability admission | suppresses duplicate, low-value, overlap, failed, or over-budget work |
| preflight | checks tool existence, required paths, target shape, and known invalid forms |
| surface tracker | tracks discovered, tested, active, confirmed, refuted, and exhausted surfaces |
| hypothesis / validation | creates candidates, schedules bounded validation, requires proof-grade evidence |
| strategy engine | ranks compatible, relevant actions using evidence and objectives |
| attack chain / investigation | maintains evidence-backed causal chains and frontier/depth metrics |
| observer / synthesis / critic | turns outputs into evidence while filtering unsupported claims |
| report mission | renders the final report without asking an LLM to invent findings |
| telemetry | keeps evidence, hypothesis, candidate, finding, retry, and completion counters separate |

## 8. AI provider architecture

`local_gemma_agent.py` is the active LiteLLM switchboard.  It chooses from configured providers only when the corresponding credentials or local runtime are available.

Possible providers include Gemini, OpenRouter, Anthropic, DeepSeek, XAI, OpenAI, NVIDIA, and Ollama.  Provider routing tracks failures and cooldowns so transient errors do not permanently remove a provider immediately.

The planner requests structured outputs for planning and observation.  Model use is recorded in mission state and telemetry.  The actual provider can differ from a UI preference if the router fails over; the persisted `model_used`/`model_selected` field is the authoritative record for a run.

## 9. Execution and safety architecture

The intended safety boundary is the typed execution gate in `backend/app/core/exec_gate.py`.

```text
LLM command proposal
  → typed argv parsing and tool schema validation
  → target-scope / URL / path validation
  → risk classification
  → human approval when risk is not SAFE_READ
  → argv-based subprocess execution
  → audit event and outcome classification
```

### Key controls

- command substitution and backticks are rejected;
- dangerous shell syntax is not accepted as arbitrary shell execution;
- only registered tool schemas and argument forms are admitted;
- URL and host values are constrained to the mission target scope;
- paths use safe read/write/search/delete policies;
- network, privileged, destructive, file-write, and code-execution classes require HITL;
- all AI-chosen commands are expected to pass through approval semantics;
- approval, sudo, and SSH request stores use expiring in-memory futures/caches;
- evidence and reports are redacted before persistence and streaming.

`backend/app/nexus/executor.py` provides compatibility support for existing command representations, aliases, chains, tool runners, and optional container isolation.  That compatibility layer is a sensitive area because it must preserve the gate's typed-policy guarantees even when an AI generates legacy-style command text.

## 10. Persistence, reporting, and observability

### Database models

| Model | Purpose |
|---|---|
| User | credentials, role, plan, active state |
| ScanResult | scanner results and parsed details |
| Alert | SOC security alerts |
| Incident | incident status, timeline, notes |
| AutomationRule | declarative automation rules |
| Loot | CTF/mission flags and proof metadata |
| AuditLog | user-attributed action audit trail |
| Mission | full durable mission lifecycle and report |

### Mission persistence

Mission persistence creates a row at launch, reconciles cancelled/crashed/restarted runs, and replaces the running row with final serialized state when a mission finishes.  Mission retrieval is scoped to the authenticated user; administrators can retrieve all records.

### Finding truth model

The report layer makes a deliberate distinction:

```text
evidence fact ≠ finding
hypothesis ≠ validated vulnerability
finding text saying “confirmed” ≠ confirmed finding
validator-backed evidence + validator ID = confirmed-capable finding
```

This protects benchmark integrity and avoids inflated vulnerability counts.

## 11. Benchmarks and current live-test interpretation

`backend/benchmarks/run_benchmark.py` is a status-aware M1–M10 runner.  Before it scores anything, it checks:

- TCP reachability of `127.0.0.1:3000`;
- HTTP availability;
- visible OWASP Juice Shop identity;
- benchmark ground-truth manifest availability.

When prerequisites fail, results are `NOT_RUN` and the aggregate is `INVALID`, rather than pretending that zero findings were a real benchmark score.

The current runner uses a deterministic benchmark context.  It is useful for regression tests and safety invariants, but it is **not** interchangeable with a live cloud-model assessment.  A live cloud-model benchmark needs separately recorded provider/model, approval behavior, actual tool availability, target identity, raw evidence, validator-backed findings, timing, and failure causes.

### Latest observed live Juice Shop mission

The recent recorded mission against the authorized local Juice Shop used Gemini and ended `incomplete / plan_exhausted`.  It produced evidence and hypotheses but **zero validator-backed findings**.  Its outcome should be interpreted as a failed/incomplete assessment run, not proof that Juice Shop has no vulnerabilities.

## 12. Test and quality posture

The repository has broad unit and integration coverage focused on safety, planner behavior, evidence truth, scopes, tool policy, persistence, UI integration, and regression scenarios.  Frontend tests cover API and hook behavior; backend tests include architecture and benchmark-oriented checks.

Tests should always use the isolated configuration supplied by the test setup.  The operations runbook explicitly warns against running test or schema operations against the live database.

## 13. Strengths

1. **Clear safety intent.** Planning, command admission, execution, evidence, and reporting are distinct layers.
2. **Evidence-first reporting.** Unsupported text does not count as a confirmed vulnerability.
3. **Human authority is built in.** Sensitive actions wait for a visible approval flow.
4. **Mission durability.** Results survive process restarts and can be retrieved later.
5. **Provider flexibility.** Multiple AI backends with health-aware routing reduce a single-provider dependency.
6. **Broad product coverage.** The platform supports both offensive assessment and defensive/SOC workflows.
7. **Telemetry-rich mission state.** The architecture records why work was selected, denied, retried, deferred, or stopped.

## 14. Current gaps and operational risks

### Planning-to-execution mismatch

The recent real Juice Shop run demonstrated that the model can still emit commands that are invalid for the gate, invalid for a tool, irrelevant to the target, or dependent on files/tools that do not exist.  The system correctly rejects many of these actions, but the resulting mission wastes its limited budget.

### Preflight coverage must be enforced everywhere

`preflight.py` is designed to reject missing wordlists and malformed tool invocations before execution.  The live run still attempted tools with a missing wordlist.  The active path should be audited so every planner insertion and every compatibility/legacy executor path uses the same canonical preflight result.

### SPA fallback and scanner false positives

Juice Shop returns its SPA document for many arbitrary paths.  Generic directory and template scanners can mistake this behavior for valid application routes or documentation.  The surface/evidence layer needs stronger response-body, content-type, title, and status-differential checks before promoting a path to a useful surface.

### Tool environment readiness

Missing tools and wordlists should be detected before missions start, then surfaced as a capability profile to planning.  A model should not plan `dalfox` when it is absent, or fuzzing when its required wordlist is unavailable.

### Deployment consistency

- Docker frontend port 3000 conflicts with local Juice Shop port 3000.
- `backend/run.py` kills any process already using port 8005; that is convenient for one-user development but unsafe for shared systems.
- Startup schema creation and Alembic migrations coexist; production should use one authoritative migration strategy.
- Some documents describe older behavior and need a versioned, active-source-of-truth update.

### Configuration handling

The frontend comments acknowledge that configuration, including keys entered through the UI, can be stored in browser local storage.  Production deployment should prefer server-side secret management and avoid browser persistence of sensitive provider credentials.

## 15. Recommended operating model

1. Use the backend on port 8005 and reserve a non-conflicting port for benchmark targets.
2. Before a live mission, run a capability readiness check: target identity, tool installation, wordlists, model availability, WebSocket connection, and HITL delivery.
3. Require explicit mission mode for benchmarks and record the exact model/provider in every result.
4. Treat `confirmed findings` as only validator-backed results; report hypotheses separately.
5. Keep deterministic M1–M10 regression results separate from live cloud-agent results.
6. Make preflight a mandatory invariant on all new and legacy command paths.
7. Use Alembic and managed database backups for production data changes.
8. Maintain one short, current operations document that is updated with code changes; treat older phase reports as historical evidence, not runtime instructions.

## 16. Key active files

| File | Why it matters |
|---|---|
| `backend/app/main.py` | FastAPI startup, routers, middleware, SPA serving |
| `backend/run.py` | local development launcher |
| `backend/app/api/ai.py` | chat-to-mission API and background mission wrapper |
| `backend/app/api/ws.py` | authenticated WebSocket transport |
| `backend/app/api/enterprise.py` | admin approval and credential APIs |
| `backend/app/nexus/planner.py` | core mission lifecycle |
| `backend/app/nexus/models.py` | canonical mission/evidence/finding state |
| `backend/app/nexus/capability_admission.py` | candidate admission and suppression policy |
| `backend/app/nexus/preflight.py` | no-execution readiness checks |
| `backend/app/nexus/validation.py` | evidence-to-validation control |
| `backend/app/nexus/report_mission.py` | deterministic evidence-backed final report |
| `backend/app/core/exec_gate.py` | typed security and risk gate |
| `backend/app/services/local_gemma_agent.py` | LiteLLM provider switchboard |
| `backend/app/services/mission_persistence.py` | durable mission records |
| `backend/benchmarks/run_benchmark.py` | status-aware Juice Shop benchmark control runner |
| `cyberai-frontend/src/App.tsx` | application-level UI and HITL events |
| `cyberai-frontend/src/hooks/useApi.ts` | connection state and WebSocket ownership |
| `cyberai-frontend/src/components/AIChat.tsx` | user mission UX |

## 17. Final assessment

AegisCore is an ambitious, modular security-agent platform with a substantially more mature architecture than a simple “AI runs tools” application.  Its core design correctly prioritizes authorization, evidence provenance, target scope, human approval, and truthful reporting.

The next engineering priority is not expanding the number of tools or modules.  It is making the active mission path more reliable: expose real capability readiness to the planner, enforce preflight uniformly, distinguish SPA fallbacks from genuine surfaces, choose target-relevant techniques, and preserve complete live benchmark telemetry.  With those execution-path improvements, the existing NEXUS architecture can produce far more meaningful real-world assessment results.
