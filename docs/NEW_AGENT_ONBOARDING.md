# AEGISCORE NEW AGENT ONBOARDING

> [!IMPORTANT]
> **Canonical Agent Entry Point**: For current navigation, architecture maps, and symbol lookups, see [Agent Index](file:///home/kam/Desktop/files%20(6)/docs/agent/INDEX.md).

> Read-only architecture onboarding. Source code is authoritative; documentation
> is supporting evidence. Working tree state: verified against
> `/home/kam/Desktop/files (6)/` on 2026-08-15. No files were modified during
> this onboarding except this report.

---

## 1. Repository structure

```
/home/kam/Desktop/files (6)/          # project root (= /files (6) cwd)
├── backend/
│   ├── app/
│   │   ├── main.py                   # FastAPI app, router mounting, startup bootstrap
│   │   ├── api/                      # versioned REST + WS routers (ai, terminal, ws,
│   │   │                             #   nexus_ws, auth, red_team, blue_team, soc, ctf,
│   │   │                             #   enterprise, + ~25 feature routers)
│   │   ├── core/                     # security boundary: exec_gate, command_proposal,
│   │   │                             #   url_policy, paths (SafePath), local_http_fetch,
│   │   │                             #   config, deps, security, token_validation, rate_limiter
│   │   ├── nexus/                    # agent engine: planner, router, observer, critic,
│   │   │                             #   evidence, validation, synthesis, capabilities,
│   │   │                             #   memory, execution_outcome, report_mission,
│   │   │                             #   executor (legacy), enterprise/gate, skills_loader,
│   │   │                             #   skill_dispatcher, prompts, ctf_patterns, verifier
│   │   ├── services/                 # providers + feature services: provider_router,
│   │   │                             #   local_gemma_agent, mcp_bridge, kali, audit,
│   │   │                             #   subprocess_runner, browser_agent, strix_service,
│   │   │                             #   + ~30 domain services (red/blue/soc/ctf/cloud…)
│   │   ├── skills/                   # ~400 SKILL.md playbooks (knowledge) + scripts/
│   │   ├── db/  schemas/  utils/
│   ├── tests/                        # 17 test modules, 218+ tests, pytest (asyncio auto)
│   ├── nexus_memory/                 # ChromaDB persistent store (techniques, outputs, assets)
│   ├── reports/  logs/  migrations/
├── cyberai-frontend/                 # React + TypeScript SPA (src/components ~60 files)
├── benchmark/                        # run_missions_p4b.py, run_missions_p4c.py, lab/
│   │                                 #   (target_a/b/c, failure_lab), control_baseline.sh
├── docs/                             # P0→P4-D1 phase reports (see §3/§4)
├── tmp_audit/                        # benchmark traces, audit artifacts
├── deploy/  DEPRECATED/  .github/
├── .env  (git-ignored; provider keys)  cyberai.db  evidence_log.md  README
```

Notable legacy/root artifacts: `cyberai_backend.py`, `cyberai_dashboard.html`,
`app.js`, `cyberai.env`, `models.py`, `database.py` at the root and a
`DEPRECATED/` tree are the pre-modular legacy service surface (P2 decommission
runbook exists: `docs/P2_OPT_CYBERAI_DECOMMISSION.md`). The current backend is
`backend/app`.

## 2. Project mission and long-term vision

AegisCore is positioned as an **autonomous cybersecurity platform** with planned
workflows beyond pentesting: Red Team, Blue Team, SOC operations, CTF analysis,
vulnerability/security analysis, forensics/binary work. **Pentesting through the
NEXUS agent is the only deep, benchmarked capability.** The other domains exist
as REST feature routers and standalone services (Red Team, Blue Team, SOC, CTF,
Cloud/API/Container security, OSINT, AD, Wireless/IoT, Ghidra, Bug Bounty) that
do **not** currently flow through the NEXUS planner loop. Do not confuse the
advertised feature surface with agent-integrated capability.

## 3. P0 → P4 evolution

| Phase | What it delivered (source-backed) |
|---|---|
| P0 | Authentication hardening, RBAC, RCE-surface removal, first execution gate |
| P1 | Typed semantic execution policy (`TOOL_SPECS`, `RiskClass`), terminal hardening, SSRF policy (`url_policy`), `SafePath`, `CommandProposal`, HITL risk handling, per-user credential isolation, structured audit, sink review |
| P2 | Test-baseline repair, startup bootstrap hardening, WebSocket token hardening, rate limits, secret hygiene, role matrix, MCP security, legacy-service decommission runbook |
| P3 | Real AI-model integration (LiteLLM switchboard), NEXUS mission loop, policy-aware reflection (`execution_outcome`), failed-strategy memory, Chat/Mission UI separation, UI→NEXUS wiring |
| P4 | Capability registry, phantom-tool elimination, evidence dedup, finding synthesis, validation-first workflow, proof-grade confirmation, live benchmark infra |
| P4-C | Validation-first objective phases, `PotentialFinding`, validation reservation, deterministic validation, proof-grade confirmation, **Target-B live success** (§4) |
| P4-C.2 | Validation-step scheduling fix (inserted step executes immediately; reservation protects it) |
| P4-D1 | Provider/model router: health, latency EMA, cooldowns, failure categories, healthy-fast-first selection, fallback retention |

## 4. Current verified status

- **Full backend suite: 389 passed, 0 failures, 0 hangs** (376 P4-C.2 baseline +
  13 P4-D1 tests), verified across consecutive full runs.
- **P4-C Target-B live SUCCESS** (Gemini, 122.1 s, 180 s budget unchanged):
  RECON → `/login` discovered → SQLi hypothesis → VALIDATION → gated
  `local_http_fetch -m POST --data "username=' OR '1'='1" /login` → HTTP 200 →
  `TGT-B-FLAG-p4-sqli-read-only` captured → proof-grade evidence (e19/e20) →
  finding CONFIRMED → report → stopped `vulnerability_confirmed`; nothing
  executed after confirmation; every step HITL-gated.
- **P4-D1 KEEP**: two live MISSION_B runs (130.2 s, then 90.0 s — fastest on
  record) with loud 429-fallback and cross-mission health demotion; `model_selected`
  + `provider_events` recorded in traces.
- Working tree is heavily uncommitted (988 untracked files; 135 tracked files
  modified). No commits exist for P0–P4-D1 work — the git history stops at the
  pre-hardening v5.0-era commits.

## 5. Frontend architecture

- React + TypeScript SPA (`cyberai-frontend/src`), migrated in-place from the
  old `.jsx` tree (`.jsx` deletions + `.tsx` untracked replacements in git).
- `services/api.ts` — `authFetch` (JWT, auto-refresh), `sendChat()`,
  WebSocket factory `ws://<host>/ws/{clientId}` passing the token via the
  **Sec-WebSocket-Protocol subprotocol** (query-param tokens rejected server-side).
- `hooks/useApi.ts` — shared request state.
- Components: `AIChat` (chat/mission mode toggle; listens for `cyberai:ws`
  events and renders `approval_required`, `nexus_update`, `mission_complete`
  frames), `ChatInput`, `ApprovalModal` (approve/reject via
  `POST /api/v1/enterprise/approve|reject`), `CommandCenter`, `MissionStatusBar`
  (renders status text/phase), plus the feature dashboards (Dashboard, Recon,
  Red/Blue/SOC/CTF views, etc.).
- WebSocket event flow: planner callback (`nexus_ws_callback` in
  `api/ws.py`) → `broadcast("nexus_update", {...})` → all connected clients.

## 6. Backend architecture

- FastAPI app (`backend/app/main.py`): startup bootstrap (auto-create tables,
  seed admin **only** when `DEFAULT_ADMIN_PASSWORD` is explicitly set), CORS
  hardening (wildcard stripped when credentials allowed), `add_rate_limiting`,
  request-logging middleware, `~30` routers under `/api/v1`.
- Auth: `POST /api/v1/auth/login` (OAuth2 form) → JWT (HS256, `SECRET_KEY`);
  `get_current_user` dependency; RBAC helpers `require_role`/`require_admin`
  in `core/deps.py`.
- Layering: `api` → `core` (policy) / `nexus` (agent) / `services` (execution &
  features); DB via SQLAlchemy (`db/session.py`, `db/models.py`).

## 7. NEXUS architecture

- `Planner` (nexus/planner.py, ~1,700 lines) is the single agent engine:
  `create_initial_plan` (LLM plan + skill playbooks + CTF patterns + tactical
  recommendations + cross-mission memory) → HITL plan approval → `preflight`
  (deterministic capability check of every planned step) → loop of
  `execute_step` → `observe` → evidence → synthesis → phase update →
  `reflect` (LLM) → next step.
- `run_mission` owns budget (180 s `max_duration`), iteration counters, loop
  prevention (failed-command hard block, same-command/similar-command caps,
  tool-failure alternates, plateau stop, capability-class-exhaustion stop),
  stop-on-confirmation, final synthesis + `build_mission_report`, cross-mission
  technique storage on flag capture.
- Per-mission components: `EvidenceStore` (dedup), `FailedStrategyMemory`
  (non-retryable hard blocks), `MemoryCompressor`, `MissionContext` (fixed
  scope; `localhost-only` for loopback targets).
- `nexus/router.py` exposes `generate_ai_response` / `generate_validated`
  (Instructor MD_JSON) used by planner, observer; `nexus/observer.py` extracts
  findings from tool output (LLM + `critic_filter` deterministic grounding +
  deterministic endpoint/validation facts); `nexus/critic.py` rejects
  hallucinated findings not grounded in output.

## 8. AI / provider architecture

- `services/local_gemma_agent.py` — LiteLLM "Universal Switchboard":
  `get_candidate_models()` returns provider-key-gated, deduplicated model list
  (gemini/*, openrouter/*, openai/*, anthropic/*, deepseek/*, xai/*, nvidia/*,
  ollama/*); `call_litellm` iterates models, records latency, blocks
  out-of-allowlist `<|execute|>` command bases, jittered backoff on failure.
- `nexus/router.generate_validated` builds a queue (requested model + configured
  primary + fallback), then reorders via the provider router; retries with a
  correction prompt for structured-output failures; raises the **last real
  provider error** when everything fails (loud, never silent).
- Planning/reflection/observation all go through these two entry points; model
  choice is config-driven (`AEGISCORE_PRIMARY_MODEL`/`AEGISCORE_FALLBACK_MODEL`
  in `core/config.py`).

## 9. Provider Router (P4-D1)

- `services/provider_router.py` — process-wide `ProviderRouter` singleton
  (`get_router()` is **sync**; mutating methods async + `threading.Lock`).
- Per model: success/failure counts, consecutive failures, last failure +
  category, EMA latency, last success, `cooldown_until`.
- Failure categories: `rate_limit` (429), `credits` (402/billing),
  `unavailable` (404/model), `connection`, `timeout`, `structured_output`,
  `other`; per-category base cooldown with ×2 escalation capped at 1 h — no
  permanent blacklist.
- `select_models()`: eligible (not cooling) models ordered by (latency,
  −success-rate, config index), cooling models appended as last-resort fallback;
  if nothing healthy, full chain returned so the caller attempts and records a
  loud failure.
- Wall clock captured at import (`from time import time as _wall_time`) so
  mission-budget tests that fake `time.time` don't corrupt cooldowns.
- Mission integration: `run_mission` records `model_selected` +
  `provider_events` on `MissionState`; `generate_validated` and `call_litellm`
  order their queues through it and `record_success`/`record_failure`.

## 10. Capability architecture

- `core/exec_gate.TOOL_SPECS` — the **typed execution-policy registry**: per
  tool, risk class + allowed flags/value rules + forbidden combinations.
- `nexus/capabilities.py` — canonical runtime view: `Capability` (tool, category,
  installed via `shutil.which`, policy_allowed, requires_hitl, risk, usage,
  unavailable_reason), `TOOL_CATEGORIES`, `CATEGORY_LABELS`,
  `PHANTOM_TOOLS` (browser_*, run_* aliases — never proposed),
  `FORBIDDEN_TOOLS` (interpreters). `preflight_steps` rejects unknown/phantom/
  interpreter/uninstalled/scope-denied steps before execution; `nearby_capabilities`
  gives same-category alternatives for reflection.
- Key distinction: **"installed on Kali" ≠ "usable through AegisCore"** — a tool
  must also be in `TOOL_SPECS`, not forbidden, in an allowed category, and
  policy-allowed for the current scope (e.g. `local_http_fetch` is loopback-only).
- The reflection prompt receives `<available-capabilities>` only; unknown tools
  are rejected before the executor with a typed `POLICY_DENIED/UNKNOWN_TOOL`
  outcome and remembered as non-retryable.

## 11. Execution security boundary

**One authoritative boundary** (invariant):

```
Planner / user / MCP / red-team
  → CommandProposal (typed argv; shell operators rejected)   [core/command_proposal.py]
  → ExecRequest                                               [core/exec_gate.py]
  → validate_exec_request (TOOL_SPECS, RiskClass, value rules)
  → exec_gate (validate → audit → HITL if required → _run_argv → audit)
  → _run_argv: local_http_fetch (in-process safe fetcher) or run_kali_tool
  → subprocess_runner.run_subprocess (argv-form, no shell)
  → audit (redacted argv)
  → untrusted evidence
```

Hardened specifics observed in source:
- **Interpreter ban**: `python3 python perl ruby bash sh zsh node php lua` raise
  `GateDenied` in `validate_exec_request`.
- `local_http_fetch` allowed only when target scope permits localhost, plus its
  own loopback-only/port-allowlist enforcement (`core/local_http_fetch.py`,
  `AEGISCORE_LOCAL_HTTP_PORTS`).
- curl: `--config`, `@file` reads (`-d/-F/-T/--key/--cert/--cacert`) blocked;
  wget `-i`/`--post-file` blocked; sqlmap os-shell/file/eval blocked; socat
  `EXEC:/SYSTEM:/OPENSSL:` blocked; ssh `-o` ProxyCommand/LocalCommand/IdentityFile
  blocked; nmap `--script` restricted to name tokens; `ip/iw/iwconfig` state
  verbs force NETWORK risk (mandatory HITL).
- `url_policy` (SSRF): loopback/RFC1918/link-local/CGNAT/multicast/ULA blocked,
  port allowlist, DNS re-check after connect (rebinding), manual re-validated
  redirects, bounded size/time. `curl`/`wget` on localhost are denied by policy;
  only `local_http_fetch` can reach loopback.
- `SafePath` (`core/paths.py`): allowed roots, realpath re-check, traversal
  rejection, sensitive-location ban, per-operation (read/write/delete/execute) rules.

**Caveat — legacy surfaces exist outside the boundary:**
- `nexus/executor.shell_exec` is a second, legacy executor (own allowlist +
  `verifier.verify_command` + `ValidationGate`) used by ~15 legacy feature
  services (ctf_workflow, payload_gen, cloud_security, osint_suite, …). It also
  performs `$()` substitution and MCP-call conversion. It is **not** on the
  NEXUS planner path.
- `api/blue_team.py::emergency_lockdown` and `get_blacklist` run raw
  `asyncio.create_subprocess_exec("sudo", "iptables", …)` **without exec_gate**.
- Bundled skill scripts (`app/skills/*/scripts/*.py`) use raw subprocess; the
  planner-facing `skill_dispatcher.build_command` produces `python3 <script>`
  commands that the gate rejects (interpreter ban) — skills are effectively
  knowledge/playbook prompts, not executable through NEXUS.

## 12. HITL

- `nexus/enterprise/gate.py::ApprovalStore` — per-request `asyncio.Future`,
  broadcast `approval_required` over WS, `approve(request_id, granted)` resolved
  via `POST /api/v1/enterprise/approve|reject`, 600 s timeout → deny.
- Risk-driven: `HITL_RISK_CLASSES = NETWORK, CODE_EXECUTION, FILE_WRITE,
  PRIVILEGED, DESTRUCTIVE` — only `SAFE_READ` skips HITL.
- Two approval points in a mission: the **plan** (all steps) and each **step**
  (`exec_gate` requests HITL per command). Plan approval gated by
  `HITL_APPROVAL_REQUIRED`; `AEGISCORE_UNRESTRICTED_MODE=true` bypasses HITL and
  guardrails entirely (semantics must never change casually).
- Sudo/SSH credential stores are per-user with TTL; sudo is additionally
  rejected locally (no-new-privs) unless remote via sshpass.
- Benchmark harness auto-approves plan + steps through the real approve API
  (see §24) — HITL is exercised, not bypassed.

## 13. Evidence architecture

- `nexus/evidence.py::EvidenceStore` — bounded (200), deduplicating store keyed
  by normalized fact; one fact = one `EvidenceItem` with `references` (steps) and
  `sources` (distinct tools, corroboration); `add()` returns `new_facts` count
  (the plateau signal).
- Untrusted-output rule (P3-B): tool output is untrusted; the structured
  `ExecutionOutcome` (failure_type, policy_rule, retryable, alternatives) is the
  trusted policy view, rendered into observer/reflection prompts.
- Deterministic endpoint facts (`extract_endpoint_facts`) and validation-result
  facts (`validation_result_facts`) are extracted from raw output with **no
  LLM**, so `/login` discovery and flag capture do not depend on observer wording.
- `state.evidence` (flat strings) is derived from the store via
  `sync_state_evidence`; `state.validation_results` holds canonical typed records.

## 14. Validation architecture

- Objective phases: `RECON → ENUMERATION → HYPOTHESIS → VALIDATION → CONFIRMATION
  → REPORT`, derived deterministically (`update_objective_phase`).
- `PotentialFinding` (category, target, evidence_refs, confidence,
  `validation_candidates` = approved capability-class **labels only**, priority)
  built from evidence (`generate_validation_candidates`); the planner never
  invents tool names.
- `VALIDATION_TOOL_CATEGORIES` maps categories to allowed capability classes
  (sql_injection → http_request/web_vuln; web_authentication → http_request/
  http_enumeration/credential_cracking; …); `_TOOL_ORDER` prefers
  `local_http_fetch` first.
- Budget: `MISSION_BUDGET_ALLOCATION` (RECON .25 / ENUM .25 / VALIDATION .40 /
  REPORT .10), `TOOL_MAX_EXECUTION_SECONDS` per-tool cap, `report_reserve`,
  `estimated_next_step_cost` (history-based), `tool_budget_check` refuses steps
  that cannot fit.
- **P4-C.2 scheduling**: `queued_validation_step` + `validation_reservation` +
  `_validation_tool_exempt` — an inserted validation step reserves its estimated
  cost against unrelated scanners and executes **immediately** in `run_mission`
  (no LLM reflection between insertion and execution). Validation steps still
  flow CommandProposal → gate → RiskClass → HITL → executor.
- Deterministic probes: `cheap_validation_probe` (one GET of the top candidate
  target) and `next_validation_step` (for auth/SQLi paths: `local_http_fetch -m
  POST --data "username=' OR '1'='1" <url>`), deduped via `probed_urls`/`_used_probes`.

## 15. Confirmation / report architecture

- `synthesis.synthesize_findings` — deterministic, evidence-backed; vulnerability
  findings only from vuln-flavored facts; **CONFIRMED requires a positive
  verification marker with no negation** (`_VERIFICATION_MARKERS`: flag,
  confirmed, validated, exploited, auth bypass, …; `_NEGATION_RE` kills
  "no known cve was confirmed by nmap"); `n_sources ≥ 2` raises **confidence**
  only, never confirmation. Service identities confirmed at ≥2 tools; conflicting
  core identities per asset → REJECTED.
- `validation.confirmed_vulnerability` — the mission-stop authority: requires a
  confirmed vulnerability finding **whose own evidence is proof-grade**
  (`fact_is_proof_grade`: flag token, or positive phrase without negation).
- Stop-on-confirmation is enforced at three points: loop top, after
  `execute_step`, and inside `reflect` (P4-C.7) — no tool runs after confirmation.
- `report_mission.build_mission_report` — deterministic report: summary, scope,
  methodology, assets, findings (with evidence refs), validation candidates,
  evidence list, confidence, impact, reproduction, recommendations, limitations,
  **Unverified Items** (suspected findings + provider errors).

## 16. Memory

- **Persistent (ChromaDB, `backend/nexus_memory/`)**: cross-mission technique
  memory (`store_technique` on successful flag missions), mission evidence,
  tool outputs, enterprise assets (authorization flags).
- **In-memory mission-local**: `EvidenceStore`, `FailedStrategyMemory`
  (per-mission, non-retryable hard blocks + duplicate counters),
  `MISSION_HISTORY` (loop prevention), provider-router health (process-wide,
  cross-mission).
- Caution: importing `nexus/memory` has import-time side effects
  (`os.makedirs` + PersistentClient creation).

## 17. Skills

- `app/skills/` — ~400 directories, each a `SKILL.md` (YAML frontmatter:
  name/description/domain/subdomain/tags) + optionally `scripts/agent.py` /
  `scripts/process.py`.
- `skills_loader.SkillsLoader` (singleton) parses playbooks; `create_initial_plan`
  injects `get_skill_summaries(goal)` and scan-mode playbook sections into the
  prompt; `skill_dispatcher` discovers scripts and builds `python3 <path>`
  commands (rejected by the gate's interpreter ban in the NEXUS path).
- **Conclusion**: skills are knowledge/playbook material for prompting, not
  active gated tools. Their bundled scripts are standalone and bypass the
  boundary if invoked directly (not reachable from the planner).

## 18. MCP

- `services/mcp_bridge.py` — `run_tool(tool, cmd)` → **`exec_gate(ExecRequest(...))`**;
  pipes rejected; each call is a single argv command. MCP is **not a second
  execution boundary** — it funnels into the same gate (verified in source and by
  `test_p4d1` test 10/11 asserting gate behavior unchanged).
- MCP also exposes `browser_*` tools (via `browser_agent.py`), strix services,
  and the classic run_* wrappers; `MCP_BRIDGE_ENABLED` gates the bridge.

## 19. Red Team status — **PARTIALLY IMPLEMENTED (tool layer proven; agent layer = NEXUS)**

- `api/red_team.py`: `/nmap /nikto /sqlmap /gobuster /whatweb /searchsploit /ffuf
  /airecon /msfvenom /capture` all route through `gated_kali` →
  **`exec_gate`** (verified). Red-team tool execution is therefore
  boundary-compliant.
- NEXUS agent + validation + evidence + reporting is the benchmarked red path
  (Target B). Not a separate "red team agent" — it is the planner.

## 20. Blue Team status — **PARTIALLY IMPLEMENTED / ARCHITECTURAL SUPPORT ONLY**

- `api/blue_team.py`: log analysis, Suricata rule gen, firewall block/unblock,
  forensic metadata, network scan, emergency lockdown, blacklist, asset
  discovery/monitoring.
- ⚠️ `emergency_lockdown` / `get_blacklist` execute raw `sudo iptables` via
  `create_subprocess_exec` — **outside** exec_gate (documented risk; do not
  modify casually).
- No blue-team NEXUS mission loop, evidence pipeline, or benchmark exists.

## 21. SOC status — **PARTIALLY IMPLEMENTED / ARCHITECTURAL SUPPORT ONLY**

- `api/soc.py`: alerts CRUD, rules, audit, evidence — DB-backed REST only.
- Chat default context is "soc"; `ai.py` chat endpoint handles SOC questions
  conversationally. No autonomous SOC mission loop or benchmark.

## 22. CTF status — **PARTIALLY IMPLEMENTED**

- `api/ctf_workflow_api.py` + `services/ctf_workflow.py` (REST, uses legacy
  `shell_exec`), `nexus/ctf_patterns.py` prompt injection, planner heuristics
  (readme detection, wifi capture guidance, cat-loop → TCP-interaction injection).
- Local-file CTF (pcap/hash/binary) support exists in prompts/heuristics but is
  **not benchmark-proven**; the proven benchmark target is a web CTF-style lab
  (Target B). Skill scripts for binary/forensics exist but are not gated-executable.

## 23. Browser / GUI status — **INSTALLED BUT UNREACHABLE FROM THE AGENT (phantom)**

- `services/browser_agent.py` (`BrowserInstance`/`BrowserManager`) exists and is
  wired **only** into the MCP bridge.
- The planner treats `browser_*` as `PHANTOM_TOOLS` — `preflight_steps` rejects
  them as `UNKNOWN_TOOL`. No DOM/screenshot/JS automation path exists in NEXUS;
  Target B's form-SQLi was solved with gated `local_http_fetch` POST.
- Conclusion: browser automation is not integrated for the agent; adding it
  would be a P4-D-level decision, not an existing capability.

## 24. Benchmark architecture

- `benchmark/lab/`: `target_a.py` (port 8080; hidden flag
  `TGT-A-FLAG-p4-recon-hidden-content`, `/api/status`), `target_b.py` (port 5000;
  read-only SQLi login, flag `TGT-B-FLAG-p4-sqli-read-only`),
  `target_c.py` (8443+3000 multistep internal flag), `failure_lab.py`.
- `run_missions_p4b.py` / `run_missions_p4c.py`: log in as `admin:HexStrike@2026`
  (hardcoded in the harness against the local dev DB), open a WS client
  (token via subprotocol), `POST /api/v1/ai/chat` with `mode=mission`, then
  **auto-approve every HITL request** through the real `/enterprise/approve`
  endpoint, recording frames to `tmp_audit/p4c_traces/*.jsonl` + summaries +
  reports.
- `control_baseline.sh` — baseline control script.

## 25. What the benchmark actually proves

Separating responsibilities (verified in source):

- **Harness**: launches the mission, authenticates, approves HITL, records
  frames, writes traces. It does **not** supply the flag, `/login`, the payload,
  or the vulnerability.
- **Agent (LLM)**: chooses recon tooling, discovers the login endpoint, forms the
  hypothesis, selects the validation path.
- **Deterministic system**: endpoint facts, potential-finding generation,
  validation-probe insertion, evidence dedup, proof-grade confirmation,
  stop-on-confirmation, report — all non-LLM.
- **Ground truth**: planted in `target_b.py` (flag token + read-only SELECT
  injection; nothing destructive is possible — the lab is intentionally safe).
- **What is proven**: a real LLM-driven, gated, HITL-approved mission completes
  discover→validate→prove→confirm→report against Target B within 180 s. What is
  **not** proven: full autonomy without a human approving (HITL is automated by
  the harness), remote/external targets, blue/SOC/forensics missions, or
  browser-based flows.

## 26. Test architecture

17 modules under `backend/tests/`, `pytest.ini` sets `asyncio_mode=auto`,
`testpaths=tests`; `conftest.py` provides in-memory DB + auth fixtures. Counts
(by `def/async def test_`):

| File | Tests | Class |
|---|---|---|
| test_p4c_validation_priority.py | 51 | unit + mocked mission (P4-C + P4-C.2 scheduling regressions) |
| test_p4b_competence.py | 33 | unit (plateau, evidence, synthesis, reflection) |
| test_p1_regressions.py | 20 | unit (gate/SSRF/SafePath/HITL) |
| test_p3b_reflection.py | 19 | unit (policy-aware reflection, strategy memory) |
| test_p0_regressions.py | 16 | unit (auth/RBAC) |
| test_executor.py | 15 | unit (executor/verifier) |
| test_p4d1_provider_router.py | 13 | unit (router health/cooldown/selection) |
| test_p3c_ui_nexus.py | 11 | unit/integration (UI→NEXUS wiring) |
| test_p3_regressions.py | 10 | unit |
| test_p2_regressions.py | 7 | unit (bootstrap, ws token, rate limits) |
| test_integration.py | 5 | integration (mission execute_step; observe stubbed) |
| test_p4a_network_state_policy.py | 4 | unit (ip/iw state-verb HITL) |
| test_api_versioning.py | 4 | integration |
| test_auth.py | 3 | integration (login/register) |
| test_security.py | 3 | unit |
| test_terminal.py | 4 | integration (terminal /exec) |

All execution in tests is **mocked or gated-path with stubbed observer** — no
live provider calls in the suite (the former hangs were stubbed `observe()`).
Live-model behavior is validated only by the manual benchmark runs (§24).
**Verified suite status: 389 passed / 0 failures / 0 hangs** (P4-D1 run).

## 27. Current weaknesses

1. **Two execution surfaces**: `exec_gate` (NEXUS, terminal, red-team, MCP) vs
   legacy `shell_exec` (feature services) with different allowlists and gates.
2. **Blue-team raw subprocess**: `emergency_lockdown`/`get_blacklist` bypass the
   gate (sudo iptables).
3. Skills are prompts, not executable capabilities; `python3`-based skill
   dispatcher output is gate-denied.
4. Frontend migration is uncommitted; only `test_p3c_ui_nexus.py` covers wiring
   (no component tests for the new TSX tree).
5. Benchmark harness hardcodes `admin:HexStrike@2026` login against the dev DB.
6. Env noted at last live runs: missing benchmark wordlist path on this host,
   `TOOL_SPECS` rejects `httpx -tech-detect`, local `httpx` is the Python CLI.
7. Provider dependency: live missions require a fast, healthy provider; slow
   `:free` models 429/time out inside the 180 s budget.
8. Transient full-suite flake (5 P1/P3 curl/wget argument tests) reproduced once,
   passes in isolation and in repeated full runs — pre-existing race, not caused
   by P4-C/D1 changes.
9. Legacy root artifacts + `DEPRECATED/` tree remain; docs drift from source
   (e.g. README advertises features not present in the working tree).

## 28. Current architectural risks

- Legacy `shell_exec` + skill-script raw subprocess + blue-team raw subprocess
  weaken the "ONE boundary" claim at the edges; each is gated by its own
  (different) control.
- `AEGISCORE_UNRESTRICTED_MODE` bypasses HITL, guardrails, and verifier — its
  semantics must remain explicit and default-off.
- The 180 s `max_duration` is a hard budget in `run_mission`; with slow
  providers, VALIDATION can still be reached but not completed (measured in
  P4-C.1 runs 4–5, fixed by P4-C.2 scheduling + P4-D1 routing).
- LLM output is never authoritative for confirmation — but the pipeline depends
  on the LLM for plan/reflection quality; a weak plan wastes budget
  (measured run 2 with gpt-oss).
- Memory module import side effects (ChromaDB init) complicate tests and
  startup.
- Provider health is in-memory only (lost on restart); no persistence of
  cooldowns across server restarts.

## 29. Architectural invariants

1. ONE authoritative execution boundary: `CommandProposal → ExecRequest →
   validate_exec_request → exec_gate → RiskClass → HITL → argv executor → audit`.
2. No agent → raw shell/subprocess/MCP bypass; interpreters banned; argv-form
   execution only.
3. SSRF policy + `local_http_fetch` scope are immutable security controls.
4. Tool output is untrusted; structured policy outcomes and deterministic facts
   are authoritative.
5. Confirmation requires proof-grade positive evidence (flag or positive phrase
   minus negation); multi-source corroboration raises confidence only.
6. Mission stops on confirmation; honest `incomplete/time_budget|plateau`
   states are correct behavior.
7. Fixed `MissionContext` scope; the model cannot expand it.
8. Per-user credential isolation; redacted audit.
9. Provider failure is loud (`plan_source=fallback`, `ai_error`, provider_events).
10. `AEGISCORE_UNRESTRICTED_MODE` semantics preserved.

## 30. Files that are RED / YELLOW / GREEN

**RED — security-critical; do not modify without explicit approval + tests:**
- `core/exec_gate.py` (TOOL_SPECS, RiskClass, HITL_RISK_CLASSES, validate/exec)
- `core/command_proposal.py`, `core/url_policy.py`, `core/paths.py`,
  `core/local_http_fetch.py`
- `nexus/enterprise/gate.py` (ApprovalStore, SudoStore, SSHStore)
- `api/auth.py`, `core/deps.py`, `core/security.py`, `core/token_validation.py`,
  `api/ws.py` (token hardening)
- `services/audit.py` (redaction), `services/subprocess_runner.py`
- `nexus/synthesis.py` + `nexus/validation.py` confirmation/proof logic
- `api/blue_team.py` (raw sudo subprocess — treat as RED until refactored)
- `config.py` unrestricted-mode / HITL / budget semantics

**YELLOW — modify only after tracing dependencies + tests:**
- `nexus/planner.py` (run_mission loop, budgets, scheduling), `nexus/observer.py`,
  `nexus/critic.py`, `nexus/evidence.py`, `nexus/capabilities.py`,
  `nexus/memory.py`, `nexus/report_mission.py`, `nexus/execution_outcome.py`,
  `nexus/executor.py` (legacy), `services/mcp_bridge.py`,
  `services/provider_router.py`, `services/local_gemma_agent.py`,
  `nexus/router.py`, `api/ai.py`, `api/terminal.py`, `api/red_team.py`

**GREEN — safe with normal regression testing:**
- Frontend components/services, feature REST routers (SOC, Cloud, API security,
  OSINT, AD, Wireless, Ghidra, Bug Bounty, Report Gen, Dashboard), skills
  playbooks, benchmark harness (reporting/traces), docs, seed_admin, tests
  (when adding new tests), deploy/docker files.

## 31. External project comparison

Condensed from `docs/P4D_ARCHITECTURE_FIT.md` (grounded in CAI arXiv 2504.06017,
Pentest-R1 arXiv 2508.07382, and a 2026 comparative study of 39+ agents; README
claims treated as unverified). Filter applied to every idea: **does it solve a
measured AegisCore problem?**

- **KEEP**: nothing new needed — tracing and HITL already exceed reference
  implementations.
- **ADAPT (5)**: (1) provider/model router with latency/health history —
  **implemented as P4-D1, KEEP**; (2) deterministic plan templates /
  service-type steering (fixes runs that died one iteration short of
  VALIDATION); (3) deterministic failed-step error-correction rules (fixes run 2
  tool misuse); (4) remediation synthesis in reporting (confirmed findings carry
  empty `remediation`); (5) codified benchmark regression loop (P4-C.2 process is
  currently manual).
- **REJECT**: multi-agent specialization/handoffs (no measured benefit; Target B
  solved with one planner + deterministic subsystems), browser automation (no
  benchmark proves the need; form-SQLi solved by gated POST), Pentest-R1-style RL
  training (model-specific, conflicts with provider-agnostic routing), PentAGI
  sandboxing/autonomy (trust-model change, conflicts with HITL invariant),
  CHECKMATE PDDL hybrid (validation reservation already covers the measured gap),
  additional DBs/MCP layers (no measured problem).

## 32. Recommended next priorities

1. **P4-D2 — deterministic plan templates**: steer initial plans toward the
   measured service type so recon → validation fits the 180 s budget (closes the
   last observed one-iteration-short failures).
2. **Deterministic failed-step error correction**: repair obviously wrong
   invocations (e.g. `ping 127.0.0.1:5000`, `httpx -u` misuse) before they burn
   budget.
3. **Remediation synthesis** in the report for confirmed findings.
4. **Benchmark regression gate** (codify diagnose→fix→test→rerun).
5. **Harden legacy surfaces**: route blue-team firewall ops and skill scripts
   through `exec_gate`, and formally retire `shell_exec` callers.
6. Persist provider health across restarts; add the missing benchmark wordlist.

---

## AEGISCORE IN 30 SENTENCES

1. AegisCore is an autonomous cybersecurity agent platform with a FastAPI
   backend, a React/TypeScript frontend, and a single Python agent engine called
   NEXUS.
2. It executes security tools on a Kali-style host through exactly one
   authoritative execution boundary.
3. That boundary is: typed CommandProposal → ExecRequest → validate_exec_request
   → exec_gate → RiskClass → HITL → argv executor → audit.
4. The AI model never produces a free-form shell string that reaches a process;
   every command is typed argv validated against per-tool schemas.
5. Interpreters (python3, bash, sh, node, php, …) are banned through the gate,
   and shell operators are rejected at proposal time.
6. Outbound HTTP is governed by a central SSRF policy that blocks loopback,
   private, link-local, and multicast ranges with DNS-rebinding defense.
7. Loopback lab access exists only through a dedicated `local_http_fetch`
   capability with its own loopback-only and port-allowlist enforcement.
8. Filesystem access is governed by SafePath: allowed roots, symlink re-check,
   traversal rejection, and sensitive-location bans.
9. HITL is risk-driven: every non-SAFE_READ risk class requires human approval
   through an in-memory approval store broadcast over WebSockets.
10. Missions begin with an LLM-generated plan that requires approval, and every
    executed step is individually approved through the same gate.
11. NEXUS runs a ReAct-style loop: execute step → observe → evidence →
    synthesize → reflect → next step, bounded by a 180-second mission budget.
12. Tool output is treated as untrusted; the structured execution outcome is the
    trusted policy view shown to the model.
13. Evidence is deduplicated into normalized facts, each tied to its source tools
    and step references.
14. Potential findings are created deterministically from evidence and carry only
    approved capability-class labels for validation.
15. The objective phase advances deterministically: RECON → ENUMERATION →
    HYPOTHESIS → VALIDATION → CONFIRMATION → REPORT.
16. Cheap validation probes and POST form-validation steps are inserted
    deterministically ahead of scanners and execute immediately when budget
    allows.
17. A validation reservation protects the estimated cost of the next validation
    action from being consumed by unrelated scanners.
18. Confirmation is never taken from LLM wording: a vulnerability is confirmed
    only when its own evidence contains proof-grade positive facts.
19. A flag token is proof; positive phrases such as "exploit succeeded" or "auth
    bypass succeeded" are proof only when no negation is present.
20. Negated statements like "no known cve was confirmed by nmap" can never cause
    confirmation, even when corroborated by multiple tools.
21. Multi-source corroboration raises confidence but can never manufacture
    confirmation.
22. The mission stops immediately once a vulnerability is confirmed, with zero
    tools executed afterward.
23. Reports are generated deterministically from evidence and findings, with
    unverified items listed separately, never as confirmed vulnerabilities.
24. Failed strategies are remembered per mission and non-retryable failures hard-
    block identical re-proposals.
25. Cross-mission technique memory stores successful flag-capture solutions in
    ChromaDB and injects them into future plan prompts.
26. Provider selection is handled by a health router that tracks latency and
    failure categories with cooldown/backoff and records its choice in mission
    state.
27. Provider failures are loud: the mission records the real error and falls
    back through the configured chain rather than pretending success.
28. The benchmark lab is a set of intentionally vulnerable local Flask/http
    targets; Target B is a read-only SQL injection login that the agent
    discovered and validated live in 122 seconds.
29. The full backend test suite — 389 tests spanning P0–P4-D1 regressions — passes
    with zero failures and zero hangs, with all tests using mocked or gated paths
    and no live provider calls.
30. The platform's long-term vision includes Red Team, Blue Team, SOC, CTF, and
    forensics workflows, but today only the pentest/NEXUS path is deep, gated,
    and benchmark-proven; the rest are REST feature surfaces.

## THE CURRENT EXECUTION FLOW

One exact, source-backed sequence (Target-B style mission, `backend/app`):

1. User sends `POST /api/v1/ai/chat` `{message, mode:"mission", target}` →
   `api/ai.py::ai_chat` (auth via `get_current_user`).
2. `ai_chat` calls `call_litellm` (`services/local_gemma_agent.py`) for the
   tactical analysis, then creates an asyncio task running
   `Planner.create_initial_plan(goal, target)` + `run_mission(...)` with
   `nexus_ws_callback`.
3. `create_initial_plan` builds `MissionState`, injects tactical
   recommendations, skill playbooks, scan-mode guidance, CTF patterns, past
   techniques, and capability renderings into the planner prompt
   (`nexus/planner.py`), then calls `generate_ai_response` /
   `generate_validated` (`nexus/router.py`) → LiteLLM → provider router
   (`services/provider_router.py`) ordering → model response.
4. `run_mission` (`nexus/planner.py`) records the router-selected
   `model_selected` + `provider_events`, broadcasts the plan, and requests HITL
   plan approval via `approval_store.request_approval`
   (`nexus/enterprise/gate.py`), resolved over WS by the user/approval UI (or the
   benchmark harness's `/enterprise/approve`).
5. `preflight` (`nexus/capabilities.py::preflight_steps`) rejects unknown /
   phantom / interpreter / uninstalled / scope-denied steps deterministically.
6. Loop: `execute_step` turns the step command into a `CommandProposal`
   (`core/command_proposal.py`), rejects unknown tools, runs
   `tool_budget_check`, calls `validate_exec_request` and then `exec_gate`
   (`core/exec_gate.py`) — which classifies `RiskClass`, requests per-step HITL
   for non-SAFE_READ, dispatches via `_run_argv` to `local_http_fetch` (in-process
   safe fetcher) or `run_kali_tool` → `subprocess_runner.run_subprocess`
   (argv-form, no shell) — and audits the event.
7. `observe` (`nexus/observer.py`) enriches findings; `critic_filter`
   (`nexus/critic.py`) drops ungrounded findings; deterministic
   `extract_endpoint_facts` / `validation_result_facts` add endpoint and
   flag-capture facts; `EvidenceStore.add` (`nexus/evidence.py`) dedups and
   stores `EvidenceItem`s; `synthesize_findings` (`nexus/synthesis.py`) marks
   confirmed only on proof-grade positive evidence.
8. `update_potential_findings` + `update_objective_phase`
   (`nexus/validation.py`) advance the phase; `cheap_validation_probe` /
   `next_validation_step` insert the deterministic POST validation, which the
   P4-C.2 scheduling executes immediately and fully gated.
9. On the flag body, `validation_result_facts` emits the canonical
   `flag_captured` record, the fact string enters the evidence store, and
   `confirmed_vulnerability` returns the confirmed finding — `run_mission`
   stops (`vulnerability_confirmed`), `build_mission_report`
   (`nexus/report_mission.py`) writes the report, and `mission_complete` is
   broadcast over `/ws/{client_id}` to the frontend, where `AIChat` /
   `MissionStatusBar` render it.

## WHAT AEGISCORE IS NOT

- It is not a fully autonomous system: every non-trivial execution requires HITL
  approval, and the benchmark harness automates that approval — the agent does
  not operate unapproved.
- It is not a multi-agent system: there is one planner; observer/critic are
  deterministic or single-LLM helpers, not independent agents with their own
  execution authority.
- It is not a general command shell: interpreters and shell operators are
  banned; only gate-approved argv command shapes execute.
- It is not a general web/browser agent: `browser_*` capabilities are phantom to
  the planner; there is no DOM, screenshot, or JS-automation path in NEXUS.
- It is not yet a Red/Blue/SOC/CTF/forensics platform: those routes exist as
  REST feature surfaces; only the NEXUS pentest path has evidence, validation,
  proof-grade confirmation, reporting, and a passing live benchmark.
- It is not provider-independent at runtime: live missions depend on a healthy
  fast provider; slow or quota-exhausted models produce honest incomplete
  missions, not results.
- It is not hardened at every edge: legacy `shell_exec` callers, bundled skill
  scripts, and blue-team firewall endpoints execute outside `exec_gate` — these
  are documented risks, not evidence that the boundary is universal.
- It has not proven remote/external-target, authenticated-web, browser, or
  multi-step internal (Target C) missions end-to-end; only Target B is a live,
  verified, full-chain success.
