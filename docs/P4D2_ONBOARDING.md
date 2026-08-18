# P4-D2 ONBOARDING — CURRENT ARCHITECTURE (SOURCE-VERIFIED)

> Source-backed snapshot for the P4-D2 specialization study. Verified against
> the working tree at `/home/kam/Desktop/files (6)/` (2026-08-15). Only this
> doc family was written; no production code changed.

---

## 1. Current NEXUS architecture

- **Single engine**: `backend/app/nexus/planner.py` (`Planner` class +
  `run_mission`, ~1,700 lines) owns plan generation, HITL approval flow,
  preflight, the execute→observe→evidence→synthesize→reflect loop, budget
  (180 s), loop prevention, stop-on-confirmation, final report.
- **Phase machine** (deterministic): RECON → ENUMERATION → HYPOTHESIS →
  VALIDATION → CONFIRMATION → REPORT (`nexus/validation.py::update_objective_phase`).
- **Reflection** is a single LLM call that re-plans the *next step*; the model
  sees: goal, fixed `MissionContext`, used capabilities, evidence, failed
  strategies, policy outcomes, capability registry rendering, plateau status,
  objective phase, budget status, validation candidates, and follow-up rules
  (`planner.reflect`, lines ~815–1,135).
- **Callbacks** stream `step_start/step_output/step_end/findings/status/phase/
  plan_updated/mission_complete` to the UI over WebSocket (`api/ws.py`,
  `api/nexus_ws.py`).

## 2. Current agent / planner abstractions

- `Planner` is the only real agent. There are **no independent agents**.
- **Dead abstractions**: `AgentCoordinator.handoff` + `MissionPhase` in
  `nexus/router.py` (zero references outside the module); `services/
  orchestrator.AssessmentOrchestrator` (static phase map of MCP tool names,
  `run_full_assessment(target, focus)`, no exec path of its own);
  `automation_engine.WorkflowEngine` (declarative workflow REST feature).
- **Used decision helpers**: `decision_engine` `TargetType` profiling +
  `get_tactical_recommendations` (used by the planner) and `score_complexity`
  (e2b/e4b `route_task` — vestigial, planner always uses the primary model).
- `ChatRequest.context` (`"soc"` default) in `api/ai.py` is **never consumed** —
  the role/context concept exists in the API contract but not in behavior.

## 3. Current capability architecture

- **Policy registry** (`core/exec_gate.TOOL_SPECS`): typed argv schemas, risk
  classes, value rules — the execution-policy authority.
- **Runtime view** (`nexus/capabilities.py`): `Capability` = tool + category +
  installed (`shutil.which`) + policy_allowed + hitl + risk + usage +
  unavailable_reason; `TOOL_CATEGORIES` (13 categories, ~60 tools);
  `PHANTOM_TOOLS` (browser_*, run_* aliases) and `FORBIDDEN_TOOLS`
  (interpreters) never reach the executor.
- **Exposure**: `render_capability_prompt(goal)` — one global list (max 24)
  ordered by goal-keyword relevance; `preflight_steps` rejects unknown tools
  deterministically before execution; `nearby_capabilities` suggests
  same-category alternatives on rejection.
- **No role views exist**: a SOC goal and a pentest goal receive the same
  capability rendering machinery.

## 4. Current skills architecture

- `app/skills/`: ~400 `SKILL.md` playbooks (YAML frontmatter; knowledge only) +
  optional `scripts/agent.py|process.py`.
- `skills_loader.SkillsLoader` (singleton) parses playbooks; planner injects
  `get_skill_summaries(goal)` and scan-mode sections into prompts.
- `skill_dispatcher` builds `python3 <script>` commands — **rejected by the
  interpreter ban** at the gate; skill scripts themselves use raw subprocess.
  Conclusion: skills are prompt/playbook material, not gated executables.

## 5. Current execution boundary

- ONE policy boundary: `CommandProposal → ExecRequest → validate_exec_request
  → exec_gate → RiskClass → HITL → _run_argv (local_http_fetch | run_kali_tool)
  → subprocess_runner (argv-form) → audit`.
- **Gated callers**: planner steps, `api/terminal.py /exec`, `api/red_team.py`
  (via `gated_kali`), MCP bridge (`mcp_bridge.run_tool`), `api/blue_team.py`
  forensic/log endpoints (subset).
- **Ungated / second-boundary surfaces found** (security-relevant for the
  study — see §10):
  1. `services/strix_service.PythonSession.execute_code` — raw `exec()` with
     `__builtins__`, exposed at `POST /api/v1/strix/python/execute` and via the
     MCP bridge; no exec_gate, no HITL, no interpreter policy.
  2. `api/blue_team.py::emergency_lockdown` / `get_blacklist` — raw
     `asyncio.create_subprocess_exec("sudo","iptables",…)`, no gate.
  3. Legacy `nexus/executor.shell_exec` (own allowlist + `verifier` +
     `ValidationGate`) used by ~15 feature services (ctf_workflow, payload_gen,
     cloud_security, osint_suite, ad/windows/linux_pe, container_security…).
  4. Bundled skill scripts (`app/skills/*/scripts/*.py`) — raw subprocess,
     outside the boundary.

## 6. Current evidence / validation architecture

- `EvidenceStore` (`nexus/evidence.py`): bounded, deduplicated `EvidenceItem`
  (id, source_tool, normalized_fact, sources, references, confidence);
  `new_facts` is the plateau signal; `sync_state_evidence` mirrors facts into
  `state.evidence`.
- Untrusted-output rule: tool output is untrusted; structured
  `ExecutionOutcome` (failure_type, policy_rule, retryable, alternatives) is the
  trusted policy view (P3-B).
- Deterministic extraction: `extract_endpoint_facts`, `validation_result_facts`
  (canonical `flag_captured` records), `capture_flags` — no LLM dependency.
- Validation: `PotentialFinding` from evidence with approved capability-class
  labels only; `VALIDATION_TOOL_CATEGORIES`; budget reservation +
  `queued_validation_step` (P4-C.2); confirmation requires proof-grade positive
  evidence (`confirmed_vulnerability`, `fact_is_proof_grade`); multi-source
  raises confidence only (`synthesis.synthesize_findings`).

## 7. Current provider routing

- `services/provider_router.py`: per-model health (success/failure, EMA
  latency, cooldown per failure category — rate_limit/credits/unavailable/
  connection/timeout/structured_output/other); `select_models` = healthy-fast
  first + cooling tail fallback; wall clock captured at import.
- `services/local_gemma_agent.py::get_candidate_models` (provider-key gating) +
  `call_litellm` (switchboard, latency recording, `<|execute|>` allowlist
  blocking); `nexus/router.generate_validated` (Instructor MD_JSON, retries,
  loud last-error). Mission records `model_selected` + `provider_events`.

## 8. Current benchmark architecture

- `benchmark/lab/`: target_a (8080, hidden-content flag), target_b (5000,
  read-only SQLi login, `TGT-B-FLAG-p4-sqli-read-only`), target_c (8443→3000
  internal flag), failure_lab.
- `run_missions_p4b.py` / `run_missions_p4c.py`: login
  (`admin:HexStrike@2026`), WS client (token via subprotocol), `POST
  /ai/chat {mode:mission}`, **auto-approve every HITL request** via
  `/enterprise/approve`, write frames/summaries/reports to `tmp_audit/p4c_traces/`.
- Latest trace (`mission_b_summary.json`): **status=complete,
  stopped=vulnerability_confirmed, phase=CONFIRMATION, 90.0 s, 4 iterations,
  flag captured, model=gemini/gemini-3.1-flash-lite-preview (router-selected)**.
- Ground truth is planted; the harness supplies launch + HITL approval only —
  it does not reveal the flag, endpoint, or payload.

## 9. Existing reusable abstractions

| Abstraction | Where | Reusable for roles? |
|---|---|---|
| `MissionContext` (fixed scope) | `nexus/execution_outcome.py` | Yes — every role needs fixed scope |
| `MissionState` + phases | `nexus/models.py` | Yes — role objective phases can extend it |
| `EvidenceStore` / `EvidenceItem` | `nexus/evidence.py` | Yes — role-agnostic evidence |
| `PotentialFinding` + validation engine | `nexus/validation.py` | Yes — hypothesis→validation is role-agnostic |
| `ExecutionOutcome` / `FailedStrategyMemory` | `nexus/execution_outcome.py` | Yes — policy view + loop prevention |
| `synthesize_findings` + report | `nexus/synthesis.py`, `report_mission.py` | Yes — evidence-backed findings |
| `ProviderRouter` + switchboard | `services/provider_router.py`, `local_gemma_agent.py` | Yes — provider-agnostic |
| Capability registry + preflight | `nexus/capabilities.py` | Yes — extend with role views |
| `SkillsLoader` / playbooks | `nexus/skills_loader.py` | Yes — role playbooks |
| `decision_engine` TargetType | `services/decision_engine.py` | Partial — already profiles objective |
| `browser_agent` (BrowserInstance) | `services/browser_agent.py` | Yes — needs policy layer before any role uses it |
| `AgentCoordinator` / `MissionPhase` | `nexus/router.py` | Dead code — do not build on it |
| `orchestrator` / `automation_engine` | `services/` | Static maps — not agent logic |

## 10. Architectural limitations relevant to future Red/Blue/SOC/CTF roles

1. **Single capability view** — no role-scoped filtering; every goal sees the
   same 24-tool rendering (prompt noise, weak specialization). Evidence:
   `render_capability_prompt` is goal-ranked, not role-scoped.
2. **Monolithic prompt composition** — `create_initial_plan` concatenates 10+
   injected sections (tactical, skills, scripts, AI analysis, past techniques,
   wifi, ctf-readme, patterns, MCP, TCP guidance, schemas, scan mode,
   categories, capabilities); `reflect` adds policy/strategy/budget/validation
   blocks. Everything is always included regardless of role.
3. **`context`/role parameter is inert** (`api/ai.py`) — the platform declares
   SOC/CTF roles in the API contract but never changes behavior on them.
4. **Browser capability exists but is unreachable from the agent** —
   `browser_agent` (goto/click/type/js/screenshot/forms/links) is exposed only
   through the MCP bridge (default off), and the planner rejects `browser_*` as
   phantom. No policy layer (SSRF/HITL/evidence) exists for browser actions.
5. **Second execution boundaries are real** — strix raw `exec()` REPL,
   blue-team raw `sudo iptables`, legacy `shell_exec` callers, skill scripts.
   Any multi-role expansion that adds new executors without consolidating onto
   `exec_gate` multiplies this risk.
6. **CTF/forensics shallow** — pattern prompts + heuristics only; no gated
   binary/encoding/stego toolchain in the planner view; no benchmark.
7. **Blue/SOC have no agent loop** — they are REST/DB feature surfaces; nothing
   to specialize yet.
8. **No handoff machinery** — only dead `AgentCoordinator`; state is already
   serializable (`MissionState.model_dump`) so handoffs are feasible but
   unnecessary until a measured problem demands them.
