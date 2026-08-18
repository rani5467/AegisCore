# P4-D2 AGENT ARCHITECTURE — MINIMAL COHERENT EVOLUTION

## 1. Executive Summary

HexStrike should **not** become a multi-agent system. The measured evidence
(§3) shows the current single `Planner` + deterministic subsystems already
delivers the only benchmarked success (Target B: discover → validate → prove →
confirm → report in 90–122 s, fully gated). The real, source-visible problems
are: (1) one global capability view and one monolithic prompt assembly regardless
of role, (2) tool-choice errors and budget waste, (3) a small number of
**real second execution boundaries** (raw `exec()` REPL, raw `sudo iptables`,
legacy `shell_exec` callers, skill scripts), and (4) an existing-but-unreachable
browser capability with no policy layer.

The minimal evolution is therefore: **role modes + role-scoped capability views
over one NEXUS core, deterministic plan/error-correction aids, and boundary
consolidation** — not agents. This preserves every security invariant and keeps
the architecture smaller and more coherent, not bigger.

## 2. Current Architecture

Source-verified summary (full detail in `P4D2_ONBOARDING.md`):

- One `Planner` (`nexus/planner.py`) runs the full mission loop; deterministic
  subsystems handle observer grounding (`critic`), evidence dedup
  (`evidence`), hypotheses/validation/confirmation (`validation`), findings
  (`synthesis`), and reports (`report_mission`).
- One capability registry (`core/exec_gate.TOOL_SPECS` = policy authority;
  `nexus/capabilities.py` = runtime view) rendered as a single goal-ranked list.
- One provider layer (`provider_router` + LiteLLM switchboard) — P4-D1, KEEP.
- One benchmark harness (`benchmark/run_missions_p4c.py`) with planted
  ground-truth labs (A/B/C).
- Feature surfaces (Red/Blue/SOC/CTF REST APIs) exist but do not flow through
  the agent loop; `context` role param is inert; `AgentCoordinator` is dead code.

## 3. Measured Problems

| # | Problem | Evidence | Severity | Frequency | Current workaround | Architectural consequence |
|---|---|---|---|---|---|---|
| P1 | Single global capability view → role-blind tool lists, prompt noise | `capabilities.render_capability_prompt` returns one 24-tool list for every goal; `context` param unused in `api/ai.py` | Medium | Every mission | Goal-keyword sort only | Weak specialization; higher token cost/latency per LLM call |
| P2 | Monolithic prompt composition (10+ unconditional sections) | `create_initial_plan` and `reflect` concatenate tactical/skills/scripts/patterns/MCP/TCP/schemas/scan-mode/categories/capabilities + policy/budget/validation blocks | Medium | Every mission | — | Measured model latency at mission scale (e.g. gemma 24–33 s vs 3.6 s short-prompt) correlates with prompt size |
| P3 | Tool-choice errors burn budget | P4-C run 2 (gpt-oss): `ping 127.0.0.1:5000`, python `httpx -u` misuse → `incomplete/plan_exhausted` | High | Occasional | `FailedStrategyMemory` blocks repeats only | Time-to-useful-evidence stretches; can strand VALIDATION (runs 4/5) |
| P4 | Budget stranding of validation | Runs 4/5: VALIDATION entered, flag POST one iteration away, 180 s expired | High (was) | Was 2/2 Gemini runs | P4-C.2 scheduling (implemented) | Fixed; preserved as invariant |
| P5 | Real second execution boundaries | `strix_service.PythonSession.execute_code` = raw `exec()` at `/strix/python/execute`; `blue_team.emergency_lockdown` = raw `sudo iptables`; ~15 legacy `shell_exec` callers; skill scripts raw subprocess | **Critical** | Reachable on demand | None | Violates "ONE authoritative boundary"; any multi-role expansion multiplies it |
| P6 | Browser capability unreachable & unpolicied | `browser_agent` MCP-only (bridge default off); planner treats `browser_*` as phantom; no SSRF/HITL/evidence layer for browser actions | Medium (future) | N/A | `local_http_fetch` POST for simple forms | SPA/JS/auth'd-web validation impossible today |

## 4. External Ideas Studied

Conceptually studied (no code copied; README claims unverified): CAI
(specialized agents, handoffs, patterns, tracing, HITL), PentAGI
(long-horizon planning, sandboxing, autonomy), Strix (browser/web agent,
validation, reporting), PentestAgent (black-box decomposition, workflow),
CyberStrike (multi-agent orchestration, skill ecosystem), Transilience
(benchmark-driven skill refinement), Pentest-R1 (RL from trajectories,
environmental feedback). Full per-idea analysis in `P4D2_ARCHITECTURE_FIT.md`.

## 5. Selected Ideas

1. **Role-scoped capability views** (ADAPT from Strix/CyberStrike) — one
   registry, filtered renderings per role: RECON, WEB_APP, VALIDATION,
   FORENSICS, SOC, CTF.
2. **Planner role modes** (ADAPT from PentestAgent) — role-tuned prompt
   assembly + objective phase vocabulary, same engine.
3. **Deterministic plan templates / service-type steering** (ADAPT, P4-D
   carryover) — first-step plans keyed to detected service type.
4. **Deterministic failed-step error correction** (ADAPT, P4-D carryover) —
   repair obvious invocation errors instead of only blocking repeats.
5. **Boundary consolidation** (KEEP-the-invariant) — route every execution
   surface through `exec_gate`; remove/retire second boundaries.
6. **Browser capability layer** (ADAPT, later, benchmark-gated) — policy-
   validated browser actions producing DOM/screenshot evidence; NOT dozens of
   unrestricted `browser_*` tools.

## 6. Rejected Ideas

- **Independent specialized agents + handoffs** — no measured problem; handoff
  overhead and delegation risk outweigh benefit; deterministic subsystems
  already perform the roles.
- **10+ agents / agent ecosystems** — explicitly prohibited by the brief and by
  evidence.
- **Long-horizon autonomous execution (PentAGI)** — conflicts with HITL,
  180 s budget, honest-incomplete invariants.
- **RL training from trajectories (Pentest-R1)** — trains one model; breaks
  provider-agnostic P4-D1 design.
- **Docker sandboxing as a study item** — already exists as
  `HEXSTRIKE_CONTAINER_ISOLATION`; no new work justified.
- **Browser automation now** — no benchmark demonstrates the need; Target B
  proved the gated HTTP path suffices.

## 7. Minimal Specialized-Agent Model

**Decision: no independent agents.** The minimal model is:

```
one Planner (role mode)
  ├─ role capability view (registry-filtered)
  ├─ role prompt assembly
  ├─ deterministic plan templates + step error-correction
  └─ existing deterministic subsystems (observer/critic/evidence/
     validation/synthesis/report)
```

Roles become **modes of the existing planner**, not processes. `MissionState`
gains a `role` field; `MissionContext` stays the scope authority; phase
vocabulary may extend per role (e.g. SOC: EVENT → TRIAGE → INVESTIGATION →
ESCALATION) while pentest phases stay exactly as today.

Rationale: the role questions are *what the model sees* (views/prompts) and
*what it may do* (gated capabilities) — both are configuration of the current
engine, not new engines.

## 8. Capability Views

- **RECON**: service_discovery, port_scanning, http_fingerprinting, dns,
  network_general.
- **WEB_APP**: http_request, http_enumeration, http_fingerprinting, web_vuln.
- **VALIDATION**: http_request (local_http_fetch first), web_vuln,
  credential_cracking — plus the deterministic `next_validation_step` path.
- **FORENSICS**: file_read, file_search, binary_analysis.
- **SOC**: log/file_search, binary_analysis, network_general (detection-
  oriented subset).
- **CTF**: service_discovery, tcp_interaction, file_read, binary_analysis,
  http_request.

Views are derived from the **existing** `TOOL_CATEGORIES`/`Capability` data
(no new registry); `render_capability_prompt(goal, role=...)` filters by view,
then goal-relevance, then availability. exec_gate/TOOL_SPECS untouched.

## 9. Browser / Web Capability Decision

**Do not add browser tools now.** If a future benchmark (e.g. a JS-heavy SPA
target) shows the gated HTTP path insufficient, introduce ONE controlled layer:

```
Web/App mode
 → Browser capability (goto/click/type/js/screenshot/forms)  [argv-typed]
 → policy validation: scope (MissionContext), SSRF-equivalent URL checks,
   HITL per action (RiskClass), SafePath for screenshot files
 → Browser executor (Playwright, argv-form, bounded)
 → DOM/network/screenshot evidence → EvidenceStore
 → same observer/critic/validation pipeline
```

Rules: no `execute_js` on untrusted code paths without explicit approval; no
unbounded navigation; every action audited; browser evidence is untrusted data.
This keeps browser from becoming a second execution boundary.

## 10. Red / Blue / SOC / CTF Extensibility

| Role | Objective model | Capability view | Evidence model | Validation model | Report model | Shared with pentest |
|---|---|---|---|---|---|---|
| RED TEAM | recon → attack → validate → evidence → report (≈ pentest; reuse) | RECON/WEB_APP/VALIDATION | EvidenceStore | proof-grade confirmation | report_mission | Everything — RED **is** the pentest NEXUS path |
| BLUE TEAM | alert → triage → investigate → correlate → response/report | SOC view + log/file tools | EvidenceStore (new fact kinds) | hypothesis confirmation; no "exploit proof" concept | report_mission + remediation | Core loop, evidence, memory, budget |
| SOC | event → detect → triage → investigate → escalate | SOC view | EvidenceStore + alert refs | threshold/correlation, not exploit-proof | incident-style report | Core loop, evidence, HITL for response actions |
| CTF | challenge → analyze → hypothesis → capability → validate → flag | CTF view + deterministic flag validation (`capture_flags`, `validation_result_facts`) | EvidenceStore | flag = proof (existing rule) | report_mission | Everything; CTF is a role mode of the pentest engine |

Placement: NEXUS core = loop/evidence/validation/report/budget; role = mode +
view + prompt playbook; deterministic subsystem = flag/evidence/confirmation;
specialized agent = none.

## 11. Handoff Model

**No agent handoffs are introduced.** The only state transitions remain inside
the single `run_mission` loop (phase transitions). If a future measured problem
forces a handoff between planner invocations, the design must: preserve target,
`MissionContext` scope, `EvidenceStore`, `FailedStrategyMemory`, execution
outcomes, potential findings, validation results, remaining budget — all already
serializable in `MissionState.model_dump()` — and must never copy raw untrusted
tool output into trusted instructions (existing P3-B rule).

## 12. Execution Boundary

Unchanged and reinforced:

```
Role mode / planner / user / MCP / red-team / blue-team(forensic) / future browser
 → CommandProposal → ExecRequest → validate_exec_request → exec_gate
 → RiskClass → HITL → argv executor (local_http_fetch | run_kali_tool)
 → audit → untrusted evidence
```

The **only** change allowed in this area: P5 boundary consolidation — move the
strix REPL, blue-team firewall ops, and remaining `shell_exec` callers onto
`exec_gate` (or disable them), and keep skill scripts out of execution. This is
itself a RED-area change and must be separately authorized and tested.

## 13. Evidence Flow

Unchanged: untrusted tool output → `ExecutionOutcome` (trusted policy view) →
observer findings (critic-grounded) + deterministic facts → `EvidenceStore`
dedup → `synthesis` (confirmed only on proof-grade positive evidence) →
`report_mission`. Role modes only change *which capabilities produce evidence*,
never the authority ordering.

## 14. Security Analysis (threat model)

| # | Check | Result under proposal |
|---|---|---|
| 1 | Can an agent bypass exec_gate? | No — every executor path still funnels through `exec_gate`; views/modes select tools from the same `TOOL_SPECS`-derived registry |
| 2 | Can an agent expand scope? | No — `MissionContext` remains fixed; `local_http_fetch` scope + SSRF policy untouched |
| 3 | Can an agent invoke an unknown capability? | No — preflight + `UNKNOWN_TOOL` rejection + capability-view rendering (view = subset of registry) |
| 4 | Can tool output become trusted instructions? | No — P3-B untrusted-output rule preserved in observer/reflect; views don't change this |
| 5 | Can one agent delegate raw execution to another? | N/A — no independent agents |
| 6 | Can a browser capability bypass SSRF? | N/A now (rejected); when added, browser URL validation is SSRF-equivalent by design |
| 7 | Can a browser capability bypass HITL? | N/A now; when added, every browser action carries a RiskClass and HITL |
| 8 | Can a specialized role create unsupported findings? | No — findings stay deterministic from evidence (`synthesis`); role modes never synthesize |
| 9 | Can handoffs lose evidence references? | N/A (no handoffs); if ever added, `MissionState` carries evidence refs end-to-end |
| 10 | Do role modes create a second execution boundary? | No — modes are prompt/view configuration only; P5 consolidation *removes* existing second boundaries |

## 15. Benchmark Plan

Use the existing infrastructure; **do not touch Target B ground truth or the
P4-C benchmark**.

- Baseline (already recorded): P4-C.2 122.1 s / P4-D1 90.0 s, `complete`,
  flag captured, confirmed, HITL 1×plan+4×step.
- Proposed metrics per accepted idea (before/after): time to first useful
  evidence, time to VALIDATION, validation completion rate, confirmed
  vulnerabilities, false positives, successful/denied/duplicate command counts,
  evidence efficiency, model latency, tool latency, mission completion,
  capability diversity, iteration count.
- Role modes: add a **role-preserved MISSION_B variant** (same goal, `role:
  pentest` explicit) plus a non-pentest smoke mission (e.g. a static SOC-style
  log-analysis goal against `failure_lab`) — both run through the same runner.
- Browser/Web: define a future SPA lab (JS-rendered form) but **do not
  implement** during this architecture-only stage.

## 16. Implementation Plan (for authorization, not started)

Phase order, each independently revertible:

1. **P5a — Boundary consolidation (security)**: gate or disable the strix REPL
   and blue-team raw subprocess; audit remaining `shell_exec` callers.
   Tests: new regression tests asserting no ungated execution path remains.
2. **D2-1 — Role modes + capability views**: add `role` to `MissionState`/
   `ChatRequest`; implement `render_capability_prompt(goal, role)`; role-tuned
   prompt assembly. Tests: view membership, role isolation, prompt-content
   assertions.
3. **D2-2 — Plan templates**: service-type steering for initial plans (extends
   existing `decision_engine`/P4-C.2 machinery). Tests: deterministic plan
   selection per detected service type.
4. **D2-3 — Step error-correction**: deterministic repair rules for measured
   misuse patterns (`ping host:port`, httpx misuse, …). Tests: repair table
   unit tests + mission regressions.
5. **D2-4 — Benchmark**: role-mode + template + correction runs against
   existing targets; report KEEP/REVERT per metric.

## 17. Remaining Risks

- P5a touches RED files (`strix_api`, `blue_team`, `executor`) — requires
  explicit authorization and full-suite regression; disable-over-refactor may
  break existing feature UIs until legacy callers migrate.
- Role modes can regress the proven pentest path if views accidentally drop a
  needed tool — mitigated by keeping pentest view = current behavior (golden
  path tests).
- Capability views must never widen the executable set — only narrow; enforced
  by deriving views from `TOOL_SPECS` and testing view ⊆ registry.
- Provider/latency risk remains external (P4-D1 handles it; not solvable by
  architecture alone).
- Browser layer, when eventually justified, is the highest-risk addition —
  benchmark-gated and only after P5a.

---

## Answer to the core question

**"Why is this better than simply keeping the current NEXUS planner?"**

Because it keeps the current planner as the engine and makes *configuration*
smarter (role views, role prompts, deterministic aids) while removing the
measured defects (prompt noise, tool-choice waste, second boundaries). It does
not add agents, does not add execution paths, does not enlarge the surface —
it makes the single core more coherent, more specialized where evidence
justifies it, and safer by consolidating the boundary. Every alternative that
adds independent agents was measured and rejected.

## Verdict

**IMPLEMENTATION JUSTIFIED** — for the minimal coherent-evolution package
(role modes + capability views + plan templates + step error-correction +
boundary consolidation), each item gated on the metrics in §15.

**NOT justified** — specialized independent agents, handoffs, autonomous
execution, RL training, and browser automation at this stage.

Per the stop rule: no production code was modified and none is modified now.
The minimal implementation plan above awaits separate authorization.
