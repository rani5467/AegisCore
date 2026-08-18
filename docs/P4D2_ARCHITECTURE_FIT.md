# P4-D2 ARCHITECTURE FIT — SPECIALIZED AGENT & CAPABILITY STUDY

> Decision matrix for the P4-D2 study. Every row is filtered through: "Does
> this solve a **measured** HexStrike problem?" (evidence in `P4D2_ONBOARDING.md`
> and the P4-C/P4-D1 docs). No code changed.

---

## Matrix

| Idea | Source | Current HexStrike equivalent | Measured problem | Expected benefit | Complexity | Security impact | KEEP / ADAPT / REJECT | Reason |
|---|---|---|---|---|---|---|---|---|
| Specialized agents (Recon/Web/Validation/Report agents + handoffs) | CAI, CyberStrike, PentestAgent | One `Planner`; deterministic observer/critic/validation subsystems | None measured: Target B completes with one planner + deterministic subsystems (90–122 s, confirmed, gated). Run failures were **tool-choice errors and budget**, not missing agents | Marginal; handoff overhead likely slows time-to-validation | High (new lifecycle, state handoff, orchestration) | **Negative risk**: each agent boundary is a new delegation surface; handoffs can lose evidence refs; violates "don't make it bigger" | **REJECT** | No measured problem; deterministic subsystems already perform the specialized roles |
| Role-scoped **capability views** (RECON / WEB_APP / VALIDATION / FORENSICS / SOC / CTF) | Strix (per-mission tool scoping), CyberStrike (skill ecosystems) | `render_capability_prompt` = one global 24-tool list; `matching_categories` is goal-keyword only | Prompt noise: all roles get all tools; `context` param inert; weak specialization is measurable (single rendering path in `capabilities.py`) | Smaller, role-relevant tool lists → better tool choice, lower token cost, faster reflection | Low–Med (pure rendering/filter layer over existing registry) | None if view selection stays inside capability registry (exec_gate untouched) | **ADAPT** | Solves a real, source-visible problem with minimal complexity; keeps one registry |
| Planner **role/mode** (one engine, role-tuned prompts + phases) | PentestAgent (workflow decomposition), CAI patterns | `ChatRequest.context` dead; objective phases hard-coded to pentest | No role-tuned prompt composition; 10+ unconditional sections in `create_initial_plan` | Role-relevant prompt assembly; honest Blue/SOC/CTF support without new agents | Low–Med (planner config/prompt layer) | None (same boundary) | **ADAPT** | Cheapest way to make non-pentest roles coherent; prefer over agents |
| Deterministic **plan templates / service-type steering** | Pentest-R1 (environmental feedback), decision_engine TargetType | `decision_engine.TargetType` + `get_tactical_recommendations` already exists; P4-C.2 inserted-step scheduling | Runs 4/5 died one iteration short of the flag POST; run 2 (gpt-oss) wasted budget on `ping 127.0.0.1:5000` / httpx misuse | First-step plans match the discovered service type → faster time-to-validation | Med | None (upstream of boundary) | **ADAPT** (already listed in P4-D; not yet implemented) | Directly addresses measured time/tool-choice problems |
| Deterministic **failed-step error correction** | Transilience (failure→diagnosis→improvement), Pentest-R1 | `FailedStrategyMemory` (blocks repeats) but no repair | Run 2 tool misuse burned budget before any useful evidence | Repair obvious invocation errors instead of blocking only | Med | None (corrective rules upstream) | **ADAPT** (not yet implemented) | Measured tool-choice failures are the top mission-killer after budget |
| **Browser capability layer** (policy-validated, evidence-producing) | Strix (web/browser agent), CAI tools | `browser_agent.py` exists but MCP-only + phantom to planner; `local_http_fetch` covers simple forms | No measured benchmark failure: Target B form-SQLi solved by gated POST; SPA/JS-app validation unproven | Future: authenticated web apps, JS-heavy targets, DOM evidence | High (policy layer: SSRF-equivalent, HITL, evidence, exec model) | **High risk if done wrong**: browser = new exec surface; must not become SSRF/HITL bypass | **REJECT (now) / ADAPT (later, benchmark-gated)** | No measured problem today; when attempted, must ride the same boundary philosophy |
| Multi-role extensibility framework (objective/evidence/validation/report models per role) | PentestAgent, Transilience | `MissionState` + phases + evidence + validation are role-agnostic already | No measured gap; roles unproven | Clean path to Red/Blue/SOC/CTF without new agents | Med | None (model-layer) | **ADAPT** (design only in P4-D2) | Reuses existing abstractions (§9 of onboarding) |
| Long-horizon planning / autonomous execution | PentAGI | 180 s budget, HITL, stop-on-confirmation | Opposite of measured reality (budget is the constraint) | None | High | **Negative**: conflicts with HITL + honest incomplete | **REJECT** | Directly contradicts invariants |
| Sandboxing (container per mission) | PentAGI | `HEXSTRIKE_CONTAINER_ISOLATION` exists (optional container runner) | Not a measured failure; trust-model change | Defense-in-depth only | Med–High | Neutral-positive if gated | **KEEP (existing option), no new work** | Already present; not part of this study |
| RL training from expert trajectories | Pentest-R1 | Provider-agnostic prompt routing | Trains ONE model; incompatible with provider-agnostic architecture; no benchmark infra for it | None measured | Very high | N/A (model-level) | **REJECT** | No measured problem; conflicts with P4-D1 design |
| Prompt-injection guardrail hardening (tool output as untrusted) | CAI, Transilience | `SecurityGuardrail.sanitize_input`, untrusted-output policy in observer/reflect | Already enforced; no measured bypass | Hardening only | Low | **Positive** | **KEEP** | Existing invariant; monitor, don't rebuild |
| HITL / tracing | CAI | `ApprovalStore`, `ValidationGate`, `nexus/tracing.py` | Already exceeds references | — | — | Positive | **KEEP (protected)** | Do not weaken |

---

## Candidate role model decisions (from §4 of the mission brief)

| Conceptual role | Decision | Rationale |
|---|---|---|
| Mission Director | **Planner mode** (not an agent) | The existing `run_mission` loop already orchestrates; a separate director adds an LLM hop and state handoff with no measured benefit |
| Recon Agent | **Deterministic subsystem + capability view** | Recon is already handled by the objective-phase machine + deterministic probe insertion |
| Web/App Agent | **Capability view + (later) Browser layer** | Target B proves the gated HTTP path suffices; browser only if a benchmark shows a JS/SPA gap |
| Validation Agent | **Deterministic subsystem** (existing validation engine) | Confirmation must stay deterministic — an LLM "validation agent" would violate evidence-authoritative rules |
| Evidence/Report Agent | **Deterministic subsystem** (existing evidence/report modules) | Reports are already deterministic and evidence-backed; an LLM writer risks unsupported claims |

**Conclusion of the fit study**: the coherent-evolution package (role-scoped
capability views, role-tuned planner modes, deterministic plan templates,
deterministic step error-correction, boundary consolidation) **solves measured
problems**; **specialized independent agents solve none** and are rejected.
