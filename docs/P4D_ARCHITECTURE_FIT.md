# P4-D ARCHITECTURE FIT

**Scope:** read-only architecture analysis. No source code was modified.
**Baseline:** P4-C SUCCESS — full backend suite 376 passed / 0 failures / 0 hangs;
live Gemini-driven Target-B mission completed in 122.1 s
(DISCOVERED → VALIDATED → PROVEN → CONFIRMED → REPORTED, flag captured,
`vulnerability_confirmed` stop, all execution behind exec_gate + HITL, 180 s
budget untouched).

Reference projects were studied from primary sources where available (CAI arXiv
2504.06017, Pentest-R1 arXiv 2508.07382, project repositories, and a 2026
comparative benchmark analysis of 39+ open-source agents). README claims were
treated as unverified; benchmark numbers cited below are attributed to their
source and flagged where self-reported. Every proposed idea is filtered through
the question: *"Does this solve a measured HexStrike problem?"*

---

## 1. Protected Baseline

P4-D must not replace or weaken anything below. These are measured working:

- One authoritative execution boundary:
  `Agent/Planner → CommandProposal → ExecRequest → validate_exec_request →
  exec_gate → RiskClass → HITL → low-level executor → tool → audit → outcome`.
- Deterministic security stack: typed `TOOL_SPECS`, `RiskClass`, `exec_gate`,
  `SafePath`, `url_policy`/SSRF policy, `local_http_fetch`, interpreter bans,
  scope enforcement, per-user credential isolation, audit/redaction.
- Capability registry with approved capability classes; validation only through
  approved classes.
- Deterministic evidence layer: `EvidenceStore`, proof-grade confirmation
  (negation-guarded markers; `n_sources >= 2` raises confidence, never
  confirmation), evidence-backed reporting, honest incomplete states.
- Validation-first mission phases and the P4-C.2 validation reservation
  (inserted validation step executes immediately, protected from unrelated
  scanner budget consumption).
- Benchmark infrastructure: `benchmark/run_missions_p4c.py`, lab targets with
  ground truth, JSONL trace frames, `tmp_audit/` artifacts, auto-approve HITL
  runner.
- No direct `Agent → subprocess/shell/raw tool/MCP` paths exist.

## 2. Reference Projects

| Project | Pattern | Architecture (as published) | Evidence status |
|---|---|---|---|
| **CAI** (aliasrobotics) | Specialized agents | 8 pillars: Agents, Tools, Handoffs, Patterns, Turns, Tracing, Guardrails, HITL. Modular agents per security task, handoff delegation, reusable agent patterns | Paper (arXiv 2504.06017): CTF benchmark wins, 11× faster avg than humans, top-500 HTB — self-reported vs. own benchmarks |
| **PentAGI** (vxcontrol) | Multi-agent + sandbox | 4 sub-agents (Searcher, Coder, Installer, Pentester) inside Docker sandboxes, PostgreSQL+pgvector semantic memory, long-horizon autonomy | README claims; comparative analyses describe 4-sub-agent Docker architecture |
| **Strix** (usestrix) | Autonomous hackers | Agents run code dynamically, find + *validate* vulns, output PoCs, propose fix PRs; browser interaction for web app testing | README/marketing; no public benchmark in fetched sources |
| **PentestAgent** (GH05TCREW) | Black-box decomposition | AI agent framework for black-box testing; structured attack playbooks (THP3-style web workflows) for bug bounty/red team | README claims; cybersecuritynews description |
| **CyberStrike** (CyberStrikeus) | Multi-agent + skill ecosystem | Large skill ecosystem (700+ skills) + multi-agent orchestration for Claude Code/Codex-type assistants | Skill-count claims; no measured benchmark found |
| **Transilience Community Tools** | Claude Code-native skills | 23 skills, 8 agents, 2 tool integrations; team-published loop: benchmark failure → diagnosis → skill improvement → re-run | Self-published: 89.4% → 104/104 CTF (attributed to AppSec Santa 2026 roundup; not independently replicated here) |
| **Pentest-R1** (KHenryAegis) | Learned reasoning (RL) | Two-stage RL: offline RL on 500+ expert walkthroughs (Thought-Command-Observation), online RL in CTF env (GRPO+LoRA) | Paper (arXiv 2508.07382): 24.2% AutoPenBench, 15.0% Cybench (SOTA for open models at publication) |
| *(context) CHECKMATE* | Hybrid planner | LLM writes PDDL domain, classical planner optimizes sequence, executor agents run steps | Paper-reported: >20% over Claude-native agent, >50% faster/cheaper |

## 3. HexStrike Current Strengths

Measured, not claimed:

- **Single security authority.** Every capability-bearing action crosses one
  typed, tested boundary. No reference project enforces a comparable
  deterministic gate between model and tool.
- **Proof-grade confirmation.** The negation guard (P4-C) directly prevents the
  "no known cve was confirmed by nmap" false positive — a failure mode none of
  the reference projects document controlling deterministically.
- **Deterministic rescue of weak models.** The validation subsystem inserts and
  executes the correct probe even when the LLM plan is generic (P4-C.2). The
  mission succeeded *despite* an imperfect initial plan.
- **Honest termination.** `incomplete/time_budget`, `plan_exhausted`,
  `provider_failure` states are recorded truthfully; no synthetic success.
- **Gated live execution.** Real lab runs execute behind HITL with full audit
  and trace frames; benchmark infrastructure is a first-class citizen.
- **HITL as an invariant**, not an option. CAI also has HITL; PentAGI and Strix
  default to autonomy.

## 4. Measured Weaknesses

Only problems evidenced by P4/P4-C/P4-C.2 runs (traces in `tmp_audit/`,
provider sweep, live runs 1–6):

| ID | Weakness | Evidence |
|---|---|---|
| P1 | **Provider/model routing is fragile.** Latency spread measured 0.8 s (qwen probe) to 122 s (VL model); 429s, 402 credit failures, model-not-found, and per-call latency ~20× variance. No per-model history, health probe, or latency-aware selection. | Provider sweep + runs 1–6; qwen 402, gemma/gpt-oss 429, gemini 429→fallback |
| P2 | **Model tool-use quality is variable.** Run 2: `ping -c 1 127.0.0.1:5000` (port on ping), `httpx -u` against the Python CLI, dirsearch only surfacing `/`. TOOL_SPECS validation caught them, but the mission died in ENUMERATION with 1 evidence item. | Run 2 trace |
| P3 | **Initial strategy is LLM-only.** Runs 4/5 planned generic web recon; the deterministic subsystem had to rescue the mission one iteration from the deadline. A deterministic "login endpoint found → prioritize auth testing" rule would have completed earlier and cheaper. | Runs 4/5: VALIDATION reached, 1 iteration short |
| P4 | **Iteration cadence costs LLM calls.** Even post-P4-C.2, run 6 spent 122 s on a trivial 2-step exploit (nmap + 2 fetches + 1 POST) with ≥1 reflection call per iteration. | Run 6 trace |
| P5 | **Report remediation is thin.** Confirmed findings carry empty `remediation`; report is evidence-listing rather than actionable narrative. | `mission_b_report.md`, `finding.remediation == ""` |
| P6 | **Capability/asset gaps.** `TOOL_SPECS` rejects `httpx -tech-detect`; local `httpx` is the Python CLI; benchmark wordlist absent. Flagged (RED-adjacent), not fixed. | Runs 1–2; onboarding §16 |
| P7 | **No cross-run learning loop.** The P4-C.2 fix was effective but manual: diagnose → fix → regression test → benchmark rerun. Nothing codifies it. | P4-C/P4-C.2 process |

Not measured (therefore no problem): long-term memory recall, context
exhaustion, parallelism need, browser-only interactions, multi-agent
coordination benefit.

## 5. Architecture Comparison Matrix

Columns: Idea | Source | Existing HexStrike equivalent | Measured problem | Expected benefit | Security risk | Complexity | Verdict

| Idea | Source | HexStrike equivalent | Measured problem | Expected benefit | Security risk | Complexity | Verdict |
|---|---|---|---|---|---|---|---|
| Specialized agents | CAI, PentAGI, Strix, CyberStrike | Single planner + deterministic validation/evidence subsystems | None | Unproven for Target B; adds orchestration failure modes (recon miss cascades) | **High** — new sub-agents must still cross one boundary; handoff context = new exfiltration surface | High | **REJECT** |
| Agent handoffs | CAI | Planner → deterministic subsystem handoff already exists | None | None measured | High — delegation across boundary | High | **REJECT** |
| Patterns / reusable agent recipes | CAI | Skill playbooks (~450 md) exist but planner does not template-steer | **P3** | Deterministic plan templates keyed to discovered services (login → auth testing) fix the weak initial plan | Low — planning-layer only, still gated | Low | **ADAPT** |
| Tracing / turns | CAI | audit + JSONL trace frames exceed this | None | None | n/a | n/a | **KEEP (already have)** |
| HITL | CAI | Core invariant, benchmark auto-approve runner | None | None | n/a | n/a | **KEEP (already have)** |
| Sandboxed execution (Docker) | PentAGI | Host Kali + exec_gate + HITL (deliberate trust model) | None for Target B | Isolation from hostile targets | Reduces blast radius but changes trust model and breaks live tool access | High | **REJECT (revisit only if hostile-target ops are required)** |
| Semantic long-term memory (pgvector) | PentAGI | SQLite cross-mission memory exists | None | None measured | Low | Medium | **REJECT** |
| Fully autonomous execution | PentAGI | Conflicts with HITL invariant | — | — | **Critical** — violates protected baseline | — | **REJECT (forbidden)** |
| Browser automation | Strix | `local_http_fetch` + gated tools | None — Target B was form-SQLi solved by gated POST | Only if a benchmark demonstrates JS/multi-step form flow unsolvable otherwise | Medium — new capability class, must be gated | High | **REJECT until benchmark proves need** |
| PoC / remediation-oriented reporting | Strix | Evidence-backed report; `remediation == ""` | **P5** | Fill remediation from evidence/knowledge; actionable findings | Low — report layer only | Low | **ADAPT** |
| Attack playbooks / task decomposition | PentestAgent | Phases + validation candidates | **P3** | Same as Patterns: deterministic service-type → step templates | Low | Low | **ADAPT (merge with Patterns)** |
| Skill ecosystem breadth | CyberStrike | ~450 skills already | None — breadth did not gate Target B | None measured | Low | Medium | **REJECT** |
| Benchmark-driven skill refinement | Transilience | Manual P4-C loop (diagnose→fix→test→rerun) | **P7** | Codify the loop: failing test → fix → suite + live benchmark gate | Low | Low–Medium | **ADAPT** |
| Expert-trajectory RL (T-C-O training) | Pentest-R1 | N/A (framework, not model) | P2 is model-quality | Better reasoning baked into one model | Low per se, but per-model and provider-locking | Very high (training infra) | **REJECT** |
| Environmental feedback / error self-correction | Pentest-R1 | critic + verifier + observer (LLM-only) | **P2** | Deterministic error-correction rules on failed steps (ping-with-port → probe TCP, python-httpx misuse → correct flags) | Low — proposals still gated | Low | **ADAPT** |
| Classical-planner hybrid (PDDL) | CHECKMATE (context) | Validation reservation gives partial priority | P3/P4 | Optimal sequencing | Low | High | **REJECT (reservation covers the measured need)** |

## 6. KEEP

Already present; no change:

- Single execution boundary, exec_gate, RiskClass, TOOL_SPECS, SafePath,
  url_policy, local_http_fetch scope, HITL, capability registry, audit/tracing,
  deterministic evidence + proof-grade confirmation, benchmark infra.
- CAI-style tracing/turns and HITL: HexStrike already exceeds both.

## 7. ADAPT

Five ideas, each mapped to a measured problem, each low-risk and planner- or
report-layer only:

1. **Deterministic plan templates / service-type steering (fixes P3).** When
   enumeration finds an auth endpoint, a deterministic rule (not an LLM call)
   promotes "test the login endpoint" to the front of the queue. This is the
   generalization of the P4-C.2 validation reservation: the reservation already
   protects an *inserted* validation step; the template closes the gap *before*
   the plan is made. Compatible with the planner; no boundary change.
2. **Deterministic error-correction on failed steps (fixes P2).** Pattern rules
   over failed tool output (e.g., "ping with `:port` → use nc/curl probe";
   "`httpx -u` failed → use `-tech-detect` or correct CLI") propose a corrected
   CommandProposal. Proposals still pass the full gate. TOOL_SPECS stays the
   authority; rules only propose.
3. **Provider/model router with health + latency history (fixes P1).** Persist
   per-model latency/error stats from real calls; probe candidates before a
   mission; select fastest healthy model with fallback chain. Pure
   service-layer change; no security surface change (providers are already
   isolated).
4. **Remediation synthesis in reporting (fixes P5).** Populate
   `finding.remediation` from evidence + a small deterministic knowledge map
   (category → remediation guidance), and structure the report narrative around
   the confirmed chain. Report-layer only.
5. **Codified benchmark regression loop (fixes P7).** Script the
   diagnose→fix→regression-test→live-benchmark loop so every accepted idea must
   land with a failing-then-passing test and a live MISSION_A/MISSION_B run.
   This is the Transilience insight applied to HexStrike's own infrastructure.

## 8. REJECT

Each with the *measured* reason, per the filter:

- **Specialized agents / multi-agent orchestration / handoffs** (CAI, PentAGI,
  Strix, CyberStrike): no measured decomposition benefit. Target B completed
  with one planner + deterministic subsystems; multi-agent adds orchestration
  failure cascades and new context handoff surfaces across the security
  boundary.
- **Fully autonomous execution** (PentAGI): explicitly conflicts with the HITL
  invariant — forbidden by the protected baseline.
- **Browser automation / richer web interaction** (Strix): no benchmark has
  demonstrated a web interaction Target B cannot solve with
  `local_http_fetch` + gated tools. Re-open only when a new lab target proves
  the need.
- **Semantic vector memory** (PentAGI): no measured recall/context problem.
- **Skill ecosystem breadth** (CyberStrike): skill count did not gate Target B.
- **Expert-trajectory RL** (Pentest-R1): trains *one model*; HexStrike is
  provider-agnostic. The training data (Thought-Command-Observation) is a nice
  framing but HexStrike already records command + observation via audit and
  evidence.
- **PDDL classical-planner hybrid** (CHECKMATE): the measured need (one
  iteration short of deadline) is already solved by the reservation; a planner
  engine is disproportionate complexity.
- **Sandboxed Docker execution** (PentAGI): no measured benefit for the
  current lab targets; a trust-model change with real operational cost. Keep as
  a documented open question for hostile-target deployments only.
- **Another database / another MCP layer / more Kali tools**: rejected by the
  brief's own examples; no measured gap requires them.

## 9. Minimal Future Architecture

The smallest architecture that improves the measured weaknesses — three
planner-adjacent services and one report change, all *upstream* or *downstream*
of the security boundary, never inside it:

```
planner
 ├─ plan templates (service-type → deterministic step priority)      [fixes P3]
 ├─ step error-correction rules (failed output → corrected proposal) [fixes P2]
 ├─ validation reservation (exists, P4-C.2)                          [protected]
 └─ provider router (latency/health history, probe, fastest-first)   [fixes P1]
        ↓
CommandProposal → ExecRequest → validate_exec_request → exec_gate → RiskClass
        → HITL → executor → tool → audit → evidence → synthesis
        ↓
report service (+ remediation synthesis)                              [fixes P5]
        ↓
benchmark regression loop (scripted diagnose→fix→test→live-run)      [fixes P7]
```

No new agents, no new boundaries, no new execution capabilities, no changes to
`max_duration`. Each component is testable in isolation with the existing
suite + benchmark harness.

## 10. Benchmark Plan

Every accepted idea must prove itself on the existing harness before it stays:

| Idea | Experimental validation |
|---|---|
| Plan templates | Re-run the run-4/5 scenario (generic plan, login endpoint discovered): assert `/login` auth-test step appears *earlier* in the plan, mission completes with fewer iterations and lower total time than the 122.1 s baseline |
| Error-correction rules | Replay run 2's failed steps (`ping -c 1 127.0.0.1:5000`, `httpx -u`): assert a corrected, gated CommandProposal is produced and the mission does not stall in ENUMERATION |
| Provider router | Provider sweep (measured): assert fastest healthy model selected, fallback on 429/402, mission completion rate/time improves across Targets A and B; regression on provider-failure → honest `INCONCLUSIVE_PROVIDER_FAILURE` |
| Remediation synthesis | Assert confirmed findings have non-empty remediation; report contains the confirmed evidence chain |
| Regression loop | Every change lands with: failing test → fix → full suite green → live MISSION_B (or MISSION_A) run recorded in `docs/P4C_FINAL_VALIDATION.md`-style artifact |

Success metric for the loop overall: live Target-B end-to-end completion within
the untouched 180 s budget with fewer LLM calls than the 122.1 s baseline.

## 11. Security Preservation

`exec_gate` remains the single authority. All five ADAPT items sit above or
below the boundary:

- Plan templates, error-correction rules, and the provider router only change
  *what gets proposed* and *which model answers* — every resulting action still
  becomes a CommandProposal and crosses `validate_exec_request → exec_gate →
  RiskClass → HITL` unchanged. Error-correction rules propose; TOOL_SPECS and
  exec_gate dispose.
- Remediation synthesis only formats already-confirmed evidence; it cannot
  create or confirm findings (synthesis confirmation rules untouched).
- The regression loop only gates merges; it changes no runtime path.
- No new tool, no new capability class, no interpreter unban, no SSRF/SafePath
  relaxation, no HITL change, no credential-store change. Anything that would
  require touching those areas is out of scope by the P4-D constraints.

## 12. Final Recommendation

Apply the minimum set: **the five ADAPT items, in this order** —
provider router (P1) → plan templates (P3) → step error-correction (P2) →
remediation synthesis (P5) → codified regression loop (P7). Nothing else.

Expected outcome: same architecture, same boundary, same honest-state
semantics; fewer wasted iterations, faster completions, actionable reports,
and a self-enforcing benchmark discipline. P4-C SUCCESS remains the baseline;
P4-D only makes it cheaper and more repeatable. If any ADAPT item fails its
benchmark (§10), it is dropped rather than kept on promise.

**Not recommended, with reasons:** specialized agents, handoffs, browser
automation, semantic memory, skill breadth, RL training, PDDL planning,
Docker sandboxing, and any autonomy that bypasses HITL.
