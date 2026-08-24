# Attack-Chain Engine (Phase 6)

The Attack-Chain Engine (`backend/app/nexus/attack_chain.py`) answers one
question deterministically: **"how can one observed condition lead to another
useful state?"** Instead of evaluating findings independently, it makes the
relationships between surfaces, candidates, findings and the mission
objective explicit and evidence-backed:

```
Surface A  ──LEADS_TO──►  Candidate B  ──VERIFIES──►  Finding C
                                              │ENABLES
                                              ▼
                                        Surface D ──SUPPORTS──► Objective
```

## Security boundaries (hard invariants)

* **PURE** — the engine never calls subprocess, `os.system`, a shell,
  `exec_gate`, the browser, HTTP clients, tool wrappers or the LLM. It only
  produces planning state (`AttackChain` records) from `MissionState`.
* **EVIDENCE-BACKED** — every edge carries evidence IDs and the
  deterministic subsystem that produced it (`surface_tracker`,
  `evidence_store`, `validation`, `objective`). No speculative LLM claims
  enter the graph.
* **BOUNDED** — node count ≤ 40, edge count ≤ 80, chains ≤ 12, chain length
  ≤ 5 (all env-overridable: `CHAIN_*` in `app/core/config.py`).
* **LOOP-FREE** — chains are simple paths (no repeated node); regeneration
  is key-stable; refuted/abandoned paths stay suppressed unless materially
  new evidence arrives.
* The planner may only *rank and describe* using this module. Every command
  still travels CommandProposal → Verifier → exec_gate → HITL → Executor →
  Audit.

## Node model

| Type | Identity key | Built from |
|---|---|---|
| `SURFACE` | `surface:<host|path>` | P9 surface registry |
| `CANDIDATE` | `candidate:<category\|target>` | potential findings |
| `FINDING` | `finding:<id>` | synthesized findings |
| `OBJECTIVE` | `objective:<id>` | CTFObjective |

Node status mirrors lifecycle: `PROPOSED`, `PARTIALLY_SUPPORTED`, `READY`,
`IN_PROGRESS`, `BLOCKED`, `SUCCEEDED`, `REFUTED`, `ABANDONED`.

## Edge model

Types: `DISCOVERED_FROM`, `SUPPORTS`, `ENABLES`, `REQUIRES`, `LEADS_TO`,
`CONTRADICTS`, `BLOCKS`, `VERIFIES`. Each edge has confidence,
evidence IDs, provenance, timestamp, optional cost and prerequisite.
Deterministic construction rules:

* `SURFACE ──LEADS_TO──► CANDIDATE` — candidate target path resolves to the
  surface (exact registry key first, then path-only fallback).
* `CANDIDATE ──VERIFIES/SUPPORTS──► FINDING` — finding asset matches the
  candidate target (VERIFIES when the finding is confirmed).
* `FINDING ──ENABLES──► SURFACE` — a CONFIRMED finding enables untested
  surfaces on the same host (the multi-step intuition).
* `SURFACE/FINDING ──SUPPORTS/ENABLES──► OBJECTIVE` — bounded
  objective-gain terms reused from `ctf_objective.py`.

Duplicate edges are impossible: edge IDs are `source->target` keys in a dict.

## Chain generation

Bounded depth-first enumeration of simple paths from each root
(surface/finding) to the objective node. Cycle-free by construction (a node
may appear at most once per path); chains deduplicate by node-key sequence;
generation stops at `CHAIN_MAX_CHAINS`. Generic missions without an active
objective use one-hop chains (surface→candidate / finding→surface).

## Confidence propagation (conservative)

```
conf = sqrt(Π edge_confidence) × (0.6 + 0.4 · corroboration)
conf ×= 0.85 per speculative edge (confidence < 0.40)
conf = min(conf, 0.20) if any node is REFUTED/ABANDONED
conf ∈ [0.05, 0.95]
```

More nodes can never raise confidence; corroboration means evidence facts
with ≥ 2 distinct source tools (reusing the EvidenceStore semantics).

## Chain states (state machine)

```
PROPOSED → PARTIALLY_SUPPORTED   (evidence exists on nodes)
PARTIALLY_SUPPORTED → READY      (prerequisites satisfied)
READY → IN_PROGRESS              (a step executed on the chain path)
IN_PROGRESS → SUCCEEDED          (deterministic verification: confirmed
                                  finding / captured flag / CONFIRMED result)
IN_PROGRESS → REFUTED            (authoritative negative evidence on a node)
any live state → BLOCKED         (prerequisite cannot currently be satisfied)
any → ABANDONED                  (pruned; see below)
```

Negative evidence propagates: a REFUTED/ABANDONED candidate or surface node
caps its chains' confidence at 0.20 and moves them out of circulation. Newer
authoritative refutation always overrides older-looking supporting evidence.
Suppression is keyed by chain node-sequence: a refuted path is not
regenerated unless evidence newer than the refutation touches its nodes.

## Ranking

```
score = 1.0·objective_relevance + 0.8·evidence_strength + 1.0·confidence
      + 0.9·expected_progress + 0.5·novelty + 0.4·exploitability
      − 1.2·speculation − 0.7·cost − 0.8·repetition
      − 0.8·missing_prerequisites − 0.9·time_penalty − 0.5·dead_end
```

All terms reuse existing engines where possible: objective gain from
`ctf_objective.objective_gain_for_surface`, exploitability from the value
class table, cost from the strategy cost table, repetition from executed
test history + validation trackers (never ranking telemetry), dead-end from
blocked objective paths.

### Pruning (§21)

Chains are abandoned when: length exceeds `CHAIN_MAX_LENGTH`; confidence <
`CHAIN_MIN_CONFIDENCE`; score ≤ 0 with no progress; mission time ratio
< 0.15 for non-actionable chains. Chains are NOT pruned merely for not having
succeeded yet.

### Time awareness (§22)

Early mission (ratio > 0.66): no time penalty. Mid: mild. Late (< 0.33):
long/costly chains penalized up to 0.45 — near timeout only short,
evidence-supported, actionable chains remain competitive.

## Integrations

* **StrategyEngine** (`rank_strategies`): strategies whose target surfaces
  advance a live chain gain a bounded bonus (≤ `CHAIN_BONUS_MAX`=0.4);
  applied after the objective bonus, never overriding security/cost/time
  terms.
* **Candidate ordering** (`pending_validation_candidates`): candidates on or
  advancing a live chain get a bounded ordering bonus (never touches
  confidence or the gate).
* **Planner**: `update_attack_chains(state)` runs after every executed step
  and inside reflection; the top chains render into the prompt as an
  ATTACK CHAINS directive; chain telemetry is emitted as `attack_chain` WS
  frames; `finalize_chains(state)` guarantees no chain remains IN_PROGRESS
  at mission end.
* **CTFObjective**: every chain records `objective_id` +
  `objective_progress_at_creation`; objective completion marks live chains
  SUCCEEDED.
* **AttackGraph API/UI**: `GET /api/v1/graph/chains` (same `/graph` router)
  serves the latest mission's snapshot — nodes, edges (with types +
  confidence + provenance + evidence refs), chain states, blockers and
  summary counts. The React AttackGraph component renders the chain view
  (status-colored nodes, typed edges, chain list with blockers) next to the
  legacy MITRE technique view.

## Telemetry

`attack_chain_created | updated | selected | blocked | succeeded | refuted |
abandoned` records carry: mission_id, chain_id, objective_id, node_ids,
edge_ids, confidence, score, reason, evidence_ids, time_remaining. Capped at
`CHAIN_EVENTS_CAP` (120). Redacted by construction: identifiers and scores
only — never credentials, tokens, payloads or raw secrets.
