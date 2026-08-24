# StrategyEngine (Phase 3)

Deterministic, pure investigation-strategy generation and ranking for the
mission planner.

## What it is

`backend/app/nexus/strategy_engine.py` — a deterministic module that:

- generates **generic** investigation strategies (a small fixed vocabulary,
  no application- or CTF-specific names) from the surfaces and evidence
  actually discovered in a mission;
- ranks them with a deterministic, explainable score;
- suppresses strategies whose surfaces are closed (abandoned candidates,
  terminal lifecycle status) unless materially new evidence arrived;
- exposes the ranking to the reflection prompt as an authoritative
  STRATEGY DIRECTIVE and records bounded, redaction-safe telemetry.

It is **pure**: no subprocess, no HTTP, no LLM, no tools, no gate. It only
*suggests* what to investigate next; every suggested step still passes the
normal planner chain (CommandProposal → Verifier → exec_gate → HITL →
Executor). The LLM can never bypass it: a strategy outside the generated
set is unsupported and is never executed.

## Categories (the complete vocabulary)

```
WEB_RECON                early discovery while nothing is known
API_ENUMERATION          untested API surface
ENDPOINT_ANALYSIS        untested endpoint / tested API without parameters
PARAMETER_ANALYSIS       surface with parameters (data/API)
AUTHENTICATION_ANALYSIS  authentication (login/signin/auth) surface
ACCESS_CONTROL_ANALYSIS  object-reference facts observed
FILE_EXPOSURE            untested file surface
CONFIGURATION_ANALYSIS   configuration surface / web_configuration candidate
CLIENT_SIDE_ANALYSIS     single-page-app signals in evidence
INJECTION_ANALYSIS       injection/traversal signals in evidence
SERVICE_ANALYSIS         discovered services on the target
TECHNOLOGY_ANALYSIS      technology fingerprints in evidence
BINARY_ANALYSIS          binary file surfaces (extensions, /files/)
NETWORK_SERVICE_ANALYSIS evidence of extra ports beyond the target
```

## Strategy object

| Field | Meaning |
|---|---|
| `strategy_id` | deterministic id (`st1`, …) |
| `category` | one of the vocabulary |
| `target_surface_ids` | registry keys (`host\|path`) the strategy is bound to |
| `rationale` | human-readable, generated from the grounding surfaces |
| `priority` | base relevance tier (surface relevance) |
| `expected_information_gain` | deterministic 0..1 per category + untested/params bonuses |
| `objective_relevance` | goal-text keyword alignment (generic keywords only) |
| `surface_relevance` | normalized surface priority (reuses the tracker's scoring) |
| `novelty` | untested > tested-once > repeated; abandoned low unless new evidence |
| `exploitability_signal` | surface value class + profile signals |
| `estimated_cost` | 0..1 per category (cheap probe .. long-running scanner) |
| `previous_failure_penalty` | candidate trackers, failed tests, negative verdicts |
| `repetition_penalty` | executed test history / validation attempts only |
| `prerequisites` | e.g. the only execution tool the strategy may use |
| `time_penalty` | time-aware term (see below) |
| `final_priority` | the deterministic score used for ranking |
| `selection_reason` | explainable summary for the top pick |

## Scoring

```
final_priority =
  0.9 * objective_relevance
+ 1.1 * surface_relevance
+ 0.7 * evidence_strength
+ 0.8 * novelty
+ 1.0 * expected_information_gain
+ 0.5 * exploitability_signal
- 1.0 * previous_failure_penalty
- 0.7 * repetition_penalty
- 0.6 * estimated_cost
- time_penalty
```

All terms are deterministic functions of `MissionState` only. The weights
make the **invariant structural**: an untested high-value surface strategy
(e.g. `API_ENUMERATION` on an untested `api` surface) always outranks a
strategy for a low-confidence exhausted candidate (e.g. `CONFIGURATION_ANALYSIS`
on a root scanned repeatedly) — see the Shop CTF regression test.

## Time awareness

- **Early** (`> 66%` budget left): discovery strategies (`WEB_RECON`,
  `ENDPOINT_ANALYSIS`, `API_ENUMERATION`) are favored; no time penalty.
- **Mid**: mild cost penalty for expensive categories.
- **Late** (`< 33%`): expensive strategies are penalized hard, re-testing of
  already-tested surfaces is penalized; cheap untested high-value probes
  keep ranking. (The global mission timeout is never changed.)

## Suppression (P8 cooperation)

A strategy is dropped when **every** target surface is closed:

- terminal lifecycle status (`CONFIRMED` / `REFUTED` / `ABANDONED`), or
- its candidates are validation-abandoned (`candidate_abandoned`),

…and no *materially new evidence* (evidence item newer than the surface's
last status change) arrived. Exhausted-but-open surfaces stay ranked — they
simply lose on novelty/failure/cost. Validation budgets are never reset.

## Integration points

- `planner.reflect()`: appends the `STRATEGY DIRECTIVE` prompt block (top-3,
  authoritative, with the "unsupported strategies will not execute" rule)
  and emits a bounded `strategy` WS event with the top-5 ranking
  (`record_strategy_events`, cap `STRATEGY_EVENTS_CAP = 100`).
- `validation.cheap_validation_probe()`: the top ranked strategy's best
  untested high-value surface is probed first (falls back to the previous
  P9 priority ordering when the engine is silent). The probe is still a
  normal gated `MissionStep`.

## Telemetry

`state.strategy_events` — bounded (100), redaction-safe records:
`strategy_id`, `category`, `target_surface_ids`, `score`,
`objective_relevance`, `surface_relevance`, `novelty`, `information_gain`,
`exploitability_signal`, `cost`, `repetition_penalty`, `failure_penalty`,
`time_penalty`, `final_priority`, `selection_reason`. Never includes raw
output, credentials, or flag values.

## Security properties

- No execution primitives: no `subprocess`, `os.system`, `os.popen`,
  `shell=True`, `eval(`, `exec(`, no HTTP/socket libraries (enforced by
  `test_engine_is_pure_no_execution_primitives`).
- No secrets: `test_telemetry_contains_no_secrets` verifies telemetry never
  leaks credential/flag strings.
- `exec_gate.py` untouched (byte-identical); no new tools, no gate/HITL
  policy changes.

## Tests

`backend/tests/test_p10_strategy_engine.py` (28 tests): vocabulary, grounded
generation, class→category mapping, deterministic ranking terms (novelty,
failure, repetition, information gain, objective relevance, time), the
untested-high-value-outranks-exhausted-candidate invariant (Shop CTF
regression), abandoned-candidate suppression + new-evidence reopening, LLM
bypass resistance, purity/security, telemetry bounding, probe integration,
directive block, and a full mocked-mission telemetry check.

Run: `cd backend && python3 -m pytest tests/test_p10_strategy_engine.py`