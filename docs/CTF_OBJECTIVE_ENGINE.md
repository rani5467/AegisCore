# CTF Objective Engine (Phase 4)

Deterministic, objective-driven reasoning for CTF-style missions. The engine
is a pure state machine: it builds a mission objective from the goal, tracks
evidence-driven progress, records blocked paths, and feeds a BOUNDED
relevance/gain bonus into the existing StrategyEngine and validation-candidate
ordering. It never executes anything, never talks to a model, and can never
mark an objective complete - only the existing deterministic verification
gates (flag capture, credential/answer retrieval, confirmed vulnerability)
can do that.

## Files

- `backend/app/nexus/ctf_objective.py` - the engine (documented here).
- `backend/app/nexus/models.py` - `CTFObjective`, `MissionState.ctf_objective`,
  `MissionState.objective_events`, and objective-aware `PotentialFinding`
  fields (all with defaults so generic missions stay byte-identical).
- `backend/app/nexus/strategy_engine.py` - `rank_strategies` applies the
  bounded objective bonus only when `objective_bonus_active(state)`.
- `backend/app/nexus/validation.py` - objective candidate signals in
  `generate_validation_candidates` and objective-aware pending ordering.
- `backend/app/nexus/planner.py` - minimal integration: `ensure_objective` +
  `evaluate_objective` at mission start, after every executed step, and in
  reflection; WS telemetry via `planner._emit`.
- `backend/tests/test_p11_ctf_objective.py` - 19 tests (18 numbered
  guarantees + the Shop CTF regression scenario).

## Objective model

`CTFObjective` fields: `objective_id`, `objective_type`, `mission_goal`,
`target`, `success_conditions`, `flag_patterns`, `relevant_surface_types`,
`objective_relevance`, `progress`, `state`, `blocked_paths`, `completed`,
`completion_reason`, `provenance`.

Objective types (small, generic set - no application names):

| Type | Inferred from goal wording |
|---|---|
| `FLAG_CAPTURE` | "flag", "capture the flag", "find the flag", ... |
| `ACCESS_ACQUISITION` | "log in as", "gain access", "authenticate as", ... |
| `EVIDENCE_COLLECTION` | "retrieve the password", "the answer", "extract the", ... |
| `PROOF_OF_EXPLOIT` | "vulnerab", "validate", "exploit", ... |
| `CHALLENGE_COMPLETION` | default (generic missions) |

Hint matches inside negated/contextual clauses are ignored ("the expected
flag is NOT given" never infers a flag objective), so neutral benchmark
briefs resolve to `PROOF_OF_EXPLOIT`.

## Progress model

Deterministic, evidence-driven, on a fixed scale:

```
0.0  nothing known
0.2  recon evidence relevant to the objective
0.4  relevant attack surface discovered
0.6  credible validation candidate (confidence >= threshold)
0.8  validated: informative/confirmed result, flag-capture record,
     or confirmed finding
1.0  verified by a deterministic gate (flag captured / credential /
     answer retrieved / vulnerability confirmed)
```

Progress only moves forward, except through the tamper self-healing below.

## Verification

`objective_verified(state, obj)` is deterministic and LLM-independent:

- `FLAG_CAPTURE` -> `state.flags_captured` non-empty (the existing
  `_FLAG_RE` detector in `validation.py` is the ONLY flag detector).
- `ACCESS_ACQUISITION` -> access state achieved with supporting evidence.
- `EVIDENCE_COLLECTION` -> required credential/answer values captured via the
  existing canonical retrieval phrasing.
- `PROOF_OF_EXPLOIT` -> `confirmed_vulnerability(state)` (existing gate).
- `CHALLENGE_COMPLETION` -> mission completed via existing lifecycle gates.

A hostile write (`obj.completed = True`) is self-healed: `evaluate_objective`
recomputes verification and resets the objective (emitting
`objective_failed`) when the deterministic gate does not hold.

## Blocked paths and dead ends

- `record_blocked_paths` derives blocked paths from existing
  `validation_events` (`ABANDON`/`REFUTED` decisions), keyed
  `category|surface`, deduplicated and capped.
- `blocked_path_penalty` (max 0.5) lowers strategies whose surfaces are
  blocked; the penalty resets only when materially new evidence arrives.
- `dead_end_penalty` (max 0.4) is the "interesting finding -> endless
  analysis" guard: a CONFIRMED finding on the candidate's exact target while
  the objective still needs progress.

## Objective-aware ranking (bounded)

`rank_strategies` adds, per strategy, at most:

```
final_priority + objective_relevance (<= 0.6)
                - blocked_path_penalty (<= 0.5)
                + 0.4 * max objective_gain_for_surface (in [-0.5, 1.0])
```

These bounded terms can never override the security, cost, time, repetition
and evidence-quality weights of the base engine. `objective_bonus_active`
returns False for generic missions (no flag/credential/confirmation signals,
no blocked paths), so generic missions keep byte-identical rankings and
candidate ordering. Abandoned/exhausted strategies stay suppressed; the
engine never resurrects them and never hardcodes application endpoints.

## Telemetry

Bounded (cap 100) `state.objective_events` and WS `objective` events:

`objective_created`, `objective_progressed`, `objective_blocked`,
`objective_flag_candidate`, `objective_verified`, `objective_failed` - each
with `mission_id`, `objective_id`, `objective_type`, `progress_before`,
`progress_after`, `related_surface_ids`, `related_candidate_id`,
`evidence_ids`, `reason`. Secret values (flags, credentials) are never
serialized; the standard mission redaction applies at every boundary.

## Security

- The engine never executes commands: no subprocess/os/shell/eval/exec.
- `backend/app/core/exec_gate.py` is byte-identical to the pre-Phase-4 tree.
- No new execution primitives, no SSRF/SafePath/HITL/argv-policy changes.
- No secrets in telemetry (test-enforced).

## Tests

`backend/tests/test_p11_ctf_objective.py` (19 tests):

1. deterministic objective creation + type inference (incl. negated-clause
   guard), 2. target context, 3. evidence-driven progress, 4. weak evidence
   never completes, 5. single existing flag detector, 6. malformed tokens
   rejected, 7. captured flag verifies deterministically, 8. bounded
   relevance bonus, 9. irrelevant findings do not dominate, 10. blocked
   paths remembered + penalized, 11. repeated blocked paths capped, 12.
   objective gain re-orders candidates, 13. mission isolation, 14. LLM
   cannot mark complete (self-healing), 15. generic missions unchanged, 16.
   no secrets in telemetry, 17. termination only via deterministic gates,
   18. existing CTF completion gates unchanged + the Shop CTF regression
   scenario (abandoned hypotheses never resurrect; relevant unexplored
   surfaces gain priority; nothing hardcoded).