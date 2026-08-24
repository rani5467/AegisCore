# V5.1 — CTF Objective Completion (Generic, Evidence-Gated)

Final verdict: **SUCCESS** — Bandit benchmark now ends `complete / objective_achieved`
the moment the level-2 password is retrieved; no extra steps execute; zero secret
leakage across WS events, payloads and reports.

Date: 2026-08-19 · Models: `gemini/gemini-3.1-pro-preview` (primary) / `gemini-3.1-flash-lite-preview` (fallback)

---

## 1. Problem

The Bandit SSH benchmark (L0→L1→L2 password chain) executed every step
correctly — L1 and L2 passwords were both retrieved — yet the mission ended
`incomplete | plan_exhausted` and the agent kept probing after the objective
was achieved. Root cause: the loop had no objective gate for CTF-style goals
(flag capture / answer / credential retrieval); only the vulnerability
confirmation path could end a mission early, so the mission ran until the plan
was exhausted.

## 2. Design

### 2.1 Objective requirement types (generic, no challenge-specifics)

New requirement types derived from the goal text (`objective_requirements`):

| Type | Goal trigger (hint) |
|------|---------------------|
| `capture_flag` | "capture the flag" (existing) |
| `retrieve_answer` | "answer" retrieval phrasing |
| `retrieve_credential` | "retrieve the password/credential/key/token/secret" phrasing |

Deliberately **not** added as standalone types: `authenticate_to_next_stage` and
`complete_ctf_stage` — there is no deterministic standalone proof of an
authentication success in the current evidence system (ssh exit codes / banners
are not proof-grade). Stage handoff is modeled as the next stage's credential
retrieval, which *is* provable by reading the file that contains the next
password.

Requirement satisfied = `distinct captured values >= max(1, goal retrieval-phrase count)`
(see `objective_requirements_met`). A goal stating "retrieve the password for
level 1, then retrieve the password for level 2" declares two phrases → both
values must be captured → the mission completes only after the L2 password.

### 2.2 Evidence capture (authoritative output only — never model claims)

`capture_retrieved_credentials` writes provenance-bound records
(`source_tool`, `evidence_ref`, `step_description`, `target`) from raw tool
output only:

1. **Canonical phrase path**: `the <kind> (you are looking for)? is: <token>`
   (also `=` and bare `:` forms). Matches model-constructed retrieval commands
   such as `ssh '...echo the password you are looking for is: $(cat readme)'`.
2. **Bare-token path** (added for real tool output): the *entire* output is one
   credential-shaped token (8–64 chars, `[A-Za-z0-9_\-+/]`) AND the step was
   planned as a retrieval step for that kind AND the goal declares the kind:
   - the step description contains a retrieve verb (`retrieve/read/cat/obtain/
     fetch/get/dump/extract/grab/pull/collect/download/capture/find/discover/
     seek/locate/look for`), and
   - the goal's kind terms ∩ the step's kind terms ≠ ∅.

   Guards (verified by unit tests): a random password-looking string, a noisy
   multi-line output, a step with no retrieve intent, and a goal with no
   matching kind all produce **zero** captures. `password: X` / `token is Y`
   without "the" never capture. Model claims ("I found the password…") never
   capture.

A **shared guard** `retrieval_step_kind()` drives both the capture pass and the
live-output redaction, so the two can never disagree.

### 2.3 Completion gate

In the mission loop, after each executed step:

```
ctf_reqs = [r for r in objective_requirements(state)
            if r in (capture_flag, retrieve_answer, retrieve_credential)]
if ctf_reqs and objective_requirements_met(state):
    status = complete;  stopped_reason = objective_achieved;  break
```

- Checked **before** the vulnerability-confirmation check, so flag missions
  report `objective_achieved` (vuln missions unchanged: `vulnerability_confirmed`).
- Mixed goals ("recover the flag AND validate the vuln") require **all**
  requirements met, so the gate cannot fire early.
- The gate only fires for CTF-type requirements; pentest missions keep their
  existing confirmation semantics (`test_pentest_completion_requires_confirmation`).
- Stopping means later steps never execute (benchmark step 3 stayed `pending`).

### 2.4 Secret safety (redaction at every serialization boundary)

In-memory `state.credential_results` / `state.evidence` keep raw values (the
objective gate, the sshpass rewrite and verification need them). Everything
that crosses a boundary is scrubbed:

- **Live WS stream** (`tool_output` chunks from exec_gate): planner wraps the
  stream callback — phrase redaction, known-value redaction, and the bare-token
  guard applied per chunk before broadcast.
- **`step_end` events**: output + outcome payload redacted with the state's
  known values (capture now runs *before* the emit, so the just-retrieved value
  is always known).
- **`findings` events**: each finding string redacted.
- **`mission_complete` payload**: `redact_mission_payload` deep-scrubs the whole
  dump; `_credential_values_from` also collects `flags_captured` tokens and
  `validation_results[].value`.
- **Reports / reflect evidence text / audit**: `_redact_mission_text`.
- **Redaction is case-insensitive** (`redact_known_values`): observers
  lowercase secrets ("password for the current level is 6y2k…"), which would
  otherwise survive redaction.
- Flag tokens captured by `capture_flags` are also redacted in the payload
  (tests assert the redacted marker; the raw token is in-memory only).

## 3. Bandit benchmark — before / after

Goal: connect `bandit.labs.overthewire.org:2220` as `bandit0` (password
`bandit0`), read `readme` → password L1, log in as `bandit1`, read `-` →
password L2.

| Run | Result |
|-----|--------|
| Before V5.1 | step 1 done (L1), step 2 done (L2 retrieved: `cat ./-`), steps 3–11 ran useless probes → `incomplete | plan_exhausted`; L2 leaked raw into payloads |
| After V5.1 | step 1 done (L1 via phrase path), step 2 done (L2 via bare-token path) → **`complete | objective_achieved`**, iterations=2, step 3 `pending` (never ran) |

Payload scan after the fix: `suspicious tokens: NONE` — no raw password value
anywhere in the WS event stream, `mission_complete` dump, or report. Captured
values appear only as `***REDACTED***` in `credential_results`.

Model note: `gemini-3-pro-preview` was discontinued mid-work (Gemini
`NotFoundError`); `.env` switched to `gemini/gemini-3.1-pro-preview`.

## 4. Tests

`backend/tests/test_p6f_ctf_objective_completion.py` (16 tests) covers:

1. CTF answer retrieved → objective complete
2. Credential retrieved with valid evidence → objective complete (payload carries redacted value, raw in-memory)
3. Model claim alone → NOT complete
4. Random password-looking strings → NOT complete
5. Vuln mission with credential-looking evidence → unchanged (no early complete)
6. Multi-stage: all declared stages required
7. Multi-stage loop stops after final stage (third step never executes)
8. Completion stops further execution
9. Bare-token retrieval step → capture + complete
10. Bare token from non-retrieval step → no capture
11. Bare token from noisy output → no capture
12. Secrets redacted from callbacks/report
13. Flag missions still complete (`objective_achieved`, redacted payload)
14. Pentest completion still requires confirmation (`vulnerability_confirmed`)

Regression: full backend suite **641 passed** (pre-change: 625). Group runs:
CTF/mission + P4-C + P5 + P0/SSH = 227 passed; P6 + P3-B = 104 passed.

## 5. Limitations

- The bare-token guard requires the *entire* output to be the token; an output
  mixing banner + secret in one step is captured only if the phrase path
  matches. (In the benchmark the readme command was phrase-form and `cat ./-`
  was bare-form, so both levels captured.)
- Live-stream redaction is per-chunk: a token split across two stream chunks
  could surface transiently in the UI (persistent artifacts are always
  redacted).
- ChromaDB `store_tool_output` redacts phrase-form secrets; a bare token stored
  before its capture would remain in mission memory (documented; the planner
  prompt/evidence paths redact via `_redact_mission_text`).
- Completion is `objective_achieved` only for declared CTF-type requirements;
  goals without a recognizable kind phrase still fall back to the existing
  confirmation/plan-exhaustion paths.