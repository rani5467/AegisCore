# V51 POST-P0 HARDENING

Scope: post-P0 hardening of the NEXUS SSH credential flow and surrounding
security boundaries. All changes are minimal, root-caused, and test-first.
No redesign, no new agents/tools/databases, no benchmark changes, no P7 work.

## Security invariants preserved (verified, not weakened)

The single authoritative execution chain is unchanged:

    Agent → CommandProposal → ExecRequest → validate_exec_request
          → exec_gate → RiskClass → HITL → executor → audit → evidence

Specifically preserved:

- `exec_gate` typed argv schemas and metachar/interpreter bans
- `validate_exec_request`, `TOOL_SPECS`, `RiskClass` classification
- HITL approval (plan + per-step), including the P0-scoped `no_hitl`
  exception that applies ONLY to allow-listed ssh/sshpass targets
- `url_policy` SSRF enforcement (`local_http_fetch`)
- `SafePath`, `CommandProposal`, `MissionContext` scope preflight
- Audit logging and credential isolation
- Objective/confirmation truth: findings are confirmed only by the
  deterministic validation chain, never by model wording
- No second execution boundary, no `shell=True` reintroduction, no
  `shell_exec` reintroduction, no HITL bypass

## Defects fixed

| # | Defect | Root cause | Fix |
|---|--------|-----------|-----|
| 1 | P0: `planner.py` referenced `_rewrite_unobtained_sshpass_password()` without a definition (NameError on first sshpass step) | helper call added, definition missing | Definition implemented (verified present); env-grounded placeholder substitution, regression tests in `tests/test_p0_ssh_fix.py` |
| 2 | Nested secret leakage through `Planner._emit` | Shallow sanitizer handled only top-level strings/1-level dicts; lists (`findings`, `evidence`) and nested state (`mission_complete` with `steps[*].command`, `execution_outcomes[*].argv`, `failed_commands`) passed through raw | Generic recursive `deep_redact` in `app/core/secret_redaction.py`; `_emit` now deep-redacts every payload |
| 3 | Mission plan broadcast + HITL approval request carried raw sshpass credentials | `plan_summary` built from raw `step.command` | `deep_redact` applied to `plan_summary` before WS broadcast and `approval_store.request_approval` |
| 4 | Cross-mission memory persisted raw credentials | `store_technique(commands=...)` wrote raw commands into ChromaDB | Redacted at `memory.store_technique`, `memory.store_evidence`, `memory.store_tool_output` (command metadata + output documents) |
| 5 | Observer model prompt could echo sshpass material from raw tool output | `observe()` fed raw output into `_build_prompt` | Output redacted before prompt construction |
| 6 | Planning prompt could embed credentials via AI analysis / goal / past-technique text | Prompt built from unredacted strings | `redact_sshpass_commands` applied to `ai_analysis`, `goal`, `target`, `rec_text`, skill/script suggestions, past techniques |
| 7 | Reflection prompt shallow redaction used a regex that missed attached/`--password` forms | Local regex only handled `-p <value>` | Delegated to canonical `redact_sshpass_commands` (quoted/unquoted/attached/`--password` forms) |
| 8 | `--password=X` attached form missed by audit argv scrubber | audit regex skipped `--` prefixed attached flags | Covered by canonical `redact_sshpass_argv` (gate denies this form anyway; defense in depth) |
| 9 | Root-level `pytest backend/tests` produced 9 false failures | Tests used CWD-relative paths (`../.env`, `app/main.py`, …) | Tests now resolve paths via `Path(__file__).resolve()`; both invocation modes green |

## Verification performed

- Unit: 35 new tests in `tests/test_p0_secret_redaction.py` (command/argv/deep
  redaction, `_emit` payloads, run_mission plan broadcast + approval request,
  memory persistence, observer prompt, planning prompt, audit rows, AI
  analysis trust boundary).
- Full matrix: `cd backend && pytest` → **610 passed**;
  root `pytest backend/tests` → **610 passed** (baseline 575, +35).
- NEXUS end-to-end (Phase 9): in-process mission against the local lab
  (`benchmark/lab/target_b.py`, 127.0.0.1:5000) → status `complete`,
  `vulnerability_confirmed`, flag `TGT-B-FLAG-p4-sqli-read-only`, 16 steps.
- Production-config mission (Phase 12): live server (:8005, HITL enabled),
  plan approval via WS `approval_required` broadcast + `/enterprise/approve`,
  mission `complete` with flag captured in 7 steps / 2 iterations; every WS
  broadcast scanned clean of sshpass credential material.
- Execution-boundary review (Phase 10): every subprocess-spawning path
  classified; **zero unknown reachable paths** (see below).

## Execution boundary classification (Phase 10)

| Sink | Path | Classification |
|------|------|----------------|
| `run_kali_tool` → `run_subprocess` (`create_subprocess_exec`, argv-only, no shell) | planner → exec_gate (single executor) | GATED |
| `gated_exec` (wireless_iot, container_security, arch_detector) | → exec_gate | GATED |
| `mcp_bridge.run_tool` | → exec_gate | GATED |
| `exec_gate._exec_local_http_fetch` | SSRF-policy HTTP client, no subprocess | GATED |
| `run_piped_subprocess` | no callers | DEAD |
| `process_manager_service._worker_thread` (argv `Popen`, no shell) | only via removed 410'd endpoint; env-guarded | NONREACHABLE |
| `arch_detector` `subprocess.run(["which", …])` | local tool lookup | NONREACHABLE |
| `exploit_generator` / `payload_gen` payload templates | returned strings for user copy-paste, never executed in-process | GENERATED-CODE |

`shell=True` appears nowhere in production code.

## Report-only findings (no code changed)

1. `_generate_fallback_plan()` — duplicate `Port` parsing blocks (lines ~139-152)
   are redundant but behaviorally consistent; credential extraction from the
   goal string can carry a hallucinated password, but the command still passes
   the gate host allowlist, so no security exposure.
2. Fallback steps using `python3 -c` (interpreter ban), `tcp_interact` (too
   many positional args) and `ip addr show … || ifconfig` (metachar ban) are
   always denied by the gate — dead steps when the model is unavailable; the
   gate denies them safely (no bypass, no crash).
3. Historical ChromaDB rows written before this hardening may contain raw
   credentials; future rows are redacted at write time. Existing rows require
   manual purge of the NEXUS memory directory if desired.
4. `get_recent_evidence()` surfaces stored evidence documents (redacted going
   forward); per-mission isolation remains out of scope for this pass.