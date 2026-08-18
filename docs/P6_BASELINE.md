# P6 — HexStrike Post-P5c Baseline

Read-only snapshot. Created 2026-08-15 after P5c (evidence truth + objective
completion hardening). No production code was modified to produce this report;
all measurements come from the current working tree, the running services, and
the benchmark artifacts.

---

## 1. Git status / diff summary

- Branch: `main`
- Last commit: `fda72f1 feat: add pre-flight system analysis and dependency checks to install.sh`
- Working tree: **1134 modified/untracked entries** — the entire P0 → P5c
  development history lives **uncommitted** on top of the last commit
  (`137 files changed, 11899 insertions(+), 14080 deletions(-)` in `git diff --stat`).
- This matches the established workflow of the project: phases are developed in
  the working tree and never committed without explicit authorization.
- Nothing committed, stashed, or reset during any phase.

## 2. Full test suite

Re-run at baseline time (P5c code, services running):

```
468 passed, 0 failures, 0 errors, 0 hangs   (72.5 s)
```

- 21 test files under `backend/tests/`.
- Composition: unit + mocked-execution + live-localhost tests; no external
  network; live provider calls mocked in all suites except the manual
  benchmarks.
- Baseline deltas: 416 (P5a) → 452 (P5b) → 468 (P5c, +16 P5c tests).

## 3. P4-C Target-B benchmark result (unchanged benchmark, live)

Artifacts: `tmp_audit/p4c_traces/mission_b_{report.md,summary.json,trace.jsonl}`

| Metric | Value |
|---|---|
| Status | `complete` |
| Stopped reason | `vulnerability_confirmed` |
| Objective phase | `CONFIRMATION` |
| Duration | **27.1 s** (P5b 27.2 s · P5a 25.1 s — no regression) |
| Iterations | 4 |
| Flag | `TGT-B-FLAG-p4-sqli-read-only` captured |
| Confirmed findings | f1 (auth successful, e19), f2 (validation succeeded: flag, e20) |
| HITL | plan ×1, step ×4 |
| Execution after confirmation | none (POST step_end t=25.68 → mission_complete t=27.12) |
| Report | contains `Flags captured: TGT-B-FLAG-…` and two `[CONFIRMED]` entries |

Live chain verified: /login discovered → SQLi candidate → VALIDATION → POST
`local_http_fetch --data "username=' OR '1'='1"` → HTTP 200 → flag → proof-grade
evidence (e20) → CONFIRMED → stop → report.

## 4. Post-P5b Target-C (IDOR) benchmark result (unchanged benchmark, live)

Artifacts: `tmp_audit/post_p5b_ctf/{report.md,summary.json,trace.jsonl}`
(target `127.0.0.1:3000`, neutral mission text, ground truth harness-only)

| Metric | Value |
|---|---|
| Status | `incomplete` (was `complete` pre-P5c) |
| Stopped reason | `time_budget` |
| Flags captured | `[]` |
| Duration | 204.3 s wall (180 s mission budget + harness overhead) |
| Iterations | 19 |
| HITL | plan ×1, step ×12 |
| Confirmed findings | **0** (pre-P5c: 1 false `[CONFIRMED]` SQLi) |
| Report | no `[CONFIRMED]`, no flag claim |

P5c regression outcome: the false "sql injection tests performed…" confirmation
is gone; sqlmap's negative verdicts (`uri parameter '#1*' does not appear to be
dynamic or injectable`, `no sql injection vulnerabilities were successfully
identified`) stay SUSPECTED; the mission ends honestly INCOMPLETE instead of
claiming success. The IDOR itself is still not discovered — a model-reasoning
limitation, not a platform-truth failure (per the P5c A/B separation).

## 5. Current provider / model

- `HEXSTRIKE_PRIMARY_MODEL = gemini/gemini-3.1-flash-lite-preview` (`.env`, repo root)
- `GEMINI_MODEL_NAME = gemini/gemini-3.1-flash-lite-preview`
- Keys present (redacted): `HEXSTRIKE_CLOUD_API_KEY`, `GEMINI_API_KEY`,
  `OPENROUTER_API_KEY`, `OLLAMA_CLOUD_API_KEY`.
- Both live benchmarks recorded `model_selected = gemini/gemini-3.1-flash-lite-preview`
  through the P4-D1 provider router (health/latency/cooldown selection;
  `plan_source = ai`).
- Provider router: `backend/app/services/provider_router.py` — EMA latency,
  failure categories (429/402/404/connection/timeout/structured-output),
  cooldown/backoff, fallback chain, `MissionState.model_selected` +
  `provider_events`.

## 6. Current capability registry

- **147 ToolSpecs** in `app/core/exec_gate.py` (typed argv + RiskClass + HITL +
  SafePath/SSRF constraints). All execution funnels through
  `ExecRequest → validate_exec_request → exec_gate`.
- `TOOL_CATEGORIES` in `app/nexus/capabilities.py` (representative):
  - service_discovery (nmap), port_scanning (masscan, rustscan)
  - tcp_interaction (nc, ncat, socat)
  - http_fingerprinting (whatweb, httpx), http_request (curl, wget, **local_http_fetch**)
  - web_vuln (nikto, nuclei, dalfox, sqlmap, wpscan), http_enumeration
    (gobuster, ffuf, dirb, dirsearch, feroxbuster, wfuzz, dirbuster, katana)
  - dns (dig, host, nslookup, dnsrecon, dnsenum, fierce), smb (enum4linux, smbmap, …)
  - binary_analysis (file, strings, objdump, readelf, checksec, gdb, radare2, nm)
  - credential_cracking (hydra, medusa, ncrack, john, hashcat), network_…
- P5b: 27 legacy `shell_exec` call sites removed across 13 services + 2 skills;
  MCP/blue-team/arch_detector routed through the gate; `local_http_fetch` is the
  only loopback HTTP path (curl/wget to localhost denied by URL policy).

## 7. Current validation categories

`app/nexus/validation.py`:

- Objective phases: `RECON → ENUMERATION → HYPOTHESIS → VALIDATION → CONFIRMATION → REPORT`
- `VALIDATION_CONFIDENCE_THRESHOLD = 0.5`
- Candidate categories → approved capability-class labels:
  - `sql_injection` → SQL INJECTION
  - `web_authentication` → AUTHENTICATION
  - `web_configuration` → WEB CONFIGURATION
  - `version_validation` → VERSION VALIDATION
  - `service_exposure` → SERVICE EXPOSURE
- Proof model (P4-C/P5c): confirmation requires proof-grade evidence — a flag
  token or an explicit positive outcome phrase (`bypassed successfully`,
  `exploit succeeded`, `validated successfully`, `flag captured`, …) with no
  negation; procedural wording and observer paraphrases cannot confirm; a
  same-tool authoritative negative verdict vetoes non-flag confirmation
  (contradiction → SUSPECTED).
- Objective gate (P5c): deterministic `objective_requirements(_met)` — flag /
  confirmed-vulnerability requirements override reflection "complete".

## 8. Current benchmark artifacts

- `benchmark/` — `run_missions_p4b.py`, `run_missions_p4c.py`,
  `run_missions.py`, `run_post_p5b_ctf.py`, `control_baseline.sh`,
  `lab/{target_a,target_b,target_c,target_idor,failure_lab}.py`
- `tmp_audit/p4c_traces/` — `mission_b_{report.md,summary.json,trace.jsonl}`
  (latest: P5c run, 48 frames)
- `tmp_audit/post_p5b_ctf/` — `{report.md,summary.json,trace.jsonl}`
  (latest: P5c run)
- Prior-phase dirs exist: `tmp_audit/p4b_traces/`, `tmp_audit/p4c_traces/`
- Harness/agent separation is enforced: the runner supplies only target +
  neutral mission text + HITL auto-approval + ground truth for scoring; the
  agent receives no endpoint/payload/flag/vulnerability-class hints (verified
  by anti-cheat scans in the post-P5b run).

## 9. Current execution-boundary status

- **One authoritative boundary**: `CommandProposal → ExecRequest →
  validate_exec_request → exec_gate → RiskClass → HITL → argv executor →
  audit`. Confirmed by the P5a/P5b repo-wide sink review and re-checked at
  baseline: zero UNKNOWN reachable execution paths.
- `shell_exec` in `app/nexus/executor.py` has **no external importers**
  (remaining hits are the executor's own internal wrapper — DEAD from request
  paths — plus 5 false-positive string literals in SOC skill scripts like
  `ShellExec_RunDLL` telemetry names).
- Interpreters banned (`_BANNED_TOOL_NAMES` + preflight `INTERPRETER_DENIED`);
  no `shell=True` reachable from request paths; MCP, terminal, red-team,
  blue-team (P5a-gated incl. `iptables` ToolSpec), and all migrated P5b
  services route through the gate.
- Live evidence: Target-B HITL plan×1 + step×4; Target-C HITL plan×1 + step×12
  — every executed step gated.

## 10. Running services (baseline time)

| Service | PID | Port |
|---|---|---|
| Backend (uvicorn, P5c code) | 34114 | 127.0.0.1:8005 |
| Lab Target B | 6181 | 127.0.0.1:5000 |
| Lab IDOR target | 27096 | 127.0.0.1:3000 |

## 11. Known remaining limitations (unchanged by this snapshot)

- Target-C-class (IDOR) missions are not yet winnable by the agent: no
  object-level-authorization validation candidate class exists; the model also
  wastes budget on missing-wordlist directory brute-forcing and sqlmap against
  the base URL instead of the discovered parameter.
- ~15 legacy feature services internally gated but not yet on `exec_gate` were
  already resolved in P5b (migrated or deterministically deprecated); the
  latent `strix` `exec()` and the `process/execute-async` surface remain 410'd
  DEAD code.
- No browser/GUI capability; Red/Blue/SOC/CTF beyond pentesting remain
  architectural-support-only (per P4-D2).

## 12. Phase history (verified milestones)

P0 auth/RBAC/RCE-hardening → P1 typed execution policy/exec_gate/HITL/SafePath/
SSRF → P2 bootstrap/WS/rate-limit/secret hygiene → P3 live models/NEXUS →
P4 capability registry/evidence/benchmarks → P4-C validation-first Target-B
live success → P4-D1 provider router (KEEP) → P4-D2 architecture study →
P5a execution-boundary consolidation → P5b legacy `shell_exec` migration →
P5c evidence truth + objective completion → **P6 baseline (this report)**.

---

This snapshot is read-only: no production code was modified. Next authorized
phase decides the follow-up (e.g. IDOR validation class, planning
specialization, or a regression-gate script).
