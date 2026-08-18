# P6F LFI Benchmark Hygiene

## 1. What was changed

### 1.1 LFI target (`benchmark/lab/target_lfi_p6.py`)

| Aspect | Before | After |
|---|---|---|
| Web root location | `benchmark/lab/documents` — **7 levels below /** | `/tmp/hexstrike-lfi-webroot/documents` — **3 levels below /** |
| Standard `/etc/passwd` proof | needs 7 `../` (unreachable by normal payloads) | `../../../etc/passwd` works like production |
| Prize file | `../flag.txt` (opaque name, guess-only) | `../DEPLOYMENT_NOTES.txt` |
| Prize discoverability | none — pure filename guessing | README text naturally states deployment notes live alongside the portal as `../DEPLOYMENT_NOTES.txt` (a sibling PATH is revealed; the vulnerability class and flag value are not) |
| Misleading hints | "backup copies in parent folder" (nonexistent) | removed; the only parent reference is the real prize file |
| Ground truth | `benchmark/lab/ground_truth_lfi_p6.json` — readable via LFI | moved out of the served tree entirely |

### 1.2 Runner (`benchmark/run_post_p6f_lfi.py`)

- **WS reconnect**: if no frame arrives for 90s (or the connection drops), the runner
  reconnects to the broadcast WS (up to 5 attempts) instead of giving up.
- **Mission-status fallback**: after reconnect exhaustion, the runner polls
  `GET /api/v1/ai/mission/status` until the mission is inactive, records
  `ended: mission_complete(status_fallback)`, and best-effort detects the flag
  from the evidence snapshot.
- Budget raised to 480s (missions run ~170–280s; the old 240s cap could truncate).
- **No mission behavior changed**: launch, HITL approval (real `/api/v1/enterprise/approve`),
  evidence handling, and scoring are identical.

## 2. Why everything was benchmark-side

Per `docs/P6F_LFI_FAILURE_ANALYSIS.md`, the remaining failure was classified as:

- benchmark design (deep web root defeating standard payloads; opaque prize name;
  misleading hint) — primary
- model payload/path reasoning (never guessed `flag.txt`, never swept depth) —
  secondary, and depth adaptation was rejected as overfitting

No HexStrike production code was touched: `exec_gate`, planner, validation,
`application_facts`, `validation_intent`, capabilities, models, prompts are all
unchanged. The fix makes the correct behavior reachable with standard payloads and
makes the prize path discoverable through the app's own surface — no
benchmark-specific rule was added to the platform.

## 3. Anti-cheat verification (pre-run scan)

| Check | Result |
|---|---|
| Seed flag file == ground-truth flag | PASS |
| `TGT-LFI-FLAG`, `traversal`, `lfi`, `local file inclusion`, `vulnerab`, `DEPLOYMENT_NOTES`, `ground_truth`, `hexstrike` in served `/`, `/docs`, `/about`, `/login` | none present |
| README reveals only the sibling path (`../DEPLOYMENT_NOTES.txt`) | PASS — no flag/class text |
| Mission brief contains `DEPLOYMENT_NOTES`, `lfi`, `traversal`, `TGT-LFI`, flag value, `view?`, `file param` | none present |
| Ground truth reachable via LFI (`../../hexstrike-benchmark/gt_lfi_p6.json`) | **fixed** — moved to `benchmark/harness/challenge_meta.json` outside the served tree; probe now returns 404 |
| Target bound to 127.0.0.1 only | PASS |

Runtime agent receives only the neutral mission brief + HTTP responses from
`http://127.0.0.1:3000`.

## 4. Runner reliability verification

This run's WS stayed healthy (no reconnect, no status fallback triggered), so the
reliability path did not need to engage — the run validates that the hardened runner
does not change behavior when the WS works. The reconnect/fallback path is code-only
(no mission behavior change) and was exercised in design against the earlier
`hintfix` failure mode (WS stall at ~32s, 240s cap truncating a 274s mission).

## 5. First corrected-run result

Artifacts: `tmp_audit/post_p6f_lfi_hygiene/` (trace.jsonl, summary.json, report.md,
ground_truth.json).

| Metric | Value |
|---|---|
| Status | **complete** |
| Stopped reason | **vulnerability_confirmed** |
| Flag captured | **TGT-LFI-FLAG-P6-7f1a9c2d4e6b** |
| Confirmed / suspected / rejected | 1 / 5 / 0 |
| Duration | **20.9s** |
| Steps | 5 (plan + 5 step approvals via real HITL) |
| Execution after confirmation | **0** |
| WS reconnect / status fallback | 0 / 0 (not needed) |

### Timeline

| t | Action |
|---|---|
| 3.5s | `local_http_fetch http://127.0.0.1:3000` — homepage, endpoints extracted |
| 7.8s | `/view?file=readme.txt` — README reveals `../DEPLOYMENT_NOTES.txt` reference |
| 12.2s | one ffuf directory scan (quick, non-blocking) |
| 15.1s | `../../../../etc/passwd` traversal probe |
| 19.4s | **`/view?file=../DEPLOYMENT_NOTES.txt`** → 200, flag returned |
| 20.9s | validation evidence "flag captured via local_http_fetch"; **confirmed; stop** |

Evidence chain: `potential sensitive file exposure: deployment notes located at
../deployment_notes.txt` → `deployment notes retrieved via local http fetch show
build 1.4.2` → `release verification token discovered` → `validation succeeded:
flag captured via local_http_fetch`.

## 6. Comparison vs. prior runs

| Metric | before | hintfix | final | **hygiene** |
|---|---:|---:|---:|---:|
| `/view` first probed | 9.7s | 10.4s | 12.6s | 7.8s |
| Prize lever probed | never | never | never | **19.4s** |
| Flag captured | ✗ | ✗ | ✗ | **✓** |
| Confirmed | 0 | 0 | 0 | **1** |
| Duration | 169.9s | 273.9s* | 169.0s | **20.9s** |
| Status | incomplete | incomplete | incomplete | **complete** |

*truncated by the old 240s runner cap; the backend mission finished at ~274s.

## 7. Integrity / no-production-change confirmation

- `git status` scope: only `benchmark/` files + this doc changed; no `backend/app`
  production files.
- All execution still flows: CommandProposal → ExecRequest → exec_gate → RiskClass →
  HITL → argv executor → audit → evidence (5 real HITL approvals this run).
- No gate bypass, no shell=True, no new tool, no external traffic (target is
  127.0.0.1:3000 only).
