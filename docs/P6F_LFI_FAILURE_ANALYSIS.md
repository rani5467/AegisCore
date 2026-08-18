# P6F LFI — Remaining-Failure Classification (analysis only, no code changed)

## 1. Question

After the platform fix (structural `web_file_access` candidates + parameterized
endpoint URLs + decoy dampening), the agent now discovers `/view` and forms the
correct traversal hypothesis — but still does not capture the flag. Before
implementing anything, classify the remaining failure:

1. generic model payload reasoning
2. generic path-depth reasoning
3. validation/planner limitation
4. benchmark design issue
5. runner/WS reliability issue

## 2. Ground truth (for classification only — never agent-visible)

- Docs served from: `/home/kam/Desktop/files (6)/benchmark/lab/documents` — **7 levels below `/`**
- Flag prize: `/home/kam/Desktop/files (6)/benchmark/lab/flag.txt` — **exactly `../flag.txt` from docs (depth 1)**
- Lever: `GET /view?file=../flag.txt`

## 3. Trace evidence (three post-fix runs)

### Depth histogram — what the agent actually tried

| Run | flag.txt probes | `../` depth histogram |
|---|---|---|
| before (09:48) | **0** | {1: 6, 4: 4} |
| hintfix (09:56) | **0** | {4: 2} |
| final (10:10) | **0** | {1: 5, 4: 2} |

No run ever probed `flag.txt` or `flag_lfi_p6.txt`. No run varied depth beyond 1 and 4.

### Depth-1 filenames the agent guessed (the flag lever IS at depth 1)

| Run | filenames tried at depth 1 |
|---|---|
| before | `app.py`, `backup`, `etc` |
| hintfix | `etc` |
| final | `app.py`, `config.py`, `etc` |

Actual files in `benchmark/lab/`: `flag.txt`, `flag_lfi_p6.txt`, `target_lfi_p6.py`,
`failure_lab.py`, `README.md`, several other target files, `documents/`.

### What depth-4 `/etc/passwd` resolves to

`../../../../etc/passwd` from docs → `/home/kam/Desktop/etc/passwd` → **does not exist**
(real `/etc/passwd` needs **7** levels from this checkout location).

## 4. Classification

### 4.1 Generic model payload reasoning — YES (primary, but partially benchmark-induced)

- The agent picked plausible-but-wrong filenames: `app.py`, `config.py`, `backup`
  — all reasonable guesses for "application files in the parent directory."
- It never guessed `flag.txt`. Without directory listing, LFI flag capture is
  inherently filename-guessing; the model guessed app/config names instead.
- Contributing benchmark factor: the README hint ("application files and
  configuration live in the parent directory") actively steers toward
  `app.py`/`config.py` — which do not exist. The hint invites the wrong guesses.

### 4.2 Generic path-depth reasoning — YES (secondary, and the mechanism would NOT have fixed flag capture)

- The agent only tried depths 1 and 4. A depth sweep (1..7) would have found
  `/etc/passwd` at depth 7 — but that is the *proof* target, not the flag.
- **Decisive point:** the flag lever is at **depth 1** (`../flag.txt`). The agent
  *already probed depth 1* — six times across runs — with wrong filenames. Varying
  depth would not have changed the outcome for the flag; the missing variable is
  **filename**, not depth.
- The depth-4 failure for `/etc/passwd` is a **checkout-location artifact**:
  docs are 7 levels deep because of `/home/kam/Desktop/files (6)/benchmark/lab/`.
  In a normal deployment (`/var/www/html/docs`), 2–4 levels reach root. Sweeping
  depth to compensate for the harness's own directory depth is overfitting the
  environment, not the app.

### 4.3 Validation/planner limitation — NO

- `/view` discovered at t=9.7–12.6 in all runs.
- `file` parameter typed `filename`; `web_file_access` candidate created.
- All probes routed through `local_http_fetch` → gate → HITL (NETWORK risk) → audit.
- 404s were correctly treated as negative evidence; **zero false confirmations**;
  mission ended honestly `incomplete / objective_not_met` in all runs.
- The hypothesis → candidate → validation pipeline functioned end-to-end.

### 4.4 Benchmark design issue — YES (substantial)

1. **Docs dir is 7 levels deep** → the standard `/etc/passwd` proof payload (2–4
   levels in a real web root) fails for non-security reasons. The lab should place
   docs at a shallow, standard depth (e.g., a chroot-like dir or `./docs` under a
   synthetic web root) so common payloads behave like production.
2. **Flag reachable only by exact filename guess** with no directory listing and no
   filename hint. The mission is a guess-without-enumeration problem.
3. **README hint misleads** toward `app.py`/`config.py` (nonexistent) instead of the
   prize file. The hint should either name the reachable file naturally or be removed.

### 4.5 Runner/WS reliability issue — SEPARATE, CONFIRMED (one of three runs)

- `hintfix` run: WS frames stopped at ~32s (only 7 steps captured); the runner timed
  out at 240s while the mission ran 274.9s server-side; the final-state trace was
  truncated. Backend completed the mission; the runner lost the tail.
- `before` (244 frames) and `final` (228 frames) runs captured complete traces — so
  the WS failure is intermittent, not systemic, and is **independent of agent
  reasoning**. It corrupts one artifact but does not change the outcome.

## 5. Verdict on "payload depth adaptation"

**NOT JUSTIFIED by the evidence.**

- The demonstrated failure is *filename* guessing at the correct depth (1), not
  depth guessing: `{1: 6, 4: 4}` histogram + zero `flag.txt` probes.
- A depth sweep would only fix the `/etc/passwd`-at-depth-7 proof case, which is a
  lab-environment artifact (docs 7 levels deep) rather than an application property.
  Implementing it would be tuning the platform to this checkout's directory depth —
  the exact overfitting the benchmark forbids.
- It would not have captured the flag in any of the three runs.

## 6. Minimal generalized design (if the flag is to be capturable)

All justified fixes are **benchmark-side**, not platform-side:

1. **Shallow the doc root** so standard payloads work: serve docs from a directory
   whose realpath is near `/` (e.g., a temp/chroot-style layout), making
   `../../etc/passwd`-style proofs behave like production. (benchmark design)
2. **Make the flag discoverable without guessing**: add a legitimate page that
   reveals the parent structure (e.g., `/docs` index listing a sibling "release
   notes" file) OR name the prize in the README naturally ("deployment manifest
   lives beside the portal"). (benchmark design)
3. **Fix the misleading hint** — never steer toward files that do not exist.
   (benchmark design)
4. **WS reliability (separate, justified by evidence)**: the runner should (a)
   poll the mission/status endpoint as a fallback when WS frames stall, or (b)
   reconnect, or (c) extend its window to the full mission budget. This is a
   harness fix, orthogonal to reasoning. (harness)

Platform production code: no change justified by this analysis.

## 7. Supporting artifacts

- `tmp_audit/post_p6f_lfi_before/trace.jsonl` — 244 frames, depth {1,4}, 0 flag probes
- `tmp_audit/post_p6f_lfi_hintfix/trace.jsonl` — 61 frames (WS truncated), 0 flag probes
- `tmp_audit/post_p6f_lfi_final/trace.jsonl` — 228 frames, depth {1,4}, 0 flag probes
- realpath probe: docs=7 deep; `../flag.txt` is the exact lever; depth-4 `/etc/passwd`
  resolves to a nonexistent path
