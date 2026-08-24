# P0-7 OPERATOR ROTATION — HANDOFF & EVIDENCE RECORD

> **DECISION 2026-08-24 — RISK ACCEPTED (PRIVATE/PERSONAL PROJECT).**
> The repository owner has decided NOT to revoke/rotate the historically exposed
> credentials at this time. P0-7 is therefore **NOT REMEDIATED** — it is a consciously
> accepted risk, NOT a closure. The historical credentials remain exposed in Git history,
> remain potentially valid at the providers, and could be used by anyone obtaining the
> historical Git objects. **Before making the repository public, sharing it with third
> parties, deploying to production, or exposing it to untrusted users, rotation/revocation
> becomes MANDATORY and P0-7 must be revalidated.**
> The checklist, evidence template, and procedure below are retained for that future date.

**Purpose:** close P0-7 (committed secrets) with REAL external evidence.
This document contains **no secret values** — only locations, actions, and statuses.
It is filled in by the human operator; the engineering agent cannot access provider
dashboards and MUST NOT fabricate confirmations.

**Repository-side status (already proven, for context):**

| Condition | State |
|---|---|
| Current tracked tree free of live credentials | ✅ PASS (gitleaks on tracked HEAD: only skills-doc examples + redaction fixtures) |
| Historical secret blobs removed from git history | ❌ Not done — 84 findings across 25 commits remain reachable (see §4) |
| **External credentials actually revoked/rotated** | ❌ **NOT CONFIRMED — this is what blocks release** |

---

## 1. Operator checklist

Treat every historically committed value as burned regardless of age.
Never paste replacement secret values into Git, logs, reports, chat, or tickets.

### 1.1 OpenRouter — two distinct keys
- Location of exposure: `DEPRECATED/scratch/test_or_deepseek.py` (history), `cyberai.env` (history)
- [ ] Identify both compromised keys in the OpenRouter dashboard (Keys page shows prefixes/dates)
- [ ] Revoke/delete BOTH keys
- [ ] Create ONE replacement key
- [ ] Configure replacement ONLY via the approved mechanism (`.env`, untracked; loaded at boot)
- [ ] Confirm each old key returns 401/invalid (e.g., a rejected minimal API call)

### 1.2 DeepSeek
- Exposure: `.env` history, scratch runners
- [ ] Revoke/rotate the compromised key in the DeepSeek platform
- [ ] Configure replacement securely (`.env` only)
- [ ] Confirm old key invalid

### 1.3 Gemini API key
- Exposure: `DEPRECATED/scratch/test_gemini.py`, `cyberai.env` (commits `fda72f1`, `ac8ea29`)
- [ ] Revoke the exposed key in Google AI Studio → API keys
- [ ] Create replacement; configure via `.env` only
- [ ] Confirm old key rejected

### 1.4 GCP key from `cyberai.env`
- Exposure: commit `88b4d29` (`cyberai.env:gcp-api-key`)
- [ ] Locate the key in Google Cloud Console → APIs & Services → Credentials
- [ ] Disable AND delete it
- [ ] Confirm console shows the key disabled/deleted

### 1.5 `HexStrike@2026` password
- Exposure: hardcoded in ~10 tracked benchmark runners (pre-remediation history)
- [ ] Change this password on EVERY system/account where it was used (admin panels, seed users, lab services)
- [ ] Confirm the old password no longer authenticates (one failed login attempt per system)

### 1.6 root-me credentials
- Exposure: `exploit_ch13.py`
- [ ] Change the password on root-me.org for the affected account
- [ ] Confirm old credentials fail

### 1.7 NTLM hash (`backend/hash.txt`)
- Exposure: tracked until remediation (now a stub); the hash itself was captured pre-remediation
- [ ] Identify the account/password that produced this hash
- [ ] Rotate that account's password
- [ ] Confirm the old credential/hash no longer authenticates anywhere it was used

---

## 2. Evidence template (fill one block per item)

Copy this block into §3 below for EACH checklist item. Allowed `Status:` values ONLY:

```
CONFIRMED REVOKED | CONFIRMED ROTATED | CONFIRMED DISABLED | NOT CONFIRMED
```

Vague statements ("probably rotated", "should be fine", "changed somewhere") are
NOT acceptable evidence and will keep P0-7 open.

```text
Credential:            <role name, e.g. "OpenRouter key #1">
Provider/System:
Action:                <revoked / rotated / disabled>
Status:                <one of the four allowed statuses>
Date:
Operator:              <name/initials>
Provider confirmation/reference:
                       <ticket id, dashboard screenshot filename,
                        console event ID, or HTTP status observed>
Old credential invalidation confirmed: YES/NO
```

Rules:
- Never include replacement or old secret VALUES in any field.
- A provider reference can be a screenshot filename stored OUTSIDE git, a support
  ticket number, or a recorded API error code from testing the OLD key.

## 3. Filled evidence records

*(empty — rotation intentionally NOT performed; risk accepted for private/personal
project on 2026-08-24. These blocks MUST be completed with genuine provider evidence
before the mandatory-future-release condition in FINAL_SECURITY_RELEASE_GATE.md can
be lifted.)*

## 4. Historical git secrets — separate decision

- Current tree: CLEAN (verified).
- Historical blobs: STILL PRESENT — gitleaks reports 84 findings across 25 commits.
- Credentials revoked/rotated: NOT CONFIRMED (see above).
- History rewrite: OPTIONAL hardening, NOT required for P0-7 closure, and NEVER a
  substitute for rotation.

If rewrite IS chosen later (`git filter-repo` / BFG), it requires:
- force-push to all branches/tags → every descendant commit hash changes;
- full re-clone or careful resync for every collaborator, fork, mirror, CI cache;
- signed commits/tags break; external copies may retain old objects anyway.

## 5. After all seven items show genuine evidence

1. Commit the filled §3 into this file.
2. Tick the boxes in `docs/REMEDIATION_BASELINE.md`.
3. Notify engineering to run the lightweight final smoke gate
   (suite + randomized security subset + gitleaks HEAD + boot/auth/gated-exec/
   denial/restricted-mode checks) — then `docs/FINAL_SECURITY_RELEASE_GATE.md`
   is updated and the release flips to READY FOR STAGING.

Until then: **release status remains NOT READY — P0-7 CREDENTIAL ROTATION NOT CONFIRMED.**
