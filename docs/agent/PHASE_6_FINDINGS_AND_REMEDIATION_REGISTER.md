# AegisCore Phase 6 Findings & Remediation Register

> **Authoritative Technical Debt & Remediation Register**  
> *Last Verified*: 2026-10-21  
> *Scope*: End-to-End Lifecycle Integrity, Attack-Chain Hardening, and Test Harness Realignment  

---

## 1. Register Overview

This register documents verified defects, technical debt, and architectural risks investigated during Phase 5.1 and Phase 6. Every item carries a unique identifier, category, severity, evidentiary basis, root cause analysis, and remediation status.

---

## 2. Remediated Findings

### `F-P5-01` — Test Fixture Signing Discrepancy in `test_report_validity.py`
- **Category**: Test Harness / Cryptographic Provenance
- **Severity**: **Medium** (P3)
- **Status**: **REMEDIATED (Phase 5.1)**
- **Evidence**: [`backend/tests/test_report_validity.py#L58-L87`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py#L58-L87)
- **Root Cause**: The report generator strictly enforces cryptographic provenance (RULE 3), requiring any finding claiming "confirmed" status to carry a registered validator ID and an authentic HMAC-SHA256 signature in `state.validator_results`. The legacy test fixtures created mock findings without corresponding signed records, causing `_validator_backed()` to demote them.
- **Remediation Implemented**: Aligned fixtures using `_add_signed_validator_record()` to attach authentic `VerifiedExecutionRecord` signatures. Added negative tests verifying that unsigned or tampered records are strictly demoted.
- **Verification**: All 5 tests in `backend/tests/test_report_validity.py` pass cleanly.

---

### `F-P5-02` — Test Assertion Lag on Autonomous Blocked State in `test_mission_report_redaction_and_timing_budget.py`
- **Category**: Test Harness / Assertion Drift
- **Severity**: **Low** (P4)
- **Status**: **REMEDIATED (Phase 5.1)**
- **Evidence**: [`backend/tests/test_mission_report_redaction_and_timing_budget.py:281`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_mission_report_redaction_and_timing_budget.py#L281)
- **Root Cause**: Phase 41 hardening introduced explicit, resumable `blocked` states when the AI provider times out and fallback cannot continue. Furthermore, `PROVIDER_UNAVAILABLE` stop reasons required canonical mapping in `_LEGACY_TO_ACTUAL` within [`backend/app/nexus/stop_reason.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/stop_reason.py#L120-L130).
- **Remediation Implemented**: Mapped `PROVIDER_UNAVAILABLE` canonical strings in `backend/app/nexus/stop_reason.py` and updated test assertions to verify `state.status in ("reflecting", "planning", "executing", "incomplete", "blocked")`, `terminal_classification == "BLOCKED"`, and `stopped_reason in ("provider_unavailable", "provider_unavailable_resumable")`.
- **Verification**: All 25 tests in `backend/tests/test_mission_report_redaction_and_timing_budget.py` and 11 tests in `backend/tests/test_p41_stop_reason.py` pass cleanly.

---

### `F-P6-01` — Observer AI Provider Leak in `test_p13_attack_chain.py`
- **Category**: Test Harness / Network Isolation
- **Severity**: **Medium** (P3)
- **Status**: **REMEDIATED (Phase 6)**
- **Evidence**: In [`backend/tests/test_p13_attack_chain.py#L715-L725`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p13_attack_chain.py#L715-L725), `test_security_planner_never_executes_from_chains` monkeypatched `planner.generate_ai_response`, but during `planner.execute_step()`, `observer.observe()` was called, invoking `app.nexus.router.generate_ai_response()`. Because the router and observer were unpatched, the test attempted live network calls to Gemini/OpenRouter, triggering 503 rate-limit retries and hanging the test suite.
- **Root Cause**: Incomplete test mock boundary: `observe` in `app.nexus.observer` has an independent import of `generate_ai_response` that was not captured by patching `planner.generate_ai_response`.
- **Remediation Implemented**: Extended monkeypatching in `test_p13_attack_chain.py` to cover `generate_validated`, `app.nexus.router.generate_ai_response`, `app.nexus.observer.generate_ai_response`, and `app.nexus.observer.observe`.
- **Verification**: All 32 tests in `backend/tests/test_p13_attack_chain.py` now run in 2.11 seconds with zero external network attempts.

---

## 3. Verified Architectural Observations & Defense-in-Depth Opportunities

### `F-P6-02` — In-Memory DAG Persistence Schema
- **Category**: Architecture & Database Design
- **Severity**: **Informational** (P5)
- **Status**: **Source Verified (By Design)**
- **Evidence**: Inspection of [`backend/app/db/models.py#L126`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L126) confirms that `AttackChain` and `AssetGraph` objects are serialized inside `Mission.state_json` rather than normalized into relational `edges` and `nodes` tables.
- **Analysis**: This design is completely appropriate for mission-scoped, self-contained DAGs, avoiding relational table explosion. However, operators querying cross-mission attack graphs across thousands of missions must extract JSON payloads rather than issuing direct SQL joins.
- **Recommendation**: For future enterprise graph analytics, provide an optional background ETL script or Postgres `jsonb` indexing on `state_json->'attack_chains'`.

---

### `F-P6-03` — Chain Probe Step Defense-in-Depth Scope Check
- **Category**: Defense-in-Depth / Scope Containment
- **Severity**: **Low** (P4)
- **Status**: **Mitigated by Downstream Gates**
- **Evidence**: In [`backend/app/nexus/attack_chain.py#L1170-L1210`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py#L1170-L1210), `chain_probe_step()` constructs target URLs from `_registry(state)` without checking `state.target_scope` inline.
- **Analysis**: Complete protection is guaranteed because `run_mission()` calls `_mission_scope_allowed(step, state)` immediately before step execution, and `exec_gate.py` enforces policy preflight. However, adding an inline scope check within `chain_probe_step()` would provide defense-in-depth, preventing out-of-scope steps from even entering the candidate queue.
- **Recommendation**: Add `if not is_in_scope(url, state.target_scope): continue` inside `chain_probe_step()`.

---

## 4. Open Operational Readiness Gaps (from Phase 5)

### `F-P5-03` — Lack of Native Database Automated Backup Engine
- **Category**: Operational Readiness
- **Severity**: **High** (P2)
- **Status**: **Open (Requires Host/Infra Scripting)**
- **Detail**: No background cron or WAL checkpoint utility exists in application code. Production deployments require external volume snapshot or `pg_dump` automation.

---

### `F-P5-04` — Embedded Single-Node ChromaDB Scalability Limitation
- **Category**: Architecture & Scalability
- **Severity**: **Medium** (P3)
- **Status**: **Open (Requires Environment Switch)**
- **Detail**: Local `chromadb.PersistentClient` does not support horizontal multi-container scaling. Requires adding `chromadb.HttpClient` connector gated by `CHROMA_SERVER_HOST`.

---

## 5. Summary Status

```
Total Tracked Findings: 6
  - Remediated: 3 (F-P5-01, F-P5-02, F-P6-01)
  - Architectural / Informational: 1 (F-P6-02)
  - Defense-in-Depth Opportunity: 1 (F-P6-03)
  - Open Operational Gaps: 2 (F-P5-03, F-P5-04)
```
