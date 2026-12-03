# AegisCore Phase 5 Findings & Remediation Register

> **Authoritative Technical Debt & Remediation Register**  
> *Last Verified*: 2026-10-20  
> *Scope*: Synthesis, Reporting, Persistence, Security Isolation, and Operational Readiness  

---

## 1. Register Overview

This register documents verified defects, unverified risks, and operational improvement opportunities identified during the Phase 5 audit. Every item carries a unique identifier, severity rating, evidentiary basis, business/technical impact, and clear acceptance criteria for future engineering phases.

---

## 2. Verified Technical Findings

### `F-P5-01` — Test Fixture Signing Discrepancy in `test_report_validity.py`
- **Category**: Test Harness / Regression Debt
- **Severity**: **Medium** (P3)
- **Status**: **REMEDIATED (Phase 5.1)**
- **Evidence**: In [`backend/tests/test_report_validity.py#L58-L87`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py#L58-L87), tests construct mock findings with `validation_status = "confirmed"` without attaching corresponding signed `VerifiedExecutionRecord` entries in `state.validator_results`.
- **Root Cause**: The report generator ([`report_mission.py#L60-L72`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L60-L72)) strictly enforces cryptographic provenance (RULE 3), demoting any finding claiming "confirmed" status to "suspected" unless supported by a verified HMAC-SHA256 signature in `state`. Because the legacy test fixtures omit these signed records, `_validator_backed()` correctly demotes them, causing legacy assertions to fail.
- **Technical Impact**: The production reporting code is enforcing the correct security invariant (fail-closed demotion), but two legacy test fixtures in `test_report_validity.py` fail unless signed records are provided.
- **Remediation Implemented**: Updated `test_report_validity.py` fixtures with `_add_signed_validator_record()` to attach authentic `VerifiedExecutionRecord` signatures. Added negative tests verifying that missing or tampered signatures are strictly demoted.
- **Verification**: All 5 tests in `backend/tests/test_report_validity.py` pass cleanly.

---

### `F-P5-02` — Test Assertion Lag on Autonomous Blocked State in `test_mission_report_redaction_and_timing_budget.py`
- **Category**: Test Harness / Assertion Drift
- **Severity**: **Low** (P4)
- **Status**: **REMEDIATED (Phase 5.1)**
- **Evidence**: In [`backend/tests/test_mission_report_redaction_and_timing_budget.py:281`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_mission_report_redaction_and_timing_budget.py#L281), `test_mocked_slow_inference_terminates_within_budget` asserts:
  ```python
  assert state.status in ("reflecting", "planning", "executing", "incomplete")
  ```
  The test fails because `state.status == "blocked"`.
- **Root Cause**: Phase 41 intentional hardening introduced explicit, resumable `blocked` states when the AI provider times out and fallback cannot continue, but the test assertion list was not updated to include `"blocked"`.
- **Technical Impact**: Test assertion failure during mock timeout testing; runtime behavior is actually the intended resilient behavior.
- **Remediation Implemented**: Mapped `PROVIDER_UNAVAILABLE` canonical strings in `backend/app/nexus/stop_reason.py` and updated test assertions in `backend/tests/test_mission_report_redaction_and_timing_budget.py` to assert `state.status in ("reflecting", "planning", "executing", "incomplete", "blocked")`, `terminal_classification == "BLOCKED"`, and `stopped_reason in ("provider_unavailable", "provider_unavailable_resumable")`.
- **Verification**: All 25 tests in `backend/tests/test_mission_report_redaction_and_timing_budget.py` and 11 tests in `backend/tests/test_p41_stop_reason.py` pass cleanly.

---

### `F-P5-03` — Lack of Native Database Automated Backup Engine
- **Category**: Operational Readiness
- **Severity**: **High** (P2)
- **Status**: **Operational Gap**
- **Evidence**: Inspection of [`backend/app/db/session.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/session.py), [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py), and `docker-compose.yml` confirms no periodic database backup cron or export utility exists.
- **Technical Impact**: Data loss in the event of disk corruption, accidental volume deletion, or host termination during long-running pentest campaigns.
- **Recommended Remediation**:
  1. For SQLite: Implement a background WAL checkpoint and backup scheduler using `sqlite3.Connection.backup`.
  2. For PostgreSQL: Document and provide standard `pg_dump` cron sidecar configuration in `docker-compose.yml`.
- **Acceptance Criteria**: Automated backups run every 6 hours into a mounted `/backups` directory with configurable retention policies.

---

### `F-P5-04` — Embedded Single-Node ChromaDB Scalability Limitation
- **Category**: Architecture & Scalability
- **Severity**: **Medium** (P3)
- **Status**: **Unverified Risk / Architecture Limitation**
- **Evidence**: In [`backend/app/nexus/memory.py#L32`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py#L32), ChromaDB is instantiated via `chromadb.PersistentClient(path=config.NEXUS_MEMORY_DIR)`.
- **Technical Impact**: Multiple parallel FastAPI worker processes or multi-container horizontal scaling cannot safely write to the same embedded directory without concurrency lock contention or index corruption.
- **Recommended Remediation**: Support `CHROMA_SERVER_HOST` and `CHROMA_SERVER_PORT` environment variables to connect via `chromadb.HttpClient` in clustered environments, retaining `PersistentClient` as local default.
- **Acceptance Criteria**: Seamless switching between embedded local mode and standalone ChromaDB HTTP container.

---

## 3. Remediation Road Map

```mermaid
flowchart LR
    P5["Phase 5 Audit<br/>(Identified 4 Findings)"] --> R1["Step 1: Test Fixture Alignment<br/>(F-P5-01 & F-P5-02)"]
    R1 --> R2["Step 2: Host Backup Automation<br/>(F-P5-03)"]
    R2 --> R3["Step 3: Chroma Cluster Client<br/>(F-P5-04)"]
```
