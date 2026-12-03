# AegisCore Phase 7 — Master Findings and Remediation Register

> **Document Status:** Authoritative Master Findings Register (Phases 3.1–7)  
> **Repository Root:** `/home/kam/Desktop/files (6)`  
> **Git HEAD:** `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (`main`)  
> **Evaluation Date:** 2026-10-21  
> **Prior Registers Consolidated:**  
> - [`PHASE_5_FINDINGS_AND_REMEDIATION_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_5_FINDINGS_AND_REMEDIATION_REGISTER.md)  
> - [`PHASE_6_FINDINGS_AND_REMEDIATION_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_FINDINGS_AND_REMEDIATION_REGISTER.md)  
> - [`USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md)

---

## 1. Master Register Summary & Status Distribution

This master register unifies all empirical security questions, architectural risks, test discrepancies, and operational gaps discovered across the complete AegisCore Living Documentation lifecycle.

### 1.1 Status Overview
- **Total Tracked Findings:** 13
- **Remediated & Verified (Closed):** 4 (`USQ-1`, `F-P5-01`, `F-P5-02`, `F-P6-01`)
- **Verified by Design (Closed):** 2 (`USQ-2`, `F-P6-02`)
- **Mitigated Downstream (Closed / Low Risk):** 2 (`USQ-3`, `F-P6-03`)
- **Safeguard Invariant Verified (Sidecar Architecture Deferred):** 1 (`USQ-4`)
- **Open Operational Gaps (P2 / P3):** 4 (`F-P5-03`, `F-P5-04`, `F-P7-01`, `F-P7-02`)

| Status | Count | Findings |
|---|---|---|
| **REMEDIATED & VERIFIED** | 4 | `USQ-1`, `F-P5-01`, `F-P5-02`, `F-P6-01` |
| **VERIFIED BY DESIGN** | 2 | `USQ-2`, `F-P6-02` |
| **MITIGATED DOWNSTREAM** | 2 | `USQ-3`, `F-P6-03` |
| **SAFEGUARD INVARIANT VERIFIED** | 1 | `USQ-4` |
| **OPEN OPERATIONAL GAP** | 4 | `F-P5-03`, `F-P5-04`, `F-P7-01`, `F-P7-02` |

---

## 2. Complete Consolidated Findings Matrix

| Finding ID | Title | Severity | Category | Status | Primary Files & Evidence |
|---|---|---|---|---|---|
| **USQ-1** | Subprocess Timeout & Child Cleanup | High | Execution Isolation | **REMEDIATED & VERIFIED** | [`subprocess_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py), [`test_usq1_subprocess_cleanup.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_subprocess_cleanup.py) |
| **USQ-2** | Unrestricted Configuration Guardrails | Critical | Configuration Security | **VERIFIED BY DESIGN** | [`unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py), [`test_usq2_production_mode_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_production_mode_regression.py) |
| **USQ-3** | Network Adapter Destination Enforcement | Medium | Network Boundary | **MITIGATED DOWNSTREAM** | [`tcp_client.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/tcp_client.py), [`exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) |
| **USQ-4** | Chromium Sandbox Root Containment | High | Container Isolation | **SAFEGUARD INVARIANT VERIFIED** | [`browser_agent.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py), `docs/agent/USQ_EMPIRICAL_VERIFICATION.md` |
| **F-P5-01** | Cryptographic Provenance Fixture Alignment | Medium | Provenance Invariant | **REMEDIATED & VERIFIED** | [`test_report_validity.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py), [`validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py) |
| **F-P5-02** | Provider Timeout Canonical Stop Reason | Low | State Normalization | **REMEDIATED & VERIFIED** | [`stop_reason.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/stop_reason.py), [`test_mission_report_redaction_and_timing_budget.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_mission_report_redaction_and_timing_budget.py) |
| **F-P5-03** | Lack of Automated DB Backup Engine | Medium | Operational Readiness | **OPEN (P2)** | [`backend/app/db/session.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/session.py), `docs/agent/OPERATIONAL_READINESS_AUDIT.md` |
| **F-P5-04** | Single-Node ChromaDB Concurrency | Medium | Scalability & Storage | **OPEN (P3)** | [`security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py) |
| **F-P6-01** | Observer Provider Test Network Leak | Medium | Test Harness Quality | **REMEDIATED & VERIFIED** | [`test_p13_attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p13_attack_chain.py) |
| **F-P6-02** | In-Memory DAG Persistence Schema | Low | Architecture Invariant | **VERIFIED BY DESIGN** | [`attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py), [`state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py) |
| **F-P6-03** | Chain Probe Scope Validation | Low | Scope Enforcement | **MITIGATED DOWNSTREAM** | [`attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py), [`exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) |
| **F-P7-01** | Untested Auxiliary FastAPI Tool Routers | High | Attack Surface Exposure | **OPEN (P2)** | 35 router files in [`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api/) |
| **F-P7-02** | Frontend Streaming Integration Gap | Medium | User Interface Reliability | **OPEN (P3)** | 64 React components in [`cyberai-frontend/src/`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/) |

---

## 3. Detailed Finding Profiles

---

### USQ-1 — Subprocess Timeouts and Child-Process Cleanup
- **Category:** Execution Isolation & Process Control
- **Severity:** High
- **Description:** Original implementation of `subprocess_runner.py` called `proc.kill()` directly on process timeout or cancellation. On Linux systems, when a subprocess spawns child processes (e.g. bash scripts invoking nmap/hydra), killing only the immediate parent leaves orphaned grandchildren running in the background.
- **Root Cause:** Standard Python `asyncio.subprocess` lacks automatic process group assignment unless explicitly passed `preexec_fn=os.setsid`.
- **Status:** **REMEDIATED & VERIFIED**
- **Evidence:** Remediated in Phase 3.2 by attaching new process groups via `os.setsid` and killing the entire tree using `os.killpg(os.getpgid(proc.pid), signal.SIGKILL)`. Verified empirically in [`backend/tests/test_usq1_subprocess_cleanup.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_subprocess_cleanup.py) (3 passing tests).

---

### USQ-2 — Unrestricted Configuration Guardrails in Production
- **Category:** Configuration Security
- **Severity:** Critical
- **Description:** Investigation into whether configuration flags (such as `ALLOW_UNRESTRICTED_EXECUTION=true`) could accidentally disable scope checks or allow dangerous system modifications in production environments.
- **Root Cause:** Dual runtime profiles (Developer / Production) sharing configuration structures.
- **Status:** **VERIFIED BY DESIGN**
- **Evidence:** Source inspection and empirical testing confirmed that [`backend/app/core/unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py) enforces a hard failure when production mode is detected: if `ENVIRONMENT=production`, unrestricted execution requests raise `RuntimeError` immediately. Verified in [`backend/tests/test_usq2_production_mode_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_production_mode_regression.py) (2 passing tests).

---

### USQ-3 — Network Adapter Destination Enforcement
- **Category:** Network Isolation & Boundary Enforcement
- **Severity:** Medium
- **Description:** Investigation into whether network execution adapters independently verify target domain and IP bounds before dispatching outbound requests.
- **Status:** **MITIGATED DOWNSTREAM**
- **Evidence:** While low-level network callers rely on the caller to provide validated target URLs, the central [`exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) enforces strict domain and CIDR whitelisting before any network adapter call is dispatched.

---

### USQ-4 — Chromium Sandbox Root Execution
- **Category:** Container Isolation & Browser Automation
- **Severity:** High
- **Description:** Running headless Playwright/Chromium inside a Docker container as `root` requires `--no-sandbox`, which disables Chromium's internal renderer sandboxing and increases container escape risk if a malicious webpage exploits a browser zero-day.
- **Status:** **SAFEGUARD INVARIANT VERIFIED; DEFERRED TO SIDECAR**
- **Evidence:** Documented in [`docs/agent/USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md). The application-level safeguard requires deploying a dedicated non-root browser sidecar container in production environments rather than running browser automation inside the monolithic root container.

---

### F-P5-01 — Cryptographic Provenance Test Harness Alignment
- **Category:** Provenance & Reporting Invariants
- **Severity:** Medium
- **Description:** Test harness in `backend/tests/test_report_validity.py` previously injected mock validator records directly without calculating HMAC-SHA256 signatures, causing tests to bypass the production cryptographic provenance contract.
- **Status:** **REMEDIATED & VERIFIED**
- **Evidence:** Updated test fixture with `_add_signed_validator_record()` utilizing `settings.EXECUTION_AUTH_TOKEN`. Verified with 7 passing tests in [`backend/tests/test_report_validity.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py).

---

### F-P5-02 — Provider Timeout Canonical Stop Reason Normalization
- **Category:** State Machine Normalization
- **Severity:** Low
- **Description:** Discrepancy between string literal `"provider_timeout"` and canonical `StopReason.PROVIDER_TIMEOUT` (`"provider_unavailable"`) in [`backend/app/nexus/stop_reason.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/stop_reason.py).
- **Status:** **REMEDIATED & VERIFIED**
- **Evidence:** Added bidirectional alias mapping in `StopReason` enum and updated test assertions in [`backend/tests/test_mission_report_redaction_and_timing_budget.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_mission_report_redaction_and_timing_budget.py). All 4 tests passing cleanly.

---

### F-P5-03 — Lack of Automated Native Database Backup Engine
- **Category:** Operational Readiness & Disaster Recovery
- **Severity:** Medium (P2)
- **Description:** The application relies on standard PostgreSQL/SQLite persistence without an automated background thread or scheduled cron task to execute periodic database snapshots and retention rotation.
- **Status:** **OPEN (P2 Operational Gap)**
- **Mitigation / Next Step:** Documented in operational readiness guide; scheduled for automated backup worker implementation in future operational phase.

---

### F-P5-04 — Single-Node ChromaDB Concurrency and Scaling
- **Category:** Storage & Scalability
- **Severity:** Medium (P3)
- **Description:** Finding memory utilizes an embedded ChromaDB instance persisting to local disk files (`.chroma/`). Under concurrent multi-mission workloads, lock contention could trigger read/write locks.
- **Status:** **OPEN (P3 Architectural Risk)**
- **Mitigation / Next Step:** For clustered or multi-worker deployments, transition ChromaDB from embedded mode to client-server mode (`HttpClient`).

---

### F-P6-01 — Observer Provider Network Leak in Test Harness
- **Category:** Test Harness Quality & Performance
- **Severity:** Medium
- **Description:** [`backend/tests/test_p13_attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p13_attack_chain.py) did not mock the observer model client, attempting real outbound network connections to external AI provider endpoints, causing 10-second test hangs.
- **Status:** **REMEDIATED & VERIFIED**
- **Evidence:** Implemented unittest mock patching on `backend.app.nexus.attack_chain.get_ai_service`. Test runtime reduced from 10.45s to 2.11s. Verified passing in automated test runner.

---

### F-P6-02 — In-Memory DAG Persistence Schema
- **Category:** Architecture Invariant
- **Severity:** Low (P5)
- **Description:** Investigation into whether `attack_chain.py` DAG nodes and edges require direct relational database tables or if JSON serialization via `state_serializer.py` is architecturally sufficient.
- **Status:** **VERIFIED BY DESIGN**
- **Evidence:** Analysis in Phase 6 confirmed that serializing the DAG into the `Mission.mission_state` JSON column maintains full state integrity while preserving atomic commit semantics.

---

### F-P6-03 — Chain Probe Scope Validation
- **Category:** Scope Enforcement
- **Severity:** Low (P4)
- **Description:** `chain_probe_step()` inside `attack_chain.py` generates probing steps based on graph transitions without internal CIDR/domain regex validation.
- **Status:** **MITIGATED DOWNSTREAM**
- **Evidence:** Confirmed that all probe steps generated by the attack chain pass through `ExecGate.validate_action()` before execution, guaranteeing scope enforcement downstream.

---

### F-P7-01 — Untested Auxiliary FastAPI Tool Routers
- **Category:** Attack Surface Exposure
- **Severity:** High (P2)
- **Description:** 35 FastAPI router files in [`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api/) containing 244 endpoints wrap CLI tools without automated unit tests.
- **Status:** **OPEN (P2 Attack Surface Gap)**
- **Next Step:** Implement comprehensive FastAPI TestClient suite asserting authentication, authorization, and input validation across all 244 endpoints.

---

### F-P7-02 — Frontend Absence of Automated Integration Verification
- **Category:** User Interface Reliability
- **Severity:** Medium (P3)
- **Description:** 64 React frontend components in [`cyberai-frontend/src/`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/) lack automated headless browser end-to-end integration tests in CI.
- **Status:** **OPEN (P3 Integration Gap)**
- **Next Step:** Introduce Playwright E2E integration test suite in CI.
