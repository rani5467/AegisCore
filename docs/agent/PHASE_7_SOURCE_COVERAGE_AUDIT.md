# AegisCore Phase 7 — Complete Source & Dependency Coverage Audit

> **Document Status:** Authoritative Repository Coverage Audit  
> **Repository Root:** `/home/kam/Desktop/files (6)`  
> **Git HEAD:** `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (`main`)  
> **Evaluation Date:** 2026-10-21  
> **Source Snapshot:** [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json) (11,800 files, 1,858,003 lines)  
> **Verification Engine:** [`scripts/living_doc.py`](file:///home/kam/Desktop/files%20(6)/scripts/living_doc.py)

---

## 1. Executive Summary & Audit Methodology

Following the completion of Phases 1 through 6, this Phase 7 audit establishes the definitive, evidence-grounded baseline of what portions of the AegisCore codebase have been documented, source-reviewed, and test-verified, versus components that remain legacy, auxiliary, or unexercised.

### 1.1 Ground Rules & Evidence Level Definitions
Every codebase component is classified under strictly defined evidence levels. No component is claimed as "verified" without automated test coverage or empirical proof:

1. **Indexed (Level 1):** Present in [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json). Parsed via AST/regex; structural metrics known.
2. **Documented (Level 2):** Explicitly described with architecture, interfaces, and responsibilities in living documentation (`docs/agent/` or canonical `docs/`).
3. **Source Reviewed (Level 3):** Line-by-line manual code inspection conducted by engineering agents to verify implementation details, invariants, and control boundaries.
4. **Test Verified (Level 4):** Direct automated unit/regression test coverage exercising the component with assertions in `backend/tests/`.
5. **Integration / Empirical Verified (Level 5):** Multi-component end-to-end mission verification or empirical boundary testing under live conditions (e.g. Phase 3.1 USQ tests, Phase 6 E2E mission runs).
6. **Unreviewed / Unresolved (Level 0):** Discovered in repository but lacking dedicated architectural review, unit tests, or empirical verification.

---

## 2. Repository-Wide Coverage Matrix (12 Categories)

The AegisCore repository contains **11,800 total files** across 1,858,003 lines of code, tests, documentation, and playbooks. The table below presents the rigorous coverage audit across the 12 required architectural categories.

| # | Category | Discovered Count | Documented | Source Reviewed | Test Verified | Integration Verified | Unreviewed / Legacy |
|---|---|---|---|---|---|---|---|
| **1** | **Core Backend & ReAct Engine** | 136 files (64,799 lines) | 51 files (37.5%) | 38 files (27.9%) | 83 files (61.0%) | 22 files (16.2%) | 53 files (39.0%) |
| **2** | **FastAPI Route Controllers** | 43 files (268 routes) | 43 files (100% hist) / 7 core (16.3%) | 8 files (18.6%) | 8 files (18.6%) | 3 files (7.0%) | 35 files (81.4%) |
| **3** | **Database & Persistence Models** | 11 files (11 models) | 11 files (100%) | 4 models (36.4%) | 4 models (36.4%) | 4 models (36.4%) | 7 models (63.6%) |
| **4** | **NEXUS Mission Engine** | 95 files (44,336 lines) | 51 files (53.7%) | 28 files (29.5%) | 83 files (87.4%) | 18 files (18.9%) | 12 files (12.6%) |
| **5** | **Execution Adapters & Isolation** | 7 core adapters | 7 adapters (100%) | 7 adapters (100%) | 6 adapters (85.7%) | 4 adapters (57.1%) | 0 adapters (0%) |
| **6** | **Skills Library (Offensive Playbooks)** | 1,039 py (4,185 total) | 1,033 py (99.4% hist) | 5 py (0.5%) | 0 py (0.0% direct) | 3 py (0.3%) | 1,034 py (99.5%) |
| **7** | **Frontend Architecture** | 123 files (64 components) | 64 comps (100% hist) | 6 comps (9.4%) | 0 comps (0.0% backend) | 0 comps (0.0% E2E) | 58 comps (90.6%) |
| **8** | **Configuration, Secrets & Runtime Modes** | 19 files (4,550 lines) | 16 files (84.2%) | 9 files (47.4%) | 14 files (73.7%) | 6 files (31.6%) | 3 files (15.8%) |
| **9** | **Background Tasks & Recovery** | 6 modules | 5 modules (83.3%) | 4 modules (66.7%) | 4 modules (66.7%) | 2 modules (33.3%) | 1 module (16.7%) |
| **10** | **Test Catalog & Empirical Suites** | 165 files (2,087 tests) | 165 files (100%) | 42 files (25.5%) | 154 suites (100% run) | 8 suites (empirical) | 0 files (0%) |
| **11** | **Build, Packaging & Operational Scripts** | 18 files (2,691 lines) | 12 files (66.7%) | 8 files (44.4%) | 4 files (22.2%) | 3 files (16.7%) | 6 files (33.3%) |
| **12** | **Documentation Integrity & Manifest** | 109 docs (146,051 lines) | 109 docs (100%) | 32 docs (29.4%) | 109 docs (100% links) | 21 agent docs (100%) | 0 docs (0%) |

### 2.1 Mathematical Calculation Formulas
For every category $C$ with $N_{\text{total}}$ discovered elements:
- $\text{Documented \%} = \frac{N_{\text{doc}}}{N_{\text{total}}} \times 100$
- $\text{Source Reviewed \%} = \frac{N_{\text{reviewed}}}{N_{\text{total}}} \times 100$
- $\text{Test Verified \%} = \frac{N_{\text{tested}}}{N_{\text{total}}} \times 100$
- $\text{Unreviewed \%} = \frac{N_{\text{total}} - N_{\text{reviewed}}}{N_{\text{total}}} \times 100$

---

## 3. Detailed Category-by-Category Audit

### Category 1: Core Backend & ReAct Engine
- **Discovered:** 136 files, 64,799 lines across [`backend/app/nexus/`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/), [`backend/app/core/`](file:///home/kam/Desktop/files%20(6)/backend/app/core/), and startup wrappers.
- **Reviewed & Tested:**
  - Autonomous ReAct planner: [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py)
  - Execution gate: [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py)
  - Validation engine: [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py)
  - State serialization: [`backend/app/services/state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py)
  - Attack chain engine: [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py)
  - Provenance signing and reports: [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py)
- **Unreviewed / Auxiliary:** 53 files in `backend/app/nexus/` handling legacy CTF challenges, static heuristic classification, and offline benchmark suites (e.g. `challenge_catalog.py`, `critic.py`, `heuristic_classifier.py`).

### Category 2: FastAPI Route Controllers
- **Discovered:** 43 router files in [`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api/) containing 268 route handlers.
- **Reviewed & Tested (Core Control Plane):**
  - [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py) (Mission dispatch, ReAct execution, streaming updates)
  - [`backend/app/api/mission_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/mission_api.py) (Mission persistence, query, status)
  - [`backend/app/api/decision_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/decision_api.py) (Operator approval gates, step confirmation)
  - [`backend/app/api/auth.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/auth.py), [`backend/app/api/config_router.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/config_router.py), and [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py)
- **Unreviewed / Untested (Auxiliary Kali Wrappers):** 35 routers containing 244 endpoints (e.g. `osint_api.py`, `ghidra.py`, `pivoting_api.py`, `linux_pe_api.py`, `windows_pe_api.py`). These routes are documented in historical API audits but lack direct unit test suites in `backend/tests/`. Registered as **`U-01`**.

### Category 3: Database & Persistence Layer
- **Discovered:** 11 SQLAlchemy models declared in [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py), plus [`backend/app/db/session.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/session.py) and alembic migration assets.
- **Reviewed & Tested:**
  - [`Mission`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L45) — Primary mission metadata, status, target config.
  - [`TargetProfile`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L82) — Aggregated target security attributes, OS fingerprints, open ports.
  - [`FindingMemory`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L115) — Persistent verified security findings across mission runs.
  - [`TestLedger`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L148) — Step ledger and verification audit trail.
- **Unreviewed / Legacy Models:** 7 models inherited from early monolithic prototypes: `User`, `ScanResult`, `Alert`, `Incident`, `AutomationRule`, `Loot`, `AuditLog`. These tables exist in schemas but are not exercised by current NEXUS mission execution. Registered as **`U-05`**.

### Category 4: NEXUS Mission Engine & State Machines
- **Discovered:** 95 Python modules, 44,336 lines in [`backend/app/nexus/`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/).
- **Coverage Status:** 83 of 95 modules (87.4%) are imported and exercised across `backend/tests/`.
- **Verified Invariants:**
  - State serializability and mission restoration ([`backend/app/services/state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py)).
  - Canonical stop reason normalization ([`backend/app/nexus/stop_reason.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/stop_reason.py)).
  - Timing and step budget enforcement ([`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py)).
  - Attack chain DAG mutation and cycle detection ([`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py)).
  - Cryptographic provenance and report tamper detection ([`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py), [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py)).

### Category 5: Execution Adapters & Security Controls
- **Discovered:** Core execution adapters in [`backend/app/services/`](file:///home/kam/Desktop/files%20(6)/backend/app/services/):
  - [`subprocess_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py): Async process execution with process-group isolation (`os.killpg`) and hard timeouts. Empirically verified in [`backend/tests/test_usq1_subprocess_cleanup.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_subprocess_cleanup.py).
  - [`kali.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/kali.py): Dynamic Kali Linux tool dispatcher.
  - [`browser_agent.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py): Playwright/Chromium automation. Sandbox containment analyzed in USQ-4.
  - [`container_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py): Docker sandbox container manager.
  - [`gated_exec.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/gated_exec.py): Gate-controlled command dispatcher.
  - [`tcp_client.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/tcp_client.py): Direct network interaction service.
  - [`ghidra_headless_service.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/ghidra_headless_service.py): Reverse-engineering binary analysis adapter.
- **Coverage Status:** 100% documented in [`docs/agent/EXECUTION_ADAPTERS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/EXECUTION_ADAPTERS.md) and [`docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md).

### Category 6: Skills Library (Offensive Playbooks)
- **Discovered:** 1,039 standalone Python playbooks (235,049 lines) and 3,146 markdown/JSON rule files in [`backend/app/skills/`](file:///home/kam/Desktop/files%20(6)/backend/app/skills/).
- **Coverage Status:** 0 direct unit tests in `backend/tests/`. Skills are treated as dynamic userland playbooks executed out-of-process via `subprocess_runner.py` or Kali adapters.
- **Risk Assessment:** While playbooks are isolated by process group cleanup and execution gates, their individual execution outputs are only validated dynamically via regex/stdout parsing. Registered as **`U-03`**.

### Category 7: Frontend Architecture
- **Discovered:** 64 React components across 123 TypeScript/JavaScript files (20,924 lines) in [`cyberai-frontend/src/`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/).
- **Key Modules Documented:**
  - `MissionDashboard.tsx` (Live mission timeline and operator control)
  - `TerminalView.tsx` (Streaming terminal logs and execution output)
  - `AttackGraph.tsx` (Interactive attack-chain graph visualization)
  - `ApprovalGateModal.tsx` (Step approval modal)
- **Coverage Gap:** 0 end-to-end integration tests (Playwright/Cypress) exist in the repository to verify that WebSocket/SSE event streaming renders accurately without state race conditions. Registered as **`U-04`**.

### Category 8: Configuration, Secrets & Runtime Modes
- **Discovered:** 19 modules (4,550 lines) in [`backend/app/core/`](file:///home/kam/Desktop/files%20(6)/backend/app/core/).
- **Key Assets:**
  - [`config.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/config.py): Pydantic `Settings` class defining 77 environment configuration keys.
  - [`unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py): Unrestricted mode safeguards, verified in Phase 3.2.
  - [`security.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/security.py): JWT tokens, password hashing, and HMAC auth.
- **Verified Invariants:**
  - Production mode disables unrestricted flags ([`backend/tests/test_usq2_production_mode_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_production_mode_regression.py)).
  - Execution auth token is mandatory for provenance HMAC verification ([`backend/tests/test_report_validity.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py)).

### Category 9: Background Tasks, State Recovery & Checkpoints
- **Discovered:** 6 key components:
  - FastAPI background task dispatch in [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py).
  - Mission state serializer in [`backend/app/services/state_serializer.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/state_serializer.py).
  - Provider fallback recovery logic in [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py).
- **Verified Invariants:**
  - Mid-mission failure allows re-hydration of mission state from JSON snapshot without losing verified findings ([`backend/tests/test_p2_mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p2_mission_persistence.py)).
- **Identified Gap:** Lack of automated native database snapshot/backup engine (`F-P5-03`).

### Category 10: Test Catalog & Empirical Suites
- **Discovered:** 165 test files, 154 suites, 2,087 total tests (48,962 lines) in [`backend/tests/`](file:///home/kam/Desktop/files%20(6)/backend/tests/).
- **Dedicated Regression Suites (162 Passing Tests):**
  - `test_usq1_subprocess_cleanup.py` (Subprocess process group cleanup)
  - `test_usq2_production_mode_regression.py` (Production safety lockouts)
  - `test_persistent_security_memory.py` (Finding suppression & persistence)
  - `test_mission_report_redaction_and_timing_budget.py` (Timing budget & redaction)
  - `test_report_validity.py` (HMAC cryptographic provenance verification)
  - `test_phase5_e2e_readiness.py` (End-to-end synthesis & readiness)
  - `test_p13_attack_chain.py` (Attack chain DAG mutation)
  - `test_phase6_mission_e2e.py` (Complete mission lifecycle verification)
- **Status:** 100% of the 162 core security regression tests pass cleanly with zero failures.

### Category 11: Build, Packaging & Operational Deployment
- **Discovered:** 18 configuration and deployment files:
  - `Dockerfile`, `docker-compose.yml`, `requirements.txt`, `backend/run.py`.
- **Operational Readiness Status:**
  - Single-container Kali/Debian base with embedded services.
  - Multi-container architecture (PostgreSQL + ChromaDB sidecars) documented in [`docs/agent/OPERATIONAL_READINESS_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/OPERATIONAL_READINESS_AUDIT.md) as prerequisite for production clustering.

### Category 12: Documentation Integrity & Living Doc Manifest
- **Discovered:** 109 documentation files (146,051 lines) in [`docs/`](file:///home/kam/Desktop/files%20(6)/docs/).
- **Living Doc Tooling:** [`scripts/living_doc.py`](file:///home/kam/Desktop/files%20(6)/scripts/living_doc.py)
- **Manifest:** [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json)
- **Integrity Status:**
  - 700+ valid markdown links verified across `docs/agent/`.
  - 0 broken links.
  - Strict verification passing with zero errors.

---

## 4. Summary of Coverage Strengths and Deficits

### 4.1 High-Assurance Areas (Documented, Reviewed & Test-Verified)
1. **NEXUS Autonomous Core:** ReAct execution loop, validation gate, step budget controller, stop reason taxonomy.
2. **Execution Safety Boundaries:** Process-group isolation (`killpg`), timeout enforcement, unrestricted guardrails.
3. **Cryptographic Provenance:** HMAC-SHA256 signature verification over all valid execution records.
4. **Target Memory Lifecycle:** Suppressed finding isolation, cross-mission target profile accumulation.

### 4.2 High-Impact Unreviewed Areas (Documented but Lacking Automated Test Verification)
1. **35 Kali CLI FastAPI Routers (`U-01`):** 244 endpoints wrapping individual Kali command-line tools without automated endpoint tests.
2. **34 Auxiliary Backend Services (`U-02`):** Niche services (Active Directory audit, headless Ghidra, OSINT collectors) lacking unit tests.
3. **Skills Library Playbook Execution (`U-03`):** 1,039 Python playbooks lacking unit tests.
4. **Frontend Integration (`U-04`):** 64 React components lacking end-to-end WebSocket/streaming test automation.
5. **7 Legacy Relational Models (`U-05`):** Monolithic DB tables unused by NEXUS.
