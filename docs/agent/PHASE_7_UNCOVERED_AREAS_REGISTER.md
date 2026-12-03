# AegisCore Phase 7 — Uncovered and Insufficiently Understood Areas Register

> **Document Status:** Authoritative Architectural Deficit & Uncovered Areas Register  
> **Repository Root:** `/home/kam/Desktop/files (6)`  
> **Git HEAD:** `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (`main`)  
> **Evaluation Date:** 2026-10-21  
> **Associated Master Findings:** [`PHASE_7_MASTER_FINDINGS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md)

---

## 1. Overview & Evaluation Methodology

This register provides an exhaustive, evidence-grounded inventory of all components, modules, and interfaces within AegisCore that currently lack complete architectural review, dedicated automated unit test coverage, or empirical verification.

Each uncovered area is assigned an identifier (`U-01` through `U-06`), prioritized according to its operational and security risk, and paired with explicit acceptance criteria for future phases.

---

## 2. Summary Table of Uncovered Areas

| ID | Title & Subsystem | Scope / Discovered Count | Current Evidence Level | Risk & Blast Radius | Priority |
|---|---|---|---|---|---|
| **U-01** | **Untested Auxiliary FastAPI Tool Routers** | 35 router files, 244 endpoints | Indexed & Documented (Hist) | Unauthenticated execution / command injection risk | **P2** |
| **U-02** | **Auxiliary Backend Service Modules** | 34 service files (~10k lines) | Indexed & Documented (Hist) | Silent runtime exceptions in niche audit flows | **P3** |
| **U-03** | **Skills Library Out-of-Process Execution** | 1,039 Python scripts, 3,146 rules | Indexed & Documented (Hist) | Subprocess syntax errors / regex parsing failure | **P3** |
| **U-04** | **Frontend End-to-End & Streaming Integration** | 64 React components, 123 TS/JS files | Indexed & Documented (Hist) | UI state race conditions on WebSocket SSE events | **P3** |
| **U-05** | **Legacy Relational Database Models** | 7 models ([`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py)) | Indexed | Schema drift / orphaned legacy tables | **P4** |
| **U-06** | **ChromaDB Vector Store Backup & Concurrency** | Local `.chroma/` persistence | Test Verified (Single Thread) | Data corruption under concurrent missions | **P3** |

---

## 3. Detailed Uncovered Area Profiles

---

### U-01 — Untested Auxiliary FastAPI Tool Routers

- **Subsystem:** Ingress & Control Plane ([`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api/))
- **Files Involved:**  
  35 router files including:  
  - [`osint_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/osint_api.py)
  - [`ghidra.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ghidra.py)
  - [`pivoting_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/pivoting_api.py)
  - [`linux_pe_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/linux_pe_api.py)
  - [`windows_pe_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/windows_pe_api.py)
  - [`wireless_iot_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/wireless_iot_api.py)
  - [`container_security_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/container_security_api.py)
  *(and 28 additional tool-specific routers)*
- **Current Evidence Level:** **Indexed & Documented (Historical)**  
  These routers are documented in historical audits (`docs/V51_API_ROUTER_AUDIT.md`) and declared in `backend/app/main.py`. However, they have **0 unit test suites** in `backend/tests/`.
- **Missing Evidence:**  
  - No automated route status code verification (`200 OK`, `401 Unauthorized`, `422 Unprocessable Entity`).
  - No automated validation of parameter sanitization and shell escaping for user-supplied target arguments.
  - No automated authentication/authorization middleware verification across individual tool routes.
- **Risk Analysis:**  
  If the backend application is exposed without an upstream API gateway enforcing strict authentication, these endpoints could permit unauthenticated callers to execute arbitrary Kali tools or inject unauthorized target parameters.
- **Recommended Action (Phase 8):**  
  Implement a parameterized FastAPI TestClient suite (`test_auxiliary_routers.py`) under `backend/tests/` that sends mock requests to all 244 endpoints, asserting authentication enforcement, 401 on missing tokens, and schema conformance.
- **Acceptance Criteria:**  
  100% of the 35 auxiliary router files are tested for authentication refusal and input validation under automated CI.

---

### U-02 — Auxiliary Backend Service Modules

- **Subsystem:** Execution Services ([`backend/app/services/`](file:///home/kam/Desktop/files%20(6)/backend/app/services/))
- **Files Involved:**  
  34 auxiliary service files (~10,000 lines), including:  
  - [`ad_security.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/ad_security.py) (Active Directory enumeration)
  - [`ghidra_headless_service.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/ghidra_headless_service.py) (Headless Ghidra decompilation)
  - [`osint_suite.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/osint_suite.py) (Open-source intelligence scraping)
  - [`wireless_iot.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/wireless_iot.py) (Wireless and IoT auditing)
  - [`cloud_security.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/cloud_security.py)
- **Current Evidence Level:** **Indexed & Documented (Historical)**
- **Missing Evidence:**  
  - No unit tests asserting mock binary responses or handling missing external CLI dependencies (e.g., Ghidra install path missing, Aircrack-ng not installed).
- **Risk Analysis:**  
  If a NEXUS mission selects an auxiliary tool requiring an uninstalled external binary, unhandled `FileNotFoundError` or timeout exceptions could abort the mission if not cleanly trapped by the execution gate.
- **Recommended Action (Phase 8):**  
  Add mock-backed unit test suites verifying graceful failure and fallback mechanisms when required binaries are absent.
- **Acceptance Criteria:**  
  All 34 auxiliary services report clean `CapabilityUnavailable` or typed exceptions rather than unhandled Python tracebacks.

---

### U-03 — Skills Library Out-of-Process Execution

- **Subsystem:** Offensive Skills Library ([`backend/app/skills/`](file:///home/kam/Desktop/files%20(6)/backend/app/skills/))
- **Files Involved:**  
  1,039 Python scripts (235,049 lines), 3,146 markdown/JSON data files.
- **Current Evidence Level:** **Indexed & Documented (Historical)**
- **Missing Evidence:**  
  - 0 unit tests directly import and execute individual skill scripts.
  - Skills are executed via CLI arguments through `subprocess_runner.py` or Kali dispatcher.
- **Risk Analysis:**  
  Syntax errors, breaking Python 3.12 compatibility changes, or unexpected CLI flag variations could exist in niche playbooks without triggering any existing CI test failures.
- **Recommended Action (Phase 8):**  
  Implement a static AST linter and dry-run syntax validation test (`test_skills_syntax_and_schemas.py`) across all 1,039 scripts to guarantee zero syntax errors, valid shebangs, and valid argument parsers.
- **Acceptance Criteria:**  
  Automated script validates that all 1,039 skill scripts compile cleanly via `py_compile` and exhibit expected CLI `--help` flags.

---

### U-04 — Frontend End-to-End & Streaming Integration

- **Subsystem:** User Interface Plane ([`cyberai-frontend/src/`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/))
- **Files Involved:**  
  64 React components, 123 TypeScript/JavaScript files including `MissionDashboard.tsx`, `TerminalView.tsx`, `AttackGraph.tsx`.
- **Current Evidence Level:** **Indexed & Documented (Historical)**
- **Missing Evidence:**  
  - No headless browser tests (Playwright, Cypress, Puppeteer) verifying real-time WebSocket/SSE event stream consumption.
  - No automated visual regression testing.
- **Risk Analysis:**  
  High-frequency event bursts from multi-step missions could overwhelm the React DOM or cause race conditions in the local component state, freezing the operator dashboard while the backend continues executing.
- **Recommended Action (Phase 8):**  
  Introduce an automated Playwright E2E test harness that spins up a mock mission backend and asserts that the UI accurately reflects mission progress, terminal output, and DAG node updates.
- **Acceptance Criteria:**  
  Playwright test passes in headless CI, validating approval gate interaction and log rendering.

---

### U-05 — Legacy Relational Database Models

- **Subsystem:** Database Persistence ([`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py))
- **Files Involved:**  
  7 legacy SQLAlchemy models:  
  - `User`
  - `ScanResult`
  - `Alert`
  - `Incident`
  - `AutomationRule`
  - `Loot`
  - `AuditLog`
- **Current Evidence Level:** **Indexed**
- **Missing Evidence:**  
  - No active NEXUS mission flows read or write to these 7 tables.
  - No automated foreign-key cascade tests.
- **Risk Analysis:**  
  Schema drift between Alembic migration versions and actual deployed database instances. Maintenance overhead for unused database columns.
- **Recommended Action (Phase 8):**  
  Formally deprecate or reconcile these models. Either integrate them into the canonical `docs/agent/MEMORY_DATA_MODEL.md` or create a database migration isolating them into a legacy schema.
- **Acceptance Criteria:**  
  Architectural decision record (ADR) published documenting whether these models are retained for multi-tenant enterprise features or slated for removal.

---

### U-06 — ChromaDB Vector Store Concurrency & Backup Mechanism

- **Subsystem:** Persistent Knowledge Retrieval ([`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py))
- **Files Involved:**  
  [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py), ChromaDB embedding directory.
- **Current Evidence Level:** **Test Verified (Single Thread)**
- **Missing Evidence:**  
  - No automated concurrency stress tests under multi-process or high-throughput mission execution.
  - No native database backup snapshot integration (`F-P5-03`, `F-P5-04`).
- **Risk Analysis:**  
  Under concurrent missions, local lock contention in embedded ChromaDB could lead to database locking errors or corrupt index files.
- **Recommended Action (Phase 8):**  
  Implement multi-threaded concurrency tests for finding insertion and retrieval, and document ChromaDB client/server network deployment for production clustering.
- **Acceptance Criteria:**  
  Stress test with 10 concurrent threads completes with zero database lock exceptions.
