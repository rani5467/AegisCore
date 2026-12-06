# AegisCore Canonical Agent Entry Point

> **Authoritative Entry Point for Autonomous & Human Engineering Agents**  
> *Last Verified*: 2026-10-21  
> *Repository Root*: `/home/kam/Desktop/files (6)`  
> *System Framework*: FastAPI (Python 3.13) + React / TypeScript  

---

## 1. Welcome to AegisCore

AegisCore is an autonomous security intelligence and operations platform designed for penetration testing, CTF solving, vulnerability research, and continuous defensive auditing. It incorporates strict security boundaries ([`ExecGate`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2204-L2270)), deterministic validation and HMAC signing ([`validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py)), persistent security memory ([`security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py)), and multi-provider LLM routing ([`provider_router.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/provider_router.py)).

This canonical index provides the primary navigational foundation for any agent working on this codebase.

---

## 2. Where to Find Current Project State

Before taking any actions, agents must inspect the current project state:

1. **Repository Snapshot & Manifest**:
   - Manifest path: [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json)
   - Contains indexed counts, hashes, symbol rosters (12,800+ callables), 268 FastAPI routes, 11 SQLAlchemy models, and 64 React components.
2. **Living Documentation Foundation**:
   - Foundation Guide: [`docs/LIVING_DOCUMENTATION_FOUNDATION.md`](file:///home/kam/Desktop/files%20(6)/docs/LIVING_DOCUMENTATION_FOUNDATION.md)
   - Documents the schema, validation contracts, exclusion sets, and change-detection mechanics.
3. **Audit History & Hardening Records**:
   - Phase 1 Baseline Audit: Task Artifact `PHASE_1_LIVING_DOCUMENTATION_AUDIT.md`
   - Phase 1.1 Tooling Hardening: Task Artifact `PHASE_1_1_VALIDATION_AND_HARDENING_REPORT.md`
   - Phase 2 Execution Architecture: Task Artifact `PHASE_2_EXECUTION_ARCHITECTURE_REPORT.md`
   - Phase 3 Adapters & Trust Boundaries: Task Artifact `PHASE_3_EXECUTION_ADAPTERS_REPORT.md`
   - Phase 3.1 Empirical Risk Verification: Task Artifact `PHASE_3_1_EMPIRICAL_RISK_VERIFICATION_REPORT.md`
   - Phase 3.2 Security Remediation: Task Artifact `PHASE_3_2_SECURITY_REMEDIATION_REPORT.md`
   - Phase 4 Memory Architecture: Task Artifact `PHASE_4_MEMORY_ARCHITECTURE_REPORT.md`
   - Phase 5 Synthesis & Readiness: Task Artifact `PHASE_5_SYNTHESIS_AND_READINESS_REPORT.md`
   - Phase 6 End-to-End Verification: Task Artifact `PHASE_6_MISSION_VERIFICATION_REPORT.md`
   - Phase 7 Repository Coverage Audit: Task Artifact `PHASE_7_COVERAGE_AUDIT_REPORT.md`
   - Phase 7 Source Coverage Audit: [`docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md)
   - Phase 7 Dependency & Blast Radius Guide: [`docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md)
   - Phase 7 Uncovered Areas Register: [`docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md)
   - Phase 7 Master Findings Register: [`docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md)
   - Phase 8 Implementation & Verification: [`docs/agent/PHASE_8_IMPLEMENTATION_AND_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_IMPLEMENTATION_AND_VERIFICATION.md)
   - Phase 8 Coverage Gate Specification: [`docs/agent/PHASE_8_COVERAGE_GATE_SPECIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_COVERAGE_GATE_SPECIFICATION.md)
   - Phase 8 Auxiliary Router Test Status: [`docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md)
   - Phase 8 Skill Validation Status: [`docs/agent/PHASE_8_SKILL_VALIDATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_SKILL_VALIDATION_STATUS.md)
   - Phase 8 Frontend Verification Status: [`docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md)
   - Phase 8 Remaining Gaps Register: [`docs/agent/PHASE_8_REMAINING_GAPS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_REMAINING_GAPS_REGISTER.md)
   - Phase 8 CI Gate Workflow: [`.github/workflows/documentation-and-coverage-gates.yml`](file:///home/kam/Desktop/files%20(6)/.github/workflows/documentation-and-coverage-gates.yml)
   - Phase 8 Documentation Automation Plan: [`docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md)
   - Phase 9 Final Audit Report: [`docs/agent/PHASE_9_FINAL_AUDIT_REPORT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_FINAL_AUDIT_REPORT.md)
   - Phase 9 Master Status Matrix: [`docs/agent/PHASE_9_MASTER_STATUS_MATRIX.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_MASTER_STATUS_MATRIX.md)
   - Phase 9 Release Readiness: [`docs/agent/PHASE_9_RELEASE_READINESS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_RELEASE_READINESS.md)
   - Phase 9 Verification Results: [`docs/agent/PHASE_9_VERIFICATION_RESULTS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_VERIFICATION_RESULTS.md)
   - Release Remediation Sprint Report: [`docs/agent/REMEDIATION_SPRINT_REPORT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/REMEDIATION_SPRINT_REPORT.md)
   - Release Remediation Verification Results: [`docs/agent/REMEDIATION_VERIFICATION_RESULTS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/REMEDIATION_VERIFICATION_RESULTS.md)
   - Release Remediation Deployment Guide: [`docs/agent/REMEDIATION_DEPLOYMENT_GUIDE.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/REMEDIATION_DEPLOYMENT_GUIDE.md)
   - Release Acceptance Registry: [`docs/RELEASE_ACCEPTANCE_REGISTRY.json`](file:///home/kam/Desktop/files%20(6)/docs/RELEASE_ACCEPTANCE_REGISTRY.json)
   - Release Acceptance Report: [`docs/RELEASE_ACCEPTANCE_REPORT.md`](file:///home/kam/Desktop/files%20(6)/docs/RELEASE_ACCEPTANCE_REPORT.md)
   - Release Blockers Register: [`docs/RELEASE_BLOCKERS.md`](file:///home/kam/Desktop/files%20(6)/docs/RELEASE_BLOCKERS.md)
   - Operations Runbook: [`docs/OPERATIONS_RUNBOOK.md`](file:///home/kam/Desktop/files%20(6)/docs/OPERATIONS_RUNBOOK.md)
   - Operational Readiness Audit: [`docs/agent/OPERATIONAL_READINESS_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/OPERATIONAL_READINESS_AUDIT.md)

---

## 3. Architecture Overview & Subsystem Navigation

AegisCore is partitioned into five distinct architectural layers:

```
                            ┌────────────────────────────────────────┐
                            │        Web UI & Operator Clients       │
                            │  (cyberai-frontend React / TypeScript) │
                            └───────────────────┬────────────────────┘
                                                │ REST / WebSocket
                                                ▼
                            ┌────────────────────────────────────────┐
                            │          FastAPI Control Plane         │
                            │          (backend/app/api/)            │
                            └───────────────────┬────────────────────┘
                                                │
                                                ▼
                            ┌────────────────────────────────────────┐
                            │         NEXUS Execution Engine         │
                            │         (backend/app/nexus/)           │
                            │  Planner, WorkItems, Validation, ReAct │
                            └─────────┬───────────────────┬──────────┘
                                      │                   │
                                      ▼                   ▼
    ┌────────────────────────────────────────┐     ┌─────────────────────────────────┐
    │          Security Policy Gate          │     │        Supporting Services      │
    │         (backend/app/core/)            │     │     (backend/app/services/)     │
    │ ExecGate, UrlPolicy, ProcessIsolation │     │ TargetResolver, SecurityMemory, │
    └──────────────────┬─────────────────────┘     │ ProviderRouter, ContainerRunner │
                       │                           └─────────────────────────────────┘
                       ▼
    ┌────────────────────────────────────────┐
    │     Execution Adapters / Tooling       │
    │ (local_http_fetch, Docker, Kali CLIs)  │
    └────────────────────────────────────────┘
```

### Subsystem Directory Map

| Subsystem | Directory Path | Primary Purpose | Authoritative Documentation |
| :--- | :--- | :--- | :--- |
| **Control Plane & API** | [`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api/) | FastAPI routing, auth middleware, chat endpoints, WebSocket event streams | [`docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md) |
| **NEXUS Mission Engine** | [`backend/app/nexus/`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/) | Autonomous ReAct loops, planning, objective evaluation, proof-grade validation | [`docs/agent/NEXUS_EXECUTION_FLOW.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/NEXUS_EXECUTION_FLOW.md) |
| **Isolation & Trust Boundaries** | [`backend/app/core/`](file:///home/kam/Desktop/files%20(6)/backend/app/core/) | Request validation, risk classification, argument parsing, path sandbox | [`docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md) |
| **Execution Isolation Risks (USQ)**| [`docs/agent/USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md) | Empirical tests, reproduction traces, and remediation designs for USQ-1..4 | [`docs/agent/USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md) |
| **Execution Adapters** | [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150-L2202) | In-process HTTP, Docker sandbox, CDP browser, TCP sockets, Kali CLI | [`docs/agent/EXECUTION_ADAPTERS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/EXECUTION_ADAPTERS.md) |
| **Core Services** | [`backend/app/services/`](file:///home/kam/Desktop/files%20(6)/backend/app/services/) | Persistence, memory profiles, LLM fallback routing, container sandbox | [`docs/agent/MEMORY_ARCHITECTURE.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_ARCHITECTURE.md) |
| **Synthesis & Reporting** | [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py) | Monotonic finding synthesis, 5-tier verification, SARIF export | [`docs/agent/REPORTING_AND_OPERATOR_CONTRACTS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/REPORTING_AND_OPERATOR_CONTRACTS.md) |
| **Operational Infrastructure** | [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py) | Boot-time reconciliation, health heartbeats, production Alembic | [`docs/agent/OPERATIONAL_READINESS_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/OPERATIONAL_READINESS_AUDIT.md) |
| **End-to-End Mission Verification** | [`docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md) | 12 discrete lifecycle transitions, state mutations, and empirical traces | [`docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md) |
| **Attack-Chain Hardening** | [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py) | In-memory DAG, cycle-free traversal, evidence backing, and confidence damping | [`docs/agent/PHASE_6_ATTACK_CHAIN_HARDENING.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_ATTACK_CHAIN_HARDENING.md) |
| **Source Coverage Audit** | [`docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md) | Evidence-grounded coverage analysis across all 12 architectural categories | [`docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md) |
| **Blast Radius & Dependencies** | [`docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md) | System call topology, cross-subsystem caller graphs, blast radiuses | [`docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md) |
| **Uncovered Areas Register** | [`docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md) | Registry of unexercised routers, auxiliary services, and test gaps | [`docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md) |
| **Master Findings Register** | [`docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md) | 13-item consolidated register of security remediations, gaps, and debt | [`docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md) |
| **Phase 8 Automation Plan** | [`docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md) | Architecture blueprint for continuous AST synchronization and CI gates | [`docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md) |
| **Phase 8 Implementation Report** | [`docs/agent/PHASE_8_IMPLEMENTATION_AND_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_IMPLEMENTATION_AND_VERIFICATION.md) | Incremental scan engine, atomic writes, PR gates, verification | [`docs/agent/PHASE_8_IMPLEMENTATION_AND_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_IMPLEMENTATION_AND_VERIFICATION.md) |
| **Phase 8 Gate Specification** | [`docs/agent/PHASE_8_COVERAGE_GATE_SPECIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_COVERAGE_GATE_SPECIFICATION.md) | Gate definitions, exit codes, commands, pre-commit and CI | [`docs/agent/PHASE_8_COVERAGE_GATE_SPECIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_COVERAGE_GATE_SPECIFICATION.md) |
| **Auxiliary Router Test Status** | [`docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md) | 25 mock-backed router tests, 260 protected routes, auth isolation | [`docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_AUXILIARY_ROUTER_TEST_STATUS.md) |
| **Skills Static Validation** | [`docs/agent/PHASE_8_SKILL_VALIDATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_SKILL_VALIDATION_STATUS.md) | 1,039 playbooks AST compilation status, DefectDojo syntax defect | [`docs/agent/PHASE_8_SKILL_VALIDATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_SKILL_VALIDATION_STATUS.md) |
| **Frontend Test Status** | [`docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md) | 73 Vitest component and reducer tests passing in 10s | [`docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md) |
| **Remaining Gaps Register** | [`docs/agent/PHASE_8_REMAINING_GAPS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_REMAINING_GAPS_REGISTER.md) | Reconciled technical debt register post Phase 8 | [`docs/agent/PHASE_8_REMAINING_GAPS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_REMAINING_GAPS_REGISTER.md) |
| **Phase 9 Final Audit Report** | [`docs/agent/PHASE_9_FINAL_AUDIT_REPORT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_FINAL_AUDIT_REPORT.md) | Authoritative final consistency, security assurance, and release audit | [`docs/agent/PHASE_9_FINAL_AUDIT_REPORT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_FINAL_AUDIT_REPORT.md) |
| **Phase 9 Status Matrix** | [`docs/agent/PHASE_9_MASTER_STATUS_MATRIX.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_MASTER_STATUS_MATRIX.md) | Complete 17-item master status matrix with stable IDs and evidence | [`docs/agent/PHASE_9_MASTER_STATUS_MATRIX.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_MASTER_STATUS_MATRIX.md) |
| **Release Readiness Assessment** | [`docs/agent/PHASE_9_RELEASE_READINESS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_RELEASE_READINESS.md) | Operating-mode verdicts across 6 deployment environments | [`docs/agent/PHASE_9_RELEASE_READINESS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_RELEASE_READINESS.md) |
| **Phase 9 Verification Results** | [`docs/agent/PHASE_9_VERIFICATION_RESULTS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_VERIFICATION_RESULTS.md) | Command logs, durations, and empirical test battery results | [`docs/agent/PHASE_9_VERIFICATION_RESULTS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_9_VERIFICATION_RESULTS.md) |
| **Database & Models** | [`backend/app/db/`](file:///home/kam/Desktop/files%20(6)/backend/app/db/) | SQLAlchemy models (11 core tables), SQLite session management | [`docs/agent/MEMORY_DATA_MODEL.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_DATA_MODEL.md) |
| **Frontend UI** | [`cyberai-frontend/`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/) | React SPA, Vite build, live WebSocket terminal, tactical HUD | [`docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_FRONTEND_VERIFICATION_STATUS.md) |
| **Living Doc Tooling**| [`scripts/living_doc.py`](file:///home/kam/Desktop/files%20(6)/scripts/living_doc.py) | Snapshot generation, AST extraction, documentation verification | [`docs/LIVING_DOCUMENTATION_FOUNDATION.md`](file:///home/kam/Desktop/files%20(6)/docs/LIVING_DOCUMENTATION_FOUNDATION.md) |

---

## 4. How to Navigate Symbols, Callers, and Dependencies

### Locating Functions, Classes, and Callers
1. **Query the Extracted Manifest**:
   The manifest file [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json) contains pre-extracted Python AST symbols:
   ```bash
   # Search for a symbol in the snapshot
   python3 -c "
   import json
   snap = json.load(open('docs/.manifest/repository_snapshot.json'))
   for s in snap['symbols']:
       if 'run_mission' in s['name']:
           print(s['qualified_name'], s['file_path'], s['line_number'])
   "
   ```
2. **Consult Core Symbol Catalog**:
   Read [`docs/agent/CORE_SYMBOLS_AND_DEPENDENCIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/CORE_SYMBOLS_AND_DEPENDENCIES.md) for bi-directional call graphs, caller/callee links, and blast radiuses for critical functions.
3. **Ripgrep / Grep Search**:
   Use targeted grep within `backend/app`:
   ```bash
   grep -rn "def run_mission" backend/app/
   grep -rn "run_mission(" backend/app/
   ```

### Finding Related Routes, Tests, Models, and Security Rules
- **API Routes**: Search `backend/app/api/` or inspect the `routes` list in `docs/.manifest/repository_snapshot.json`.
- **Database Models**: Inspect [`backend/app/db/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py) (11 SQLAlchemy tables).
- **Security Rules**: Inspect [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) (risk classes, tool allowlists, argument regexes) and [`backend/app/core/url_policy.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py).
- **Unit and Regression Tests**: Inspect [`backend/tests/`](file:///home/kam/Desktop/files%20(6)/backend/tests/). All test files follow `test_<phase_or_subsystem>.py`.

---

## 5. How to Determine Whether Documentation is Current

Never assume documentation is up to date without verification. Use `scripts/living_doc.py`:

1. **Check Drift Status**:
   ```bash
   python3 scripts/living_doc.py status
   ```
   *Reports how many files have been added, deleted, or modified since the last snapshot.*

2. **Inspect File Differences**:
   ```bash
   python3 scripts/living_doc.py diff
   ```
   *Displays granular file-level changes and identifies which AST symbols or routes were altered.*

3. **Verify Integrity and Broken Links**:
   ```bash
   python3 scripts/living_doc.py verify --strict
   ```
   *Validates JSON schema, file hashes, symbol consistency, and tests all markdown hyperlinks for broken paths.*

---

## 6. Authoritative Documentation by Topic

When reconciling conflicting documentation or investigating specific subsystems, treat documents in this hierarchy:

| Topic | Authoritative Document | Supporting Context |
| :--- | :--- | :--- |
| **Living Doc System & Manifest** | [`docs/LIVING_DOCUMENTATION_FOUNDATION.md`](file:///home/kam/Desktop/files%20(6)/docs/LIVING_DOCUMENTATION_FOUNDATION.md) | `docs/.manifest/repository_snapshot.json` |
| **NEXUS Mission Lifecycle** | [`docs/agent/NEXUS_EXECUTION_FLOW.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/NEXUS_EXECUTION_FLOW.md) | [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py) |
| **Execution Adapters & Sandbox** | [`docs/agent/EXECUTION_ADAPTERS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/EXECUTION_ADAPTERS.md) | [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150-L2202) |
| **Isolation & Trust Boundaries** | [`docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md) | [`docs/SECURITY_BRIEFING.md`](file:///home/kam/Desktop/files%20(6)/docs/SECURITY_BRIEFING.md) |
| **Empirical Isolation Verification** | [`docs/agent/USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md) | Empirical tests in `backend/tests/test_usq*.py` |
| **Core Symbols & Call Graphs** | [`docs/agent/CORE_SYMBOLS_AND_DEPENDENCIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/CORE_SYMBOLS_AND_DEPENDENCIES.md) | Source AST in `backend/app/` |
| **Security Gates & Risk Models** | [`docs/SECURITY_BRIEFING.md`](file:///home/kam/Desktop/files%20(6)/docs/SECURITY_BRIEFING.md) | [`docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/ISOLATION_AND_TRUST_BOUNDARIES.md) |
| **Target Resolution & Scope** | [`backend/tests/test_p18_target_resolution_architecture.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p18_target_resolution_architecture.py) | [`backend/app/nexus/target_resolver.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py) |
| **Memory Architecture** | [`docs/agent/MEMORY_ARCHITECTURE.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_ARCHITECTURE.md) | Multi-tier topology (SQL, ChromaDB, in-memory) |
| **Memory Data Model & Schemas** | [`docs/agent/MEMORY_DATA_MODEL.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_DATA_MODEL.md) | SQLAlchemy schemas, Alembic migrations, Chroma collections |
| **Memory Lifecycle & Knowledge Transfer** | [`docs/agent/MEMORY_LIFECYCLE.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_LIFECYCLE.md) | 5-stage lifecycle, fingerprint drift, duplicate suppression |
| **Memory Security & Trust Boundaries** | [`docs/agent/MEMORY_SECURITY_AND_ISOLATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_SECURITY_AND_ISOLATION.md) | HMAC signing, secret redaction, isolation matrix |
| **Finding Synthesis & Trust** | [`docs/agent/SYNTHESIS_AND_FINDING_TRUST.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/SYNTHESIS_AND_FINDING_TRUST.md) | Monotonic lifecycle, polarity rules, false-positive guards |
| **Reporting & Operator Contracts** | [`docs/agent/REPORTING_AND_OPERATOR_CONTRACTS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/REPORTING_AND_OPERATOR_CONTRACTS.md) | 16-section structure, 5-tier verification, SARIF export |
| **Operational Readiness & Audit** | [`docs/agent/OPERATIONAL_READINESS_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/OPERATIONAL_READINESS_AUDIT.md) | Startup checks, Alembic, health endpoints, gaps |
| **Test-to-Control Verification Matrix** | [`docs/agent/PHASE_5_TEST_TO_CONTROL_MATRIX.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_5_TEST_TO_CONTROL_MATRIX.md) | Comprehensive 20-control evidence-classified matrix |
| **Findings & Remediation Register** | [`docs/agent/PHASE_5_FINDINGS_AND_REMEDIATION_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_5_FINDINGS_AND_REMEDIATION_REGISTER.md) | Technical debt, test fixture drift, operational roadmap |
| **End-to-End Mission Verification** | [`docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md) | 12 discrete lifecycle transitions and empirical traces |
| **Attack-Chain Hardening** | [`docs/agent/PHASE_6_ATTACK_CHAIN_HARDENING.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_ATTACK_CHAIN_HARDENING.md) | DAG loop-freedom, damping, confidence bounds |
| **Source Coverage Audit** | [`docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md) | Complete 12-category repository coverage audit |
| **Blast Radius & Dependencies** | [`docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_DEPENDENCY_AND_BLAST_RADIUS.md) | System call topology and change impact guide |
| **Uncovered Areas Register** | [`docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md) | Structured registry of uncovered and legacy areas |
| **Master Findings Register** | [`docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md) | Consolidated 13-item master findings register |
| **Phase 8 Automation Plan** | [`docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_8_DOCUMENTATION_AUTOMATION_PLAN.md) | Continuous living doc automation blueprint |
| **Proof Validation & Signing** | [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py) | [`docs/agent/SYNTHESIS_AND_FINDING_TRUST.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/SYNTHESIS_AND_FINDING_TRUST.md) |
| **Operations & Deployment** | [`docs/OPERATIONS_RUNBOOK.md`](file:///home/kam/Desktop/files%20(6)/docs/OPERATIONS_RUNBOOK.md) | `docker-compose.yml`, `scripts/` |

---

## 7. Known Unverified Areas and Stale Claims

During our repository audits (Phase 1, 1.1, and 2), several historical documentation claims were found to diverge from the actual source code:

1. **`opencode_agent.py` Claim**:
   - *Status*: **STALE / NON-EXISTENT**.
   - *Detail*: Historical notes reference `opencode_agent.py`. This file does not exist. All model routing and fallbacks are handled by [`backend/app/services/provider_router.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/provider_router.py).
2. **External AI Provider Health in Airgapped Environments**:
   - *Status*: **UNVERIFIED AT RUNTIME**.
   - *Detail*: External LiteLLM calls fail gracefully into local deterministic planning (`deterministic-fallback`). Do not assume external network LLMs are available.
3. **Container Isolation Mode & Docker Failure**:
   - *Status*: **CONFIG-DEPENDENT & EMPIRICALLY FAIL-CLOSED**.
   - *Detail*: `AEGISCORE_CONTAINER_ISOLATION` defaults to false in standard developer setups. When enabled, all non-in-process execution requires Docker (`app.services.container_runner`). Empirical testing in Phase 3.1 confirmed that daemon errors strictly fail closed without falling back to host execution.
4. **Deleted Legacy Prototypes (`DEPRECATED/`)**:
   - *Status*: **MARKED DELETED IN GIT WORKING TREE**.
   - *Detail*: 34 files in `DEPRECATED/` are staged/unstaged deletions. Never restore or depend on `DEPRECATED/` modules.
5. **Subprocess Process Group Termination (USQ-1)**:
   - *Status*: **REMEDIATION IMPLEMENTED & REGRESSION-TESTED**.
   - *Detail*: Process-tree termination implemented in `subprocess_runner.py` via `start_new_session=True` on POSIX and `os.killpg(proc.pid, signal.SIGKILL)` on timeout/cancellation. Tested in `test_usq1_remediation_regression.py`.
6. **Chromium Root Container Sandboxing (USQ-4)**:
   - *Status*: **IMMEDIATE CONTAINMENT IMPLEMENTED & SIDECAR DESIGNED**.
   - *Detail*: Fail-closed safeguard `check_browser_sandbox_safety` implemented in `browser_agent.py` and `process_manager_service.py` to refuse launch with `--no-sandbox` when `os.geteuid() == 0`. Dedicated unprivileged browser sidecar architecture documented in `USQ_EMPIRICAL_VERIFICATION.md`. Tested in `test_usq4_containment_regression.py`.
7. **Production Mode Gating (USQ-2)**:
   - *Status*: **PRODUCTION INVARIANT IMPLEMENTED**.
   - *Detail*: In `unrestricted.py` and `main.py`, production mode (`AEGISCORE_ENV=production`) rejects dev auto-ACKs (`auto`/`test`) and synchronizes `config.HEXSTRIKE_UNRESTRICTED_MODE = False`, preventing accidental host skill execution. Tested in `test_usq2_production_mode_regression.py`.
8. **Graph Database Architecture (Myth vs Source Reality)**:
   - *Status*: **VERIFIED IN-MEMORY DAG (NO EXTERNAL GRAPH DB)**.
   - *Detail*: Prior architectural discussions occasionally assumed an external graph database (e.g. Neo4j). Source inspection confirms that `AssetGraph`, `attack_graph.py`, and `attack_chain.py` are bounded in-memory DAGs and React Flow formatting routines. No external graph engine exists or is required. Documented in [`docs/agent/MEMORY_ARCHITECTURE.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_ARCHITECTURE.md).
9. **`work_item.py` Probe Memory Suppression (Phase 4.1)**:
   - *Status*: **REMEDIATED & REGRESSION-TESTED**.
   - *Detail*: Corrected `sync_pending_work_items()` and `get_eligible_work_items()` in `work_item.py` to filter candidates with `candidate_abandoned()` and `is_candidate_skipped_by_memory()`. Restricted `cheap_validation_probe()` in `validation.py` to secondary ports (`port != target_port`), ensuring generated probe steps pass through `is_step_skipped_by_memory()`. Verified by 7 dedicated regression tests in `test_p4_1_memory_suppression_regression.py` and 89 related tests. Documented in [`docs/agent/MEMORY_SECURITY_AND_ISOLATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/MEMORY_SECURITY_AND_ISOLATION.md#71-work_itempy-probe-memory-suppression--abandonment-filtering-phase-41-remediated).
10. **Report Test Fixture Provenance Signing Debt (`F-P5-01`) & Timeout Assertion Lag (`F-P5-02`)**:
    - *Status*: **REMEDIATED & REGRESSION-TESTED (Phase 5.1)**.
    - *Detail*: In `test_report_validity.py`, test mock states were aligned with authentic `VerifiedExecutionRecord` signatures, verifying the report generator's cryptographic provenance contract (`_validator_backed()`), alongside new negative tests verifying demotion of forged/missing signatures. In `test_mission_report_redaction_and_timing_budget.py` and `stop_reason.py`, provider timeout canonical stop reason mapping (`PROVIDER_UNAVAILABLE` -> `BLOCKED`) was harmonized and tested. Documented in [`docs/agent/PHASE_5_FINDINGS_AND_REMEDIATION_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_5_FINDINGS_AND_REMEDIATION_REGISTER.md).
11. **Automated Database Backup Gap (`F-P5-03`)**:
    - *Status*: **OPERATIONAL READINESS GAP**.
    - *Detail*: No automated host/container database backup cron exists in the application code. Production deployments require external WAL/pg_dump backup automation. Documented in [`docs/agent/OPERATIONAL_READINESS_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/OPERATIONAL_READINESS_AUDIT.md).
12. **Attack-Chain and Lifecycle Hardening (Phase 6)**:
    - *Status*: **SOURCE & TEST VERIFIED (12 TRANSITIONS & 5 GRAPH INVARIANTS)**.
    - *Detail*: Verified end-to-end mission lifecycle across 12 discrete transitions from API intake to shielded persistence. Hardened `AttackChain` in-memory DAG: non-execution purity, loop freedom (`nxt in path`), bounded growth (`CHAIN_MAX_NODES=50`, `CHAIN_MAX_CHAINS=10`), speculative damping ($\times 0.85$), and execution gate scope preflight. Remediated observer test mock boundary leak (`F-P6-01`). Verified by 32 tests in `test_p13_attack_chain.py`. Documented in [`docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_END_TO_END_MISSION_VERIFICATION.md) and [`docs/agent/PHASE_6_ATTACK_CHAIN_HARDENING.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_6_ATTACK_CHAIN_HARDENING.md).
13. **Phase 7 Repository-Wide Coverage Baseline & Uncovered Areas (`U-01` through `U-06`)**:
    - *Status*: **AUDITED & EVIDENCE-CLASSIFIED**.
    - *Detail*: Established the authoritative 12-category coverage audit ([`docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md)). Uncovered areas identified: 35 untested auxiliary FastAPI tool routers (`U-01`), 34 auxiliary backend services (`U-02`), 1,039 skill playbooks executed out-of-process without unit tests (`U-03`), 64 frontend React components lacking automated E2E tests (`U-04`), 7 legacy relational models (`U-05`), and ChromaDB single-node concurrency limits (`U-06`). Documented in [`docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_UNCOVERED_AREAS_REGISTER.md).
14. **Consolidated Master Findings Register (13 Total Findings)**:
    - *Status*: **UNIFIED TECHNICAL DEBT & RISK REGISTER**.
    - *Detail*: Unified all historical empirical findings across Phases 3.1–7 into [`docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/PHASE_7_MASTER_FINDINGS_REGISTER.md): 5 remediated & verified, 2 verified by design, 2 mitigated downstream, and 4 open operational gaps (`F-P5-03`, `F-P5-04`, `F-P7-01`, `F-P7-02`).

---

## 8. Agent Operational Rules (Before & After Changing Code)

To preserve architectural integrity and avoid regressions, all agents must adhere to this workflow:

### Before Changing Code:
1. **Check Git Status**:
   - Confirm branch and dirty state (`git status --short`).
   - Do NOT reset, clean, or discard uncommitted files or user changes.
2. **Identify Callers and Blast Radius**:
   - Consult [`docs/agent/CORE_SYMBOLS_AND_DEPENDENCIES.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/CORE_SYMBOLS_AND_DEPENDENCIES.md).
   - Trace all callers and tests associated with the modified symbols.
3. **Verify Baseline Tests**:
   - Run unit tests for the targeted module:
     ```bash
     python3 -m unittest backend/tests/test_living_doc.py
     ```

### After Changing Code:
1. **Run Relevant Unit & Regression Tests**:
   - Always invoke tests using `python3 -m pytest` or `python3 -m unittest` (system `pytest` may resolve to Python 2).
2. **Update Living Documentation Manifest**:
   - If symbols, routes, models, or files were added, deleted, or renamed:
     ```bash
     python3 scripts/living_doc.py update
     ```
3. **Verify Documentation Integrity**:
   - Ensure zero broken links or schema violations:
     ```bash
     python3 scripts/living_doc.py verify --strict
     ```
4. **Reconcile Documentation**:
   - If architectural changes were made, update the corresponding markdown documents in `docs/` or `docs/agent/`.
