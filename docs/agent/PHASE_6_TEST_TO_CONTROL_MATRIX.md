# AegisCore Phase 6 Test-to-Control Matrix

> **Authoritative Security & Execution Verification Matrix**  
> *Last Verified*: 2026-10-21  
> *Scope*: Phase 5.1 Harness Remediations, 12 Mission Lifecycle Transitions, and Attack Chain Hardening Controls  

---

## 1. Overview

This matrix links architectural safety controls and lifecycle invariants to their concrete source implementations and verifying automated tests.

---

## 2. Phase 5.1: Test-Harness Realignment Controls

| Control ID | Control Name | Source Implementation | Test File & Test Function | Verification Method | Status |
|---|---|---|---|---|---|
| **C-P51-01** | Cryptographic Provenance Fixture Alignment | [`backend/app/nexus/report_mission.py#L35-L75`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L35-L75) | [`backend/tests/test_report_validity.py::test_report_separates_validator_backed_from_synthesised`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py) | Attaches genuine HMAC-signed `VerifiedExecutionRecord` to test state; asserts confirmed findings appear in validator-backed section. | **Test Verified** |
| **C-P51-02** | Provenance Demotion for Unsigned/Tampered Records | [`backend/app/nexus/report_mission.py#L60-L72`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py#L60-L72) | [`backend/tests/test_report_validity.py::test_report_demotes_confirmed_finding_with_missing_or_invalid_signature`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_report_validity.py) | Negative test: asserts findings with missing or forged signatures are demoted to `suspected` and placed in synthesised section. | **Test Verified** |
| **C-P51-03** | Resumable Blocked Provider Stop Reason Mapping | [`backend/app/nexus/stop_reason.py#L120-L130`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/stop_reason.py#L120-L130) | [`backend/tests/test_mission_report_redaction_and_timing_budget.py::TestTimingBudgetBoundaries::test_mocked_slow_inference_terminates_within_budget`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_mission_report_redaction_and_timing_budget.py) | Mocks slow AI inference exceeding `AI_COMPLETION_TIMEOUT=1.0s`; verifies clean cancellation, budget preservation, and canonical stop reason `BLOCKED`. | **Test Verified** |

---

## 3. End-to-End Mission Lifecycle Controls (Transitions T01 – T12)

| Control ID | Transition | Source Implementation | Test File & Test Function | Verification Method | Status |
|---|---|---|---|---|---|
| **C-E2E-01** | T01: API Intake & JWT Auth | [`backend/app/api/ai.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ai.py) | `backend/tests/test_p3c_ui_nexus.py` | Validates JWT token extraction, user authorization, and SQL mission row creation. | **Test Verified** |
| **C-E2E-02** | T02: Scope Boundary Enforcement | [`backend/app/core/browser_scope.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/browser_scope.py) | `backend/tests/test_p1d_url_scope_unification.py` | Asserts private IP blocking and host/subnet boundary checking reject out-of-scope targets. | **Test Verified** |
| **C-E2E-03** | T03: Canonical Target Agreement | [`backend/app/nexus/target_resolver.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/target_resolver.py) | `backend/tests/test_p18_target_resolution_architecture.py` | Enforces 4-way agreement across displayed, execution, canonical asset, and scope. | **Test Verified** |
| **C-E2E-04** | T04: Sizing & Step Trimming | [`backend/app/nexus/planner.py#L190-L235`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L190-L235) | `backend/tests/test_mission_report_redaction_and_timing_budget.py` | Trims LLM proposals exceeding calculated duration budget into `deferred_plan_steps`. | **Test Verified** |
| **C-E2E-05** | T05: Provider Failure Recovery | [`backend/app/nexus/planner.py#L3813-L3896`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L3813-L3896) | `backend/tests/test_provider_failure_recovery.py` | Fallback progression: pending queue $\rightarrow$ work items $\rightarrow$ candidates $\rightarrow$ multi-port $\rightarrow$ BLOCKED. | **Test Verified** |
| **C-E2E-06** | T06: ExecGate Preflight & Safety Contract | [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py) | `backend/tests/test_p1_exec_gate_interpreters.py` | Intercepts parameter injection and enforces HITL authorization for high-risk commands. | **Test Verified** |
| **C-E2E-07** | T07: Subprocess Tree Isolation | [`backend/app/services/subprocess_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py) | `backend/tests/test_usq1_subprocess_cleanup.py` | Spawns synthetic tree (`sh` $\rightarrow$ `sleep`); terminates with `killpg`; asserts zero orphan processes. | **Test Verified** |
| **C-E2E-08** | T08: Evidence Normalization & Hashing | [`backend/app/nexus/evidence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/evidence.py) | `backend/tests/test_evidence_structured_identity.py` | Computes SHA-256 raw observation hash and tracks multi-source corroboration. | **Test Verified** |
| **C-E2E-09** | T09: Cryptographic Provenance Signing | [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py) | `backend/tests/test_validator_authenticity_and_signing_audit.py` | HMAC-SHA256 signature binding of verified execution record; key rotation support. | **Test Verified** |
| **C-E2E-10** | T10: Attack Chain Generation | [`backend/app/nexus/attack_chain.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/attack_chain.py) | `backend/tests/test_p13_attack_chain.py` | In-memory DAG generation, cycle-free simple paths, and strategy engine integration. | **Test Verified** |
| **C-E2E-11** | T11: Report Provenance Segregation | [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py) | `backend/tests/test_report_validity.py` | Fail-closed split: Validator-Backed Findings vs Synthesised / Unvalidated Findings. | **Test Verified** |
| **C-E2E-12** | T12: Bounded Finalization & Memory Sync | [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py) | `backend/tests/test_persistent_security_memory.py` | Shielded finalization (`asyncio.shield`), secret redaction, and SQLite transactional persistence. | **Test Verified** |

---

## 4. Attack Chain Hardening Controls

| Control ID | Hardening Rule | Implementation Reference | Verifying Test Case | Status |
|---|---|---|---|---|
| **C-AC-01** | Non-Execution Purity | `attack_chain.py` lines 8–24 | `test_security_no_execution_capabilities` | **Test Verified** |
| **C-AC-02** | Cycle Freedom | `attack_chain.py` line 480 (`nxt in path`) | `test_chain_cycles_prevented` | **Test Verified** |
| **C-AC-03** | Max Chain Length Cap | `attack_chain.py` line 477 (`depth >= max_len`) | `test_chain_length_bounded` | **Test Verified** |
| **C-AC-04** | Node & Edge Caps | `attack_chain.py` lines 235, 240 | `test_simple_chain_creation` | **Test Verified** |
| **C-AC-05** | Speculative Damping | `attack_chain.py` line 62 (`_SPECULATIVE_DAMPING = 0.85`) | `test_confidence_damping_speculative_edges` | **Test Verified** |
| **C-AC-06** | Prerequisite Blocking | `attack_chain.py` lines 780–840 | `test_unsatisfied_prerequisites_block_chain` | **Test Verified** |
| **C-AC-07** | Cross-Host Pivot Isolation | `attack_chain.py` lines 337–340 | `test_p13_attack_chain.py` | **Test Verified** |
| **C-AC-08** | Scope-Gated Chain Probe | `attack_chain.py` lines 1170–1210 & `planner.py` | `test_security_planner_never_executes_from_chains` | **Test Verified** |

---

## 5. Summary Statistics

- **Total Assessed Controls**: 23
- **Test-Verified Controls**: 23 (100%)
- **Failing / Degraded Controls**: 0 (0%)
- **Automated Regression Test Count**: 162 passing tests across related suites (`test_p13_attack_chain`, `test_report_validity`, `test_mission_report_redaction_and_timing_budget`, `test_persistent_security_memory`, `test_p4_1_memory_suppression_regression`, `test_p41_stop_reason`).
