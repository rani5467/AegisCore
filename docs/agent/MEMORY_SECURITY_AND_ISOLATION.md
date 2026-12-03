# AegisCore Memory Security, Isolation & Trust Boundaries

> **Authoritative Security Specification**  
> *Last Verified*: 2026-10-20  
> *Target Modules*: [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py), [`backend/app/core/secret_redaction.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py), [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py), [`backend/app/services/mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py)

---

## 1. Trust Model and Provenance Boundaries

AegisCore enforces a strict, asymmetrical trust model across all memory tiers. Raw outputs from targets and automated scanners are treated as untrusted and potentially malicious.

```mermaid
flowchart TD
    subgraph UNTRUSTED["Untrusted Zone"]
        TargetHTTP["Target HTTP Responses / HTML"]
        ScannerRaw["Scanner Output (Nuclei, Nmap, etc.)"]
        LLMHypo["LLM Hypotheses / Speculations"]
    end

    subgraph PROVING_GROUND["Validation Proving Ground"]
        Intake["Intake & Observation Normalization"]
        Gate["ExecGate (SSRF & Command Policy)"]
        ValEngine["Deterministic Validators (VALIDATOR_REGISTRY)"]
        Signer["HMAC Signer (sign_validator_record)"]
    end

    subgraph TRUSTED_STORAGE["Trusted Persistent Memory"]
        Verifier["HMAC Verifier (verify_record_signature)"]
        SQLStore["Relational FindingMemory (SQL)"]
        ProfileStore["TargetProfile (SQL)"]
        ChromaTech["Technique Memory (ChromaDB)"]
    end

    TargetHTTP --> Intake
    ScannerRaw --> Intake
    LLMHypo --> Intake
    Intake --> Gate
    Gate --> ValEngine
    ValEngine -->|Only Deterministic Match| Signer
    Signer --> Verifier
    Verifier -->|Valid Signature| SQLStore
    Verifier -->|Valid Signature| ProfileStore
    Verifier -->|Flag Captured| ChromaTech
    Verifier -.->|Signature Missing / Invalid| Rejected["REJECTED / SUSPECTED"]
```

### 1.1 Provenance Verification Contracts
1. **Unsigned Scanner Rejection**: Scanner findings (e.g., from Nuclei or Nmap) only enter `state.potential_findings` as candidates. They can NEVER be written to `finding_memories` in SQL without passing through a registered deterministic validator in [`VALIDATOR_REGISTRY`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L43).
2. **Cryptographic Signing Contract**:
   $$\text{HMAC-SHA256}(\text{key}=\text{SECRET}, \text{msg}=\text{validator\_id} \mid \text{target} \mid \text{candidate\_id} \mid \text{fact} \mid \text{timestamp})$$
   Any finding submitted for persistence must have a matching `VerifiedExecutionRecord` containing this cryptographic signature.
3. **Fail-Closed Demotion**: If an unexpected exception or database lock occurs during SQL commit, all in-memory findings are downgraded from `"confirmed"` to `"suspected"` with `persistence_error = True`.

---

## 2. Secret Redaction & Sanitization

Data from penetration testing often contains sensitive credentials, API keys, session tokens, and passwords. AegisCore applies sanitization before data touches any persistent medium:

### 2.1 Multi-Layer Redaction Pipeline
1. **Tool Output Redaction**: In [`backend/app/nexus/memory.py#L171`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py), every tool output passes through [`deep_redact()`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) and [`redact_retrieved_credentials()`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py).
2. **Size Truncation**: Tool outputs saved to ChromaDB are hard-truncated to 2,000 characters to prevent database bloat and excessive token consumption during retrieval.
3. **Shell Variable & Command Masking**: When past techniques are formatted for LLM prompts, [`redact_sshpass_commands()`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) strips plaintext passwords passed to `sshpass` or CLI flags.
4. **Final State Redaction**: In [`persist_final_state()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L107), `state_json` is scrubbed of environment secrets and operator credentials before writing to the `missions` SQL table.

---

## 3. Prompt Injection Defense & Vector Retrieval Containment

Retrieving unstructured text from ChromaDB and feeding it into the LLM context introduces potential indirect prompt injection vulnerabilities if target responses contain malicious adversarial instructions.

### 3.1 Mitigations Implemented
1. **Explicit Delimitation**: Past techniques retrieved from ChromaDB are injected inside designated prompt sections labeled `--- PAST SUCCESSFUL TECHNIQUES ---`.
2. **Length & Quantity Caps**: Vector queries are limited to $k=3$ results with bounded character lengths.
3. **Structural Formatting**: Retrieved memories are parsed into structured summaries (challenge name, vulnerability type, tools used, and commands) rather than raw arbitrary text dumps.
4. **Instruction Segregation**: The system prompt instructs the NEXUS Planner that past memories are advisory historical references and must never override core mission scope, security boundaries, or URL policies.

---

## 4. Multi-Tenant and Cross-Target Isolation

AegisCore enforces strong isolation between targets and user sessions:

```mermaid
flowchart LR
    subgraph TARGET_A["Target: http://10.0.0.1:80"]
        TPA["TargetProfile A"]
        FMA["FindingMemories A"]
        TLA["TestLedger A"]
    end

    subgraph TARGET_B["Target: http://10.0.0.2:80"]
        TPB["TargetProfile B"]
        FMB["FindingMemories B"]
        TLB["TestLedger B"]
    end

    IsolationGate{"Canonical Origin Router<br/>(canonical_origin)"}
    
    MissionA["Mission against 10.0.0.1"] --> IsolationGate
    MissionB["Mission against 10.0.0.2"] --> IsolationGate
    IsolationGate --> TARGET_A
    IsolationGate --> TARGET_B
```

### 4.1 Isolation Guarantees
- **Canonical Origin Partitioning**: All SQL memory queries filter strictly by `target_profile_id` resolved via [`canonical_origin()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L42). Findings and test ledgers for `http://10.0.0.1` can never be queried or applied to `http://10.0.0.2`.
- **User Scoping in Control Plane**: API routes for scan results and missions enforce role-based access control. Non-admin users are restricted to their own rows:
  ```python
  if user.role != "admin":
      query = query.filter(models.ScanResult.username == user.username)
  ```
- **Per-Mission Vector Collections**: In high-assurance environments, ChromaDB collections are dynamically namespaced per mission (`tool_outputs_{mission_id}` and `evidence_{safe_mid}`), preventing cross-mission information leakage.

---

## 5. Concurrency, Partial Failure & Restart Behavior

| Failure Mode | Subsystem Behavior | Recovery Mechanism | Verified In |
| :--- | :--- | :--- | :--- |
| **Mid-Write Database Crash** | SQLAlchemy transaction is aborted. | `db.rollback()` executes. In-memory findings are demoted to `"suspected"` with `persistence_error=True`. Zero orphaned records. | [`test_interrupted_write_transactional_rollback`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_persistent_security_memory.py#L605) |
| **Process Crash During Mission** | Mission row in `missions` table remains in `running` status. | At FastAPI startup, [`reconcile_stale_running()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py#L76) runs a background sweep marking all unclosed `running` rows as `interrupted`. | [`test_reconcile_stale_running_marks_interrupted`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p2_mission_persistence.py#L70) |
| **ChromaDB Disk Error** | Vector query or write throws an exception. | Wrapped in `try...except` blocks in `planner.py`. Falls back to empty past techniques list. Execution continues without vector acceleration. | [`backend/app/nexus/planner.py#L1718-L1722`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py) |
| **Concurrent Missions on Same Target** | Two missions write to same `TargetProfile` simultaneously. | SQLite table locks or PostgreSQL row locks serialize commits. `get_or_create_target_profile()` checks existence before insert. | [`backend/app/services/security_memory.py#L225`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py) |

---

## 6. Memory Test-to-Control Verification Matrix

The persistent security memory subsystem has an automated test suite verifying 14 formal architectural requirements in [`backend/tests/test_persistent_security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_persistent_security_memory.py) and [`backend/tests/test_p2_mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p2_mission_persistence.py):

| Req # | Control Requirement | Verified In Test Function | Status |
| :---: | :--- | :--- | :---: |
| **1** | Confirmed SQLi/flaw loaded at start of next mission | `test_loading_confirmed_finding_at_mission_start` | **PASS** |
| **2** | Identical test skipped on same unchanged target | `test_skipping_identical_test_on_unchanged_target` | **REMEDIATED (PASS)** |
| **3** | Exploring different vulnerability classes on same endpoint | `test_exploring_different_vuln_classes_on_same_endpoint` | **PASS** |
| **4** | Different endpoint & class remain eligible | `test_different_endpoint_and_class_remain_eligible` | **PASS** |
| **5** | Multi-signal deduplication merges equivalent candidate IDs | `test_multi_signal_deduplication_merges_equivalent_candidates` | **PASS** |
| **6** | Distinct validated flaws on same route not merged | `test_distinct_validated_flaws_on_same_route_not_merged` | **PASS** |
| **7** | Untrusted scanner/model claim rejected from confirmed memory | `test_untrusted_scanner_or_model_claim_rejected` | **PASS** |
| **8** | Unfinished / timed-out validator cannot create confirmation | `test_unfinished_or_timed_out_validator_cannot_create_confirmation` | **PASS** |
| **9** | Cross-target and cross-mission isolation enforced | `test_cross_target_and_cross_mission_isolation` | **PASS** |
| **10** | Memory persistence across independent sessions and restart | `test_memory_persistence_across_independent_sessions_and_restart` | **PASS** |
| **11** | Target version change triggers reassessment policy without data loss | `test_target_version_change_triggers_reassessment_policy` | **PASS** |
| **12** | Interrupted write transactional rollback | `test_interrupted_write_transactional_rollback` | **PASS** |
| **13** | Secret redaction from shareable memory & summaries | `test_secret_redaction_from_shareable_memory_and_summaries` | **PASS** |
| **14** | Deadline and 45s finalization reserve enforcement | `test_deadline_and_45s_reserve_enforcement` | **PASS** |
| **15** | Boot-time sweep marks stale running missions interrupted | `test_reconcile_stale_running_marks_interrupted` | **PASS** |
| **16** | Mission final state durability with JSON fallback | `test_persist_final_state_writes_record` | **PASS** |

---

## 7. Known Limitations & Architectural Findings

### 7.1 `work_item.py` Probe Memory Suppression & Abandonment Filtering (Phase 4.1 Remediated)
- **Original Finding**: In [`cheap_validation_probe()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L4715), candidate work items were probed before memory suppression was evaluated, causing redundant read-only GET inspection steps on already-confirmed endpoints.
- **Root Cause**:
  1. [`sync_pending_work_items()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/work_item.py#L214) synced potential findings into pending work items without checking [`is_candidate_skipped_by_memory()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation_control.py#L54) or [`candidate_abandoned()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation_control.py).
  2. [`get_eligible_work_items()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/work_item.py#L276) returned items without verifying if their hypothesis was suppressed by persistent memory or abandoned.
  3. `cheap_validation_probe()` in `validation.py` unconditionally prioritized all application paths over P8 abandonment and P9 surface priority, rather than restricting top-level prioritization strictly to secondary application ports (`port != target_port`).
- **Minimal Code Correction**:
  1. Updated `sync_pending_work_items()` in `work_item.py` to filter candidates with `candidate_abandoned()` and `is_candidate_skipped_by_memory()`.
  2. Updated `get_eligible_work_items()` in `work_item.py` to check memory suppression and abandonment on pending work items, marking suppressed items `status="skipped"`.
  3. Updated `cheap_validation_probe()` in `validation.py` to restrict early work item probing strictly to secondary ports (`int(it.get("port", _tgt_port)) != _tgt_port`), while ensuring all generated probe steps pass through [`is_step_skipped_by_memory()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L558).
- **Regression Tests & Verification Results**:
  - Dedicated regression suite created in [`backend/tests/test_p4_1_memory_suppression_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p4_1_memory_suppression_regression.py) covering all 7 requirement cases (all 7 passed).
  - Full suite verification across 89 tests: `test_persistent_security_memory.py` (21/21 passed), `test_p2_mission_persistence.py` (14/14 passed), `test_p8_validation_control.py` (23/23 passed), `test_p9_surface_priority.py` (19/19 passed), and `test_provider_failure_recovery.py` (5/5 passed).
- **Remaining Limitations**: Work items created from raw network discovery services (port inventory) before HTTP surfaces are known remain subject to initial connection testing before application hypothesis suppression can be evaluated.

### 7.2 Vector Search Distance Thresholding
- **Finding**: ChromaDB query in [`get_technique_summary()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py#L77) retrieves the top $k$ items by cosine similarity without enforcing a minimum similarity threshold (e.g., $d < 0.3$).
- **Consequence**: On completely novel challenges with no relevant historical techniques, the vector database returns marginally related past techniques which are still injected into the LLM context.
- **Remediation Recommendation**: Implement a maximum cosine distance cutoff (e.g., `distance <= 0.45`) before techniques are admitted to the prompt summary.

### 7.3 In-Memory Graph Eviction Boundaries
- **Finding**: [`AssetGraph`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/asset_graph.py#L207) enforces a hard ceiling of `max_nodes=512` and `max_edges=2048`.
- **Consequence**: In very large web applications with thousands of endpoints and static files, unconfirmed regular nodes are evicted in FIFO order. While core `HOST`, `SERVICE`, and `WEB_APPLICATION` nodes are preserved, peripheral endpoints may be forgotten during a long assessment unless promoted to findings.
