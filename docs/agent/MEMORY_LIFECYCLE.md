# AegisCore Memory Lifecycle & Cross-Mission Knowledge

> **Authoritative Lifecycle Specification**  
> *Last Verified*: 2026-10-20  
> *Target Modules*: [`backend/app/services/security_memory.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py), [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py), [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py), [`backend/app/services/mission_persistence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/mission_persistence.py)

---

## 1. Overview of the Memory Lifecycle

The memory lifecycle governs how information originates, transitions across trust boundaries, persists into relational and vector databases, and influences future missions. It operates across five sequential stages:

```mermaid
flowchart LR
    S1["1. Pre-Mission Bootstrap<br/>(Load SQL & Vectors)"] --> S2["2. Intra-Mission ReAct<br/>(Buffer Steps & Compress)"]
    S2 --> S3["3. Finding Verification<br/>(HMAC Provenance Signing)"]
    S3 --> S4["4. Mission Finalization<br/>(Atomic SQL & Chroma Commit)"]
    S4 --> S5["5. Cross-Mission Transfer<br/>(Duplicate Test Suppression)"]
```

---

## 2. Stage 1: Pre-Mission Memory Initialization

When a mission is dispatched by [`backend/app/nexus/planner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py), the planner initializes the working state and queries both SQL and ChromaDB for past intelligence.

```mermaid
sequenceDiagram
    autonumber
    actor Operator as Operator / API
    participant Planner as NEXUS Planner
    participant SecMem as security_memory.py
    participant DB as SQL (TargetProfile / TestLedger)
    participant Chroma as ChromaDB (techniques)
    participant State as MissionState

    Operator->>Planner: Launch mission(goal, target)
    Planner->>SecMem: load_target_memory(target)
    SecMem->>SecMem: canonical_origin(target)
    SecMem->>DB: Query TargetProfile & TestLedger
    DB-->>SecMem: Profile, confirmed findings, test history
    SecMem->>SecMem: compute_target_fingerprint(target)
    SecMem->>SecMem: Compare version_fingerprint
    alt Version Drift Detected
        SecMem->>SecMem: Mark is_fingerprint_changed=True, needs_retest=True
    else Version Unchanged
        SecMem->>SecMem: Populate skipped_test_signatures
    end
    SecMem-->>Planner: Memory Dict (summary, skipped sigs)
    Planner->>State: state.security_memory = mem_dict

    Planner->>Chroma: get_technique_summary(goal)
    Chroma-->>Planner: Top similar past techniques & tools
    Planner->>Planner: Inject past techniques & memory summary into LLM prompt
```

### 1.1 Target Canonicalization & Fingerprinting
1. **Canonical Origin**: The target URL is normalized via [`canonical_origin()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L42) to `scheme://hostname[:port]` with lower-cased hostname and stripped default ports (80 for HTTP, 443 for HTTPS).
2. **Version Fingerprinting**: [`compute_target_fingerprint()`](file:///home/kam/Desktop/files%20(6)/backend/app/services/security_memory.py#L93) calculates a SHA256 digest over:
   - `container_image_digest`
   - `code_revision`
   - `app_version`
   - HTTP Server headers / signatures
3. **Drift Detection**: If `existing_profile.version_fingerprint != current_fingerprint`, AegisCore sets `is_fingerprint_changed = True`. This signals that previous confirmed findings require re-verification rather than immediate suppression.

### 1.2 Skipped Signature Population
When `is_fingerprint_changed == False`, all tests in `TestLedger` marked `CONFIRMED` or `REFUTED` on this origin generate a 64-character SHA256 test signature:
$$\text{sig} = \text{SHA256}(\text{method} \mid \text{endpoint} \mid \text{family} \mid \text{validator} \mid \text{payload} \mid \text{param} \mid \text{role} \mid \text{auth})$$
These signatures are loaded into `state.security_memory["skipped_test_signatures"]`.

---

## 3. Stage 2: Intra-Mission Working Memory

During active execution, the planner and observer continuously maintain memory structures:

1. **Tool Output Buffering**:
   - Each CLI command or HTTP fetch output is passed through [`store_tool_output()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory.py#L171).
   - The output is deep-redacted for credentials via [`deep_redact()`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) and truncated to 2,000 characters before being added to `tool_outputs` in ChromaDB.
2. **Evidence Normalization**:
   - Observations are converted into structured [`EvidenceItem`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L336) objects stored in `state.evidence_items`.
   - Raw observations are saved into ChromaDB `mission_evidence` or per-mission collection `evidence_{safe_mid}`.
3. **Context Window Compression**:
   - [`MemoryCompressor`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/memory_compressor.py) monitors LLM context tokens.
   - When the conversation history exceeds the token limit (8,000 tokens), old turns are synthesized into `<context_summary>`, preserving the mission goal, target, recent findings, and the latest steps.
4. **Candidate Hypothesis Admission**:
   - Discovered surfaces and scanner outputs form [`PotentialFinding`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L210) instances.
   - Before admission, [`is_candidate_skipped_by_memory()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation_control.py#L54) verifies that the candidate was not already confirmed or refuted in `state.security_memory`.

---

## 4. Stage 3: Deterministic Finding Verification

A finding CANNOT enter persistent SQL memory through LLM claims or scanner logs alone. It must be verified by a deterministic validator.

```mermaid
sequenceDiagram
    autonumber
    participant Planner as NEXUS Planner
    participant Gate as ExecGate
    participant Tool as Execution Adapter (local_http_fetch / etc.)
    participant Val as Validation Engine (VALIDATOR_REGISTRY)
    participant State as MissionState

    Planner->>Gate: Propose validation probe for candidate
    Gate->>Gate: Validate URL policy & parameter safety
    Gate->>Tool: Execute probe command
    Tool-->>Val: Raw execution output & HTTP status
    Val->>Val: Check deterministic assertion (regex / status code)
    alt Validation Confirmed
        Val->>Val: sign_validator_record(validator_id, target, candidate_id, fact)
        Val->>State: Store VerifiedExecutionRecord with HMAC signature
        Val->>State: Promote PotentialFinding -> Finding(status="confirmed")
    else Validation Refuted / Failed
        Val->>State: Mark PotentialFinding(status="REFUTED")
    end
```

### 4.1 Cryptographic Signature Verification
1. [`sign_validator_record()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L47) constructs an execution record containing `validator_id`, `target`, `candidate_id`, `fact`, and `timestamp`, and computes an HMAC-SHA256 signature using the secret `VALIDATOR_HMAC_KEY`.
2. The signed record is stored on the state under `state.verified_execution_records`.
3. Before saving to persistent memory, [`verify_record_signature()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L48) is re-evaluated. If the signature is missing or does not match, the finding is rejected from SQL storage.

---

## 5. Stage 4: Mission Finalization & Atomic Synchronization

At mission completion (or when time/budget expires), the planner enters its finalization routine (`_finalize_mission()` in [`backend/app/nexus/planner.py#L4870-L4900`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py)):

```mermaid
sequenceDiagram
    autonumber
    participant Planner as NEXUS Planner
    participant SecMem as security_memory.py
    participant Persist as mission_persistence.py
    participant DB as SQL Database
    participant Chroma as ChromaDB (techniques)

    Planner->>SecMem: sync_mission_to_persistent_memory(state)
    activate SecMem
    SecMem->>DB: Begin Transaction
    SecMem->>DB: Upsert TargetProfile (update last_seen, fingerprint)
    loop For each confirmed Finding in state
        SecMem->>SecMem: verify_record_signature(finding)
        alt Valid Signature
            SecMem->>DB: Upsert FindingMemory
        else Invalid or Untrusted
            SecMem->>SecMem: Skip or Demote
        end
    end
    loop For each executed Step in state
        SecMem->>DB: Insert TestLedger record
    end
    alt Commit Success
        SecMem->>DB: Commit Transaction
        SecMem-->>Planner: Sync Success
    else DB / Lock Error
        SecMem->>DB: Rollback Transaction
        SecMem->>Planner: Raise Exception
        deactivate SecMem
        Planner->>Planner: Demote in-memory findings to "suspected"<br/>(persistence_error=True)
    end

    Planner->>Persist: persist_final_state(username, state.model_dump())
    Persist->>DB: Update missions table (status, state_json, duration)

    opt If Flag Captured & Mission Complete
        Planner->>Chroma: store_technique(goal, tools, commands, success=True)
    end
```

### 5.1 Transactional Rollback & Fail-Closed Demotion
If any database operation raises an exception during `sync_mission_to_persistent_memory()`:
1. The database session executes `db.rollback()`, ensuring zero partial or corrupted writes.
2. The failure is caught and logged.
3. In-memory findings on `MissionState` that were marked `"confirmed"` are immediately demoted to `"suspected"` with metadata `persistence_error = True`.
4. This ensures that unpersisted findings are never misrepresented as durable or authoritative.

---

## 6. Stage 5: Cross-Mission Knowledge Transfer & Retest Policies

When a new mission launches against the same target, the persisted records directly govern execution behavior:

```mermaid
flowchart TD
    Candidate["New Candidate Discovered"] --> CheckMem{"Is Target in TargetProfile?"}
    CheckMem -->|No| AllowTest["Allow Test Execution"]
    CheckMem -->|Yes| CheckDrift{"Has version_fingerprint changed?"}
    CheckDrift -->|Yes (Version Drift)| RetestPolicy["Trigger Retest Policy:<br/>Mark Finding 'needs_retest'<br/>Allow Re-validation"]
    CheckDrift -->|No (Target Unchanged)| CheckLedger{"Is (method, path, family, validator)<br/>in skipped_test_signatures?"}
    CheckLedger -->|Yes| SkipTest["Suppress Duplicate Test<br/>(is_step_skipped_by_memory = True)"]
    CheckLedger -->|No| AllowTest
```

### 6.1 Duplicate Test Suppression Mechanics
- Function: [`is_step_skipped_by_memory(state, step)`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L558)
- Action: When the planner selects a step whose HTTP method, endpoint, and vulnerability family match an entry in `skipped_test_signatures`, the step is marked `status="skipped"`, the step reason is logged as `"duplicate test skipped: previously confirmed on this target"`, and the planner proceeds immediately to the next candidate.

### 6.2 Version-Drift Reassessment Policy
- When a target's version changes (e.g., container rebuild or application upgrade):
  1. Target profile retains existing finding IDs and historical discovery timestamps.
  2. Confirmed findings are flagged with `verification_status = "suspected"` and `needs_retest = True`.
  3. Tests in `TestLedger` are NOT added to `skipped_test_signatures`, enabling the planner to verify whether patches resolved previously identified vulnerabilities.
