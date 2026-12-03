# AegisCore Finding Synthesis & Evidence Trust Model

> **Authoritative Security & Synthesis Specification**  
> *Last Verified*: 2026-10-20  
> *Target Modules*: [`backend/app/nexus/synthesis.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py), [`backend/app/nexus/validation.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py), [`backend/app/nexus/evidence.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/evidence.py), [`backend/app/nexus/models.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py)  
> *Evidence Classification*: **Source Verified & Test Verified**

---

## 1. Overview and Core Philosophy

In AegisCore, findings represent actionable security vulnerabilities. A foundational tenet of the NEXUS engine is that **raw observations and LLM assertions must NEVER transition directly into confirmed findings**. 

Autonomous agents that synthesize findings solely based on multi-tool counts or LLM narrative output produce severe false-positive rates and hallucinations. To prevent this, AegisCore implements a multi-stage, evidence-grounded proving ground governed by cryptographic validator signatures and monotonic lifecycle transitions:

```mermaid
flowchart TD
    RawObs["1. Raw Observation<br/>(Tool stdout / HTTP transaction)"] --> Intake["2. Evidence Normalization & Polarity Check<br/>(Drop negative/soft-404 evidence)"]
    Intake --> Candidate["3. Hypothesis / PotentialFinding<br/>(validation_state: PENDING)"]
    Candidate --> GateExec["4. Deterministic Validator Execution<br/>(VALIDATOR_REGISTRY probe via ExecGate)"]
    GateExec --> ValOutcome{"Validator Result"}
    ValOutcome -->|CONFIRMED & Trusted| Signer["5. Cryptographic Signing<br/>(HMAC-SHA256 record)"]
    ValOutcome -->|REFUTED / Negative| Refute["Mark Candidate REFUTED"]
    ValOutcome -->|BLOCKED / Error| Block["Mark Candidate BLOCKED"]
    Signer --> Syn["6. Finding Synthesis Engine<br/>(verify_record_signature & F-05 check)"]
    Syn --> Confirmed["7. Confirmed Finding<br/>(validation_status: confirmed)"]
    Refute --> Rejected["Rejected Finding / Hypotheses"]
    Syn -.->|Missing Validator ID| Suspected["Demote to Suspected<br/>(validation_status: suspected)"]
```

---

## 2. Hard Synthesis Architectural Rules

The synthesis engine ([`backend/app/nexus/synthesis.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py)) enforces five non-negotiable architectural invariants:

### 2.1 RULE 1: Ban on Multi-Tool Confirmation Heuristics
- **Source Reference**: [`synthesis.py#L47-L64`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L47-L64)
- **Constraint**: Multi-tool agreement alone is strictly insufficient to confirm findings in non-exploitative categories:
  - `service_exposure`, `port_discovery`, `technology_identification`, `route_discovery`, `generic_http_response`, `directory_listing`, `file_exposure`.
- **Enforcement**: Even if 10 independent tools observe the same port or server banner, the finding remains at `validation_status = "suspected"`. Only deterministic exploit validators may confirm a vulnerability.

### 2.2 RULE 2: Total Exclusion of Negative-Polarity Evidence
- **Source Reference**: [`synthesis.py#L238-L268`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L238-L268)
- **Constraint**: Evidence items tagged with `polarity = "negative"` (e.g., "no vulnerabilities found", "parameter not injectable", "status 404 not found") are dropped before synthesis begins.
- **Additive Filters**:
  - Soft-404 responses (`SOFT_404_FALSE_POSITIVE`).
  - Expected access control enforcements (HTTP 401 Unauthorized / 403 Forbidden).
  - Missing standard security headers (CSP, HSTS, X-Frame-Options) when not tied to an exploitable flaw.
  - Benchmark solution metadata endpoints (`BENCHMARK_METADATA`).

### 2.3 RULE 3: Validator Provenance & Cryptographic Signature Requirement
- **Source Reference**: [`synthesis.py#L413-L446`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L413-L446), [`synthesis.py#L683-L700`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L683-L700)
- **Constraint**: A finding can only be marked `validation_status = "confirmed"` if:
  1. It carries a non-empty `validator_id` registered in [`VALIDATOR_REGISTRY`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L43).
  2. The executing tool was NOT a generic shell or script runner (`bash`, `sh`, `python`, `echo`, `cat`, `curl`, `sandbox_python`).
  3. The execution record matches an HMAC-SHA256 signature verified by [`verify_record_signature()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L48).

### 2.4 RULE 14: Strict Anti-False-Positive Text Filters
- **Source Reference**: [`synthesis.py#L23-L34`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L23-L34), [`synthesis.py#L128-L142`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L128-L142)
- **Constraint**: Procedural phrases ("SQL injection scan completed", "tests performed", "HTTP 200") are rejected from proof-grade verification.
- **Negative Veto (`_negative_verdict`)**: If a tool's output contains negative assertions ("all tested parameters do not appear to be injectable"), any concurrent positive marker from that tool is vetoed, forcing the candidate back to `suspected`.

### 2.5 RULE 15: Monotonic Lifecycle Transitions & F-05 Demotion Guard
- **Source Reference**: [`synthesis.py#L598-L682`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L598-L682)
- **Constraint**: Finding state transitions are strictly monotonic:
  $$\text{CANDIDATE} \longrightarrow \text{SUSPECTED} \longrightarrow \text{VALIDATED} \longrightarrow \text{CONFIRMED}$$
  $$\text{or } \text{CANDIDATE} \longrightarrow \text{REJECTED}$$
- **F-05 Invariant**: If ANY subsystem or deserialization routine produces a finding with `validation_status = "confirmed"` but `validator_id == ""`, the synthesis engine automatically logs a security violation and demotes the finding to `suspected`.

---

## 3. Evidence Normalization and Contradiction Resolution

### 3.1 Contradictory Core Protocols
In [`synthesis.py#L580-L596`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L580-L596), the engine checks for mutually exclusive service identities on the same host/port.
- If Tool A claims `ssh` on port 3306 while Tool B claims `mysql`, the contradictory core identities cause both findings to transition to `validation_status = "rejected"`.
- Complementary identities (e.g. `httpd` and `express` on the same port) are preserved as layered framework detections.

### 3.2 Candidate-Level Outcome Synchronization
If a candidate finding's validation state in `state.potential_findings` or `state.validator_results` resolves to `REFUTED` or `BLOCKED`:
- The finding status is immediately forced to `rejected` or `blocked`.
- The finding is prevented from escalating to `confirmed`.

---

## 4. Confidence and Severity Formulation

### 4.1 Severity Rating
Calculated deterministically via keyword matching in [`severity_for()`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L153):
- **Critical (5)**: `rce`, `remote code`, `code execution`, `root shell`, `sqlmap os`.
- **High (4)**: `sql injection`, `sqli`, `auth bypass`, `credential dump`, `leak`.
- **Medium (3)**: `eol`, `outdated`, `default credential`, `exposed admin`, `unauthenticated`.
- **Low (2)**: `information disclosure`, `misconfiguration`, `no rate limit`, `version disclosure`.
- **Info (1)**: Default fallback.

### 4.2 Confidence Metric
Computed bounded between `0.5` and `0.95`:
$$\text{Confidence} = \min\Big(0.95, 0.5 + 0.2 \times (N_{\text{sources}} - 1) + (0.25 \text{ if verified else } 0.0)\Big)$$
- Multi-source agreement increases confidence up to 0.90 for suspected findings.
- Only proof-grade validator confirmation allows confidence to reach 0.95.

---

## 5. Synthesis Trust Matrix

| Finding Property | Suspected Finding | Confirmed Finding | Rejected Finding |
| :--- | :--- | :--- | :--- |
| **Validator ID** | Optional / Empty | **Mandatory** (`in VALIDATOR_REGISTRY`) | Any |
| **Cryptographic HMAC** | Not required | **Mandatory** (`verify_record_signature == True`) | Invalid or not required |
| **Evidence Polarity** | Positive or Neutral | **Strictly Positive / Proof-Grade** | Negative / Refuted |
| **SQL FindingMemory Persistence** | Demoted if DB fails | **Committed to Database** | Never persisted |
| **Report Section** | "Synthesised / Unvalidated" | "Validator-Backed Findings" | "Rejected Hypotheses" |
| **Confidence Range** | 0.50 – 0.90 | 0.75 – 0.95 | $\le 0.40$ |
