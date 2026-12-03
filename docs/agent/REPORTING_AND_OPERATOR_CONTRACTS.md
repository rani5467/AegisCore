# AegisCore Reporting & Operator-Facing Contracts

> **Authoritative Reporting Specification**  
> *Last Verified*: 2026-10-20  
> *Target Modules*: [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py), [`backend/app/services/report_generator.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/report_generator.py), [`backend/app/services/sarif.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/sarif.py), [`backend/app/api/report_gen_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/report_gen_api.py), [`cyberai-frontend/src/types/missionEvents.ts`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/types/missionEvents.ts)  
> *Evidence Classification*: **Source Verified & Test Verified**

---

## 1. Reporting Pipeline Architecture

AegisCore produces operator-facing security reports deterministically from [`MissionState`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/models.py#L592). The reporting subsystem is strictly non-speculative: **no LLM is permitted to summarize or invent findings from memory at reporting time**. Every statement in the final report is grounded in evidence items and execution steps.

```mermaid
flowchart TD
    State["MissionState<br/>(steps, evidence, findings, tokens)"] --> Builder["build_mission_report()<br/>(report_mission.py)"]
    Builder --> Redaction["Secret Redaction & Masking<br/>(_mask_secret, deep_redact)"]
    Redaction --> MarkdownReport["Canonical Markdown Report"]
    
    MarkdownReport --> Persistence["persist_final_state()<br/>(mission_persistence.py)"]
    Persistence --> SQLMissions["missions Table (state_json, report)"]
    
    MarkdownReport --> ExportEngine["ReportGenerator (report_generator.py)"]
    ExportEngine --> HTMLReport["HTML Report (/reports/*.html)"]
    ExportEngine --> PDFReport["PDF Export (/reports/*.pdf)"]
    
    ScanStore["ScanResult Table (SQL)"] --> SARIFEngine["build_sarif() (sarif.py)"]
    SARIFEngine --> SARIFExport["SARIF v2.1.0 JSON (/graph/sarif)"]
    
    SQLMissions --> API["FastAPI Control Plane (/api/report/*)"]
    API --> Frontend["React UI (Tactical HUD & Reports Tab)"]
```

---

## 2. Canonical Report Structure (16 Distinct Sections)

The authoritative generator in [`backend/app/nexus/report_mission.py`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py) formats 16 distinct analytical sections:

| # | Section Header | Purpose & Data Invariant |
| :-: | :--- | :--- |
| **1** | `## Executive Summary` | High-level mission metrics: goal, target, runtime duration, token metrics, timing breakdown (startup, execution, reflection, finalization), and total findings by tier. |
| **2** | `## Token Consumption & Accounting` | Granular token and cost metrics: total tokens, million-tokens metric (`M tokens`), prompt/completion/reasoning breakdown, and per-model invocation table. |
| **3** | `## Scope` | Target URLs, network mode, and discovered services with explicit out-of-scope boundaries. |
| **4** | `## Plan Evolution & Progress Adaptations` | Initial plan sequence vs dynamic probe adaptations inserted in response to live observations. |
| **5** | `## Methodology` | Chronological step trace (`tool -> command -> status -> duration`) and tool invocation statistics. |
| **6** | `## Problems, Errors & Obstacles` | Failed commands, execution gate policy stops (`ExecGate`), and AI provider faults. |
| **7** | `## Assets` | Target hosts, IPs, and port inventory linked to evidence count. |
| **8** | `## Findings` | Segregated into **Validator-Backed Findings** (confirmed/proof-grade) and **Synthesised / Unvalidated Findings** (hypotheses only). |
| **9** | `## Validation Candidates` | Active hypothesis queue (`PotentialFinding`) awaiting validation. |
| **10** | `## Evidence` | Itemized atomic observations with provenance tool, confidence, and cross-references. |
| **11** | `## Confidence` | Summary of confidence distribution grounded in validator provenance. |
| **12** | `## Impact` | Quantified business and technical impact; strictly empty if no findings were confirmed. |
| **13** | `## Reproduction` | Exact step commands and evidence IDs required for an independent engineer to reproduce findings. |
| **14** | `## Recommendations` | Evidence-backed remediation directives; defaults to "no medium+ findings to remediate" if unconfirmed. |
| **15** | `## Limitations` | Environmental boundaries, time budgets, SSRF sandbox policies, and LLM model constraints. |
| **16** | `## Unverified Items` | Single-source observations and suspected items requiring future investigation. |

---

## 3. The 5-Tier Verification Model

To ensure transparency and prevent false confidence, reports partition all potential and confirmed findings into 5 unambiguous tiers:

```mermaid
flowchart TD
    subgraph T1["Tier 1: Cryptographically Confirmed Findings"]
        F1["Validator ID != ''<br/>Signed HMAC Record Verified<br/>Exploit Provenance Demonstrated"]
    end
    subgraph T2["Tier 2: Suspected Candidates with Supporting Evidence"]
        F2["Multi-tool Observations<br/>High Confidence but No Validator<br/>Explicitly Labeled 'HYPOTHESIS'"]
    end
    subgraph T3["Tier 3: Rejected Hypotheses"]
        F3["Negative Evidence Veto<br/>Contradictory Protocols<br/>Validator Refuted / Rejected"]
    end
    subgraph T4["Tier 4: Tests Attempted but Incomplete"]
        F4["Command Timeouts<br/>Execution Crashes<br/>Cancelled Steps"]
    end
    subgraph T5["Tier 5: Tests Not Attempted"]
        F5["Pending Steps in Queue<br/>Budget Exhaustion Halts"]
    end
```

> [!IMPORTANT]
> **Absence of Findings != Proof of Security**:
> In accordance with Section 14 of the report specification, if a mission concludes with zero confirmed findings, the report explicitly states: *"No validator-confirmed findings — no impact claimed. Continue enumeration with permitted capabilities; no evidence-backed recommendation possible."* The system never implies that an unexploited target is invulnerable.

---

## 4. Operator-Facing API Contracts & Formats

### 4.1 Markdown & Multi-Format Generation API
Defined in [`backend/app/api/report_gen_api.py`](file:///home/kam/Desktop/files%20(6)/backend/app/api/report_gen_api.py):
- **`POST /api/report/generate`**:
  - Request: `GenerateReportRequest(findings_json: str, title: str, fmt: str = "md")`
  - Response: `{"result": "<report_content_or_path>"}`
  - Supported Formats: Markdown (`md`), HTML (`html`), PDF (`pdf`), Plain Text (`txt`).
- **`GET /api/report/download/{filename}`**:
  - Validates extension (`.md`, `.html`, `.pdf`, `.txt`) and path traversal safety (`os.path.basename`).
  - Returns `FileResponse` with appropriate MIME types (`text/markdown`, `text/html`, `application/pdf`).

### 4.2 SARIF v2.1.0 Export
Defined in [`backend/app/api/attack_graph.py#L80-L90`](file:///home/kam/Desktop/files%20(6)/backend/app/api/attack_graph.py) and [`backend/app/services/sarif.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/sarif.py):
- **`GET /graph/sarif`**:
  - Queries `ScanResult` table for the user's scans (or all scans for admins).
  - Converts vulnerabilities to OASIS SARIF v2.1.0 standard schema.
  - Maps severity strings to SARIF levels (`critical`/`high` $\to$ `error`, `medium` $\to$ `warning`, `low`/`info` $\to$ `note`).
  - Serves attachment `aegiscore-results.sarif`.

### 4.3 Frontend Type Compatibility
The React UI binds to execution telemetry through [`cyberai-frontend/src/types/missionEvents.ts`](file:///home/kam/Desktop/files%20(6)/cyberai-frontend/src/types/missionEvents.ts):
- Events: `EXECUTION_STARTED`, `EXECUTION_COMPLETED`, `POLICY_DENIED`, `STEP_COMPLETED`, `MISSION_STOPPED`.
- Stop Reasons: Typed union in `ActualStopReason` covering `objective_achieved`, `vulnerability_confirmed`, `time_budget`, `provider_unavailable`, `environment_blocked`, `timeout`.

---

## 5. Security & Redaction Boundaries in Reports

Reports are designed for safe sharing with external stakeholders and auditors. They enforce strict sanitization:

1. **Credential Masking (`_mask_secret`)**:
   - In [`report_mission.py#L77-L84`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/report_mission.py), sensitive parameters, JWTs, and passwords longer than 8 characters are masked as `abcd...wxyz`.
2. **Deep Redaction**:
   - The entire report output is processed through [`deep_redact()`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) before delivery, removing private keys, AWS tokens, database connection strings, and shell passwords.
3. **Multi-Tenant Access Control**:
   - All report generation and download endpoints depend on `require_user` authentication.
   - Database queries for scan records enforce `user.role == "admin"` checks; regular users can only view or export their own assessment data.
