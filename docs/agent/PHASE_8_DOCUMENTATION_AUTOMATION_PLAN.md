# AegisCore Phase 8 — Documentation Automation & Continuous Verification Plan

> **Document Status:** Actionable Engineering Blueprint for Phase 8  
> **Repository Root:** `/home/kam/Desktop/files (6)`  
> **Git HEAD:** `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (`main`)  
> **Target Tooling:** [`scripts/living_doc.py`](file:///home/kam/Desktop/files%20(6)/scripts/living_doc.py)  
> **Target Manifest:** [`docs/.manifest/repository_snapshot.json`](file:///home/kam/Desktop/files%20(6)/docs/.manifest/repository_snapshot.json)

---

## 1. Vision & Strategic Objective

Across Phases 1 through 7, the Living Documentation System was developed and verified through extensive manual architectural audits and script-assisted manifest generation.

The objective of **Phase 8** is to transform the Living Documentation System into an **autonomous, continuously self-updating verification engine**. The goal is to ensure that future pull requests, code refactorings, and feature additions automatically:
1. Detect source and test code changes.
2. Synchronize the repository manifest without manual developer intervention.
3. Assert that critical architecture invariants and test mappings remain intact.
4. Block pull requests that introduce undocumented routes, breaking API changes, or broken documentation cross-references.

---

## 2. Architectural Design of Phase 8 Tooling

The diagram below illustrates the planned Phase 8 automated continuous documentation lifecycle:

```mermaid
flowchart TD
    subgraph GitEvents ["Developer / Git Lifecycle"]
        CodeEdit["Source / Test Modification"]
        PreCommit["Git Pre-Commit Hook"]
        CIPipeline["GitHub Actions / CI Pipeline"]
    end

    subgraph AutomationEngine ["Phase 8 Living Doc Automation (scripts/living_doc.py)"]
        GitDiffDetector["Deterministic Git Diff Detector"]
        ASTExtractor["AST Symbol & Route Extractor"]
        DocTestMapper["Doc-to-Test Invariant Mapper"]
        LinkVerifier["Strict Link & Reference Verifier"]
        ManifestSync["Atomic Manifest Synchronizer"]
    end

    subgraph Artifacts ["Living Documentation Assets"]
        RepoManifest["docs/.manifest/repository_snapshot.json"]
        AgentIndex["docs/agent/INDEX.md"]
        CoverageReport["docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md"]
    end

    CodeEdit --> PreCommit
    PreCommit --> GitDiffDetector
    CIPipeline --> GitDiffDetector

    GitDiffDetector -->|Changed Python Files| ASTExtractor
    ASTExtractor -->|Discovered Callables & Routes| ManifestSync
    ManifestSync --> RepoManifest

    GitDiffDetector -->|Modified Tests/Docs| DocTestMapper
    DocTestMapper -->|Coverage Delta| CoverageReport

    LinkVerifier -->|Scan Markdown Links| AgentIndex

    CIPipeline -->|Assert Zero Errors| LinkVerifier
```

---

## 3. Core Automation Capabilities to Implement

### 3.1 Deterministic Change Detection (`scripts/living_doc.py diff`)
- **Current Limitation:** The existing `living_doc.py update` scans all 11,795 repository files unconditionally, which requires 4–6 seconds.
- **Phase 8 Implementation:**  
  Add an incremental scanner utilizing `git diff --name-status HEAD` and file modification timestamps. Only modified, added, or deleted Python and Markdown files will be reparsed, accelerating incremental syncs to under 300ms.

### 3.2 AST Extraction vs. Semantic Understanding Boundary
To prevent hallucination and maintain absolute source-grounded truth, the tool must enforce a strict boundary between deterministic syntactic extraction and semantic analysis:

| Capability | Extraction Method | Tool Responsibility |
|---|---|---|
| **Class, Function & Method Metrics** | Python `ast.parse()` | Deterministic (100% Automated) |
| **FastAPI Route Signatures & HTTP Methods** | AST decorator inspection (`@router.get`, `@app.post`) | Deterministic (100% Automated) |
| **Pydantic Model Fields & DB Columns** | AST class attribute extraction | Deterministic (100% Automated) |
| **Pytest Test Function Mapping** | AST `test_*` function detection | Deterministic (100% Automated) |
| **Markdown Link Validity** | Regex URI extraction + `os.path.exists` | Deterministic (100% Automated) |
| **Architectural Invariant Validation** | Unit / Integration Test assertions | Semi-Automated (Test Suites) |
| **Security Risk Analysis & Trade-offs** | Human / Agentic Reasoning | Manual / Agentic Workflow |

### 3.3 Automated Documentation-to-Test Mapping (`scripts/living_doc.py coverage`)
- **Phase 8 Implementation:**  
  Parse `backend/tests/` to extract test function names, docstrings, and imported target symbols. Automatically generate a live traceability matrix linking each core symbol (e.g. `ValidationController`, `subprocess_runner`) to its covering test suites.
- **Output:** Live updating coverage badge and dynamic table in `docs/agent/PHASE_7_SOURCE_COVERAGE_AUDIT.md`.

### 3.4 CI Enforcement Gate (`scripts/living_doc.py check-pr`)
- **Phase 8 Implementation:**  
  A dedicated CI command intended for GitHub Actions or pre-push hooks:
  - Asserts that all markdown links in `docs/` resolve cleanly (0 broken links).
  - Asserts that no new FastAPI endpoints were introduced without being indexed in the manifest.
  - Verifies that `repository_snapshot.json` is perfectly synchronized with the Git working tree.
  - Fails the build (exit code 1) if documentation or manifest drift is detected.

---

## 4. Phase 8 Phased Milestones & Deliverables

| Milestone | Deliverables | Target Timeline | Success Criteria |
|---|---|---|---|
| **M1: Incremental Scanner & CLI Expansion** | - `scripts/living_doc.py diff`<br>- Fast incremental AST caching | Week 1 | Manifest sync runs in <500ms on single-file changes. |
| **M2: Test Traceability Engine** | - `scripts/living_doc.py coverage`<br>- Automated AST test-to-symbol mapper | Week 2 | Generates live test-to-control matrix from pytest AST. |
| **M3: Route & Model Schema Diffs** | - `scripts/living_doc.py routes`<br>- FastAPI breaking change detector | Week 3 | Detects removed or modified endpoints across commits. |
| **M4: CI / Pre-Commit Integration** | - `.pre-commit-config.yaml`<br>- GitHub Actions workflow `.github/workflows/docs-gate.yml` | Week 4 | CI blocks pull requests with broken links or un-synced manifests. |

---

## 5. Risk Management & Preservation Safeguards

1. **Working Tree Safety:** The automation scripts must never run destructive Git commands (`git clean`, `git reset`, `git checkout`). All updates must be written to isolated files (`repository_snapshot.json`).
2. **Schema Stability:** The JSON schema of `repository_snapshot.json` must maintain backwards compatibility across tool updates.
3. **Fail-Closed Verification:** If an AST parsing error occurs (e.g. invalid syntax in a user script), `living_doc.py` must report the error with the exact line number rather than silently skipping the file.
