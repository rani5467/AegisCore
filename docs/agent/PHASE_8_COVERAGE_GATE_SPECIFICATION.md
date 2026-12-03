# AegisCore Phase 8 — Coverage Gate and Continuous Verification Specification

> **Document Status:** Authoritative Gate Specification  
> **Repository Root:** `/home/kam/Desktop/files (6)`  
> **Target Tool:** [`scripts/living_doc.py`](file:///home/kam/Desktop/files%20(6)/scripts/living_doc.py)  
> **CI Definition:** [`.github/workflows/documentation-and-coverage-gates.yml`](file:///home/kam/Desktop/files%20(6)/.github/workflows/documentation-and-coverage-gates.yml)  
> **Evaluation Date:** 2026-10-21  

---

## 1. Objective and Architectural Intent

The purpose of the AegisCore Coverage Gate specification is to enforce deterministic quality, security, and documentation invariants before code changes can be merged into `main`. The gate prevents documentation drift, broken internal links, untested FastAPI attack surfaces, and silent regressions in core execution boundaries.

---

## 2. Gate Verification Layers

The CI verification architecture consists of five distinct, ordered gates:

```
[Git Commit / PR]
       │
       ▼
Gate 1: Living Doc PR Check (`scripts/living_doc.py check-pr --strict`)
       │ ──> Manifest synchronization, link integrity, router auth barriers
       ▼
Gate 2: Tooling Unit Tests (`python3 -m unittest backend/tests/test_living_doc.py`)
       │ ──> Atomic persistence, AST parsing, AST symbol extraction
       ▼
Gate 3: Auxiliary Router Security Suite (`python3 -m unittest backend/tests/test_auxiliary_routers.py`)
       │ ──> 25 endpoints: 401 unauthenticated, 403 role-guard, mock isolation
       ▼
Gate 4: Skill Playbook Static Compilation (`python3 scripts/living_doc.py verify-skills`)
       │ ──> 1,039 Python offensive scripts: AST syntax verification
       ▼
Gate 5: Frontend Vitest Suite (`npm test --prefix cyberai-frontend`)
       │ ──> 73 React component and reducer state tests
       ▼
[PR Approved / Green Build]
```

---

## 3. Exit Code Semantics and Failure Criteria

Every gate adheres to standard POSIX exit code semantics:

| Exit Code | Meaning | Gate Action |
|---|---|---|
| `0` | **Success / Pass** | All assertions passed; execution proceeds to next stage. |
| `1` | **Gate Failure** | Broken markdown links, unauthenticated router exposure, or syntax defects. |
| `2` | **Configuration / Runtime Error** | Missing manifest file, missing Python/Node dependencies, or file access error. |

### 3.1 Gate 1 Failure Conditions (`check-pr --strict`)
The `check-pr` command aborts with exit code `1` if any of the following occur:
1. **Broken Markdown Link:** A link in any markdown document targets a non-existent file or anchor.
2. **Broken Active Source Reference:** A backtick code link references a Python/JS/TS file that does not exist in the working tree.
3. **Unprotected Endpoint Exposure:** A newly added FastAPI endpoint lacks either router-level `require_user` or function-level `get_current_user` dependencies, unless explicitly added to the public endpoint whitelist.
4. **Uncovered Architectural Control:** Any of the 11 tracked security controls lacks an assigned test suite in `backend/tests/`.
5. **AST Parse Failure:** Any active Python module in `backend/app/` fails AST parsing.

---

## 4. Subcommand Usage Reference

### 4.1 Check Pull Request (`check-pr`)
```bash
# Run standard verification
python3 scripts/living_doc.py check-pr

# Run strict verification (treats missing optional references as hard failures)
python3 scripts/living_doc.py check-pr --strict
```

### 4.2 Architectural Control Coverage (`coverage`)
```bash
# Display full control traceability matrix
python3 scripts/living_doc.py coverage
```
Outputs:
- Tracked Control ID and Title
- Verification Level (`TEST_VERIFIED`, `EMPIRICAL_VERIFIED`, etc.)
- Specific covering test files in `backend/tests/`
- Aggregated test discovery metrics (total suites and test functions)

### 4.3 Route Audit (`routes`)
```bash
# Audit all 268 API routes
python3 scripts/living_doc.py routes

# Filter by router tag or path prefix
python3 scripts/living_doc.py routes --filter osint
```

### 4.4 Model Catalog (`models`)
```bash
# Inspect all relational database models
python3 scripts/living_doc.py models
```

### 4.5 Impact Analysis (`impact`)
```bash
# Assess blast radius of modified files in working tree
python3 scripts/living_doc.py impact

# Assess blast radius of a specific source file
python3 scripts/living_doc.py impact --file backend/app/services/subprocess_runner.py
```

### 4.6 Skill Playbook Validation (`verify-skills`)
```bash
# Statically validate all 1,039 offensive playbooks
python3 scripts/living_doc.py verify-skills
```

---

## 5. Local Pre-Commit Integration

To run the living documentation gate automatically prior to `git commit`, engineers can configure a local pre-commit hook in `.git/hooks/pre-commit`:

```bash
#!/usr/bin/env bash
# AegisCore Local Pre-Commit Verification Gate
set -e

echo "[*] Running AegisCore Living Documentation & Coverage Gate..."
python3 scripts/living_doc.py check-pr --strict

echo "[*] Running living documentation unit tests..."
python3 -m unittest backend/tests/test_living_doc.py

echo "[+] Pre-commit gate passed successfully."
```

Make the hook executable:
```bash
chmod +x .git/hooks/pre-commit
```

---

## 6. GitHub Actions CI Specification

The automated workflow is declared in [`.github/workflows/documentation-and-coverage-gates.yml`](file:///home/kam/Desktop/files%20(6)/.github/workflows/documentation-and-coverage-gates.yml). It executes on every push to `main` and on all pull requests targeting `main`.

### Workflow Invariants
- **Hermetic Execution:** Tests execute in isolated runners without external network access or live target requirements.
- **Fast Feedback Loop:** Total execution time across all 5 gates is under **2 minutes**.
- **No Mock Bypasses:** Authenticated router tests assert real FastAPI dependency chains and 401/403 HTTP response codes.
