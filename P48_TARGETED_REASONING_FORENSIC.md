# P48 Targeted Reasoning and Validation — Forensic Investigation Report

## 1. Executive Summary

This forensic report investigates the runtime pipeline of AegisCore from application discovery to validator-backed finding confirmation. Building upon P47 (which made application discovery first-class and prioritized discovery over heavy generic scanning), P48 examines whether AegisCore can use discovered application structure to perform targeted security testing and produce validator-backed findings.

---

## 2. Pipeline Trace: From Fact to Finding

The runtime path flows as follows:

```
Application Fact (application_facts.py)
  ↓
Surface Registry (surface_tracker.py)
  ↓
Candidate Generation (validation.py - generate_validation_candidates)
  ↓
Hypothesis Generation (hypothesis_engine.py / validation.py)
  ↓
Capability Admission (capability_admission.py)
  ↓
Strategy Selection (strategy_engine.py)
  ↓
Execution & Observation (planner.py, executor.py, observer.py)
  ↓
Validation Control & Evidence Grading (validation_control.py)
  ↓
Finding Synthesis & Validator Provenance (synthesis.py)
```

---

## 3. Core Architectural Questions Answered

### A. How does a discovered API endpoint become a security-testing candidate?
1. **Extraction**: `application_facts.py` and `surface_tracker.py` extract endpoint paths from raw tool output, HTML links, and JavaScript bundles (`_JS_ENDPOINT_RE`, `_JS_ROUTE_RE`, `_JS_HTTP_CALL_RE`).
2. **Registration**: Discovered endpoints are registered in the surface registry (`surface_tracker.py`) with a generic value class (`api`, `auth`, `file`, etc.) and value score.
3. **Candidate Generation**: `validation.py` (`generate_validation_candidates` and `_surface_candidate`) inspects the surface registry and application facts. Any untested or active surface (especially API or auth surfaces) automatically spawns a corresponding `PotentialFinding` candidate (e.g., `web_configuration`, `web_authorization`, or `sql_injection` if parameterized) with pre-approved validation tool categories.

### B. How does a discovered authentication surface produce an auth hypothesis?
1. **Classification**: `classify_surface` in `surface_tracker.py` identifies paths containing login/auth keywords or actions (`/login`, `/signin`, `/auth`) as `"auth"` value class.
2. **Deterministic Candidate Minting**: In `validation.py` (`generate_validation_candidates`), any active auth surface in the registry that lacks a covered target automatically produces a `web_authentication` potential finding candidate.
3. **Hypothesis Representation**: `hypothesis_engine.py` maps the category (`web_authentication`) to a typed `HypothesisV2` with security property `"credential validation boundary"` and approved candidate capabilities (`AUTHENTICATION_DISCOVERY`, `AUTHORIZATION_TESTING`).

### C. How does an object reference produce an IDOR/BOLA-style hypothesis?
1. **Object Reference Extraction**: `application_facts.py` detects numeric query parameters (`_NUMERIC_RE`) or admin/role-restricted path tokens (`_classify_access_class`) on discovered endpoints, creating `ObjectReferenceFact` items.
2. **Candidate Creation**: `_candidate_from_item` in `validation.py` detects `object_refs` and instantiates a `web_authorization` potential finding candidate targeting the parameterized endpoint (e.g., `/api/products/123`), with confidence boosted by access class (`admin`, `role_restricted`) and principal hints.
3. **Hypothesis Mapping**: In `hypothesis_engine.py`, category `web_authorization` carries security property `"object-access enforcement"` and required validation evidence checking differential responses between identities.

### D. How does a discovered parameter produce injection hypotheses?
1. **Parameter Typing**: `application_facts.py` parses query and path parameters, assigning semantic types (`object_identifier`, `string`, `filename`, `traversal`, `session_token`).
2. **Signal Assignment**: Parameters with traversal or injection signatures emit signals (`injection_candidate`, `traversal_signal`).
3. **Hypothesis Generation**: `validation.py` and `hypothesis_engine.py` convert parameters into `sql_injection`, `web_file_access` (LFI), `ssrf`, or `xss` hypotheses based on parameter location (e.g., fetch parameters -> SSRF; query parameters with injection wording -> SQLi; filename parameters -> file access).

### E. How does the system decide WHICH hypothesis is worth testing?
1. **Strategy Ranking**: `strategy_engine.py` (`rank_strategies`) ranks investigation strategies using a deterministic scoring formula combining:
   - Objective relevance (`_W_OBJECTIVE`)
   - Surface relevance & priority (`_W_SURFACE`)
   - Evidence strength (`_W_EVIDENCE`)
   - Novelty (`_W_NOVELTY`)
   - Expected information gain (`_W_GAIN`)
   - Exploitability signal (`_W_EXPLOIT`)
   - Cost (`_W_COST`), failure penalty, repetition penalty, and time scarcity.
2. **Planner Rule**: Untested high-value surfaces outrank stale candidates or generic scanning strategies.

### F. How does a candidate move from suspected → validation?
1. **Queueing**: `_pending_validation` in `planner.py` pulls the top pending candidate and queues its next deterministic validation step (`next_validation_step`).
2. **Execution**: The step executes through the standard security gate (`CommandProposal` -> `exec_gate` -> `HITL` -> `Executor`).
3. **Validation Control**: `apply_validation_control` grades the execution result (`CONFIRMED`, `REFUTED`, `INFORMATIVE`, `NO_SIGNAL`, `TIMEOUT`, `ERROR`) and updates candidate confidence, tracking attempts and strategy reuses.
4. **Escalation**: If informative results accumulate and confidence meets thresholds, the candidate escalates to exploitation or confirmation.

### G. What prevents the planner from reverting to generic scanners after discovering useful surfaces?
1. **Soft-200 / Soft-404 Suppression**: `record_soft200_signal` / `render_soft200_directive` in `surface_tracker.py` detects uniform server responses and emits directives instructing the agent that directory scanners are useless, forcing focus on API/JS/auth surfaces.
2. **Deterministic Strategy Ranking**: High priority on untested API/auth surfaces in `strategy_engine.py` ensures targeted strategy scores dominate generic ones.
3. **Scanner Overlap Suppression**: `capability_admission.py` suppresses redundant scanner families when they yield no matches against a surface.
