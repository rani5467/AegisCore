# P47 IMPLEMENTATION REPORT — GENERIC APPLICATION METADATA DISCOVERY

## Overview

Phase 7 introduces a first-class, generic `APPLICATION_DISCOVERY` capability family and architecture. This bridges the architectural gap identified in P43 where the planner performed initial reachability (`WEB_RECON`) and identification (`APPLICATION_IDENTIFICATION`), followed immediately by heavy scanners, without systematically discovering application structure, metadata, sitemaps, API contracts, or JavaScript bundle entry points.

---

## Architectural Changes

### 1. Capability Family Taxonomy (`capability_ranker.py`)
- Added `APPLICATION_DISCOVERY` to the `CapabilityFamily` enum.
- Mapped `"APPLICATION_DISCOVERY"` capability ID to `CapabilityFamily.APPLICATION_DISCOVERY`.
- Updated ranking logic so that `APPLICATION_DISCOVERY` receives maximal attack-surface relevance when application structure is unknown (`application_surfaces_known == 0`), ensuring cheap discovery outranks expensive generic scanners before structure is mapped.

### 2. Web Capabilities Catalog (`web_capabilities.py`)
- Introduced the generic `APPLICATION_DISCOVERY` capability definition:
  - Purpose: Discover application structure and metadata (API docs, catalogs, sitemaps, security.txt, JS bundles, well-known endpoints) to reveal additional attack surfaces.
  - Compatible assets: `http`, `https`, `spa`, `api`.
  - Tools: `local_http_fetch`, `curl`.
  - High priority for SPA, API, and legacy targets.

### 3. Initial Plan Generation & Enforcement (`planner.py`)
- Extended `create_initial_plan()` and plan enforcement rules:
  - When an HTTP target is identified and application structure is unknown, an `APPLICATION_DISCOVERY` capability step is guaranteed in the initial plan immediately following `WEB_RECON` and `APPLICATION_IDENTIFICATION`.
  - The step runs bounded, low-cost discovery probes (`sitemap.xml`, `security.txt`, `.well-known/security.txt`, OpenAPI/Swagger specifications, and common API documentation endpoints).
  - All injected steps pass strictly through the centralized admission boundary (`admit_candidate`).

### 4. Strategy Engine (`strategy_engine.py`)
- Added `APPLICATION_DISCOVERY` to `STRATEGY_CATEGORIES`.
- Implemented deterministic strategy generation for `APPLICATION_DISCOVERY`: fires when the target is web/HTTP, structure is unknown (no API/SPA/auth surfaces discovered yet), and mission time allows.

---

## Verification & Compliance

- **No Juice Shop-Specific Special-Casing:** Verified via static analysis and regression tests that no code branches or hardcoded paths exist for Juice Shop or `/api/Challenges`. The implementation is fully generic for any web application (DVWA, WebGoat, Flask, FastAPI, Django, Express, SPAs, custom REST APIs).
- **Integrity Controls Intact:** All P42/P43 security-integrity controls (`exec_gate`, URL policy, HITL, validator provenance, F-05 protections, telemetry, candidate admission, budget controls, anti-cheat controls, `CHALLENGES_SOLVED`) remain fully intact and operational.
- **Regression Tests:** Added focused regression tests in `backend/tests/test_p47_application_discovery.py` covering static checks, target reachability, discovery outranking scanners, and non-web target isolation.
