# P47 APPLICATION DISCOVERY FORENSIC REPORT

## Executive Summary

The planner architecture lacks a **generic application metadata discovery stage** between initial web reconnaissance (`WEB_RECON` + `APPLICATION_IDENTIFICATION`) and expensive security scanning. The current architecture discovers only `/` and `/robots.txt` before launching into scanner chains, never reaching `/api/Challenges` or equivalent application catalog endpoints on Juice Shop, DVWA, WebGoat, or generic REST APIs.

---

## A. Why WEB_RECON Currently Produces Only `/` and `/robots.txt`

**File:** `backend/app/nexus/planner.py` — `create_initial_plan()` lines 1213–1234

```python
# WEB_RECON hardcoded to root only
steps_data.insert(0, {
    "description": "WEB_RECON: reachability + banner probe for the target application",
    "tool": "local_http_fetch",
    "command": f"local_http_fetch http://{_t}/",
})

# APPLICATION_IDENTIFICATION hardcoded to robots.txt + root
steps_data.insert(1, {
    "description": "APPLICATION_IDENTIFICATION: fetch robots + main page to identify framework / SPA / API",
    "tool": "local_http_fetch",
    "command": f"local_http_fetch {_base}robots.txt && local_http_fetch {_base}",
})
```

**Root Cause:** The initial plan enforcement injects exactly two capabilities with **hardcoded target paths** (`/` and `/robots.txt`). No generic metadata/API discovery capability is included.

---

## B. Why Metadata/API Discovery Candidates Are Not Generated

**File:** `backend/app/nexus/web_capabilities.py` — `WEB_CAPABILITY_CATALOG` lines 45–217

The catalog **defines** discovery capabilities but they are **never invoked** in the initial plan:
- `SPA_DISCOVERY` (priority_when_spa=5) — "Discover JavaScript entry bundles and mine them for REST routes"
- `API_DISCOVERY` (priority_when_api=5) — "Identify the API contract (OpenAPI/Swagger/REST routes)"
- `AUTHENTICATION_DISCOVERY` — "Locate authentication endpoints"

**File:** `backend/app/nexus/strategy_engine.py` — `generate_strategies()` lines 409–576

Strategies are **only generated from already-registered surfaces** (line 413: `reg = _registry(state)`). No strategies are generated when the surface registry is empty or contains only `/` and `/robots.txt`.

**File:** `backend/app/nexus/capability_ranker.py` — `CapabilityFamily` enum lines 34–47

No `APPLICATION_DISCOVERY` family exists. Families are:
- `HTTP_REACHABILITY`
- `APPLICATION_IDENTIFICATION`
- `SPA_DISCOVERY`
- `API_DISCOVERY`
- `AUTHENTICATION_DISCOVERY`
- `ROUTE_ENUMERATION`
- `CONTENT_ENUMERATION`
- `VULNERABILITY_SCANNING`
- `INJECTION_TESTING`
- `AUTHORIZATION_TESTING`
- `CLIENT_SIDE_ANALYSIS`
- `DOCUMENTATION_ANALYSIS`

---

## C. Why Expensive Scanners Run Before Application Structure Is Known

**File:** `backend/app/nexus/planner.py` — `create_initial_plan()` lines 1198–1236

After enforcing `WEB_RECON` + `APPLICATION_IDENTIFICATION`, the AI-generated plan (or fallback) often includes:
- `nmap` (service_discovery)
- `gobuster`/`ffuf` (directory_enumeration)
- `nuclei`/`nikto` (vuln_scanning)

**File:** `backend/app/nexus/capability_admission.py` — `build_capability_context()` lines 579–721

The `application_surfaces_known` counter (line 611) drives `attack_surface_relevance` scoring. With only `/` and `/robots.txt` registered:
- `ROUTE_ENUMERATION` gets `attack_surface_relevance = 0.85` (high — "explore unknown")
- `SPA_DISCOVERY`/`API_DISCOVERY` get `0.45` (low — "structure unknown")
- `VULNERABILITY_SCANNING` gets `0.3` (low but still admissible)

Scanners are not hard-blocked; they just don't lose priority fast enough.

---

## D. Correct Insertion Point Analysis

| Layer | Current Role | Gap | Fix Required |
|-------|--------------|-----|--------------|
| **Initial Plan** (`create_initial_plan`) | Enforces WEB_RECON + APPLICATION_IDENTIFICATION | No APPLICATION_DISCOVERY enforcement | Add APPLICATION_DISCOVERY capability to initial plan |
| **Capability Ranking** (`capability_ranker`) | Scores capabilities via `CapabilityContext` | No APPLICATION_DISCOVERY family | Add `APPLICATION_DISCOVERY` to `CapabilityFamily` enum |
| **Strategy Engine** (`strategy_engine`) | Generates strategies from surfaces | No discovery strategy when surfaces < threshold | Generate `APPLICATION_DISCOVERY` strategy when structure unknown |
| **Web Capabilities** (`web_capabilities`) | Defines SPA_DISCOVERY, API_DISCOVERY | Never invoked initially | Add generic `APPLICATION_DISCOVERY` capability; ensure it's ranked high |
| **Candidate Generation** (reflection/validation) | Produces candidates from LLM/validation | Depends on surface registry being populated | Ensure discovery observations feed surface registry immediately |

**Primary Fix Location:** Combination of **initial plan enforcement** + **capability ranking family** + **strategy engine discovery strategy**. The architecture already has the pieces (SPA_DISCOVERY, API_DISCOVERY in web_capabilities); they need to be:
1. Added as a first-class `APPLICATION_DISCOVERY` capability family
2. Enforced in initial plan before scanners
3. Given ranking priority when application structure is unknown
4. Made adaptive (generating new candidates from observations)

---

## Root Cause Statement

**The planner's initial plan enforcement (Rule 10) mandates only WEB_RECON (`/`) and APPLICATION_IDENTIFICATION (`/robots.txt`), omitting the APPLICATION_DISCOVERY capability family that would fetch API documentation, JavaScript bundles, sitemaps, security.txt, and application catalog endpoints. Without this, the surface registry remains minimal, strategy generation produces only generic WEB_RECON, and scanner families (ROUTE_ENUMERATION, VULNERABILITY_SCANNING) face insufficient competition from discovery capabilities. The fix is architectural: promote APPLICATION_DISCOVERY to a first-class capability family, enforce it in the initial plan, and give it ranking priority when application structure is poorly known.**

---

## Files Requiring Modification

1. **`backend/app/nexus/capability_ranker.py`** — Add `APPLICATION_DISCOVERY` to `CapabilityFamily` enum and update `family_of_capability`/`family_of_tool` mappings
2. **`backend/app/nexus/web_capabilities.py`** — Add generic `APPLICATION_DISCOVERY` capability to `WEB_CAPABILITY_CATALOG`
3. **`backend/app/nexus/planner.py`** — In `create_initial_plan()`, enforce APPLICATION_DISCOVERY capability after APPLICATION_IDENTIFICATION
4. **`backend/app/nexus/strategy_engine.py`** — Add `APPLICATION_DISCOVERY` strategy generation when application structure is unknown
5. **`backend/app/nexus/capability_admission.py`** — Ensure APPLICATION_DISCOVERY capabilities score high when structure is unknown