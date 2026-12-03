# AegisCore Phase 3B.2.3 Batch 2.1 — WebSocket Security Hardening Report

**Status:** COMPLETED & VERIFIED  
**Date:** 2026-11-21  
**Scope:** Security hardening of WebSocket gateways (`/ws/{client_id}` and `/ws/nexus`), token extraction, audience partitioning, and untrusted payload defense.  
**Regression Pass Rate:** 100% (167 / 167 tests passed)  
**Database Integrity:** `backend/cyberai.db` byte-identical & unmodified (`Nov 20 17:28`).  
**Alembic Head:** `c5d6e7f8a9b0` (unchanged).  

---

## Executive Summary

Phase 3B.2.3 Batch 2 successfully migrated the two active WebSocket gateways (`/ws/{client_id}` in `backend/app/api/ws.py` and `/ws/nexus` in `backend/app/api/nexus_ws.py`) to the centralized multi-tenant architecture with immutable connection tracking in `backend/app/core/ws_manager.py`.

Batch 2.1 focused strictly on **corrective security hardening** to eliminate three vulnerabilities:
1. **Query-Parameter Credential Exposure:** Long-lived JWT tokens supplied via query parameters (`?token=...`) are now strictly rejected at the handshake boundary (`QUERY_PARAM_TOKEN_REJECTED` -> close code `4001`). Handshakes via `Sec-WebSocket-Protocol` suppress raw JWT credential echoing in HTTP response headers.
2. **Untrusted Payload-Based Tenant Derivation:** The WebSocket broadcast pipeline no longer inspects client-controlled payload dictionaries (`data.get("organization_id")`, `data.get("workspace_id")`). Tenant context is strictly governed by a frozen `EventScope`, explicit server-side arguments, or verified ambient context. Unattributed events fail closed (`return 0`) without global fallback.
3. **Broadcast Audience Leaks:** Strict audience semantics (`workspace`, `organization`, `all`) enforce that workspace events do not leak to organization-level connections, and organization-level events do not leak to workspace connections unless explicitly targeted.

All 15 targeted tests in `backend/tests/test_rbac_batch2_websocket.py` and the complete 167-test regression baseline passed synchronously.

---

## 1. Query-Parameter Authentication Removal & Credential Non-Echoing

### 1.1 Insecurity of Query-Parameter Authentication
Passing access tokens in URL query strings (`/ws/{id}?token=ey...`) creates critical vulnerabilities:
- **Reverse-Proxy Logs:** Web servers and reverse proxies (Nginx, Traefik, AWS ALB, Cloudflare) log the full request URI (`$request` / `$request_uri`) into plain-text access logs.
- **Browser History & Caches:** Browsers persist URLs containing query parameters in local histories and autocomplete stores.
- **Referer Headers:** Outbound HTTP links or CDN subresources requested during an active session can leak the full URL via `Referer` headers.
- **Application Middleware:** While `backend/app/core/logging_middleware.py` captures `request.url.path` rather than query strings, unhandled tracebacks or debug servers frequently dump full request URLs.

### 1.2 Implemented Mitigation
In `backend/app/core/ws_manager.py` (`extract_ws_token`):
```python
if websocket.query_params.get("token"):
    logger.warning(
        "WebSocket rejected: Query parameter authentication is prohibited (client=%s)",
        websocket.client.host if websocket.client else "unknown",
    )
    return None, None, "QUERY_PARAM_TOKEN_REJECTED"
```
Both gateways (`/ws/{client_id}` and `/ws/nexus`) immediately terminate incoming connections with code `4001` if `?token=` is present.

### 1.3 Subprotocol Handling & Credential Echoing Prevention
Per RFC 6455 Section 4.2.2, if a client requests subprotocols via `Sec-WebSocket-Protocol`, the server may select one of the offered subprotocols.
Previously, passing a raw JWT in `Sec-WebSocket-Protocol: <jwt>` caused the server to negotiate and echo that exact raw JWT token back in the HTTP response headers: `Sec-WebSocket-Protocol: <jwt>`.

In Batch 2.1:
1. `extract_ws_token()` inspects subprotocols. If a subprotocol matches `bearer.<jwt>` or raw JWT format (3 dot-separated segments), it extracts the token for authentication.
2. The server **never** selects the raw token as the negotiated subprotocol.
3. If the client offers `'aegiscore.v1'` alongside the token (e.g. `['aegiscore.v1', token]`), the server selects `'aegiscore.v1'`.
4. If no standard protocol was offered, the server negotiates `None` (omits `Sec-WebSocket-Protocol` response header).

### 1.4 The RFC 6455 Browser Dilemma & Proposed Frontend Path
Standard browser JavaScript native `WebSocket` (`new WebSocket(url, protocols)`) does **not** support setting custom HTTP headers such as `Authorization: Bearer <token>`.
Under RFC 6455:
- If the browser sends `protocols = [token]` and the server negotiates `None` or `'aegiscore.v1'`, standard browser engines (Chromium, Firefox, Safari) throw a client-side handshake error because the returned protocol does not match the offered list.
- Existing frontend implementation in `cyberai-frontend/src/services/api.ts` (line 374) sets:
  ```typescript
  const protocols = token ? [token] : [];
  ```

#### Recommended Browser-Safe Options:
1. **Frontend Protocol Pair (Minimal non-breaking change):**
   Update `cyberai-frontend/src/services/api.ts` to pass:
   ```typescript
   const protocols = token ? ['aegiscore.v1', token] : [];
   ```
   When the browser offers both, the backend selects `'aegiscore.v1'`. RFC 6455 compliance is satisfied in the browser, and the raw JWT is never echoed back in the response.
2. **Short-Lived Ticket-Based WebSocket Handshake:**
   Client makes an authenticated HTTP POST to `/api/v1/auth/ws-ticket` using standard `Authorization: Bearer <token>`. The server returns a single-use ticket valid for 30 seconds. The client connects to `/ws/...` with `?ticket=<short_lived_id>`. Even if logged, the single-use ticket cannot be replayed or used to access REST APIs.

*STOP DIRECTIVE ADHERED TO:* In accordance with instructions, **no frontend files were modified**. The backend is hardened and ready to support either pattern.

---

## 2. Elimination of Untrusted Payload-Based Tenant Derivation

### 2.1 Vulnerability in Payload Inspection
In previous patterns, event broadcasters or callbacks occasionally inspected the event payload dictionary for tenant context:
```python
# VULNERABLE PATTERN:
org_id = data.get("organization_id")
ws_id = data.get("workspace_id")
```
An attacker or compromised component capable of emitting a message frame could inject `data["organization_id"] = "victim-org"` to hijack delivery or broadcast across tenant boundaries.

### 2.2 Implemented Mitigation: `EventScope` & Fail-Closed Enforcement
In `backend/app/core/ws_manager.py`:
1. Introduced a frozen dataclass `EventScope`:
   ```python
   @dataclass(frozen=True)
   class EventScope:
       organization_id: str
       workspace_id: Optional[str] = None
       target_audience: Optional[str] = None  # "workspace", "organization", "all"
   ```
2. Refactored `ws_manager.broadcast()`:
   - Client payload contents (`data`) are treated strictly as an opaque payload. Keys like `organization_id` or `workspace_id` in `data` are **never inspected or trusted**.
   - Tenant identity must be provided via:
     1. An explicit `scope: EventScope`.
     2. Explicit server arguments (`organization_id`, `workspace_id`).
     3. A verified ambient `TenantContext` bound to the caller context via `get_current_tenant_context()`.
3. **Fail-Closed Guarantee:**
   If no verified organization ID can be resolved:
   ```python
   if not target_org:
       logger.error(
           "Security Warning: WebSocket broadcast rejected - cannot attribute event '%s' "
           "to a verified organization. No fallback to global broadcast allowed.",
           event_type,
       )
       return 0
   ```
   The broadcast is discarded, returns `0` delivered messages, logs a security warning, and **never falls back to a global broadcast**.

---

## 3. Explicit Broadcast Audience Semantics

### 3.1 Strict Audience Partitioning
In `backend/app/core/ws_manager.py` (`get_target_connections`), audience filtering enforces exact multi-tenant isolation:

| `target_audience` | Target Scope | Delivery Rules |
| :--- | :--- | :--- |
| `"workspace"` | Workspace Private | Delivers strictly to connections matching both `organization_id` AND `workspace_id`. Organization-level listeners (`workspace_id is None`) and other workspaces receive 0 frames. |
| `"organization"` | Organization Management | Delivers strictly to organization-level connections (`workspace_id is None`). Workspace-specific connections do NOT receive these events. |
| `"all"` | Full Tenant Broadcast | Delivers to all active connections belonging to `organization_id`, regardless of workspace binding. Used exclusively for organization-wide emergency alerts. |

Default audience fallback: If `workspace_id` is provided, audience defaults to `"workspace"`. If only `organization_id` is provided, audience defaults to `"organization"`.

---

## 4. Test Suite and Verification

### 4.1 Targeted Security Tests: `test_rbac_batch2_websocket.py`
A comprehensive 15-test security suite was authored and executed:

| Test ID | Test Name | Target Behavior | Result |
| :--- | :--- | :--- | :--- |
| `test_01` | `test_ws_rejects_missing_token` | Handshake without credentials rejected with code 4001 | PASS |
| `test_02` | `test_ws_rejects_query_parameter_token` | Handshake with `?token=...` rejected immediately with code 4001 | PASS |
| `test_03` | `test_ws_does_not_echo_raw_jwt_in_subprotocol` | Single JWT subprotocol does NOT echo raw JWT in accepted subprotocol | PASS |
| `test_04` | `test_ws_accepts_clean_subprotocol_negotiation` | `['aegiscore.v1', token]` negotiates clean `'aegiscore.v1'` protocol | PASS |
| `test_05` | `test_ws_accepts_authorization_bearer_header` | Handshake via `Authorization: Bearer <token>` accepted cleanly | PASS |
| `test_06` | `test_ws_rejects_unauthorized_org_selection` | Cross-org parameter selection rejected with code 4403 | PASS |
| `test_07` | `test_forged_payload_tenant_coordinates_ignored` | Malicious payload `organization_id="org-beta"` does NOT leak to Beta | PASS |
| `test_08` | `test_workspace_broadcast_does_not_leak_to_org_level_connection` | Workspace broadcast delivers only to workspace; Org-level gets 0 | PASS |
| `test_09` | `test_organization_broadcast_does_not_leak_to_workspace_connection` | Org broadcast delivers only to Org-level; Workspace gets 0 | PASS |
| `test_10` | `test_explicit_all_audience_reaches_both` | `target_audience="all"` delivers to both Org-level and Workspace | PASS |
| `test_11` | `test_unscoped_broadcast_rejected_fail_closed` | Broadcast without verified tenant ownership returns 0 and logs warning | PASS |
| `test_12` | `test_inbound_ping_pong_heartbeat` | Inbound text and JSON `ping` frames return structured `{type: "pong", ts: ...}` | PASS |
| `test_13` | `test_inbound_permission_authorization` | Inbound action frames check RBAC: Analyst rejected (403), Owner accepted | PASS |
| `test_14` | `test_inbound_invalid_json_handled_safely` | Inbound malformed non-JSON frame returns error 400 without crashing connection | PASS |
| `test_15` | `test_nexus_ws_accepts_clean_subprotocol_handshake` | `/ws/nexus` accepts clean subprotocol handshake and partitions client | PASS |

### 4.2 Full Regression Baseline
The complete 8-suite regression baseline was executed synchronously via background task:
```bash
PYTHONPATH=backend python3 -m pytest \
  backend/tests/test_rbac_p0.py \
  backend/tests/test_tenant_context_p0.py \
  backend/tests/test_auth.py \
  backend/tests/test_p0_database_phase3b152.py \
  backend/tests/test_rbac_batch1_soc_rules.py \
  backend/tests/test_rbac_batch2_websocket.py \
  backend/tests/test_p2_regressions.py \
  backend/tests/test_p3c_ui_nexus.py
```
**Outcome:** **167 passed, 14 warnings in 35.62s (100% pass rate)**.

---

## 5. Database & Repository Integrity Verification

1. **Live Production Database (`backend/cyberai.db`):**
   ```
   -rw------- 1 kam kam 110313472 Nov 20 17:28 backend/cyberai.db
   ```
   Unmodified, untouched, and byte-identical to initial baseline.
2. **Alembic Migration State:**
   ```
   c5d6e7f8a9b0 (head)
   ```
   Migrations remain strictly synchronized at `c5d6e7f8a9b0`.
3. **Repository Status:**
   - Modified files: `backend/app/core/ws_manager.py`, `backend/app/api/ws.py`, `backend/app/api/nexus_ws.py`, `backend/app/main.py`.
   - New test file: `backend/tests/test_rbac_batch2_websocket.py`.
   - Trailing whitespace / conflict check: `git diff --check` passed cleanly with 0 errors.
   - Zero git commits, resets, or stashes were performed.
   - Frontend files were untouched.

---

## 6. Stop Directive Confirmation

Batch 2.1 is complete. No REST API endpoints were migrated, Batch 3 has not been started, and the system is in a stable, verified state awaiting user review.
