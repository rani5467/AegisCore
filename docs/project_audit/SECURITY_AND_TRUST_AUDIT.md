# AegisCore — Security Architecture & Trust Boundary Audit

> **Authoritative Technical Audit Document**  
> **Evaluation Date**: November 19, 2026  
> **Repository Commit**: `de9a6de5b4a1fba1af4440d20e127f3c56a4fa89` (Branch: `main`)  
> **Evaluator**: Combined Architecture, Security, Engineering & QA Audit Team  

---

## 1. Security Architecture & Trust Boundaries

AegisCore enforces defense-in-depth across five concentric trust perimeters:

```mermaid
flowchart TD
    subgraph PERIMETER_1 ["Perimeter 1: Ingress & Identity Gate"]
        JWT["JWT Token Verification (HS256 / SECRET_KEY)"]
        RATE["Rate Limiter (Sliding Window Per-IP)"]
        CORS["Strict CORS Origin Validation"]
    end

    subgraph PERIMETER_2 ["Perimeter 2: Mission & Scope Boundary"]
        SCOPE["TargetScope Immutability (target_resolver.py)"]
        CANON["Canonical Target Agreement Check"]
        PREFLIGHT["Scope Preflight on Every Queued Step"]
    end

    subgraph PERIMETER_3 ["Perimeter 3: Central Execution Gate (ExecGate)"]
        TOOLSPEC["169 Whitelisted Tool Specifications"]
        FLAGSPEC["Strict Flag Typing (No Metacharacters in Flagtext)"]
        RISK["Risk Classification (SAFE_READ to DESTRUCTIVE)"]
        HITL["Human-in-the-Loop Operator Authorization"]
    end

    subgraph PERIMETER_4 ["Perimeter 4: Network & Filesystem Policy"]
        SSRF["url_policy.py: Anti-SSRF DNS Pinning & Loopback Control"]
        SAFEPATH["paths.py: SafePath Directory Containment"]
        REDACT["secret_redaction.py: Token & Credential Scrubber"]
    end

    subgraph PERIMETER_5 ["Perimeter 5: Runtime Isolation Sandbox"]
        NO_SHELL["No Shell Interpretation (create_subprocess_exec only)"]
        CONTAINER["Docker Container Runner (Memory/CPU Caps, Seccomp)"]
        BROWSER_ISO["Chromium CDP Sidecar (Cap Drop ALL, Token Auth)"]
    end

    PERIMETER_1 --> PERIMETER_2 --> PERIMETER_3 --> PERIMETER_4 --> PERIMETER_5
```

---

## 2. Detailed Audit of Defensive Controls

### 2.1 The Execution Gate (`ExecGate`)
- **Code Location**: [`backend/app/core/exec_gate.py:780–2345`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L780-L2345)
- **Policy Model**: $\text{Authorization} = f(\text{actor}, \text{tool}, \text{argv}, \text{target}, \text{risk})$.
- **Verification Evidence**:
  - Rejects arbitrary shell metacharacters (`;`, `|`, `&`, `\n`) in arguments via `_is_flag_value()` and `ValueRule("flagtext")`.
  - Rejects unrecognized tools with `GateDenied: tool 'x' is not in the approved security tool specification`.
  - Rejects unlisted flags (e.g., `--script-args` with malicious commands).
  - All executions are launched via `asyncio.create_subprocess_exec(*argv)`—never `shell=True` or string interpolation.
- **Verification Status**: **CONFIRMED BY TESTS** (`tests/test_p0_regressions.py`, `tests/test_p6g_external_http_validation.py`).

### 2.2 Network Boundary & Anti-SSRF Enforcement
- **Code Location**: [`backend/app/core/url_policy.py:1–265`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py#L1-L265)
- **Policy Model**: All HTTP requests dispatched through `local_http_fetch` or `http_request` pass through `fetch_with_policy()`.
- **Mechanisms**:
  - Resolves target hostnames via DNS and checks resolved IP against `ipaddress.is_private` and `ipaddress.is_loopback`.
  - Rejects cloud metadata IP addresses (`169.254.169.254`, `fd00:ec2::254`).
  - Blocks DNS rebinding attacks by validating resolved socket addresses prior to HTTP connection setup.
  - Loopback connections (`127.0.0.1`, `localhost`) are strictly forbidden unless the authorized `TargetScope` explicitly contains loopback targets.
- **Verification Status**: **CONFIRMED BY TESTS** (`tests/test_p0_trust_boundary_and_runtime_acceptance.py`).

### 2.3 Filesystem Containment (SafePath)
- **Code Location**: [`backend/app/core/paths.py:1–180`](file:///home/kam/Desktop/files%20(6)/backend/app/core/paths.py#L1-L180)
- **Mechanisms**:
  - Restricts file read and write operations to approved directories (`data/`, `reports/`, `loot/`, `tmp_audit/`).
  - Resolves symlinks via `Path.resolve()` and enforces `path.relative_to(root)`.
  - Blocks path traversal payloads (`../`, `%2e%2e/`, null bytes) across all file API endpoints and SPA static routers.
- **Verification Status**: **CONFIRMED BY TESTS** (`tests/test_p0_spa_traversal.py`).

### 2.4 Secret Redaction & Log Sanitization
- **Code Location**: [`backend/app/core/secret_redaction.py:1–195`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py#L1-L195)
- **Mechanisms**:
  - Scans strings, JSON payloads, and dictionary structures for API keys, JWT tokens, AWS secrets, and passwords using entropy analysis and regex signatures.
  - Automatically sanitizes tool outputs before logging or transmitting over WebSockets: replaces sensitive values with `***REDACTED***`.
- **Verification Status**: **CONFIRMED BY TESTS** (35 tests passing in `tests/test_p0_secret_redaction.py`).

### 2.5 Evidence Signing & Integrity (HMAC-SHA256)
- **Code Location**: [`backend/app/nexus/validation.py:280–350`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L280-L350)
- **Mechanisms**:
  - Every authoritative evidence record captured by a validator is signed using an HMAC-SHA256 key (`AEGISCORE_RECORD_SECRET` or fallback secret).
  - Protects against LLM hallucination or prompt injection attempting to synthesize fraudulent findings without authoritative tool execution records.
- **Verification Status**: **CONFIRMED BY TESTS** (`tests/test_validator_authenticity_and_signing_audit.py`).

---

## 3. Security Findings & Technical Weaknesses

While AegisCore has robust execution controls, our source-code inspection identified the following architectural security weaknesses:

### Finding SEC-01: Ephemeral Default Secret Key on Unconfigured Deployments (Medium Severity)
- **Location**: [`backend/app/core/config.py:54–60`](file:///home/kam/Desktop/files%20(6)/backend/app/core/config.py#L54-L60)
- **Issue**:
  ```python
  _secret = os.environ.get("SECRET_KEY", "")
  if not _secret:
      _secret = _secrets.token_hex(32)
      warnings.warn(f"SECRET_KEY not set. Auto-generated ephemeral key...")
  ```
- **Risk**: If the operator launches the daemon without setting `SECRET_KEY` in `.env`, an ephemeral key is generated in-memory. While secure cryptographically, every server restart invalidates all existing JWT tokens, forcing user logouts and terminating long-running WebSocket sessions. In clustered mode, workers would have mismatched keys.
- **Remediation**: In production (`RUNTIME_ENV == "production"`), fail hard with a configuration exception if `SECRET_KEY` is absent.

### Finding SEC-02: Auxiliary API Routers Broad Auth Gating (Medium Severity)
- **Location**: [`backend/app/api/`](file:///home/kam/Desktop/files%20(6)/backend/app/api) (e.g. `linux_pe_api.py`, `windows_pe_api.py`, `pivoting_api.py`)
- **Issue**: While primary routers enforce strict user role checking (`role == "admin"`), several of the auxiliary routers rely on generic `get_current_user` dependency without distinguishing between read-only operators and administrators.
- **Risk**: An operator account with limited privileges could trigger resource-heavy pivoting or payload generation routines.
- **Remediation**: Add explicit role-based access checks (`require_admin` dependency) to all 45 routers.

### Finding SEC-03: Process-Local WebSocket Client Registry (Architectural Limitation)
- **Location**: [`backend/app/api/ws.py:30–45`](file:///home/kam/Desktop/files%20(6)/backend/app/api/ws.py#L30-L45)
- **Issue**: Connected WebSockets are tracked in an in-memory Python list `CONNECTED_WS = []`.
- **Risk**: Blocks horizontal clustering across multiple backend instances.
- **Remediation**: Implement a Redis Pub/Sub backplane.
