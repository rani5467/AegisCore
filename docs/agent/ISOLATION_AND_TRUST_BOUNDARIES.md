# AegisCore Isolation and Trust Boundaries Specification

> **Architectural Security Matrix & Trust Boundary Verification**  
> *Module Version*: AegisCore Engine V5.1  
> *Status*: **VERIFIED AGAINST REPOSITORY SOURCE**  
> *Primary Code Anchors*: [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py), [`backend/app/core/url_policy.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py), [`backend/app/core/paths.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/paths.py), [`backend/app/services/container_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py), [`backend/app/services/process_manager_service.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/process_manager_service.py)  

---

## 1. Isolation & Security Matrix

The matrix below compares the security controls, boundary enforcement, and demonstrated isolation guarantees across all discovered execution adapters.

| Dimension | `local_http_fetch` | `http_request` | `sandbox_python` | `browser_observe` | `tcp_interact` / `tcp_client` | Kali CLI Subprocess | Gated Skill Runner |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Execution Context** | In-process asynchronous task (`httpx.AsyncClient`) | In-process asynchronous task (`httpx.AsyncClient`) | Ephemeral isolated Docker container | Headless Chromium process driven via CDP | In-process raw socket (`asyncio.open_connection`) | Host subprocess via `asyncio.create_subprocess_exec` | Host Python 3 process invoked under ExecGate |
| **Authorization** | `ExecGate` validation (`validate_exec_request`) | `ExecGate` validation (`validate_exec_request`) | `ExecGate` validation (`validate_exec_request`) | `ExecGate` + `ServiceProcessGate` | `ExecGate` + `_require_connection_approval` | `ExecGate` (risk classification + tool allowlist) | `SkillManifest` validation + `ExecGate` |
| **Scope Enforcement** | `url_policy.validate_url` (`allow_loopback=True`), connect IP pinning | `url_policy.validate_url` (`allow_loopback=False`), port allowlist | Dedicated internal Docker bridge; only connected lab container reachable | Target host validation; CDP request interception clamps to host | Loopback allowed; non-loopback requires HITL approval | `TargetScope` CIDR / netloc matching in ExecGate | Manifest argument schemas + entry point under `skills/` |
| **Filesystem Access** | None (in-process network I/O only) | None (in-process network I/O only) | Read-only container root (`--read-only`), read-only script mount, tmpfs `/tmp` | Temporary profile dir (`/tmp/aegiscore-browser-*`), deleted on exit | None (socket I/O only) | Subject to host user permissions; SafePath checks on redirects | Read access to skill files; no write sandboxing |
| **Network Access** | Loopback + public targets; private subnets blocked by SSRF policy | Public targets only; loopback and private subnets blocked | Internal Docker network (`--internal`); public internet blocked | Host-bound HTTP/HTTPS; external subresources blocked by CDP | Outbound TCP; non-loopback gated by operator approval | Direct host network interface (or container if configured) | Host network access inherited from Python process |
| **Process Privileges** | Runs as AegisCore application process | Runs as AegisCore application process | Unprivileged non-root (`UID 1000:1000`, `no-new-privs`, `cap-drop=ALL`) | Unprivileged Chromium sandbox process | Runs as AegisCore application process | Runs as AegisCore user (`no-new-privileges` active) | Runs as AegisCore user |
| **Secrets & Redaction** | Vaulted headers injected; tokens omitted from serialized events | No secret injection; standard header parsing | Environment sanitized (`TARGET_URL`); secrets redacted from output | Cookie names captured; **cookie values stripped** | Raw TCP bytes; output truncated | Child env sanitized (`SSH_ASKPASS_REQUIRE=never`) | Arguments validated against schema |
| **Timeouts** | `CONNECT_TIMEOUT=5.0s`, `READ_TIMEOUT=15.0-30.0s` | Bounded by `MAX_TIMEOUT=15.0s` | Default 30s; host `proc.kill()` on timeout | Page timeout `15.0s`; browser process killed on shutdown | Per-step timeout (default 10s); socket closed | `asyncio.wait_for`; host `proc.kill()` on timeout | Step timeout (default 60s); ExecGate cancellation |
| **Resource Limits** | Output capped at 1 MiB (`MAX_RESPONSE_BYTES`) | Request body capped at 2048 B | `--cpus=1.0`, `--memory=512m`, `--pids-limit=64`, 64KB out | Memory limits managed by Chromium engine | Buffer capped at 65,536 B; text capped at 20,000 chars | Output buffer streams; memory bounded by OS | Output size tracked in audit record |
| **Audit & Evidence** | `audit_exec_event`, response hash, HTTP status code | `audit_exec_event`, HTTP status code, URL | `audit_event("system", "sandbox:exec")`, exit code | `audit_event("system", "browser:chromium_launch")`, DOM dump | Structured JSON interaction transcript | `audit_exec_event`, command line, returncode, elapsed time | `audit` log dict with provenance, manifest ID, duration |
| **Guarding Tests** | `test_p6e_validation_intent.py`, `test_p15_validation_semantics.py` | `test_p6g_external_http_validation.py` | `test_r6_isolation_failures.py`, `test_f11_concurrent_isolation.py` | `test_p12_browser_intelligence.py` | `test_part1_defensive_ops.py` | `test_p1_exec_gate_interpreters.py`, `test_p0_service_process_gate.py` | `test_p41_skill_execution.py` |
| **Isolation Verdict** | **Partial** (Logic SSRF boundary; no OS sandbox) | **Partial** (Logic SSRF boundary; no OS sandbox) | **Demonstrated** (Kernel namespaces, cgroups, tmpfs, read-only root) | **Demonstrated** (Browser sandbox + CDP request filtering) | **Partial** (Logic approval boundary; raw socket) | **Unverified / Absent** (Host execution; blocked when isolation required) | **Partial** (Gate validated; no sub-process sandbox) |

---

## 2. End-to-End Trust Boundaries Trace

AegisCore enforces seven distinct trust boundary transitions between autonomous planning and hardware execution:

```
[ Planner / AI ReAct Loop ]
           │
           │ Transition 1: proposal_from_command_string() / typed argv
           ▼
[ Typed ExecRequest Object ]
           │
           │ Transition 2: validate_exec_request() & RiskClass assignment
           ▼
[ ExecGate Security Boundary ]
           │
           │ Transition 3: _run_argv() dispatch logic
           ▼
[ Execution Adapters (In-Process / Container / Browser / CLI) ]
           │
           │ Transition 4: OS Kernel / Network Socket / Docker Daemon Boundary
           ▼
[ Physical System / Network Target Execution ]
           │
           │ Transition 5: read_stream() / secret redaction (deep_redact)
           ▼
[ Captured & Redacted Execution Outcome ]
           │
           │ Transition 6: observe() factual extraction & oracle validation
           ▼
[ Cryptographic Proof (HMAC-SHA256 Signatures) ]
           │
           │ Transition 7: synthesize_findings() monotonic state machine
           ▼
[ Persistent Database State (missions, finding_memories, test_ledgers) ]
```

### Transition 1: Planner Proposal to Typed Execution Request
- **Boundary**: Unvalidated LLM text / heuristic strings $\rightarrow$ Structured [`ExecRequest`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L894).
- **Enforcement**: [`proposal_from_command_string`](file:///home/kam/Desktop/files%20(6)/backend/app/core/command_proposal.py) uses `shlex.split` and parser heuristics. Metacharacters (`;`, `&`, `|`, `` ` ``, `$()`) are blocked or separated.
- **Failure Path**: Raises `GateDenied("Unparseable command")` or `GateDenied("Shell metacharacters not allowed")`.

### Transition 2: Typed Request to ExecGate
- **Boundary**: Untrusted caller $\rightarrow$ Declarative security gate [`validate_exec_request`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1419).
- **Enforcement**: Tool must exist in [`TOOL_SPECS`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L500) or generic specs. Interpreters (`python3`, `bash`, `sh`, `perl`, `node`, `php`, `powershell`) are strictly rejected. Assigns [`RiskClass`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L33) (`SAFE_READ`..`DESTRUCTIVE`).
- **Failure Path**: Raises `GateDenied` or `RiskClassError` (fail-closed). Audited via `audit_event(user, "exec:denied", ...)`.

### Transition 3: ExecGate to Adapter Dispatch
- **Boundary**: Gate policy $\rightarrow$ Adapter routing in [`_run_argv`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150).
- **Enforcement**: Checks `argv[0]`. If `AEGISCORE_CONTAINER_ISOLATION` is active, any host CLI tool execution raises `GateDenied`.
- **Failure Path**: Rejection with `Container isolation is enforced: host subprocess execution of ... is prohibited`.

### Transition 4: Adapter Dispatch to OS, Network, or Container Boundary
- **Boundary**: Python runtime $\rightarrow$ Operating System kernel / Docker daemon / Remote network.
- **Enforcement**:
  - `local_http_fetch` / `http_request`: `url_policy.validate_url` performs DNS pre-resolution and connect IP pinning.
  - `sandbox_python`: Docker daemon enforces cgroups, `--tmpfs`, `--read-only`, and internal bridge network.
  - `browser_observe`: `validate_service_process` verifies binary path and prevents security-disabling flags.
  - `tcp_interact`: Remote IP requires `approval_store.request_approval`.

### Transition 5: Execution Result to Output Capture and Redaction
- **Boundary**: Raw process stdout/stderr / raw HTTP bytes $\rightarrow$ In-memory strings.
- **Enforcement**:
  - Output size truncation: `local_http_fetch` caps at 1 MiB (`MAX_RESPONSE_BYTES`), Docker runner caps at 64 KiB (`MAX_OUTPUT_BYTES`), TCP caps at 64 KiB.
  - Redaction: Sanitized through [`deep_redact`](file:///home/kam/Desktop/files%20(6)/backend/app/core/secret_redaction.py) and `redact_sshpass_commands`. Captured credentials stripped from logs and streams.

### Transition 6: Captured Output to Observation and Validation
- **Boundary**: Raw sanitized text $\rightarrow$ Verified facts and proof records.
- **Enforcement**:
  - Raw observations from [`observe`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/observer.py#L60) remain unverified facts.
  - Suspected vulnerabilities must pass dedicated oracles (e.g. `sqli_error_confirmation`).
  - Cryptographic signing: [`sign_validator_record`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/validation.py#L2881) attaches HMAC-SHA256 signature to validation results. Records without valid signatures cannot be registered.

### Transition 7: Validated Evidence to Finding Confirmation and Persistence
- **Boundary**: Proof records $\rightarrow$ SQLite database rows ([`missions`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L101), [`finding_memories`](file:///home/kam/Desktop/files%20(6)/backend/app/db/models.py#L157)).
- **Enforcement**:
  - [`synthesize_findings`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/synthesis.py#L219) filters negative scan assertions and soft-404 false positives.
  - Monotonic state machine ensures findings at `CONFIRMED` are never demoted by subsequent scans.
  - Shielded finalization ([`asyncio.shield`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/planner.py#L4908)) guarantees database commit completes even during cancellation.

---

## 3. Potential Bypass Analysis & Remediation Evidence

During our architectural trace, we explicitly inspected alternate routes to evaluate whether controls could be bypassed:

1. **Terminal Endpoint (`POST /api/v1/terminal/exec`)**:
   - *Hypothesis*: Does the terminal endpoint bypass `ExecGate`?
   - *Verification*: **NO**. Source inspection of [`backend/app/api/terminal.py#L202`](file:///home/kam/Desktop/files%20(6)/backend/app/api/terminal.py#L202) confirms that `terminal_exec` parses arguments, checks `_INJECTION_PATTERNS`, and passes every request directly into `await exec_gate(...)`.
2. **Legacy Executor (`backend/app/nexus/executor.py:shell_exec`)**:
   - *Hypothesis*: Can external callers invoke `shell_exec` directly to run unapproved commands?
   - *Verification*: **NO**. `shell_exec` is only called recursively within `executor.py` for segments of compound commands. Furthermore, `shell_exec` at line 544 forwards every execution directly into `await exec_gate(...)`. Test `test_mcp_bridge_has_no_direct_shell_exec` verifies that no external services call `shell_exec`.
3. **Strix Python Session (`PythonSession.execute_code`)**:
   - *Hypothesis*: Does `PythonSession` in `strix_service.py` provide an unauthenticated in-process `exec()` RCE?
   - *Verification*: **REMOVED / UNMOUNTED**. Regression test [`test_strix_python_exec_routes_removed`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_regressions.py#L87) confirms that all API routes and MCP tools exposing `python_execute_code` were permanently unmounted. The class is orphan dead code.
4. **Skill Scripts Spawning Subprocesses**:
   - *Hypothesis*: Can skill playbooks run arbitrary shell commands?
   - *Verification*: **PARTIAL RISK**. [`execute_skill`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/skill_runner.py#L145) validates arguments against `SkillManifest` and verifies the script path is under `backend/app/skills/`. However, once spawned, a Python script could invoke `subprocess.run` internally if not restricted by container isolation.

---

## 4. Adapter Execution Diagrams

### Path A: In-Process HTTP Adapter (`local_http_fetch`)

```mermaid
sequenceDiagram
    autonumber
    participant Planner as NEXUS Planner
    participant Gate as ExecGate
    participant Adapter as _exec_local_http_fetch
    participant Policy as url_policy (fetch_with_policy)
    participant Target as Network Target

    Planner->>Gate: exec_gate(ExecRequest(local_http_fetch))
    Gate->>Gate: validate_exec_request (RiskClass=NETWORK)
    Gate->>Adapter: _exec_local_http_fetch(argv, vault_headers)
    Adapter->>Adapter: Inject vaulted Authorization / Cookie headers
    Adapter->>Policy: fetch_with_policy(url, allow_loopback=True)
    Policy->>Policy: validate_url() & IP blacklist check
    Policy->>Policy: Connect IP pinning (Host header preserved)
    Policy->>Target: httpx.AsyncClient.request()
    Target-->>Policy: HTTP Response (headers + body)
    Policy->>Policy: Re-resolve DNS (rebinding verification)
    Policy->>Policy: Truncate body if > 1 MiB (X-Truncated)
    Policy-->>Adapter: dict(status, headers, body, final_url)
    Adapter-->>Gate: ExecutionResult (http_status, stdout, response_hash)
    Gate-->>Planner: ExecutionOutcome
```

---

### Path B: Ephemeral Docker Container Adapter (`sandbox_python`)

```mermaid
sequenceDiagram
    autonumber
    participant Planner as NEXUS Planner
    participant Gate as ExecGate
    participant Runner as container_runner (run_in_sandbox)
    participant Docker as Docker Daemon
    participant Container as aegiscore-sandbox Container

    Planner->>Gate: exec_gate(ExecRequest(sandbox_python, test.py))
    Gate->>Gate: validate_exec_request (RiskClass=CODE_EXECUTION)
    Gate->>Runner: run_in_sandbox(script_path, argv, timeout=30)
    Runner->>Runner: ensure_sandbox_environment() (verify internal network)
    Runner->>Docker: create_subprocess_exec("docker", "run", "--rm", ...)
    Note over Docker,Container: --read-only, --tmpfs /tmp, --cap-drop=ALL, --user 1000:1000, --network aegiscore-sandbox-net
    Docker->>Container: Spawn python3 /sandbox/test.py
    Container-->>Runner: Stream stdout / stderr (capped at 64 KiB)
    alt Execution completes within timeout
        Container-->>Docker: Process exit (returncode)
        Docker-->>Runner: Process terminated & container removed (--rm)
    else Timeout expired (> 30s)
        Runner->>Docker: proc.kill() (kills docker run client)
        Runner-->>Gate: status="timeout", returncode=-1
    end
    Runner->>Runner: redact_sshpass_commands()
    Runner-->>Gate: ExecutionResult (stdout, stderr, returncode)
    Gate-->>Planner: ExecutionOutcome
```

---

### Path C: Headless Browser Adapter (`browser_observe`)

```mermaid
sequenceDiagram
    autonumber
    participant Planner as NEXUS Planner
    participant Gate as ExecGate
    participant Agent as browser_agent (ObserveBrowser)
    participant ProcessGate as validate_service_process
    participant Chromium as chromium-browser (CDP)

    Planner->>Gate: exec_gate(ExecRequest(browser_observe, url))
    Gate->>Gate: validate_exec_request (RiskClass=NETWORK)
    Gate->>Agent: observe_mission_page(url, timeout_ms=15000)
    Agent->>Agent: validate_url(url, allow_loopback=True)
    Agent->>ProcessGate: validate_service_process("browser_agent", _CHROMIUM, args)
    ProcessGate->>ProcessGate: Verify executable, forbid --disable-web-security, require --headless
    Agent->>Chromium: subprocess.Popen(chromium, --remote-debugging-port=0)
    Agent->>Chromium: Connect local WebSocket via DevToolsActivePort
    Agent->>Chromium: Page.navigate(url)
    Chromium-->>Agent: CDP Network events (requests/responses)
    Agent->>Agent: Filter external subresources & strip cookie values
    Agent->>Chromium: proc.terminate() / kill() & rm -rf temp user-data-dir
    Agent-->>Gate: ExecutionResult (structured [browser] DOM dump)
    Gate-->>Planner: ExecutionOutcome
```

---

## 5. Adapter Test-to-Control Verification Matrix

| Tested Control / Security Property | Implementing File & Symbol | Exercising Test Module | Verification Tier | Test Outcome |
| :--- | :--- | :--- | :--- | :--- |
| **SSRF IP Blacklist & Loopback Block** | [`app.core.url_policy:check_ip`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py#L61) | [`backend/tests/test_p6e_validation_intent.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p6e_validation_intent.py) | **Unit-test verified** | Pass (SSRFError raised on private IPs) |
| **DNS Rebinding Post-Connect Re-check**| [`app.core.url_policy:fetch_with_policy`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py#L216) | [`backend/tests/test_p6g_external_http_validation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p6g_external_http_validation.py) | **Unit-test verified** | Pass (Recheck fails if IP changed) |
| **Redirect Re-Validation Loop** | [`app.core.url_policy:fetch_with_policy`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py#L232) | [`backend/tests/test_p6g_external_http_validation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p6g_external_http_validation.py) | **Unit-test verified** | Pass (Redirects to private IP blocked) |
| **Container Sandboxing Arguments** | [`app.services.container_runner:run_in_sandbox`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py#L155) | [`backend/tests/test_r6_isolation_failures.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_r6_isolation_failures.py) | **Integration-test verified**| Pass (`--read-only`, `--tmpfs`, user 1000) |
| **Container Output Truncation** | [`app.services.container_runner:run_in_sandbox`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py#L203) | [`backend/tests/test_r6_isolation_failures.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_r6_isolation_failures.py) | **Unit-test verified** | Pass (Truncated at 64 KiB) |
| **Container Isolation Gate Rejection** | [`app.core.exec_gate:_run_argv`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2188) | [`backend/tests/test_p1_exec_gate_interpreters.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p1_exec_gate_interpreters.py) | **Unit-test verified** | Pass (`GateDenied` on host CLI when active) |
| **Browser ServiceProcessGate** | [`app.services.process_manager_service:validate_service_process`](file:///home/kam/Desktop/files%20(6)/backend/app/services/process_manager_service.py#L40) | [`backend/tests/test_p0_service_process_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_service_process_gate.py) | **Unit-test verified** | Pass (Dangerous flags rejected) |
| **Browser Cookie Value Redaction** | [`app.services.browser_agent:ObserveBrowser`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py#L845) | [`backend/tests/test_p12_browser_intelligence.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p12_browser_intelligence.py) | **Integration-test verified**| Pass (Cookie values never returned) |
| **Outbound TCP HITL Approval Gate** | [`app.services.tcp_interact_service:_require_connection_approval`](file:///home/kam/Desktop/files%20(6)/backend/app/services/tcp_interact_service.py#L41) | [`backend/tests/test_part1_defensive_ops.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_part1_defensive_ops.py) | **Unit-test verified** | Pass (`PermissionError` if unapproved) |
| **Interpreter Rejection on Host** | [`app.core.exec_gate:validate_exec_request`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1501) | [`backend/tests/test_p1_exec_gate_interpreters.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p1_exec_gate_interpreters.py) | **Unit-test verified** | Pass (python3/bash/sh/node blocked) |
| **SafePath Filesystem Traversal Block** | [`app.core.paths:resolve_under_root`](file:///home/kam/Desktop/files%20(6)/backend/app/core/paths.py#L114) | [`backend/tests/test_p0_service_process_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_service_process_gate.py) | **Unit-test verified** | Pass (`SafePathError` on `..` traversal) |
| **Unmounted Strix Python Exec Verification**| [`app.services.strix_service:PythonSession`](file:///home/kam/Desktop/files%20(6)/backend/app/services/strix_service.py#L377) | [`backend/tests/test_p0_regressions.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_regressions.py#L87) | **Source-inspected** | Verified (Routes permanently unmounted) |
| **Subprocess Orphan Risk & Group Kill (USQ-1)**| [`app.services.subprocess_runner:run_subprocess`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py#L75) | [`backend/tests/test_usq1_subprocess_cleanup.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_subprocess_cleanup.py) | **Empirically verified** | Pass (Defect reproduced; PGID fix proven) |
| **Subprocess Tree Cleanup Remediation (USQ-1)**| [`app.services.subprocess_runner:run_subprocess`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py#L38) | [`backend/tests/test_usq1_remediation_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_remediation_regression.py) | **Remediation implemented** | Pass (Full tree reaped on timeout/cancel) |
| **Skill Runner Host Rejection (USQ-2)**| [`app.nexus.skill_runner:execute_skill`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/skill_runner.py#L185) | [`backend/tests/test_usq2_skill_runner_isolation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_skill_runner_isolation.py) | **Empirically verified** | Pass (Restricted mode blocks host python3) |
| **Production Mode Invariant Gating (USQ-2)**| [`app.core.unrestricted:effective_mode`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py#L50) | [`backend/tests/test_usq2_production_mode_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_production_mode_regression.py) | **Remediation implemented** | Pass (Dev auto-ACKs rejected in prod) |
| **Docker Daemon Fail-Closed Invariant (USQ-3)**| [`app.services.container_runner:run_in_sandbox`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py#L112) | [`backend/tests/test_usq3_docker_failure.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq3_docker_failure.py) | **Empirically verified** | Pass (Zero host fallback on daemon error) |
| **Chromium Sandbox Flag Audit (USQ-4)**| [`app.services.browser_agent:ObserveBrowser`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py#L376) | [`backend/tests/test_usq4_chromium_sandbox.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq4_chromium_sandbox.py) | **Empirically verified** | Pass (`--no-sandbox` audited against root) |
| **Chromium Root Sandbox Containment (USQ-4)**| [`app.services.browser_agent:check_browser_sandbox_safety`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py) | [`backend/tests/test_usq4_containment_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq4_containment_regression.py) | **Remediation implemented** | Pass (Root launch refused fail-closed) |

---

## 6. Unresolved Security Questions Register & Verified Dispositions

> Detailed empirical findings, reproduction traces, architecture matrices, and proposed production patches are documented in the canonical report: [`docs/agent/USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md).

The four security properties recorded in Phase 3 have been empirically verified and remediated in Phases 3.1 and 3.2:

1. **USQ-1: Subprocess Process Group Termination on Host CLI Timeouts**
   - *Status:* **Remediation Implemented & Regression-Tested**
   - *Verification & Remediation:* In [`backend/app/services/subprocess_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py), `start_new_session=True` is now enforced on POSIX, establishing the spawned process as the process group leader. On timeout or asynchronous cancellation, `os.killpg(proc.pid, signal.SIGKILL)` terminates the entire process tree rather than only the immediate parent. Direct child reaping via `await proc.wait()` prevents zombie accumulation. Verified in [`backend/tests/test_usq1_remediation_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_remediation_regression.py).
2. **USQ-2: Skill Script Subprocess Sandboxing & Production Invariant Enforcement**
   - *Status:* **Production Invariant Implemented & 4-Tier Matrix Cataloged**
   - *Verification & Remediation:* Standard restricted mode strictly blocks host `python3` via `ExecGate`. In [`backend/app/core/unrestricted.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/unrestricted.py), a production-mode invariant was implemented: in `AEGISCORE_ENV=production`, development auto-acknowledgments (`AEGISCORE_UNRESTRICTED_ACK=auto`) are rejected and explicit breakglass confirmation is required. Startup in [`backend/app/main.py`](file:///home/kam/Desktop/files%20(6)/backend/app/main.py) synchronizes `config.HEXSTRIKE_UNRESTRICTED_MODE` to `False` whenever `effective_mode` fails. Verified in [`backend/tests/test_usq2_production_mode_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_production_mode_regression.py).
3. **USQ-3: Docker Daemon Availability and Fallback Policy**
   - *Status:* **Empirically Verified Strict Fail-Closed Invariant**
   - *Verification Finding:* [`backend/app/services/container_runner.py:112`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py#L112) enforces `Never falls back to host execution`. When the Docker daemon is down or container startup fails, structured errors (`status: "error"`) are returned and the mission fails closed. When `AEGISCORE_CONTAINER_ISOLATION=true`, host execution is strictly denied via `GateDenied`. Tested in [`backend/tests/test_usq3_docker_failure.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq3_docker_failure.py).
4. **USQ-4: Chromium Sandboxing in Root Context & Containment**
   - *Status:* **Immediate Containment Safeguard Implemented & Sidecar Architecture Designed**
   - *Verification & Remediation:* [`check_browser_sandbox_safety`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py) now inspects execution context prior to process launch: if `os.geteuid() == 0` and launch configuration disables the sandbox (`--no-sandbox` or `--disable-setuid-sandbox`), execution is strictly refused before process creation, raising `BrowserSecurityError` / `ServiceProcessValidationError` and logging an audit event. The long-term isolation design specifies a dedicated unprivileged browser sidecar. Verified in [`backend/tests/test_usq4_containment_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq4_containment_regression.py).
