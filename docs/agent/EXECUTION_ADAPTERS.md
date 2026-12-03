# AegisCore Execution Adapters Reference

> **Authoritative Technical Specification & Execution Mechanisms**  
> *Module Version*: AegisCore Engine V5.1  
> *Status*: **VERIFIED AGAINST REPOSITORY SOURCE**  
> *Primary Code Anchors*: [`backend/app/core/exec_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py), [`backend/app/services/container_runner.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py), [`backend/app/services/browser_agent.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py), [`backend/app/services/kali.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/kali.py), [`backend/app/core/url_policy.py`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py)  

---

## 1. Overview of Execution Adapters

AegisCore does not execute arbitrary shell commands directly from agent text. Instead, commands and tool invocations must be parsed into typed arguments, validated against declarative policies in [`ExecGate`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2204), and routed through specialized **Execution Adapters**.

During source code inspection of `_run_argv` in [`backend/app/core/exec_gate.py#L2150-L2202`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2150-L2202), seven distinct execution paths were discovered:

```
                                  ┌───────────────────────────┐
                                  │   ExecRequest (Typed)     │
                                  └─────────────┬─────────────┘
                                                │
                                                ▼
                                  ┌───────────────────────────┐
                                  │   ExecGate (_run_argv)    │
                                  └─────────────┬─────────────┘
                                                │
         ┌──────────────┬──────────────┬────────┼──────────────┬──────────────┬──────────────┐
         ▼              ▼              ▼        ▼              ▼              ▼              ▼
  ┌─────────────┐┌─────────────┐┌────────────┐┌────────────┐┌────────────┐┌────────────┐┌────────────┐
  │ local_http_ ││http_request ││sandbox_    ││browser_    ││tcp_        ││Kali CLI    ││Skill Runner│
  │ fetch       ││             ││python      ││observe     ││interact    ││Subprocess  ││            │
  └──────┬──────┘└──────┬──────┘└─────┬──────┘└─────┬──────┘└─────┬──────┘└─────┬──────┘└─────┬──────┘
         │              │             │             │             │             │             │
         ▼              ▼             ▼             ▼             ▼             ▼             ▼
   httpx Async    httpx Async   Docker Run    Chromium CDP  asyncio raw   asyncio.      ExecGate /
   (SSRF: Loop-   (SSRF: Ext-   Isolated      Headless Sub- TCP socket    create_sub-   Gated Entry
   back allowed)  ernal only)   Container     process       (HITL remote) process_exec  Point
```

---

## 2. Granular Adapter Specifications

### 2.1 Adapter 1: `local_http_fetch` (In-Process Local HTTP Client)

- **Entry Point**: [`backend/app/core/exec_gate.py:_exec_local_http_fetch`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L1937-L2006)
- **Primary Helper**: [`backend/app/core/url_policy.py:fetch_with_policy`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py#L179-L250)
- **Execution Mechanism**: In-process asynchronous HTTP client via `httpx.AsyncClient`. Spawns **no** host subprocesses and invokes **no** shell.
- **Scope & SSRF Rules**:
  - `allow_loopback=True`: Permitted to connect to loopback interfaces (`127.0.0.1`, `localhost`, `::1`) specifically for local CTF services and lab challenge applications (e.g., OWASP Juice Shop).
  - Outbound destinations are strictly validated by `validate_url`. Private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, cloud metadata endpoints) are forbidden by `_DISALLOWED_NETWORKS`.
  - Connect IP pinning: Rewrites URL netloc to `connect_ip:port` while preserving the original `Host` header.
  - Re-checks DNS resolution post-connect to defeat DNS rebinding attacks.
- **Input Parsing & Vault Headers**:
  - Arguments parsed via `_parse_local_http_fetch_args`: supports `-m/--method`, `-d/--data`, `-H/--headers`, `--max-bytes`, `--timeout`.
  - Vault header injection: Automatically injects captured mission credentials (`Authorization: Bearer ...`, `Cookie: ...`) into same-host requests (`_vault_injected = True`).
  - Auto JSON body encoding: If body starts with `{` or `[` and no `Content-Type` header is set, automatically attaches `Content-Type: application/json`.
- **Output & Response Limits**:
  - Max response size capped at `MAX_RESPONSE_BYTES = 1,000,000` (1 MiB).
  - Over-cap bodies are truncated and tagged with `X-Truncated: true`.
  - Returns structured dictionary: `{"returncode": 0|1, "http_status": int, "vault_injected": bool, "stdout": body, "output": body, "headers": dict, "content_type": str, "response_hash": str, "final_url": str}`.
- **Timeouts & Cleanup**:
  - Connect timeout: `5.0s`, default read timeout: `30.0s`.
  - In-process async context manager cleans up connections on exit.
- **Guarding Tests**:
  - [`backend/tests/test_p6e_validation_intent.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p6e_validation_intent.py)
  - [`backend/tests/test_p15_validation_semantics.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p15_validation_semantics.py)

---

### 2.2 Adapter 2: `http_request` (In-Process Policy External HTTP Client)

- **Entry Point**: [`backend/app/core/http_request.py:run_http_request`](file:///home/kam/Desktop/files%20(6)/backend/app/core/http_request.py#L28-L93)
- **Primary Helper**: [`backend/app/core/url_policy.py:fetch_with_policy`](file:///home/kam/Desktop/files%20(6)/backend/app/core/url_policy.py#L179-L250)
- **Execution Mechanism**: In-process asynchronous HTTP client via `httpx.AsyncClient`. Designed for P6-G external validation without spawning `curl` or `wget`.
- **Scope & SSRF Rules**:
  - `allow_loopback=False` (default): **Blocks** loopback (`127.0.0.1`) and all RFC1918 private subnets.
  - Enforces public Internet target validation only.
  - Port allowlist: Restricted to `{80, 443, 8080, 8443, 3000, 8000, 8005, 5000}`.
- **Input Constraints**:
  - Allowed methods restricted to `GET`, `HEAD`, `POST`.
  - Body payload (`--data`) limited to a strict maximum of `MAX_DATA_BYTES = 2048` bytes.
  - Timeout capped to `MAX_TIMEOUT = 15.0s`.
- **Output & Response Limits**:
  - Formatted text output: `[http_request] {method} {url} -> HTTP {status}\nheaders: ...\n{body}`.
- **Guarding Tests**:
  - [`backend/tests/test_p6g_external_http_validation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p6g_external_http_validation.py)

---

### 2.3 Adapter 3: `sandbox_python` (Isolated Docker Container Runner)

- **Entry Point**: [`backend/app/services/container_runner.py:run_in_sandbox`](file:///home/kam/Desktop/files%20(6)/backend/app/services/container_runner.py#L103-L257)
- **Execution Mechanism**: Spawns ephemeral Docker container via `asyncio.create_subprocess_exec("docker", "run", "--rm", ...)`.
- **Isolation Guarantees**:
  - **Network Isolation**: Connected exclusively to internal Docker bridge `aegiscore-sandbox-net` (created with `docker network create --internal`). Reaches only connected lab targets (e.g. `juice-shop-bench:3000`). Public Internet, cloud metadata, and host services are unreachable.
  - **Filesystem Isolation**: Root filesystem is read-only (`--read-only`). Only the specific test script is mounted read-only (`-v {real_script}:/sandbox/test.py:ro`). Temporary writable space is a restricted tmpfs (`--tmpfs /tmp:rw,noexec,nosuid,size=64m`).
  - **Privilege Dropping**: Drops all Linux capabilities (`--cap-drop=ALL`). Prevents privilege escalation (`--security-opt=no-new-privileges:true`). Runs as unprivileged non-root user (`--user 1000:1000`).
  - **Resource Capping**: CPU capped at `--cpus=1.0`. Memory capped at `--memory=512m`. Process tree capped at `--pids-limit=64`.
  - **Socket Isolation**: Docker daemon socket (`/var/run/docker.sock`) is never mounted or exposed.
- **Output & Redaction**:
  - Output streaming via asynchronous stdout/stderr readers.
  - Truncated at `MAX_OUTPUT_BYTES = 65536` (64 KiB) with marker `[OUTPUT TRUNCATED - EXCEEDED MAX BUFFER SIZE]`.
  - Redaction: Sanitizes passwords and sensitive tokens via `redact_sshpass_commands`.
- **Lifecycle & Cleanup**:
  - Auto-removal via `--rm`.
  - On timeout (`DEFAULT_TIMEOUT = 30s` or caller-specified), host `proc.kill()` is invoked.
  - Invariant: **Strictly refuses fallback to host subprocess execution**.
- **Guarding Tests**:
  - [`backend/tests/test_r6_isolation_failures.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_r6_isolation_failures.py)
  - [`backend/tests/test_f11_concurrent_isolation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_f11_concurrent_isolation.py)

---

### 2.4 Adapter 4: `browser_observe` (Headless Chromium CDP Driver)

- **Entry Point**: [`backend/app/core/exec_gate.py:_exec_browser_observe`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2008-L2043)
- **Primary Implementation**: [`backend/app/services/browser_agent.py:ObserveBrowser`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py#L429-L852)
- **Execution Mechanism**: Spawns a headless Chromium instance via `subprocess.Popen` using the Chrome DevTools Protocol (CDP) over a local WebSocket.
- **Process Gate Authorization & Sandbox Safety**:
  - Governed by [`validate_service_process`](file:///home/kam/Desktop/files%20(6)/backend/app/services/process_manager_service.py#L40) and [`check_browser_sandbox_safety`](file:///home/kam/Desktop/files%20(6)/backend/app/services/browser_agent.py).
  - Executable allowlist: `/usr/bin/chromium-browser`, `/usr/bin/chromium`, `google-chrome-stable`.
  - Forbids dangerous security-disabling flags: `--disable-web-security`, `--ignore-certificate-errors`, `--remote-debugging-address=0.0.0.0`.
  - Requires `--headless=new` and local debugging port `--remote-debugging-port=0`.
  - **Root Sandbox Containment (USQ-4 Remediation)**: If the current process runs as root (`os.geteuid() == 0`), execution with `--no-sandbox` is **strictly refused** before process spawning, raising `BrowserSecurityError` / `ServiceProcessValidationError` and returning structured error telemetry.
- **Target & Subresource Scope Enforcement**:
  - URL validated via `validate_url(url, allow_loopback=True)` before browser launch.
  - Intercepts requests via CDP (`Network.requestWillBeSent`): subresource requests are clamped strictly to the initial observed host.
  - Cookie security: Cookie names and flags are collected, but **cookie values never leave the browser**.
- **Resource Limits & Teardown**:
  - Page timeout: `min(BROWSER_PAGE_TIMEOUT_MS, timeout * 1000)` (default 15s).
  - Max requests: capped at `min(60, BROWSER_MAX_SECONDS * 2)`.
  - User data dir: temporary directory created via `tempfile.mkdtemp(prefix="aegiscore-browser-")`, recursively removed during `_shutdown()`.
  - Process killed and registered in `process_manager_service`.
- **Long-Term Isolation Architecture: Dedicated Browser Sidecar**:
  - *Runtime Identity*: Unprivileged `nobody` (UID 1000) in a dedicated container (`aegiscore-browser-sidecar`).
  - *Secrets Boundary*: The sidecar receives zero backend database credentials, API keys, or application configs.
  - *CDP Control Interface*: Exposes CDP only over an authenticated loopback socket or internal Docker network bridge (`127.0.0.1:9222`).
  - *Network Rules*: Egress restricted exclusively to the validated mission target IP/domain via iptables/Docker bridge policy.
  - *Filesystem Policy*: Ephemeral tmpfs user data dir destroyed on connection close; no persistent browser artifacts.
- **Guarding Tests**:
  - [`backend/tests/test_p12_browser_intelligence.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p12_browser_intelligence.py)
  - [`backend/tests/test_usq4_containment_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq4_containment_regression.py)

---

### 2.5 Adapter 5: `tcp_interact`, `tcp_client`, `tcp_hex` (Raw Socket Adapter)

- **Entry Point**: [`backend/app/core/exec_gate.py:_exec_tcp_interact`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2045-L2143)
- **Implementation**: [`backend/app/services/tcp_interact_service.py`](file:///home/kam/Desktop/files%20(6)/backend/app/services/tcp_interact_service.py)
- **Execution Mechanism**: Direct TCP socket communication using `asyncio.open_connection(host, port)`. Spawns no CLI binaries.
- **Authorization & HITL Gate**:
  - Governed by [`_require_connection_approval(host)`](file:///home/kam/Desktop/files%20(6)/backend/app/services/tcp_interact_service.py#L41):
    * Loopback destinations (`127.0.0.0/8`, `::1`) are permitted automatically.
    * Remote/non-loopback destinations **require explicit HITL supervisor approval** via `approval_store.request_approval(f"outbound TCP connect to {host}", user="mcp")`. Rejection raises `PermissionError`.
- **Interaction Constraints**:
  - Steps in `tcp_interact` limited to a non-empty JSON array of maximum 20 steps.
  - Step actions supported: `send`, `send_hex`, `expect`, `expect_regex`.
  - Output buffer capped at 65,536 bytes; formatted text capped at 20,000 characters.
- **Guarding Tests**:
  - [`backend/tests/test_part1_defensive_ops.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_part1_defensive_ops.py)

---

### 2.6 Adapter 6: Native Kali CLI / Subprocess Runner

- **Entry Point**: [`backend/app/core/exec_gate.py:_run_argv`](file:///home/kam/Desktop/files%20(6)/backend/app/core/exec_gate.py#L2194-L2202) $\rightarrow$ [`backend/app/services/kali.py:run_kali_tool`](file:///home/kam/Desktop/files%20(6)/backend/app/services/kali.py#L7) $\rightarrow$ [`backend/app/services/subprocess_runner.py:run_subprocess`](file:///home/kam/Desktop/files%20(6)/backend/app/services/subprocess_runner.py#L27)
- **Execution Mechanism**: Native host execution via `asyncio.create_subprocess_exec(*final_cmd, ...)`. Executes binaries directly without a shell interpreter (`sh -c` is not used).
- **Container Isolation Refusal**:
  - When `AEGISCORE_CONTAINER_ISOLATION=true` or `HEXSTRIKE_CONTAINER_ISOLATION=true`, host CLI execution is **strictly prohibited** by ExecGate:
    ```python
    if _is_container_iso:
        raise GateDenied(f"Container isolation is enforced: host subprocess execution of {argv[0]!r} is prohibited.")
    ```
- **Environment Sanitization**:
  - Enforces `_child_env`: sets `SSH_ASKPASS_REQUIRE=never`, deletes `SSH_ASKPASS`, sets `GIT_TERMINAL_PROMPT=0` to prevent GUI credential prompt hangs on the desktop.
- **Privilege & Sudo Constraints**:
  - Tools in `SUDO_TOOLS` (`nmap`, `responder`, `arp-scan`, `masscan`, etc.) that fail with permission errors return a structured `security_violation` status.
  - System operates with `no-new-privileges` flag active; local sudo is blocked.
- **Timeouts & Process-Tree Cleanup (USQ-1 Remediation)**:
  - Spawns subprocess with `start_new_session=True` on POSIX systems (`sys.platform != "win32"`), establishing the direct child as a new process group leader.
  - On `asyncio.TimeoutError` or `asyncio.CancelledError`, invokes `os.killpg(proc.pid, signal.SIGKILL)` to terminate the entire process group rather than only the immediate parent, preventing orphan worker processes from surviving.
  - Reaps the direct child process via `await proc.wait()`.
  - Re-raises `asyncio.CancelledError` on task cancellation to ensure proper event loop task lifecycle propagation.
  - Returns explicit `timed_out=True`, `returncode=-9` on timeout.
- **Guarding Tests**:
  - [`backend/tests/test_p1_exec_gate_interpreters.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p1_exec_gate_interpreters.py)
  - [`backend/tests/test_p0_service_process_gate.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p0_service_process_gate.py)
  - [`backend/tests/test_usq1_remediation_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq1_remediation_regression.py)

---

### 2.7 Adapter 7: Gated Skill Runner (`SkillExecutionRequest`)

- **Entry Point**: [`backend/app/nexus/skill_runner.py:execute_skill`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/skill_runner.py#L145-L220)
- **Execution Mechanism**: Typed invocation of skill playbooks from the curated repository library.
- **Validation & Gate Architecture**:
  - Must have a validated [`SkillManifest`](file:///home/kam/Desktop/files%20(6)/backend/app/nexus/skill_manifest.py) declaring typed arguments.
  - Rejects forbidden argument types (`shell`, `interpreter`, `raw_command`, `free_text`).
  - Entry point validation: The target script must reside strictly under `backend/app/skills/` (path traversal rejected).
  - Routes execution through `exec_gate(ExecRequest(argv, source="skill_runner", ...))` to enforce risk classification and structured auditing.
- **Production Mode & Sandbox Gating (USQ-2 Remediation)**:
  - In standard restricted mode (`HEXSTRIKE_UNRESTRICTED_MODE=False`), host execution of `python3` is **strictly blocked** by `ExecGate` (`GateDenied: Interpreter 'python3' is not permitted`).
  - Production deployments (`AEGISCORE_ENV=production`) strictly reject development auto-acknowledgments (`AEGISCORE_UNRESTRICTED_ACK=auto`) and require explicit breakglass tokens (`AEGISCORE_PRODUCTION_BREAKGLASS=true`) to prevent accidental opening of execution gates.
  - Broad container migration of skills into `sandbox_python` is documented via the 4-tier compatibility matrix in [`docs/agent/USQ_EMPIRICAL_VERIFICATION.md`](file:///home/kam/Desktop/files%20(6)/docs/agent/USQ_EMPIRICAL_VERIFICATION.md).
- **Guarding Tests**:
  - [`backend/tests/test_p41_skill_execution.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_p41_skill_execution.py)
  - [`backend/tests/test_usq2_skill_runner_isolation.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_skill_runner_isolation.py)
  - [`backend/tests/test_usq2_production_mode_regression.py`](file:///home/kam/Desktop/files%20(6)/backend/tests/test_usq2_production_mode_regression.py)
