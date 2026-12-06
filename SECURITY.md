# Security Policy

## Supported Versions

AegisCore is an autonomous security assessment and orchestration platform. Security fixes target the `main` branch and latest verified releases on single-node deployments.

| Target / Line | Status | Notes |
| :--- | :--- | :--- |
| `main` (current) | Supported | Covered by continuous CI, Living Doc gates, and Gitleaks scans |
| Pre-remediation legacy builds | Unsupported | Upgrade to current `main` |

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities in AegisCore itself.**

Report vulnerabilities privately through GitHub Security Advisories on this repository (**Security → Advisories → New draft security advisory**). Include:

1. Summary of the vulnerability and security impact.
2. Commit SHA or deployment environment (OS, Python/Node versions, Docker vs host).
3. Minimal reproduction steps or proof-of-concept.
4. Sanitized logs or requests (**strip all API keys, JWTs, passwords, and private target data**).

---

## Authorized Use & Scope Boundaries

AegisCore includes offensive security tooling and automated verification playbooks. Operate it **only** against:

- Environments you own or administer in an isolated lab; or
- Systems where you hold explicit written authorization (authorized pentest or bug bounty scope).

Unauthorized scanning or exploitation against third-party systems is prohibited.

---

## Security Architecture & Trust Boundaries

AegisCore enforces fail-closed runtime guardrails across execution, authentication, tenancy, and credential handling:

1. **Execution Policy Gate & Argument Validation (`backend/app/core/exec_gate.py`, `backend/app/nexus/command_validator.py`)**
   - Shell metacharacters (`;`, `|`, `&&`, backticks, redirections, subshells) and unregistered tools are rejected before subprocess launch.
   - Commands are normalized to typed `argv` arrays and classified by risk class.
   - Headless/server deployments fail closed for GUI-only binaries and restricted host commands.

2. **Human-in-the-Loop Sovereignty Gate (`backend/app/nexus/enterprise/gate.py`)**
   - `HITL_APPROVAL_REQUIRED` defaults to `true`. Development auto-acknowledgement (`auto_ack`) and unrestricted mode are rejected outside explicit non-production breakglass conditions.
   - Remote shell (`ssh` / `sshpass`) and state-changing network actions remain HITL-gated with TTL-bounded credentials.

3. **Tenant & Workspace Fail-Closed Isolation (`backend/app/core/tenant_context.py`, `backend/app/nexus/memory.py`)**
   - Operational SQL tables, Alembic triggers, report downloads, evidence logs, and ChromaDB vector collections enforce validated `(organization_id, workspace_id)` scopes and reject missing or mismatched tenant context (`TENANT_CONTEXT_REQUIRED`).

4. **Outbound URL & Browser Sidecar Containment (`backend/app/core/url_policy.py`, `docker/browser-sidecar/`)**
   - Outbound HTTP adapters enforce scope and SSRF/private-network policies.
   - Headless browser automation is isolated in a dedicated container sidecar (`browser-sidecar`) with capability drops (`cap_drop: ALL`) and loopback/token binding.

5. **Secret Management & Hygiene (`backend/app/core/config.py`, `.gitleaks.toml`)**
   - Production startup (`AEGISCORE_ENV=production`) fails closed if `SECRET_KEY` (or `SECRET_KEY_FILE`) is unset, too short, or low-entropy.
   - Subprocess environments strip sensitive provider keys where inappropriate, logs redact `sshpass` credentials, and CI blocks commits matching Gitleaks rules.

For architectural verification details and release readiness criteria, see [`docs/SECURITY_BRIEFING.md`](docs/SECURITY_BRIEFING.md) and [`docs/RELEASE_BLOCKERS.md`](docs/RELEASE_BLOCKERS.md).
