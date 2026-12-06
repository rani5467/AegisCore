# AegisCore Documentation Portal

Central index for installation, operations, security architecture, recovery procedures, and machine-verified release gates.

---

## Operations & Deployment

| Document | Audience | Contents |
| :--- | :--- | :--- |
| [`INSTALL.md`](../INSTALL.md) | Operators & Developers | Docker Compose, Linux/Kali host installer, PostgreSQL migrations, initial admin setup |
| [`OPERATIONS_RUNBOOK.md`](OPERATIONS_RUNBOOK.md) | Operators | Runtime configuration, service management, port bindings, troubleshooting |
| [`disaster_recovery_runbook.md`](disaster_recovery_runbook.md) | SRE / Operators | Database backup, atomic restore, WAL hygiene, recovery verification |
| [`NEW_AGENT_ONBOARDING.md`](NEW_AGENT_ONBOARDING.md) | Engineers & Agents | Codebase orientation, subsystem boundaries, testing conventions |

---

## Security & Trust Boundaries

| Document | Scope | Contents |
| :--- | :--- | :--- |
| [`SECURITY.md`](../SECURITY.md) | Vulnerability Policy | Private disclosure, authorized scope, runtime trust boundaries |
| [`SECURITY_BRIEFING.md`](SECURITY_BRIEFING.md) | Security Controls | Execution gate invariants, secret hygiene, control audit details |
| [`RELEASE_BLOCKERS.md`](RELEASE_BLOCKERS.md) | Release Readiness | Open single-node vs clustered deployment requirements and mitigations |

---

## Architecture & Continuous Verification

| Document | Scope | Contents |
| :--- | :--- | :--- |
| [`agent/INDEX.md`](agent/INDEX.md) | Architecture Catalog | Subsystem navigation, call-graph index, memory & execution adapter specs |
| [`LIVING_DOCUMENTATION_FOUNDATION.md`](LIVING_DOCUMENTATION_FOUNDATION.md) | Verification System | AST symbol/route extraction, link validation, acceptance gate rules |
| [`RELEASE_ACCEPTANCE_REPORT.md`](RELEASE_ACCEPTANCE_REPORT.md) | Acceptance Status | Machine-verified status summary backed by [`RELEASE_ACCEPTANCE_REGISTRY.json`](RELEASE_ACCEPTANCE_REGISTRY.json) |
| [`FEATURE_TRUTH_MATRIX.md`](FEATURE_TRUTH_MATRIX.md) | Reality Verification | Live endpoint/UI truth matrix across routes, binaries, fallbacks, and unwired modules |
| [`CONTRIBUTING.md`](../CONTRIBUTING.md) | Contributors | Branching, lint/test checklists, Living Doc synchronization workflow |
| [`CHANGELOG.md`](../CHANGELOG.md) | History | Notable changes and remediation milestones |
