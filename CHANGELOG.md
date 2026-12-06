# Changelog

All notable changes to AegisCore are recorded in this file.

## [Unreleased] — 2026-12-06

### Added
- Governance and contributor documentation: `SECURITY.md`, `CONTRIBUTING.md`, `INSTALL.md`, `CHANGELOG.md`, vector brand emblem (`docs/assets/aegiscore-logo.svg`), PR/Issue templates, and Dependabot configuration.
- Parallel 4-shard CI backend matrix in `.github/workflows/ci.yml` cutting backend CI runtime from 60+ minutes to ~5–6 minutes per shard.
- Watchdog-safe WebSocket disconnect lifecycle (`backend/app/core/ws_manager.py`) preventing task self-cancellation deadlocks during connection expiry.

### Changed
- Deep-cleaned repository root and `docs/` by pruning 159 historical phase/audit logs and legacy scratch scripts while keeping `docs/agent/`, operational runbooks, and Living Doc manifests synchronized with zero broken links.
- Unified LLM model routing and tenant-isolated health enforcement across `backend/app/services/provider_router.py` and `backend/app/nexus/router.py`.

### Fixed
- Eliminated `PRODUCTION_MODE` environment leakage across `_reload_config_isolated()` in backend exec-gate hardening tests when `.env` is absent.
- Hardened `container_runner.py` precheck ordering for minimal CI environments without Docker.
- Added explicit `shutil.which` test doubles, dynamic PostgreSQL user role resolution, offline observer mocks, and production test `SECRET_KEY` provisioning across CI test suites on `ubuntu-latest`.

## [4.0.0] — Phase 3B.2.2–3B.3 Baseline

### Added
- Enterprise multi-tenancy with fail-closed `TenantContext` propagation across API, NEXUS memory, vector store, evidence logs, and reporting.
- WebSocket subprotocol token negotiation, origin/session validation, and RBAC permission enforcement.
- Living Documentation & Release Acceptance Registry gates (`scripts/living_doc.py`) covering AST inventory, route verification, playbook compilation (`1,039` skills), and single-node readiness evaluation.
