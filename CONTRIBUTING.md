# Contributing to AegisCore

Thank you for contributing to AegisCore. This repository pairs runtime security engineering with automated AST and acceptance verification, so every pull request follows strict hygiene and verification checks.

---

## Before You Start

1. Check open issues and pull requests to avoid duplicate work.
2. Never report security vulnerabilities in public issues — follow [`SECURITY.md`](SECURITY.md).
3. Never commit `.env` files, API keys, local databases (`*.db`), logs, screenshots with sensitive targets, or ad-hoc scratch scripts.

---

## Development Workflow

```bash
# 1. Create a focused branch from main
git checkout main && git pull origin main
git checkout -b fix/short-descriptive-name

# 2. Backend lint + targeted tests
cd backend
python3 -m flake8 app/ --count --select=E9,F63,F7,F82 --show-source --statistics
AEGISCORE_ENV=test python3 -B -m pytest tests/test_<relevant>.py -v --tb=short

# 3. Frontend checks
cd ../cyberai-frontend
npx tsc --noEmit && npm test -- --run && npm run build

# 4. Living documentation & PR gates
cd ..
python3 scripts/living_doc.py check-pr --strict
gitleaks git --config .gitleaks.toml --log-opts="origin/main..HEAD" --verbose
```

---

## Pull Request Expectations

- **Focused scope:** Keep PRs cohesive by subsystem (core security gate, NEXUS planner/runtime, database migration, frontend UI, CI/docs).
- **Security & DB invariants:** Never weaken `exec_gate.py`, `tenant_context.py`, `url_policy.py`, `HITL_APPROVAL_REQUIRED`, or production secret validation (`config.py`) to make a test pass. Mock environment-only dependencies (such as Kali binaries in unit tests) rather than relaxing production policy.
- **Database migrations:** Linear Alembic chain only; test both upgrade and rollback-barrier behavior on SQLite and PostgreSQL when modifying schemas.
- **Living Documentation sync:** If your PR adds, deletes, or renames documentation files or changes links, refresh the snapshot and verify links before pushing:
  ```bash
  python3 scripts/living_doc.py update
  python3 scripts/living_doc.py check-pr --strict
  ```
- **Zero broken links:** All markdown links in root and `docs/` must resolve cleanly (`scripts/living_doc.py verify`).
