#!/usr/bin/env bash
# AegisCore — One-command pre-push verification script.
# Usage:
#   bash scripts/verify.sh           # Full fast gate (lint, frontend, living-doc, unit gates, gitleaks)
#   bash scripts/verify.sh --all     # Also run the full backend pytest suite
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

RUN_ALL=0
if [[ "${1:-}" == "--all" ]]; then
  RUN_ALL=1
fi

echo "==> [1/5] Backend critical lint (flake8)"
(
  cd backend
  python3 -m flake8 app/ --count --select=E9,F63,F7,F82 --show-source --statistics
)

echo "==> [2/5] Frontend TypeScript check + Vitest"
(
  cd cyberai-frontend
  npx tsc --noEmit
  npm test -- --run
)

echo "==> [3/5] Living Documentation & Acceptance Gates"
python3 scripts/living_doc.py check-pr --strict
python3 scripts/living_doc.py registry --strict
python3 scripts/living_doc.py release-gate --target single-node --strict

echo "==> [4/5] Gate 2 & Gate 3 unit suites"
PYTHONPATH=backend python3 -m unittest backend/tests/test_living_doc.py backend/tests/test_auxiliary_routers.py -v

if [[ "$RUN_ALL" -eq 1 ]]; then
  echo "==> [4b] Full backend pytest suite (AEGISCORE_ENV=test)"
  (
    cd backend
    AEGISCORE_ENV=test DATABASE_URL="sqlite:////tmp/aegiscore_verify_all.db" PYTHONDONTWRITEBYTECODE=1 \
      python3 -B -m pytest tests/ -q --tb=short
  )
fi

echo "==> [5/5] Gitleaks secret scan"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks git --config .gitleaks.toml --staged --verbose
  gitleaks git --config .gitleaks.toml --pre-commit --verbose
  if git rev-parse --verify origin/main >/dev/null 2>&1 && [[ "$(git rev-list --count origin/main..HEAD)" -gt 0 ]]; then
    gitleaks git --config .gitleaks.toml --log-opts="origin/main..HEAD" --verbose
  else
    gitleaks git --config .gitleaks.toml --log-opts="-n 1" --verbose
  fi
else
  echo "[!] gitleaks not installed in PATH — skipping local secret scan"
fi

echo "[+] All AegisCore verification checks passed."
