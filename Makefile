.PHONY: help install dev-backend dev-frontend up down logs migrate lint test-backend test-frontend test gates scan verify

PYTHON ?= python3

help:
	@echo "AegisCore Developer Commands"
	@echo "  make install        Install backend (pip) and frontend (npm) dependencies"
	@echo "  make dev-backend    Start FastAPI development server on :8005"
	@echo "  make dev-frontend   Start Vite React development server"
	@echo "  make up             Start production Docker Compose stack"
	@echo "  make down           Stop Docker Compose stack"
	@echo "  make logs           Follow Docker Compose logs"
	@echo "  make migrate        Run Alembic migrations (upgrade head)"
	@echo "  make lint           Run flake8 syntax check and frontend TypeScript check"
	@echo "  make test-backend   Run backend pytest suite with AEGISCORE_ENV=test"
	@echo "  make test-frontend  Run frontend Vitest suite"
	@echo "  make test           Run backend + frontend test suites"
	@echo "  make gates          Run Living Doc PR, registry, skill, and release gates"
	@echo "  make scan           Run Gitleaks secret scan against repo history"
	@echo "  make verify         Run full pre-push verification script (scripts/verify.sh)"

install:
	$(PYTHON) -m pip install -r requirements.txt
	cd cyberai-frontend && npm ci

dev-backend:
	cd backend && $(PYTHON) run.py

dev-frontend:
	cd cyberai-frontend && npm run dev

up:
	docker compose --profile production up -d --build

down:
	docker compose --profile production down

logs:
	docker compose --profile production logs -f

migrate:
	cd backend && $(PYTHON) -m alembic upgrade head

lint:
	cd backend && $(PYTHON) -m flake8 app/ --count --select=E9,F63,F7,F82 --show-source --statistics
	cd cyberai-frontend && npx tsc --noEmit

test-backend:
	cd backend && AEGISCORE_ENV=test PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -B -m pytest tests/ -v

test-frontend:
	cd cyberai-frontend && npm test -- --run

test: test-backend test-frontend

gates:
	$(PYTHON) scripts/living_doc.py check-pr --strict
	$(PYTHON) scripts/living_doc.py verify-skills
	$(PYTHON) scripts/living_doc.py registry --strict
	$(PYTHON) scripts/living_doc.py release-gate --target single-node --strict

scan:
	gitleaks git --config .gitleaks.toml --staged --verbose
	gitleaks git --config .gitleaks.toml --pre-commit --verbose
	gitleaks git --config .gitleaks.toml --log-opts="-n 1" --verbose

verify:
	bash scripts/verify.sh
