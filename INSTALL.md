# Installation Guide

This guide covers containerized deployment with Docker Compose as well as local development and systemd installation on Linux / Kali Linux.

---

## 1. Prerequisites

| Setup Mode | Requirements |
| :--- | :--- |
| **Docker Compose (Production Stack)** | Docker Engine 24+, Docker Compose v2, 4 GB+ RAM |
| **Local Development** | Python 3.11+, Node.js 20+, `pip`, `npm` |
| **Full Kali Security Tooling** | Native Kali utilities (`nmap`, `sshpass`, `ffuf`, `dirb`, `nikto`, `sqlmap`, `iptables`, optional `ghidra`) |

---

## 2. Option A — Docker Compose (Recommended for Self-Hosting)

```bash
git clone https://github.com/rani5467/AegisCore.git
cd AegisCore

# 1. Create environment configuration from template
cp cyberai.env.example .env
# Edit .env and set a strong 64-char SECRET_KEY, POSTGRES_PASSWORD, and your LLM API keys

# 2. Launch production services (backend, frontend, PostgreSQL, isolated browser sidecar)
docker compose --profile production up -d --build
```

Verify service health:

```bash
docker compose ps
docker compose logs -f backend
```

Access the web UI at `http://localhost:3001` (or configure `AEGISCORE_FRONTEND_PORT` in `.env`). The FastAPI API listens on port `8005`.

---

## 3. Option B — Local Linux / Kali Installation

Use the bundled installer or set up components manually.

### Using `install.sh`

```bash
git clone https://github.com/rani5467/AegisCore.git
cd AegisCore
bash install.sh
```

`install.sh` installs Python packages from `requirements.txt`, builds `cyberai-frontend/`, copies `cyberai.env.example` to `.env` if absent, and prepares the `./cyberai` CLI.

### Manual Development Setup

```bash
# 1. Configure environment
cp cyberai.env.example .env
chmod 600 .env
# Generate a strong SECRET_KEY, e.g.:
# python3 -c "import secrets; print(secrets.token_hex(32))"

# 2. Install backend dependencies & run migrations
pip install -r requirements.txt
cd backend
alembic upgrade head

# 3. Start backend server (port 8005)
python3 run.py
```

In a second terminal, start the React frontend dev server:

```bash
cd cyberai-frontend
npm ci
npm run dev
```

---

## 4. Seed Initial Admin Account

Before first login on a fresh database, provision a strong administrator password (minimum 12 characters with letters and digits):

```bash
python3 seed_admin.py "<your-strong-admin-password>"
```

---

## 5. Switching SQLite → PostgreSQL

For multi-connection workloads, migrate from local SQLite to PostgreSQL using `scripts/migrate_to_postgres.sh` or configure `DATABASE_URL` in `.env` and run:

```bash
cd backend
AEGISCORE_ENV=test alembic upgrade head
```

---

## 6. Next Steps

- Review [`SECURITY.md`](SECURITY.md) before exposing services beyond loopback.
- Review [`docs/OPERATIONS_RUNBOOK.md`](docs/OPERATIONS_RUNBOOK.md) and [`docs/disaster_recovery_runbook.md`](docs/disaster_recovery_runbook.md) for backup, recovery, and operational hardening.
