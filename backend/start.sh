#!/usr/bin/env bash
# AegisCore — Start Script
# Usage: ./start.sh [production|dev]
#   production: starts backend on port 8005 (serves built frontend)
#   dev:        starts backend + frontend dev server

set -e

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BACKEND_DIR="$PROJECT_DIR/backend"
FRONTEND_DIR="$PROJECT_DIR/cyberai-frontend"
MODE="${1:-production}"

cd "$PROJECT_DIR"

# Load .env if it exists (safely handling values with spaces)
if [ -f .env ]; then
    set -a
    eval "$(python3 -c "import dotenv, shlex; [print(f\"{k}={shlex.quote(v)}\") for k, v in dotenv.dotenv_values(\".env\").items() if k and v is not None]" 2>/dev/null)" || true
    set +a
fi

kill_existing() {
    fuser -k 8005/tcp 2>/dev/null || true
    fuser -k 5173/tcp 2>/dev/null || true
    pkill -9 -f "uvicorn.*app.main" 2>/dev/null || true
    pkill -9 -f "python.*run.py" 2>/dev/null || true
    pkill -9 -f "vite" 2>/dev/null || true
    sleep 1
}

case "$MODE" in
    production)
        echo "[*] Starting AegisCore in PRODUCTION mode..."
        kill_existing
        cd "$BACKEND_DIR"
        WEB_CONCURRENCY=1 exec python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8005 --workers 1
        ;;
    dev)
        echo "[*] Starting AegisCore in DEV mode..."
        kill_existing
        # Start backend with reload
        cd "$BACKEND_DIR"
        python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8005 --reload &
        BACKEND_PID=$!
        # Start frontend dev server
        cd "$FRONTEND_DIR"
        npm run dev &
        FRONTEND_PID=$!
        echo "[*] Backend PID: $BACKEND_PID"
        echo "[*] Frontend PID: $FRONTEND_PID"
        echo "[*] Backend: http://localhost:8005"
        echo "[*] Frontend: http://localhost:5173"
        wait
        ;;
    *)
        echo "Usage: $0 [production|dev]"
        exit 1
        ;;
esac
