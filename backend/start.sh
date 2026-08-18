#!/usr/bin/env bash
# HexStrike CyberAI — Start Script
# Usage: ./start.sh [production|dev]
#   production: starts backend on port 8005 (serves built frontend)
#   dev:        starts backend + frontend dev server

set -e

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BACKEND_DIR="$PROJECT_DIR/backend"
FRONTEND_DIR="$PROJECT_DIR/cyberai-frontend"
MODE="${1:-production}"

cd "$PROJECT_DIR"

# Load .env if it exists
if [ -f .env ]; then
    export $(grep -v '^\s*#' .env | xargs)
fi

kill_existing() {
    pkill -f "uvicorn.*app.main" 2>/dev/null || true
    pkill -f "vite" 2>/dev/null || true
    sleep 1
}

case "$MODE" in
    production)
        echo "[*] Starting HexStrike in PRODUCTION mode..."
        kill_existing
        cd "$BACKEND_DIR"
        exec python -m uvicorn app.main:app --host 0.0.0.0 --port 8005
        ;;
    dev)
        echo "[*] Starting HexStrike in DEV mode..."
        kill_existing
        # Start backend with reload
        cd "$BACKEND_DIR"
        python -m uvicorn app.main:app --host 0.0.0.0 --port 8005 --reload &
        BACKEND_PID=$!
        # Start frontend dev server
        cd "$FRONTEND_DIR"
        npm run dev &
        FRONTEND_PID=$!
        echo "[*] Backend PID: $BACKEND_PID"
        echo "[*] Frontend PID: $FRONTEND_PID"
        echo "[*] Backend: http://localhost:8005"
        echo "[*] Frontend: http://localhost:3000"
        wait
        ;;
    *)
        echo "Usage: $0 [production|dev]"
        exit 1
        ;;
esac
