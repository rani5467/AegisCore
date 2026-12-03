#!/bin/sh
set -e

# AegisCore Browser Sidecar Entrypoint
# Runs Chromium as unprivileged user with remote debugging port 9223
# Runs Auth Proxy on internal port 9222

echo "[*] Initializing AegisCore Unprivileged Browser Sidecar..."
echo "[*] Effective UID: $(id -u), GID: $(id -g)"

# Verify running as non-root user
if [ "$(id -u)" = "0" ]; then
    echo "[!] FATAL: Browser sidecar MUST NOT run as root (UID 0)!"
    exit 1
fi

PROFILE_DIR="/home/chrome/profile"
mkdir -p "$PROFILE_DIR"

# Launch Chromium in background listening strictly on 127.0.0.1:9223
chromium-browser \
    --headless=new \
    --remote-debugging-port=9223 \
    --remote-debugging-address=127.0.0.1 \
    --user-data-dir="$PROFILE_DIR" \
    --disable-dev-shm-usage \
    --disable-gpu \
    --no-first-run \
    --hide-scrollbars \
    --mute-audio \
    about:blank > /dev/null 2>&1 &

CHROME_PID=$!

cleanup() {
    echo "[*] Terminating browser sidecar..."
    kill "$CHROME_PID" 2>/dev/null || true
    exit 0
}

trap cleanup INT TERM

# Wait for Chromium CDP port to become ready
READY=0
for i in $(seq 1 30); do
    if nc -z 127.0.0.1 9223 2>/dev/null; then
        READY=1
        break
    fi
    sleep 0.2
done

if [ "$READY" != "1" ]; then
    echo "[!] FATAL: Chromium failed to initialize on 127.0.0.1:9223 within 6s"
    kill "$CHROME_PID" 2>/dev/null || true
    exit 1
fi

echo "[+] Chromium CDP ready on 127.0.0.1:9223. Starting authenticated proxy on 0.0.0.0:9222..."
exec python3 /sidecar_auth_proxy.py
