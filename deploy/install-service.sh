#!/usr/bin/env bash
# Install AegisCore systemd service for auto-start on boot
# Requires: sudo

set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$DEPLOY_DIR/.." && pwd)"
SERVICE_SRC="$DEPLOY_DIR/cyberai.service"
SERVICE_DST="/etc/systemd/system/cyberai.service"
SERVICE_USER="${AEGISCORE_SERVICE_USER:-${SUDO_USER:-$(id -un)}}"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

if [ ! -f "$SERVICE_SRC" ]; then
    echo "Error: cyberai.service not found next to this script." >&2
    exit 1
fi

TMP_UNIT="$(mktemp)"
trap 'rm -f "$TMP_UNIT"' EXIT

sed \
  -e "s|__SERVICE_USER__|$SERVICE_USER|g" \
  -e "s|__REPO_ROOT__|$REPO_ROOT|g" \
  -e "s|__PYTHON_BIN__|$PYTHON_BIN|g" \
  "$SERVICE_SRC" > "$TMP_UNIT"

echo "[*] Installing cyberai.service for user '$SERVICE_USER' at '$REPO_ROOT'..."
sudo cp "$TMP_UNIT" "$SERVICE_DST"
sudo chmod 644 "$SERVICE_DST"

echo "[*] Enabling service to start on boot..."
sudo systemctl daemon-reload
sudo systemctl enable cyberai.service

echo ""
echo "[✓] Service installed! Control it with:"
echo "    sudo systemctl start cyberai   # Start now"
echo "    sudo systemctl stop cyberai    # Stop"
echo "    sudo systemctl status cyberai  # Check status"
echo "    sudo journalctl -u cyberai -f  # Follow logs"
echo ""
echo "The backend will auto-start on every boot at http://127.0.0.1:8005"
