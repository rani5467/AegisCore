#!/usr/bin/env bash
# Install HexStrike CyberAI systemd service for auto-start on boot
# Requires: sudo

set -e

SERVICE_SRC="$(dirname "$0")/cyberai.service"
SERVICE_DST="/etc/systemd/system/cyberai.service"

if [ ! -f "$SERVICE_SRC" ]; then
    echo "Error: cyberai.service not found next to this script."
    exit 1
fi

echo "[*] Installing cyberai.service..."
sudo cp "$SERVICE_SRC" "$SERVICE_DST"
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
echo "The backend will auto-start on every boot at http://localhost:8005"
