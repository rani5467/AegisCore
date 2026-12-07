#!/bin/bash
# AegisCore — Master Installer
# Usage: bash install.sh

set -e

INSTALL_DIR="${INSTALL_DIR:-$PWD}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Colors
GREEN='\033[0;32m'; RED='\033[0;31m'; BLUE='\033[0;34m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_ok()   { echo -e "  ${GREEN}[✓]${NC} $1"; }
log_warn() { echo -e "  ${YELLOW}[!]${NC} $1"; }
log_err()  { echo -e "  ${RED}[✗]${NC} $1"; exit 1; }
log_info() { echo -e "  ${BLUE}[*]${NC} $1"; }
log_step() { echo -e "\n${CYAN}══ $1 ══${NC}"; }

echo -e "${CYAN}"
cat << 'EOF'
  ╔══════════════════════════════════════════════╗
  ║       AegisCore v5.0 Installer       ║
  ╚══════════════════════════════════════════════╝
EOF
echo -e "${NC}"

cd "$SCRIPT_DIR"

# --- System Dependencies ---
log_step "System Dependencies"
if [ "$EUID" -eq 0 ]; then
    apt-get update -qq
    apt-get install -y -qq python3 python3-pip nodejs npm nmap nikto sqlmap whatweb wget curl
    log_ok "System packages installed"
else
    log_warn "Not root — skipping apt packages. Install manually if needed:"
    log_info "  sudo apt install python3 python3-pip nodejs npm nmap nikto sqlmap whatweb"
fi

# --- Python Dependencies ---
log_step "Python Dependencies"
pip3 install -r requirements.txt --break-system-packages -q 2>/dev/null || pip3 install -r requirements.txt -q
log_ok "Python packages installed"

# --- Frontend Dependencies ---
log_step "Frontend Dependencies"
cd cyberai-frontend
npm install --silent 2>/dev/null || npm install
npm run build
cd "$SCRIPT_DIR"
log_ok "Frontend built"

# --- Environment Config ---
log_step "Configuration"
if [ ! -f .env ]; then
    cp cyberai.env.example .env
    if grep -q "^SECRET_KEY=change-me" .env; then
        RAND_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
        sed -i "s|^SECRET_KEY=.*|SECRET_KEY=${RAND_SECRET}|" .env
    fi
    chmod 600 .env
    log_warn "Created .env with secure SECRET_KEY (mode 0600) — edit .env to add API keys"
else
    chmod 600 .env
    log_ok ".env already exists (mode 0600 verified)"
fi

# --- Database Schema & Default Tenant ---
log_step "Database Initialization"
(cd "$SCRIPT_DIR/backend" && python3 -m alembic upgrade head)
log_ok "Database migrations applied"

# --- systemd Service ---
log_step "Auto-Start (systemd)"
if [ "$EUID" -eq 0 ]; then
    cp deploy/cyberai.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable cyberai.service
    log_ok "Service installed — starts on boot"
else
    log_warn "Not root — skip systemd setup. To install later:"
    log_info "  sudo cp deploy/cyberai.service /etc/systemd/system/"
    log_info "  sudo systemctl enable cyberai"
fi

# --- CLI ---
log_step "CLI Tool"
chmod +x cyberai
log_ok "CLI ready: ./cyberai scan <target>"

echo ""
echo -e "${GREEN}══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  Installation Complete!${NC}"
echo -e "${GREEN}  Seed Admin: cd $SCRIPT_DIR && python3 seed_admin.py \"<strong-password>\"${NC}"
echo -e "${GREEN}  Start:      cd $SCRIPT_DIR && python3 backend/run.py${NC}"
echo -e "${GREEN}  Web:        http://localhost:8005  (Settings gear in top bar -> API Keys)${NC}"
echo -e "${GREEN}  Env File:   $SCRIPT_DIR/.env  (GEMINI_API_KEY, OPENROUTER_API_KEY, etc.)${NC}"
echo -e "${GREEN}  CLI:        ./cyberai status${NC}"
echo -e "${GREEN}══════════════════════════════════════════════════${NC}"
