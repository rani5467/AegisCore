#!/bin/bash
# AegisCore — Smart Machine-Aware Installer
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
  ║       AegisCore v5.0 Installer               ║
  ╚══════════════════════════════════════════════╝
EOF
echo -e "${NC}"

cd "$SCRIPT_DIR"

# --- Machine & Tool Audit ---
log_step "Machine Inspection"
OS_NAME="Linux"
if [ -f /etc/os-release ]; then
    OS_NAME=$(. /etc/os-release && echo "${PRETTY_NAME:-Linux}")
fi
log_info "Detected OS: $OS_NAME ($(uname -m))"

check_cmd() {
    command -v "$1" >/dev/null 2>&1
}

MISSING_REQUIRED_APT=()
MISSING_TOOL_APT=()

if check_cmd python3; then
    log_ok "python3 found: $(python3 --version 2>&1)"
else
    log_warn "python3 missing"
    MISSING_REQUIRED_APT+=(python3)
fi

if check_cmd pip3 || python3 -m pip --version >/dev/null 2>&1; then
    log_ok "pip3 found"
else
    log_warn "python3-pip missing"
    MISSING_REQUIRED_APT+=(python3-pip)
fi

if python3 -m venv --help >/dev/null 2>&1; then
    log_ok "python3-venv available"
else
    log_warn "python3-venv missing"
    MISSING_REQUIRED_APT+=(python3-venv)
fi

if check_cmd node; then
    log_ok "node found: $(node -v 2>&1)"
else
    log_warn "nodejs missing (required to build UI)"
    MISSING_REQUIRED_APT+=(nodejs)
fi

if check_cmd npm; then
    log_ok "npm found: $(npm -v 2>&1)"
else
    log_warn "npm missing (required to build UI)"
    MISSING_REQUIRED_APT+=(npm)
fi

for pkg in curl wget; do
    if check_cmd "$pkg"; then
        log_ok "$pkg found"
    else
        MISSING_REQUIRED_APT+=("$pkg")
    fi
done

if check_cmd fuser; then
    log_ok "fuser (psmisc) found"
else
    MISSING_REQUIRED_APT+=(psmisc)
fi

if check_cmd docker; then
    log_ok "docker found (optional for local run)"
else
    log_info "docker not installed (optional — NOT needed for local Kali install)"
fi

for sec_tool in nmap nikto sqlmap whatweb sshpass; do
    if check_cmd "$sec_tool"; then
        log_ok "Security tool ready: $sec_tool"
    else
        log_warn "Security tool missing: $sec_tool"
        MISSING_TOOL_APT+=("$sec_tool")
    fi
done

# --- Install Missing System Packages (Root or Sudo) ---
log_step "System Dependencies"
SUDO=""
if [ "$EUID" -ne 0 ]; then
    if check_cmd sudo; then
        SUDO="sudo"
    fi
fi

if [ ${#MISSING_REQUIRED_APT[@]} -gt 0 ] || [ ${#MISSING_TOOL_APT[@]} -gt 0 ]; then
    if [ "$EUID" -eq 0 ] || [ -n "$SUDO" ]; then
        if check_cmd apt-get; then
            log_info "Updating apt index and installing missing packages..."
            $SUDO apt-get update -qq || log_warn "apt-get update failed; trying package install anyway"
            if [ ${#MISSING_REQUIRED_APT[@]} -gt 0 ]; then
                $SUDO apt-get install -y "${MISSING_REQUIRED_APT[@]}" || log_err "Failed installing required packages: ${MISSING_REQUIRED_APT[*]}"
            fi
            if [ ${#MISSING_TOOL_APT[@]} -gt 0 ]; then
                for t in "${MISSING_TOOL_APT[@]}"; do
                    $SUDO apt-get install -y "$t" || log_warn "Optional tool '$t' unavailable via apt — skipping"
                done
            fi
            log_ok "Missing system packages installed"
        else
            log_warn "apt-get not available; ensure these are installed: ${MISSING_REQUIRED_APT[*]}"
        fi
    else
        if [ ${#MISSING_REQUIRED_APT[@]} -gt 0 ]; then
            log_err "Missing required packages (${MISSING_REQUIRED_APT[*]}) and neither root nor sudo is available. Run: apt-get install -y ${MISSING_REQUIRED_APT[*]}"
        fi
    fi
else
    log_ok "All required system packages are already installed"
fi

# Re-verify required runtime tools before proceeding
check_cmd python3 || log_err "python3 is still missing after setup."
check_cmd node || log_err "node is still missing after setup. Install nodejs and rerun bash install.sh."
check_cmd npm || log_err "npm is still missing after setup. Install npm and rerun bash install.sh."

# --- Python Dependencies ---
log_step "Python Dependencies"
PYTHON_BIN="python3"
if python3 -m pip install -r requirements.txt --break-system-packages -q 2>/dev/null; then
    log_ok "Python packages installed (system/user site)"
elif python3 -m pip install -r requirements.txt -q 2>/dev/null; then
    log_ok "Python packages installed"
else
    log_warn "System pip rejected direct install — creating isolated .venv"
    python3 -m venv "$SCRIPT_DIR/.venv"
    "$SCRIPT_DIR/.venv/bin/pip" install --upgrade pip -q
    "$SCRIPT_DIR/.venv/bin/pip" install -r requirements.txt -q
    PYTHON_BIN="$SCRIPT_DIR/.venv/bin/python"
    log_ok "Python packages installed in $SCRIPT_DIR/.venv"
fi

"$PYTHON_BIN" -c "import fastapi, uvicorn, sqlalchemy, alembic" >/dev/null 2>&1 || log_err "Core Python packages failed to import cleanly."
log_ok "Verified core Python imports ($PYTHON_BIN)"

# --- Frontend Dependencies ---
log_step "Frontend Dependencies"
cd "$SCRIPT_DIR/cyberai-frontend"
if [ -f package-lock.json ]; then
    npm ci --no-audit --no-fund --silent 2>/dev/null || npm install --no-audit --no-fund
else
    npm install --no-audit --no-fund
fi
npm run build
[ -f "$SCRIPT_DIR/cyberai-frontend/dist/index.html" ] || log_err "Frontend build did not produce dist/index.html"
cd "$SCRIPT_DIR"
log_ok "Frontend built (cyberai-frontend/dist/index.html)"

# --- Environment Config ---
log_step "Configuration"
if [ ! -f .env ]; then
    cp cyberai.env.example .env
    if grep -q "^SECRET_KEY=change-me" .env; then
        RAND_SECRET=$("$PYTHON_BIN" -c "import secrets; print(secrets.token_hex(32))")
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
(cd "$SCRIPT_DIR/backend" && "$PYTHON_BIN" -m alembic upgrade head)
log_ok "Database migrations applied"

# --- systemd Service ---
log_step "Auto-Start (systemd)"
if [ "$EUID" -eq 0 ] && check_cmd systemctl; then
    SERVICE_USER="${AEGISCORE_SERVICE_USER:-${SUDO_USER:-$(id -un)}}"
    RESOLVED_PYTHON="$(command -v "$PYTHON_BIN" 2>/dev/null || echo "$PYTHON_BIN")"
    sed \
      -e "s|__SERVICE_USER__|$SERVICE_USER|g" \
      -e "s|__REPO_ROOT__|$SCRIPT_DIR|g" \
      -e "s|__PYTHON_BIN__|$RESOLVED_PYTHON|g" \
      deploy/cyberai.service > /etc/systemd/system/cyberai.service
    chmod 644 /etc/systemd/system/cyberai.service
    systemctl daemon-reload
    systemctl enable cyberai.service
    log_ok "Service installed for user '$SERVICE_USER' ($RESOLVED_PYTHON) — starts on boot"
else
    log_info "Skipping systemd boot service (run manually with $PYTHON_BIN backend/run.py, or run: bash deploy/install-service.sh)"
fi

# --- CLI ---
log_step "CLI Tool"
chmod +x cyberai
log_ok "CLI ready: ./cyberai status"

echo ""
echo -e "${GREEN}══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  Installation Complete!${NC}"
echo -e "${GREEN}  Seed Admin: $PYTHON_BIN seed_admin.py \"<strong-password>\"${NC}"
echo -e "${GREEN}  Start:      $PYTHON_BIN backend/run.py${NC}"
echo -e "${GREEN}  Web UI:     http://127.0.0.1:8005  (Settings gear -> API Keys)${NC}"
echo -e "${GREEN}  Env File:   $SCRIPT_DIR/.env  (GEMINI_API_KEY, OPENROUTER_API_KEY, etc.)${NC}"
echo -e "${GREEN}  CLI:        ./cyberai status${NC}"
echo -e "${GREEN}══════════════════════════════════════════════════${NC}"
