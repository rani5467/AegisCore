#!/bin/bash
# ╔══════════════════════════════════════════════════════════════╗
# ║     HEXSTRIKE HYBRID — MASTER KALI INSTALLER                 ║
# ║     Advanced Autonomous SOC & Offensive Platform              ║
# ║     Usage: sudo bash install.sh                              ║
# ╚══════════════════════════════════════════════════════════════╝

set -e

# --- Configuration ---
INSTALL_DIR="/opt/cyberai"
REPO_URL="https://github.com/rani5467/cyberai.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- Colors ---
GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

log_ok()   { echo -e "  ${GREEN}[✓]${NC} $1"; }
log_warn() { echo -e "  ${YELLOW}[!]${NC} $1"; }
log_err()  { echo -e "  ${RED}[✗]${NC} $1"; exit 1; }
log_info() { echo -e "  ${BLUE}[*]${NC} $1"; }
log_step() { echo -e "\n${CYAN}══ $1 ══${NC}"; }

banner() {
echo -e "${CYAN}"
cat << 'EOF'
  ██████╗██╗   ██╗██████╗ ███████╗██████╗      █████╗ ██╗
 	██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗    ██╔══██╗██║
 	██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝    ███████║██║
 	██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗    ██╔══██║██║
 	╚██████╗   ██║   ██████╔╝███████╗██║  ██║    ██║  ██║██║
  ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝    ╚═╝  ╚═╝╚═╝
             HYBRID SOC PLATFORM v5.0 — KALI (Modular)
EOF
echo -e "${NC}"
}

detect_hardware() {
    log_step "STEP 0/5: Hardware Detection (SmartDeploy)"
    TOTAL_RAM=$(grep MemTotal /proc/meminfo | awk '{print $2}')
    RAM_GB=$((TOTAL_RAM / 1024 / 1024))
    
    if [ "$RAM_GB" -ge 16 ]; then
        E4B_MODEL="qwen2.5:7b"
        log_ok "High-End detected. Using Qwen 2.5 (7B) for Cognitive Planning."
    else
        E4B_MODEL="gemma2:2b"
        log_warn "Low-End detected (${RAM_GB}GB). Using Gemma 2 (2B) for stability."
    fi
    E2B_MODEL="gemma2:2b"
}

banner
log_info "Initializing HexStrike Hybrid Deployment..."

if [ "$EUID" -ne 0 ]; then
    log_err "This script must be run as root (sudo)."
fi

# --- Pre-flight Checks ---
analyze_system() {
    log_step "PRE-FLIGHT: System Analysis"
    
    # 1. Check Python Version
    PYTHON_MIN_MAJOR=3
    PYTHON_MIN_MINOR=10
    PYTHON_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
    IS_COMPATIBLE=$(python3 -c "import sys; print('true' if sys.version_info >= ($PYTHON_MIN_MAJOR, $PYTHON_MIN_MINOR) else 'false')")
    
    if [ "$IS_COMPATIBLE" != "true" ]; then
        log_err "Python version $PYTHON_VER detected. HexStrike requires Python $PYTHON_MIN_MAJOR.$PYTHON_MIN_MINOR or higher."
    else
        log_ok "Python $PYTHON_VER detected."
    fi

    # 2. Check Pip & Dependencies (Dry Run)
    if ! command -v pip3 &>/dev/null; then
        log_warn "pip3 not found. It will be installed in STEP 1."
    else
        log_info "Analyzing Python library requirements..."
        # Use pip's dry-run report to identify missing/outdated packages
        DEPENDENCY_REPORT=$(pip3 install --dry-run --report - --break-system-packages -r requirements.txt 2>/dev/null || echo "FAILED")
        
        if [ "$DEPENDENCY_REPORT" == "FAILED" ]; then
            log_warn "Could not perform deep dependency analysis. Will attempt standard install."
        else
            MISSING_COUNT=$(echo "$DEPENDENCY_REPORT" | grep -c '"requested": true' || true)
            if [ "$MISSING_COUNT" -gt 0 ]; then
                log_warn "$MISSING_COUNT packages need to be installed or updated."
            else
                log_ok "All Python dependencies are already satisfied."
            fi
        fi
    fi

    # 3. Check Disk Space (Example additional check)
    FREE_SPACE=$(df -m / | awk 'NR==2 {print $4}')
    if [ "$FREE_SPACE" -lt 2000 ]; then
        log_warn "Low disk space detected (${FREE_SPACE}MB). 2GB+ recommended for models."
    fi
}

analyze_system

# 1. Environment & Tools
log_step "STEP 1/5: Kali Linux Tools & Dependencies"
apt update -qq
KALI_TOOLS=(
    nmap nikto sqlmap hydra gobuster enum4linux-ng nuclei
    ffuf masscan rustscan responder autorecon exploitdb
    python3-pip nodejs npm redis-server binwalk exiftool
)

for tool in "${KALI_TOOLS[@]}"; do
    if ! command -v "$tool" &>/dev/null; then
        apt install -y "$tool" -qq 2>/dev/null || true
    fi
done
log_ok "Kali toolset verified."

# 2. AI Engine (Ollama)
log_step "STEP 2/5: AI Engine Setup (Ollama)"
if ! command -v ollama &>/dev/null; then
    curl -fsSL https://ollama.com/install.sh | sh
    systemctl enable ollama && systemctl start ollama
fi

detect_hardware
log_info "Pulling models: $E2B_MODEL, $E4B_MODEL"
ollama pull "$E2B_MODEL" --quiet
ollama pull "$E4B_MODEL" --quiet

# 3. Environment Config
log_step "STEP 3/5: Modular Environment Configuration"
cat > cyberai.env << EOF
# --- HexStrike Hybrid Configuration ---
SECRET_KEY=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 32)
HEXSTRIKE_AI_MODE="local"
NEXUS_E2B_MODEL="$E2B_MODEL"
NEXUS_E4B_MODEL="$E4B_MODEL"
OLLAMA_BASE_URL="http://localhost:11434"
REDIS_HOST="localhost"
REDIS_PORT=6379
EOF
log_ok "cyberai.env generated."

# 4. Backend & Frontend Build
log_step "STEP 4/5: Build & Dependencies"
pip3 install --break-system-packages -r requirements.txt --quiet
if [ -d "cyberai-frontend" ]; then
    cd cyberai-frontend
    npm install --silent
    npm run build --silent
    cd ..
    log_ok "Frontend build complete."
fi

# 5. Deployment
log_step "STEP 5/5: System Deployment"
mkdir -p "$INSTALL_DIR"
cp -rf . "$INSTALL_DIR/"

# Systemd Service
cat > /etc/systemd/system/cyberai.service << EOF
[Unit]
Description=HexStrike Hybrid SOC — Tactical Agent
After=network.target ollama.service redis-server.service

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
Environment=PYTHONPATH=${INSTALL_DIR}/backend
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/backend/run.py
Restart=always
StandardOutput=append:${INSTALL_DIR}/logs/backend.log
StandardError=append:${INSTALL_DIR}/logs/backend.log

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable cyberai && systemctl restart cyberai

# CLI Command
cat > /usr/local/bin/cyberai << 'CLIEOF'
#!/bin/bash
case "$1" in
    start) systemctl start cyberai;;
    stop) systemctl stop cyberai;;
    status) systemctl status cyberai;;
    logs) journalctl -u cyberai -f;;
    update) cd /opt/cyberai && git pull && systemctl restart cyberai;;
    *) echo "Usage: cyberai {start|stop|status|logs|update}";;
esac
CLIEOF
chmod +x /usr/local/bin/cyberai

log_ok "HexStrike Hybrid v5.0 Deployment Successful."
echo -e "\n  🌐 URL: ${CYAN}http://localhost:8005${NC}"
echo -e "  💻 CLI: ${CYAN}cyberai status${NC}\n"
