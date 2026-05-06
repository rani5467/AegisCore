#!/bin/bash
# ╔══════════════════════════════════════════════════════════════╗
# ║     CYBER AI 'PRO' — MASTER KALI INSTALLER                   ║
# ║     High-Performance Autonomous SOC Deployment                ║
# ║     Usage: sudo bash install.sh                              ║
# ║     GitHub: curl -sSL <URL> | sudo bash                      ║
# ╚══════════════════════════════════════════════════════════════╝

set -e

# --- Configuration ---
INSTALL_DIR="/opt/cyberai"
if [ -n "$GITHUB_TOKEN" ]; then
    REPO_URL="https://oauth2:${GITHUB_TOKEN}@github.com/rani5467/cyberai.git"
else
    REPO_URL="https://github.com/rani5467/cyberai.git"
fi
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- Hardware Detection ---
detect_hardware() {
    log_step "ÉTAPE 0/5: Détection Matérielle (SmartDeploy)"
    
    # RAM Detection (in GB)
    TOTAL_RAM=$(grep MemTotal /proc/meminfo | awk '{print $2}')
    RAM_GB=$((TOTAL_RAM / 1024 / 1024))
    
    # VRAM Detection (NVIDIA focus)
    VRAM_GB=0
    if command -v nvidia-smi &>/dev/null; then
        VRAM_MB=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits | head -n 1)
        VRAM_GB=$((VRAM_MB / 1024))
        log_ok "GPU NVIDIA détecté avec ${VRAM_GB}GB VRAM."
    else
        log_info "Aucun GPU NVIDIA détecté, utilisation du CPU/RAM."
    fi

    # Hardware-Aware AI Model Selection
    if [ "$VRAM_GB" -ge 8 ] || [ "$RAM_GB" -ge 16 ]; then
        MODEL_NAME="qwen2.5:7b"
        E2B_MODEL="gemma2:2b"
        E4B_MODEL="qwen2.5:7b"
        log_ok "Hardware High-End détecté. Sélection de Qwen 2.5 (7B) pour l'Offensif."
    elif [ "$RAM_GB" -ge 7 ]; then
        MODEL_NAME="deepseek-r1:8b"
        E2B_MODEL="gemma2:2b"
        E4B_MODEL="deepseek-r1:8b"
        log_ok "Hardware Mid-Range détecté. Sélection de DeepSeek R1 (8B) pour le Raisonnement."
    else
        MODEL_NAME="gemma2:2b"
        E2B_MODEL="gemma2:2b"
        E4B_MODEL="gemma2:2b"
        log_warn "Hardware Low-End (${RAM_GB}GB RAM). Sélection de Gemma 2 (2B) pour la stabilité."
    fi
}

# --- Colors ---
GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
echo -e "${CYAN}"
cat << 'EOF'
  ██████╗██╗   ██╗██████╗ ███████╗██████╗      █████╗ ██╗
 ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗    ██╔══██╗██║
 ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝    ███████║██║
 ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗    ██╔══██║██║
 ╚██████╗   ██║   ██████╔╝███████╗██║  ██║    ██║  ██║██║
  ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝    ╚═╝  ╚═╝╚═╝
             AUTONOMOUS PRO SOC PLATFORM v4.1 — KALI (Smart)
EOF
echo -e "${NC}"
}

log_ok()   { echo -e "  ${GREEN}[✓]${NC} $1"; }
log_warn() { echo -e "  ${YELLOW}[!]${NC} $1"; }
log_err()  { echo -e "  ${RED}[✗]${NC} $1"; exit 1; }
log_info() { echo -e "  ${BLUE}[*]${NC} $1"; }
log_step() { echo -e "\n${CYAN}══ $1 ══${NC}"; }

banner
log_info "Initializing CyberAI Pro Deployment..."

# 1. Root Check
if [ "$EUID" -ne 0 ]; then
    log_err "This script must be run as root (sudo)."
fi

# 2. GitHub Mode Support (Clone if not in a repo)
if [ ! -f "cyberai_backend.py" ] && [ ! -d "backend" ]; then
    log_step "Cloning CyberAI Repository"
    if ! command -v git &>/dev/null; then
        apt update -qq && apt install -y git -qq
    fi
    rm -rf /tmp/cyberai_build
    git clone "$REPO_URL" "/tmp/cyberai_build" -q
    cd "/tmp/cyberai_build"
    SCRIPT_DIR="/tmp/cyberai_build"
fi

# 3. Hardware Detection
detect_hardware

# 4. System Update & Tools
log_step "ÉTAPE 1/5: Installation des Outils Kali Linux"
apt update -qq

KALI_TOOLS=(
    nmap nikto sqlmap hydra gobuster whatweb enum4linux
    fierce dnsrecon hashcat john netcat-traditional masscan
    wpscan ffuf dirb wfuzz recon-ng theharvester
    tcpdump arp-scan netdiscover whois dnsutils
    aircrack-ng medusa crunch sshpass metasploit-framework
    redis-server python3-pip nodejs npm
)

INSTALLED=0
SKIPPED=0
for tool in "${KALI_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        SKIPPED=$((SKIPPED + 1))
    else
        apt install -y "$tool" -qq 2>/dev/null && INSTALLED=$((INSTALLED + 1)) || true
    fi
done
log_ok "${INSTALLED} nouveaux outils installés, ${SKIPPED} déjà présents."

# Wordlists
if [ -f /usr/share/wordlists/rockyou.txt.gz ] && [ ! -f /usr/share/wordlists/rockyou.txt ]; then
    gunzip /usr/share/wordlists/rockyou.txt.gz && log_ok "Wordlist rockyou.txt décompressée"
fi

# 5. Ollama & Gemma Pro Setup
log_step "ÉTAPE 2/5: Configuration AI (Cloud-First & Local Engine)"
if ! command -v ollama &>/dev/null; then
    log_info "Installation d'Ollama (Moteur IA Local de secours)..."
    curl -fsSL https://ollama.com/install.sh | sh
    systemctl enable ollama || true
    systemctl start ollama || true
fi

echo -e "\n${CYAN}══════════════════════════════════════════════════════════════${NC}"
echo -e "${YELLOW}  🧠 INSTALLATION DU MOTEUR IA LOCAL (Optionnel)${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════════════════${NC}"
echo -e "Le scan matériel a déterminé que le meilleur modèle pour votre machine est:"
echo -e "👉 ${BOLD}${GREEN}${MODEL_NAME}${NC}"
echo -e ""
echo -e "Voulez-vous télécharger ce modèle maintenant pour une utilisation hors-ligne ?"
echo -e "⚠️  Attention: Le téléchargement nécessite entre 2Go et 5Go d'espace."
echo -e "Si vous répondez 'N', le système utilisera le Cloud (API) par défaut."
echo ""
read -p "Télécharger l'IA Locale maintenant ? (y/N) " -n 1 -r < /dev/tty || true
echo ""

if [[ $REPLY =~ ^[Yy]$ ]]; then
    log_info "Téléchargement de $MODEL_NAME en cours (patientez svp)..."
    ollama pull "$MODEL_NAME"
    AI_MODE="local"
    log_ok "Modèle Local installé et activé avec succès !"
else
    log_info "Téléchargement ignoré. Mode Cloud activé par défaut."
    AI_MODE="cloud"
fi

# Update cyberai.env with detected models
log_info "Génération de la configuration dynamique..."
cat > cyberai.env << EOF
# --- CyberAI Pro Configuration ---
SECRET_KEY=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 32)
GEMINI_API_KEY=""
GEMINI_MODEL_NAME="gemini-1.5-flash"
HEXSTRIKE_AI_MODE="${AI_MODE}"

# NEXUS AI Engine (Hardware Aware)
NEXUS_E2B_MODEL="$E2B_MODEL"
NEXUS_E4B_MODEL="$E4B_MODEL"
NEXUS_MAX_ITERATIONS=15
NEXUS_STEP_TIMEOUT=180
OLLAMA_BASE_URL="http://localhost:11434"

# Redis & DB
REDIS_HOST="localhost"
REDIS_PORT=6379
EOF
log_ok "cyberai.env mis à jour."


# 6. Python & Dependencies
log_step "ÉTAPE 3/5: Environnement Python et Pro Bridge (MCP)"
pip3 install --break-system-packages "fastapi>=0.115.0" "starlette<0.46.0" "uvicorn" "python-dotenv" "requests" "aiohttp" --quiet || true

pip3 install --break-system-packages -r requirements.txt --quiet || true
pip3 install --break-system-packages fastmcp --quiet && log_ok "FastMCP Integrated."

# 6. Frontend Build
log_step "ÉTAPE 4/5: Build du Dashboard React"
if [ -d "cyberai-frontend" ]; then
    cd cyberai-frontend
    npm install --silent
    npm run build --silent && log_ok "Frontend build terminé." || log_warn "Build frontend échoué (sera utilisé en mode dégradé)."
    cd ..
else
    log_warn "Répertoire frontend non trouvé."
fi

# 7. Deployment & Persistence
log_step "ÉTAPE 5/5: Déploiement et Système"
mkdir -p "${INSTALL_DIR}/frontend"
mkdir -p "${INSTALL_DIR}/logs"

# Copy files
cp -rf . "${INSTALL_DIR}/"
[ -d "cyberai-frontend/dist" ] && cp -rf cyberai-frontend/dist/* "${INSTALL_DIR}/frontend/"

# Create service
cat > /etc/systemd/system/cyberai.service << EOF
[Unit]
Description=CyberAI Pro Agent — SOC Platform
After=network.target ollama.service redis-server.service

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/cyberai_backend.py
Restart=always
StandardOutput=append:${INSTALL_DIR}/logs/backend.log
StandardError=append:${INSTALL_DIR}/logs/backend.log

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable cyberai.service || true
systemctl start cyberai.service || true

# CREATE CLI COMMAND (Merged from install_kali.sh)
cat > /usr/local/bin/cyberai << 'CLIEOF'
#!/bin/bash
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m'

case "$1" in
    start) systemctl start cyberai; echo -e "${GREEN}✅ CyberAI démarré${NC}";;
    stop) systemctl stop cyberai; echo -e "${GREEN}✅ CyberAI arrêté${NC}";;
    status) 
        systemctl status cyberai --no-pager
        echo -e "\n${CYAN}AI Engine:${NC}"
        ollama list | grep "gemma"
        ;;
    logs) journalctl -u cyberai -f;;
    update)
        echo -e "${CYAN}Mise à jour CyberAI Pro...${NC}"
        cd /opt/cyberai && git pull && systemctl restart cyberai
        ;;
    *) echo "Usage: cyberai {start|stop|status|logs|update}";;
esac
CLIEOF
chmod +x /usr/local/bin/cyberai

log_ok "Système CyberAI Pro prêt et activé."
echo -e "\n${GREEN}══════════════════════════════════════════════════${NC}"
echo -e "${GREEN}  ✅ INSTALLATION TERMINÉE — CyberAI Pro en ligne !${NC}"
echo -e "${GREEN}══════════════════════════════════════════════════${NC}"
echo -e "\n  🌐 Dashboard: ${CYAN}http://localhost:8000${NC}"
echo -e "  🧠 Model:     ${CYAN}$MODEL_NAME${NC}"
echo -e "  💻 Command:   ${CYAN}cyberai status${NC}"
echo ""
