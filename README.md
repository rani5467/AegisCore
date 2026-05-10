# HexStrike Hybrid v5.0 (Kali Pro SOC)

Autonomous, Modular, and Hardware-Aware Security Intelligence Platform.

## 🚀 Overview
HexStrike Hybrid is a next-generation SOC platform designed for Kali Linux. It combines modular FastAPI backend stability with advanced tactical patterns and specialized skills for automated reconnaissance and exploitation.

### Key Features
- **Hybrid NEXUS Engine**: Professional tool selection (Nuclei, Nikto, Sqlmap) over generic scans.
- **Advanced Skills**: Built-in skills for **Ghidra** (Headless RE) and **Pwntools** (Exploit Gen).
- **Loop-Breaker**: Smart mission reflection to prevent redundant commands and infinite loops.
- **Hardware-Aware**: Automatically optimizes AI model selection (Gemma, Qwen, DeepSeek) based on system RAM/VRAM.

## 🛠️ Installation (Master Installer)
Run the following command on a fresh Kali Linux machine:

```bash
sudo bash install.sh
```

The installer will:
1. Detect your hardware and select the best local AI models.
2. Install 20+ specialized Kali security tools.
3. Build the React SPA dashboard.
4. Setup the systemd service for persistent SOC monitoring.

## 📂 Project Structure
```text
HexStrike/
├── backend/            # Modular Backend (FastAPI)
├── cyberai-frontend/   # React Dashboard (Vite)
├── docs/               # Documentation & Intelligence Logs
├── DEPRECATED/         # Safety backup of legacy monolithic files
├── install.sh          # Master Installer script
└── requirements.txt    # Python dependencies
```

## 🎮 CLI Usage
```bash
cyberai start   # Start the SOC engine
cyberai status  # Check engine and AI health
cyberai logs    # Monitor tactical intelligence feed
cyberai update  # Pull latest updates from GitHub
```

## 🌐 Web Interface
Default: `http://localhost:8005` (with Cyber-Lime / Nexus-Blue professional theme).
