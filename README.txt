╔══════════════════════════════════════════════════════════════╗
║         CYBER AI AGENT — AUTONOMOUS SOC PLATFORM            ║
║         Guide d'installation Kali Linux — v3.0              ║
╚══════════════════════════════════════════════════════════════╝

═══════════════════════════════════════════════
  FICHIERS FOURNIS
═══════════════════════════════════════════════

  📄 cyberai_backend.py   — Backend FastAPI Python (le cerveau)
  📄 cyberai_dashboard.html — Interface web SOC complète
  📄 install_kali.sh      — Script d'installation automatique
  📄 README.txt           — Ce fichier

═══════════════════════════════════════════════
  INSTALLATION RAPIDE (3 commandes)
═══════════════════════════════════════════════

  # Sur Kali Linux, ouvrez un terminal :
  
  1. chmod +x install_kali.sh && ./install_kali.sh
  
  2. nano cyberai.env
     → Ajoutez vos clés API Claude/DeepSeek/Gemini
  
  3. ./start.sh
     → Le backend démarre sur http://localhost:8000
  
  4. Ouvrez cyberai_dashboard.html dans Chromium/Firefox

═══════════════════════════════════════════════
  INSTALLATION MANUELLE
═══════════════════════════════════════════════

  # Mise à jour Kali
  sudo apt update

  # Outils de sécurité (la plupart déjà sur Kali)
  sudo apt install -y nmap nikto sqlmap hydra gobuster \
    whatweb enum4linux dnsrecon masscan hashcat john \
    metasploit-framework wordlists redis-server suricata

  # Python packages
  pip3 install fastapi uvicorn[standard] aiohttp \
    python-jose[cryptography] passlib[bcrypt] \
    fpdf2 requests beautifulsoup4 python-multipart

  # Décompresser wordlists
  sudo gunzip /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true

═══════════════════════════════════════════════
  CONFIGURATION API KEYS
═══════════════════════════════════════════════

  Éditez cyberai.env ou utilisez les variables d'environnement :

  export CLAUDE_API_KEY="sk-ant-..."
  export DEEPSEEK_API_KEY="sk-..."
  export GEMINI_API_KEY="AIza..."

  Obtenir les clés (GRATUITEMENT ou essai) :
  
  🟣 CLAUDE (Anthropic) :
     https://console.anthropic.com
     → Sign up → API Keys → Create Key
     → Coût: ~$0.003/1K tokens (très abordable)
  
  🔵 DEEPSEEK :
     https://platform.deepseek.com
     → Register → API Keys
     → Très bon marché, excellent pour le code
  
  🟡 GEMINI (Google) :
     https://aistudio.google.com
     → Get API Key (GRATUIT avec limites)

═══════════════════════════════════════════════
  LANCEMENT
═══════════════════════════════════════════════

  # Option 1 : Script automatique
  ./start.sh

  # Option 2 : Avec variables d'environnement
  export CLAUDE_API_KEY="sk-ant-..."
  python3 cyberai_backend.py

  # Option 3 : uvicorn direct
  uvicorn cyberai_backend:app --host 0.0.0.0 --port 8000 --reload

  # Vérifier que ça marche
  curl http://localhost:8000/api/health

═══════════════════════════════════════════════
  UTILISATION
═══════════════════════════════════════════════

  1. Ouvrez cyberai_dashboard.html dans le navigateur
  
  2. Cliquez ⚙️ API en haut à droite
     → Entrez http://localhost:8000 comme URL backend
     → Entrez vos clés API
     → Cliquez "TESTER" pour vérifier la connexion
  
  3. Identifiants par défaut :
     admin / admin123
     analyst / analyst123

  4. FONCTIONNALITÉS PRINCIPALES :
  
  📊 DASHBOARD    → Métriques SOC, alertes, network map
  🔍 RECON        → Scan Nmap avec résultats réels
  ⚔️  TERMINAL     → Terminal Kali Linux intégré (vrais outils)
  💥 EXPLOIT DB   → Base CVE avec analyse AI
  🕵️  THREAT INTEL → IOC database, blocage IP automatique
  📡 SIEM         → Log stream temps réel
  🧠 AI LEARN     → Auto-apprentissage CVE/IOC
  🤖 CHAT AI      → Chat SOC analyst Claude/DeepSeek/Gemini

═══════════════════════════════════════════════
  API ENDPOINTS BACKEND
═══════════════════════════════════════════════

  Documentation interactive : http://localhost:8000/docs

  POST /api/auth/login          → Authentification JWT
  POST /api/red/nmap            → Scan Nmap (réel)
  POST /api/red/metasploit      → Exploit Metasploit (réel)
  POST /api/red/nikto           → Scan Nikto web (réel)
  POST /api/red/sqlmap          → SQLmap injection (réel)
  POST /api/red/hydra           → Brute force Hydra (réel)
  POST /api/terminal/exec       → Terminal Kali (réel)
  POST /api/blue/analyze-log    → Analyse log + corrélation
  POST /api/blue/block-ip       → Blocage iptables (réel)
  POST /api/blue/suricata-rule  → Génération règle IDS
  GET  /api/threat/cve-feed     → CVE depuis NVD NIST
  POST /api/ai/chat             → Chat AI multi-modèle
  POST /api/report/generate     → Rapport PDF
  GET  /api/dashboard/stats     → Stats SOC temps réel
  WS   /ws/{client_id}          → WebSocket temps réel

═══════════════════════════════════════════════
  ARCHITECTURE COMPLÈTE (PRODUCTION)
═══════════════════════════════════════════════

  Pour déploiement production, ajoutez :

  📊 PostgreSQL (données structurées) :
     sudo apt install postgresql
     sudo -u postgres createdb cyberai_db

  🔍 Elasticsearch (SIEM) :
     wget https://artifacts.elastic.co/...
     sudo apt install elasticsearch kibana

  🚀 Docker Compose :
     Créez docker-compose.yml avec les services

  ☁️  Cloud (AWS/GCP/Azure) :
     Utilisez les images Kali Linux officielles
     Configurez Kubernetes pour le scaling

  💳 Stripe Payment :
     pip3 install stripe
     Ajoutez les routes /api/payment/...

═══════════════════════════════════════════════
  PROBLÈMES COURANTS
═══════════════════════════════════════════════

  ❌ "nmap not found"
  → sudo apt install nmap

  ❌ "ModuleNotFoundError: fastapi"
  → pip3 install fastapi uvicorn

  ❌ "CORS error" dans le navigateur
  → Vérifiez que le backend tourne sur 8000
  → Vérifiez l'URL dans ⚙️ API config

  ❌ "Permission denied" pour iptables
  → Lancez le backend avec sudo
  → ou: sudo python3 cyberai_backend.py

  ❌ "Connection refused localhost:8000"
  → Le backend n'est pas lancé
  → Lancez: python3 cyberai_backend.py

═══════════════════════════════════════════════
  SÉCURITÉ ET LÉGALITÉ
═══════════════════════════════════════════════

  ⚠️  IMPORTANT : N'utilisez ces outils QUE sur des
      systèmes dont vous êtes propriétaire ou avez
      l'autorisation écrite explicite.

  ⚠️  Les tests d'intrusion sans autorisation sont
      ILLÉGAUX dans la plupart des pays.

  ✅ Usage légal :
     - Vos propres serveurs et réseaux
     - Environnements de test (VMs, labs)
     - CTF (Capture The Flag)
     - Avec contrat de pentest signé

═══════════════════════════════════════════════
  SUPPORT ET ÉVOLUTION
═══════════════════════════════════════════════

  Fonctionnalités prévues pour v4.0 :
  - Interface React.js complète
  - PostgreSQL + Elasticsearch intégration
  - Kubernetes deployment
  - Stripe payment intégré
  - API publique documentée
  - Mobile app (React Native)
  - Dark web monitoring module
  - Phishing simulation module
  - Rapport automatique planifié (cron)

═══════════════════════════════════════════════
  CYBER AI AGENT v3.0 — Kali Linux Edition
  SOC + Red Team + Blue Team + AI Auto-Learning
═══════════════════════════════════════════════
