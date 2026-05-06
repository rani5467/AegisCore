# 🛡️ CyberAI 'Pro' — Autonomous SOC Agent

CyberAI is a professional, high-performance agentic system designed for Kali Linux. It transforms any Kali machine into an autonomous Security Operations Center (SOC) and Red Team agent using local AI and the Model Context Protocol (MCP).

## 🚀 One-Command Installation

Deploy the full Pro system (Ollama, Gemma 4, Kali Tools, and Dashboard) with a single command:

```bash
curl -sSL https://raw.githubusercontent.com/YourUsername/cyberai/main/install.sh | sudo bash
```

> [!IMPORTANT]  
> This requires a fresh or existing **Kali Linux** installation with at least **8GB of RAM** recommended for the local AI model.

## 🧠 Key 'Pro' Features

- **AIRecon Pipeline**: Autonomous `RECON → ANALYSIS → EXPLOIT` state machine that thinks before it acts.
- **The 80% Success Rule**: The agent uses its `<|think|>` channel to justify any exploit with ≥80% probability analysis.
- **Kali MCP Bridge**: Direct, high-speed connection to `nmap`, `sqlmap`, `metasploit`, `nikto`, `ffuf`, and `gobuster` via the Model Context Protocol.
- **Free OSINT Integrations**: Natively queries CIRCL Hashlookup (MD5/SHA), CIRCL CVE Search, and EmailRep.io for global Threat Intelligence without requiring API keys.
- **Gemma 4 E4B (Thinking Mode)**: Edge-optimized local LLM for maximum privacy and performance.
- **Real-Time Terminal Streaming**: Watch the AI execute tools in real-time through the interactive dashboard.
- **Evidence Feedback Loop**: All findings are logged to `evidence_log.md` and automatically re-injected into the AI's context.

## 🛠️ Usage

Once installed, use the following commands to manage your agent:

- `systemctl start cyberai` — Start the agent
- `systemctl status cyberai` — Check agent health
- `ollama list` — Verify the Gemma 4 model is loaded

Access the dashboard at: **http://localhost:8000**

## 📂 Project Structure

- `backend/app/api/red_team.py`: The AIRecon autonomous logic.
- `backend/app/services/mcp_bridge.py`: The Kali MCP server.
- `backend/app/services/local_gemma_agent.py`: Local Ollama integration.
- `cyberai-frontend/`: The React-based professional dashboard.

---
*Built with ❤️ for the CyberSecurity Community.*
