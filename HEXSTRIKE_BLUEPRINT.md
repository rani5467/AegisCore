# HexStrike: Autonomous Cyber Intelligence Blueprint

## 1. Project Vision & Analysis
**HexStrike** is an elite autonomous security platform designed for unified red and blue team operations. The core intelligence is powered by the **NEXUS Engine**, a state-of-the-art ReAct (Reasoning and Acting) loop that transforms a standard LLM into an autonomous security agent.

### Key Achievements:
- **Cloud-First Intelligence**: Optimized for high-performance Cloud APIs (Gemini, OpenRouter) to provide maximum reasoning capabilities without hardware bottlenecks.
- **Autonomous Agentic Loop**: The system uses `<|think|>` and `<|execute|>` protocols to plan, execute Kali Linux tools, and reflect on findings.
- **Sovereignty & Safety**: Integrated `ValidationGate` prevents unauthorized or high-risk actions (e.g., `rm`, `msfconsole`) unless explicit authorization is granted.
- **Persistent Neural Bridge**: Uses ChromaDB to store mission evidence, discovered assets, and tool outputs for long-term intelligence.

---

## 2. System Architecture (The "NEXUS" Engine)

HexStrike's autonomy is driven by a tiered ReAct loop:

### A. The Planner (Brain)
- **Role**: Analyzes the mission goal and generates a sequence of technical steps.
- **Mode**: When in **Cloud Mode**, it utilizes massive models (like Gemini 1.5 Pro or Dolphin-Mistral 24B) for deep architectural reasoning.

### B. The Validation Gate (Guard)
- **Role**: Intercepts every command before execution.
- **Logic**: Compares commands against a deterministic whitelist of `SAFE_ACTIONS` (nmap, smbclient, etc.).
- **Sovereignty**: Ensures the agent never executes destructive commands without human intervention.

### C. The Executor (Hands)
- **Role**: Direct integration with the Kali Linux shell and Ghidra.
- **Capabilities**: 
    - **HexStrike**: Full access to the Kali toolset (Metasploit, Nmap, SQLMap, etc.).
    - **Ghidra Bridge**: Autonomous binary analysis and decompilation via MCP.

### D. The Observer (Analyst)
- **Role**: Parses raw tool outputs and extracts high-value "Findings".
- **Reverse Engineering**: Specifically trained to extract hardcoded secrets, XOR keys, and C2 endpoints from Ghidra decompilation.

---

## 3. Dual-Core Cloud Configuration

HexStrike is now a unified intelligence platform that bridges network operations and reverse engineering.

### Unified MCP Configuration (`config.json`)
```json
{
  "mcpServers": {
    "hexstrike": {
      "command": "python3",
      "args": ["/home/kam/Desktop/files (6)/backend/app/services/mcp_bridge.py"]
    },
    "ghidra": {
      "command": "python3",
      "args": [
        "/home/kam/Documents/GhidraMCP/bridge_mcp_ghidra.py",
        "--ghidra-server", "http://127.0.0.1:8080/"
      ]
    }
  }
}
```

### Why This Architecture?
- **8GB RAM Optimization**: Heavy Java-based Ghidra processing is offloaded to a dedicated bridge, while LLM reasoning remains in the Cloud.
- **End-to-End Autonomy**: The agent can now move from a network scan to exfiltrating a binary, analyzing its source code in Ghidra, and using extracted credentials to move laterally.

---

### Environment Setup (`cyberai.env`)
```bash
# Set mode to cloud to prioritize API usage
HEXSTRIKE_AI_MODE="cloud"

# Primary Cloud API (OpenRouter or Direct)
HEXSTRIKE_CLOUD_API_KEY="your_api_key_here"
HEXSTRIKE_CLOUD_MODEL="google/gemma-3-27b-it:free"

# Optional: Gemini Direct Integration
GEMINI_API_KEY="your_gemini_key_here"
GEMINI_MODEL_NAME="gemini-1.5-flash"
```

### Why Cloud?
- **Infinite Context**: Handles long tool outputs (like full Nmap scans) better than local 8GB RAM models.
- **Zero Local Load**: Preserves system RAM for high-performance security tools like Metasploit.
- **Failover Logic**: HexStrike automatically rotates through backup cloud models if the primary one is rate-limited.

---

## 4. Execution Workflow

### How to Launch HexStrike
1. **Configure Environment**: Ensure `cyberai.env` has a valid `HEXSTRIKE_CLOUD_API_KEY`.
2. **Start Backend**: 
   ```bash
   python3 backend/run.py
   ```
3. **Initiate Mission**:
   The agent will automatically route its thinking to the configured Cloud API, using the `HEXSTRIKE_SYSTEM_PROMPT` to maintain its aggressive security focus.

---

## 5. Roadmap
- [ ] **Cloud Swarming**: Distributed intelligence across multiple API providers.
- [ ] **Visual Intelligence**: Using Gemini Pro Vision to analyze screenshots of target web apps.
- [ ] **Advanced Stealth**: Traffic shaping and jitter to evade modern EDR/XDR solutions.
