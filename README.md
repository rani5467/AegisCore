# 🛡️ CyberAI 'Pro' — Autonomous SOC & Red Team Platform

**CyberAI Pro** is a high-performance, enterprise-grade autonomous security engine built for Kali Linux. It transforms any machine into a fully automated Security Operations Center (SOC) using a sophisticated **4-Phase Cognitive Architecture**.

![License](https://img.shields.io/badge/License-Private-red.svg)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-blue.svg)
![AI-Engine](https://img.shields.io/badge/AI--Engine-Ollama%20%2F%20Cloud-green.svg)

---

## 🚀 Smart Deployment (One-Command)

The new **Smart Installer** automatically scans your hardware (CPU, RAM, GPU VRAM) and configures the most powerful AI model your machine can handle.

```bash
export GITHUB_TOKEN="your_token_here"
curl -sSL -H "Authorization: token $GITHUB_TOKEN" https://raw.githubusercontent.com/rani5467/cyberai/main/install.sh | sudo -E bash
```

> [!TIP]
> **Hardware-Aware AI**: On high-end machines (RTX 40-series/i9), the installer will automatically set up **Qwen 2.5 (7B)**. On lighter hardware, it optimizes for **Gemma 2 (2B)**.

---

## 🧠 The 4-Phase Cognitive Architecture

Our engine is built on four revolutionary pillars of Cybersecurity AI:

1.  **Advanced LLM Tracing (Observability)**: Every "thought" and tool call is recorded in `ai_traces.jsonl` with token counts and latency metrics for full SOC auditing.
2.  **Formal Agent Handoffs**: A robust State Machine that transitions intelligence from **RECON → ANALYSIS → EXPLOIT** without losing context or memory.
3.  **Prompt Injection Guardrails**: Built-in security layers that protect your Kali host by scanning incoming target data for "Jailbreak" attempts.
4.  **Official MCP Protocol**: Native support for the **Model Context Protocol (MCP)**, allowing your Kali tools to bridge directly with external AI clients like Claude Desktop.

---

## 💎 Key 'Pro' Features

*   **⚡ Hybrid Intelligence**: Seamlessly switch between Cloud (Gemini/OpenRouter) and 100% Offline Local AI (Ollama).
*   **🛠️ Kali Tool Suite**: Automated execution of `nmap`, `sqlmap`, `metasploit`, `nikto`, `ffuf`, and more.
*   **📊 React Command Center**: A premium dark-mode dashboard with built-in **Error Boundary** protection to ensure 24/7 mission stability.
*   **🔍 OSINT Engine**: Instant intelligence from CIRCL Hashlookup, CVE Search, and EmailRep.io (API-Key free).
*   **📂 Structured Evidence**: All findings are automatically compiled into a professional `evidence_log.md` for client reporting.

---

## ⚙️ Management CLI

Manage your SOC agent with the custom `cyberai` command:

- `cyberai start` — Launch the SOC engine
- `cyberai status` — Check AI health and hardware utilization
- `cyberai logs` — View real-time autonomous decision logs
- `cyberai update` — Pull the latest features from GitHub and reboot

---

## 📂 Architecture Overview

- `backend/app/nexus/`: The core Intelligence & Handoff engine.
- `backend/app/nexus/guardrails.py`: The AI security firewall.
- `backend/app/nexus/tracing.py`: The observability & audit tracker.
- `backend/app/nexus/tools/mcp_server.py`: Official MCP Protocol interface.
- `cyberai-frontend/`: The professional React Command Center.

---
*Built with ❤️ for the Global Security Research Community.*

