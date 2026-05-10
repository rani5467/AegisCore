# CyberAI Project Documentation

## Project Overview
CyberAI is an advanced AI-powered cybersecurity platform designed for unified security operations. It integrates state-of-the-art AI models (specifically Google Gemini) with traditional security tooling to provide a "Cyber AI Agent" capable of assisting in both offensive (Red Teaming) and defensive (Blue Teaming) operations.

The platform provides features like reconnaissance, payload generation, exploit database searching, SIEM integration, incident response, and a real-time terminal.

---

## 🏗 System Architecture

The project follows a modern client-server architecture:

### 1. Backend (FastAPI)
- **Framework**: [FastAPI](https://fastapi.tiangolo.com/) (Python)
- **Database**: SQLite (managed via SQLAlchemy ORM)
- **Caching**: Redis
- **Security**: JWT-based authentication
- **AI Integration**: Google Gemini API via `google-generativeai`
- **Key Modules**:
    - `api/`: REST and WebSocket endpoints.
    - `services/`: Business logic (AI processing, data analysis).
    - `schemas/`: Data validation using Pydantic.

### 2. Frontend (React)
- **Framework**: [React 19](https://react.dev/) + [Vite](https://vitejs.dev/)
- **State Management**: React Hooks and Contexts.
- **Communication**: Axios-based service layer for connecting to the FastAPI backend.
- **Styling**: Vanilla CSS for premium, high-performance UI.

---

## 📂 Directory Structure & File Breakdown

### 🔹 Root Directory (`/`)
- `backend/`: Core FastAPI application.
- `cyberai-frontend/`: React source code.
- `cyberai.db`: SQLite database file.
- `cyberai_backend.py`: Legacy or standalone backend script.
- `requirements.txt`: Python dependencies.
- `install_kali.sh`: Script to prepare the environment on Kali Linux.
- `cyberai.env`: Configuration for API keys and environment variables.
- `verify_backend.py`, `list_gemini_models.py`: Utility scripts for maintenance and debugging.

### 🔹 Backend Application (`/backend/app`)
| Path | Description |
| :--- | :--- |
| `api/` | Route handlers (Auth, AI, SOC, Red/Blue team endpoints). |
| `core/` | Security and global configuration settings. |
| `db/` | Database session and engine setup. |
| `schemas/` | Pydantic data models for API requests/responses. |
| `services/` | AI interaction, file parsing, and tool execution logic. |
| `utils/` | Shared utility functions. |

### 🔹 Backend API Routes (`/backend/app/api`)
- `auth.py`: User registration and JWT login.
- `ai.py`: Interface for AI Chat and analysis.
- `red_team.py`: Recon, payload generation, and exploit search.
- `blue_team.py`: SOC, SIEM, and incident response logic.
- `terminal.py`: Integration for the web-based console.

### 🔹 Frontend Sources (`/cyberai-frontend/src`)
| Path | Description |
| :--- | :--- |
| `components/` | UI modules (AIChat, recon dashboard, Terminal, etc.). |
| `services/` | API communication logic (`api.js`). |
| `hooks/` | Custom hooks like `useApi.js` for data fetching. |
| `App.jsx` | Main application layout and routing. |

---

## 🛠 Features & Capabilities

### Offensive (Red Teaming)
- **Agentic Reconnaissance**: Automated target discovery leveraging local Nmap scans and AI-driven reasoning via Gemma 4 E4B.
- **Payload Gen (Tactical Forge)**: AI-assisted generation of security payloads directly wired to `msfvenom`.
- **ExploitDB**: Direct search of known vulnerabilities using the local Kali Linux `searchsploit` archive.
- **Web Attacks**: Native bridging to `nikto`, `ffuf`, and `sqlmap` to fuzz and attack web targets in real-time.

### Defensive (Blue Teaming)
- **SIEM / Alerts**: Visualization of security events and real-time monitoring of network health.
- **Active Defense**: Emergency Kill Switch utilizing host-level `iptables` to drop malicious connections instantly.
- **Threat Intelligence**: Integrated with **Free OSINT APIs** (CIRCL Hashlookup, CIRCL CVE Search, EmailRep.io) and VirusTotal for instant IOC verification without keys.
- **Incident Response**: AI-guided steps for mitigation and forensic timeline generation.

### AI Intelligence (NEXUS Engine)
- **AI Chat**: Interactive assistant for cybersecurity queries running locally via Ollama.
- **Autonomous Mission Control**: The AI can execute long-running automated tasks while streaming output to the UI. Includes a **Stop Mission** fail-safe to safely abort runaway AI routines.
- **AI Learning & Evidence**: Dynamic knowledge base that stores flags and recon artifacts persistently in SQLite.

---

## 🕒 Last Update & Maintenance

**Status as of May 6, 2026:**
- **Architecture**: Completed transition to a unified "Data-Honest" environment. All mock/fake telemetry has been purged.
- **Backend Integrations**: Successfully wired the backend to execute real Kali Linux binaries (`nmap`, `msfvenom`, `searchsploit`, `nikto`, `ffuf`, `sqlmap`).
- **Threat Intel APIs**: Implemented authless API querying routing logic for CIRCL and EmailRep.
- **Frontend**: Added the Stop Mission capability and fixed Unicode/PDF generation bugs in the `report_service`.
- **Cleanup**: Purged redundant verification scripts and consolidated project files.
