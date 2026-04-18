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
- **Reconnaissance**: Automated target discovery.
- **Payload Gen**: AI-assisted generation of security payloads.
- **ExploitDB**: Direct search of known vulnerabilities.

### Defensive (Blue Teaming)
- **SIEM / Alerts**: Visualization of security events.
- **Incident Response**: AI-guided steps for mitigation.
- **Rules Engine**: Management of security policies.

### AI Integration
- **AI Chat**: Interactive assistant for cybersecurity queries.
- **AI Learning**: Dynamic knowledge base updates through AI analysis.

---

## 🕒 Last Update & Maintenance

**Status as of April 7, 2026:**
- **Configuration**: `cyberai.env` updated with latest API keys and environment settings.
- **AI Models**: Updated to support Gemini 1.5 Flash via `list_gemini_models_v1beta.py`.
- **Backend Stability**: Fixed model identification errors and 404 response issues.
- **Frontend**: Integrated real-time WebSocket connectivity for the dashboard.
