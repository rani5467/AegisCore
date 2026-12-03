# AegisCore — Modern React Frontend

This is a premium, high-quality SOC dashboard built with **React** and **Vite**.

## Setup & Running

1. **Prerequisites**: Ensure you have [Node.js](https://nodejs.org/) installed.
2. **Install Dependencies**:
   ```bash
   cd cyberai-frontend
   npm install
   ```
3. **Start the Backend**:
   In a separate terminal, launch the FastAPI server:
   ```bash
   cd ../backend && python run.py
   ```
4. **Start the Frontend**:
   ```bash
   npm run dev
   ```
5. **Access the Dashboard**: Open the Vite URL printed by the command
   (normally `http://localhost:5173`). The API backend listens on port 8005.

The production Compose frontend uses host port 3001 by default. This leaves
port 3000 available for a local OWASP Juice Shop benchmark target.

## Features
- **Modern Architecture**: Built with React 19 and Vite for blazing-fast performance.
- **Premium Design**: Dark-mode glassmorphism theme with fluid animations.
- **Modular SOC Tools**:
    - **Dashboard**: Real-time metrics and global threat overview.
    - **Terminal**: Integrated Kali Linux shell access.
    - **Recon**: Nmap scanning module with automated vulnerability assessment.
    - **SIEM**: Live event stream with AI analysis readiness.
    - **AI Agent**: Persistent sidebar for expert guidance with Claude, DeepSeek, or Gemini.

## API Configuration
By default, the frontend is configured to talk to `http://localhost:8005`. You can change this in the settings modal on the top right.
