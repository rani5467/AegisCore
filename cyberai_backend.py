#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║         CYBER AI AGENT — PRO BOOTLOADER v4.0                ║
║         Modular Entry Point — Kali Linux Edition            ║
╚══════════════════════════════════════════════════════════════╝
This script acts as the primary service entry point, launching the 
refactored modular backend engine.
"""

import uvicorn
import os
import sys
from pathlib import Path

# Add the current directory and the modular backend directory to sys.path
SCRIPT_DIR = Path(__file__).parent.absolute()
MODULAR_DIR = SCRIPT_DIR / "backend"

sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(MODULAR_DIR))

if __name__ == "__main__":
    print(f"[*] Booting CyberAI Pro (Modular Engine)...")
    
    # Load environment variables
    from dotenv import load_dotenv
    load_dotenv(os.path.join(SCRIPT_DIR, "cyberai.env"))
    
    # Launch Uvicorn
    # Points to /backend/app/main.py -> app object
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)
