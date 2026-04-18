import asyncio
import os
import sys
import subprocess
import requests

# Set up path to import backend
sys.path.append(os.path.join(os.path.dirname(__file__), "backend"))

# Professional Color codes
GREEN = '\033[0;32m'
RED = '\033[0;31m'
CYAN = '\033[0;36m'
NC = '\033[0m'

def log_status(name, status, error=""):
    color = GREEN if status else RED
    symbol = "✓" if status else "✗"
    print(f"[{color}{symbol}{NC}] {name: <25} {color}{'OK' if status else 'FAILED'}{NC} {error}")

async def run_verification():
    print(f"{CYAN}--- CyberAI Pro Verification System ---{NC}\n")

    # 0. Hardware Report
    import multiprocessing
    import psutil
    ram = psutil.virtual_memory().total / (1024**3)
    cpu_count = multiprocessing.cpu_count()
    print(f"[*] Hardware Report: {cpu_count} CPUs | {ram:.1f}GB RAM")
    
    # 1. Check Ollama
    try:
        from app.core import config
        expected_model = config.NEXUS_E4B_MODEL
        
        resp = requests.get("http://localhost:11434/api/tags", timeout=5)
        ollama_ok = resp.status_code == 200
        models = [m['name'] for m in resp.json().get('models', [])] if ollama_ok else []
        log_status("Ollama Service", ollama_ok)
        
        # 2. Check Configured Model (Dynamic)
        gemma_ok = any(expected_model in m for m in models)
        log_status(f"Model: {expected_model}", gemma_ok, "" if gemma_ok else f"(Run: ollama pull {expected_model})")
    except Exception as e:
        log_status("Ollama Service", False, str(e))


    # 3. Check Python Dependencies
    try:
        import fastmcp
        log_status("FastMCP Library", True)
    except ImportError:
        log_status("FastMCP Library", False, "(Run: pip3 install fastmcp)")

    # 4. Check Kali Toolchain
    tools = ["nmap", "sqlmap", "msfconsole"]
    for tool in tools:
        check = subprocess.run(["which", tool], capture_output=True, text=True)
        log_status(f"Kali Tool: {tool}", check.returncode == 0)

    # 5. Check Directory Integrity
    paths = ["backend/app/services/mcp_bridge.py", "cyberai-frontend/dist/index.html"]
    for path in paths:
        log_status(f"File: {os.path.basename(path)}", os.path.exists(path))

    print(f"\n{CYAN}--- Testing AI Bridge (Thinking Mode) ---{NC}")
    from backend.app.services import local_gemma_agent
    try:
        msg = "Identify potential entry points for 127.0.0.1"
        res = await local_gemma_agent.call_local_gemma(msg)
        log_status("AI Reasoning Flow", res.get("thought") is not None)
    except Exception as e:
        log_status("AI Reasoning Flow", False, str(e))

if __name__ == "__main__":
    asyncio.run(run_verification())
