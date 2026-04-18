import uvicorn
import os
from app.core import config

if __name__ == "__main__":
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║         {config.TITLE}                  ║
║         {config.PLATFORM} Edition — Refactored             ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    # Clean up port 8000 if in use
    PORT = 8000
    print(f"[*] Ensuring port {PORT} is free...")
    import subprocess
    import time
    
    # Try multiple ways to clear the port
    os.system(f"fuser -k {PORT}/tcp > /dev/null 2>&1")
    os.system(f"kill -9 $(lsof -t -i:{PORT}) > /dev/null 2>&1")
    
    # Wait for the OS to release the socket
    time.sleep(1.5)
    
    print(f"[*] Starting {config.TITLE} on port {PORT}...")
    uvicorn.run("app.main:app", host="0.0.0.0", port=PORT, reload=True)

