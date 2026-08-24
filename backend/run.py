import logging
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
    
    # Clean up port 8005 if in use
    PORT = 8005
    import subprocess
    import time
    
    subprocess.run(["fuser", "-k", f"{PORT}/tcp"], capture_output=True, timeout=5)
    
    # Wait for the OS to release the socket
    time.sleep(1.5)
    
    logging.getLogger(__name__).info("Starting %s on port %d...", config.TITLE, PORT)
    uvicorn.run("app.main:app", host="127.0.0.1", port=PORT, reload=True)

