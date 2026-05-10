import asyncio
import os
import sys
from pathlib import Path

# Add backend to path
sys.path.append(str(Path("backend").absolute()))

from app.services.kali import run_kali_tool, check_tool
from app.api.terminal import ALLOWED_COMMANDS

async def diagnostic():
    print("--- HEXSTRIKE MCP DIAGNOSTIC ---")
    
    # 1. Check Tool Whitelist Integrity
    print(f"[*] Whitelist: {len(ALLOWED_COMMANDS)} tools allowed.")
    
    # 2. Check Core Tool Availability
    core_tools = ["nmap", "ls", "python3", "grep"]
    for t in core_tools:
        exists = check_tool(t)
        status = "✅ FOUND" if exists else "❌ MISSING"
        print(f"[*] Tool {t:10}: {status}")
        
    # 3. Test Execution Bridge
    print("[*] Testing Execution Bridge (ls -l)...")
    res = await run_kali_tool(["ls", "-l", "cyberai.env"])
    if res["status"] == "success":
        print("✅ BRIDGE NOMINAL")
        print(f"[#] Result: {res['output'][:50]}...")
    else:
        print(f"❌ BRIDGE FAILURE: {res['output']}")
        
    # 4. Check Environment Consistency
    from app.core import config
    print(f"[*] Primary Model: {config.HEXSTRIKE_PRIMARY_MODEL}")
    print(f"[*] Fallback Model: {config.HEXSTRIKE_FALLBACK_MODEL}")
    
    print("--- DIAGNOSTIC COMPLETE ---")

if __name__ == "__main__":
    asyncio.run(diagnostic())
