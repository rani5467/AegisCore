import asyncio
import os
import sys
import time

# Add backend to path
sys.path.append(os.path.join(os.getcwd(), "backend"))

from app.nexus import memory
from app.api import blue_team
from app.services import mcp_bridge
from unittest.mock import MagicMock

async def verify_nexus_advanced():
    print("[*] Verifying Nexus Advanced Modules...")

    # --- 1. Mission Memory Isolation ---
    print("\n[*] Testing Mission-Based Memory Isolation...")
    mission_a = "alpha_mission"
    mission_b = "beta_mission"
    
    memory.store_tool_output(mission_a, "step1", "nmap", "nmap -sV target_a", "Found Port 80 Open")
    memory.store_tool_output(mission_b, "step1", "nmap", "nmap -sV target_b", "Found Port 443 Open")
    
    outputs_a = memory.get_all_tool_outputs(mission_a)
    outputs_b = memory.get_all_tool_outputs(mission_b)
    
    if len(outputs_a) == 1 and "target_a" in outputs_a[0]:
        print("[+] Mission A Isolated Successfully.")
    else:
        print(f"[!] Mission A Error: {outputs_a}")

    if len(outputs_b) == 1 and "target_b" in outputs_b[0]:
        print("[+] Mission B Isolated Successfully.")
    else:
        print(f"[!] Mission B Error: {outputs_b}")

    # --- 2. Autonomous Quarantine ---
    print("\n[*] Testing Autonomous Quarantine (Simulated Intensity)...")
    
    # Mocking dependencies for the monitor endpoint
    blue_team.db = MagicMock()
    blue_team.session = MagicMock()
    
    attacker_ip = "192.168.1.100"
    
    # Simulate 101 port scans in < 1s
    print(f"[*] Simulating high-intensity attack from {attacker_ip}...")
    
    # We call the logic directly or simulate multiple requests
    # For testing, we'll simulate the state update
    log = f"Connection from {attacker_ip}: SYN on port 80"
    
    # First request
    req = MagicMock()
    req.log = log
    await blue_team.monitor_and_quarantine(req, user=MagicMock(), db=MagicMock())
    
    # Simulate 99 more port patterns in the same log to trigger intensity
    intensive_log = f"Connection from {attacker_ip}: " + " ".join([f"port {i}" for i in range(101)])
    req.log = intensive_log
    
    # This should trigger the block
    res = await blue_team.monitor_and_quarantine(req, user=MagicMock(), db=MagicMock())
    
    if res.get("status") == "quarantined":
        print(f"[+] Quarantine Triggered Successfully for {attacker_ip}.")
        print(f"[+] Reason: {res.get('reason')}")
    else:
        print(f"[!] Quarantine Failed: {res}")

    # Verify iptables block (dry run)
    print("\n[*] Checking iptables for blocked IP (Requires sudo check)...")
    # In a real environment, we'd check `sudo iptables -L`. 
    # Here we'll just check if it's in the BLOCK_HISTORY set.
    if attacker_ip in blue_team.BLOCK_HISTORY:
        print(f"[+] Block History Verified: {attacker_ip} is blocked.")
    else:
        print(f"[!] Block History Missing: {attacker_ip}")

    print("\n[+] NEXUS Advanced Verification Complete.")

if __name__ == "__main__":
    asyncio.run(verify_nexus_advanced())
