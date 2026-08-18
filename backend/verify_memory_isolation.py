import asyncio
import os
import sys

# Add backend to path
sys.path.append(os.path.join(os.getcwd(), "backend"))

from app.nexus import memory

async def verify_mission_isolation():
    print("[*] Verifying Mission-Based Memory Isolation...")
    mission_a = "alpha_mission"
    mission_b = "beta_mission"
    
    memory.store_tool_output(mission_a, "step1", "nmap", "nmap -sV target_a", "Found Port 80 Open")
    memory.store_tool_output(mission_b, "step1", "nmap", "nmap -sV target_b", "Found Port 443 Open")
    
    outputs_a = memory.get_all_tool_outputs(mission_a)
    outputs_b = memory.get_all_tool_outputs(mission_b)
    
    success = True
    if len(outputs_a) == 1 and "target_a" in outputs_a[0]:
        print("[+] Mission A Isolated Successfully.")
    else:
        print(f"[!] Mission A Error: {outputs_a}")
        success = False

    if len(outputs_b) == 1 and "target_b" in outputs_b[0]:
        print("[+] Mission B Isolated Successfully.")
    else:
        print(f"[!] Mission B Error: {outputs_b}")
        success = False
    
    if success:
        print("[+] ChromaDB Multi-Tenancy Verified.")

if __name__ == "__main__":
    asyncio.run(verify_mission_isolation())
