
import asyncio
import os
import sys
from pathlib import Path

# Add backend to sys.path
sys.path.append("/opt/cyberai/backend")

from app.services.local_gemma_agent import call_litellm

async def test_agent_intelligence():
    print("[*] Testing Cloud AI Bridge...")
    try:
        # Ask the agent something that requires knowledge of the NEXUS toolset
        prompt = "Explain how you will use Ghidra and Nmap together to find a password in a binary exfiltrated from 192.168.1.10."
        
        result = await call_litellm(prompt)
        
        print(f"\n[+] AI Model Used: {result.get('model_used')}")
        print(f"[+] AI Thought: {result.get('thought')}")
        print(f"[+] AI Plan: {result.get('response')[:500]}...")
        
        if result.get('thought') or "ghidra" in result.get('response').lower():
            print("\n[SUCCESS] The Cloud AI correctly identified and integrated with the local toolset!")
        else:
            print("\n[WARNING] The AI response didn't seem to integrate local tools. Check prompts.")
            
    except Exception as e:
        print(f"\n[ERROR] Bridge test failed: {e}")

if __name__ == "__main__":
    asyncio.run(test_agent_intelligence())
