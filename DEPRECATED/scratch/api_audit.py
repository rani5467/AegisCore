
import os
import sys
import asyncio
from pathlib import Path

# Add backend to sys.path
sys.path.append("/opt/cyberai/backend")

from app.core import config
import litellm

async def audit_keys():
    print("="*60)
    print(" HEXSTRIKE API CONNECTION AUDIT")
    print("="*60)
    
    # 1. Check Gemini
    gemini_key = config.GEMINI_API_KEY
    if gemini_key:
        print(f"[*] Testing Google Gemini ({gemini_key[:5]}...{gemini_key[-5:]})")
        try:
            response = await litellm.acompletion(
                model="gemini/gemini-1.5-flash",
                messages=[{"role": "user", "content": "ping"}],
                api_key=gemini_key
            )
            print("[SUCCESS] Google Gemini is ONLINE.")
        except Exception as e:
            print(f"[FAILED] Google Gemini: {str(e)}")
    else:
        print("[SKIP] Google Gemini: No key found.")

    print("-" * 30)

    # 2. Check OpenRouter
    or_key = config.OPENROUTER_API_KEY
    if or_key:
        print(f"[*] Testing OpenRouter ({or_key[:5]}...{or_key[-5:]})")
        try:
            response = await litellm.acompletion(
                model="openrouter/google/gemini-flash-1.5",
                messages=[{"role": "user", "content": "ping"}],
                api_key=or_key
            )
            print("[SUCCESS] OpenRouter is ONLINE.")
        except Exception as e:
            print(f"[FAILED] OpenRouter: {str(e)}")
    else:
        print("[SKIP] OpenRouter: No key found.")

    print("-" * 30)
    
    # 3. Check Local Ollama
    print("[*] Testing Local Fallback (Ollama)")
    try:
        # Just check if service is up
        import httpx
        r = httpx.get(config.OLLAMA_BASE_URL)
        if r.status_code == 200:
            print("[SUCCESS] Local Ollama is ONLINE.")
        else:
            print(f"[WARNING] Local Ollama returned status {r.status_code}")
    except Exception as e:
        print(f"[FAILED] Local Ollama: {str(e)}")

    print("="*60)

if __name__ == "__main__":
    asyncio.run(audit_keys())
