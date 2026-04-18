import asyncio
import aiohttp
import os
from pathlib import Path
from dotenv import load_dotenv

# Base Path
BASE_DIR = Path(__file__).resolve().parent

# Load env
load_dotenv(BASE_DIR / "cyberai.env")

API_KEY = os.environ.get("GEMINI_API_KEY")

async def list_models():
    if not API_KEY:
        print("Error: GEMINI_API_KEY not found in .env")
        return
    
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={API_KEY}"
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as resp:
            data = await resp.json()
            if resp.status != 200:
                print(f"Error listing models: {data}")
                return
            
            print("--- Available Models (v1beta) ---")
            for m in data.get("models", []):
                print(f"Name: {m['name']} | Supported Methods: {m['supportedGenerationMethods']}")

    url_v1 = f"https://generativelanguage.googleapis.com/v1/models?key={API_KEY}"
    async with aiohttp.ClientSession() as session:
        async with session.get(url_v1) as resp:
            data = await resp.json()
            if resp.status != 200:
                print(f"Error listing models (v1): {data}")
                return
            
            print("\n--- Available Models (v1) ---")
            for m in data.get("models", []):
                print(f"Name: {m['name']} | Supported Methods: {m['supportedGenerationMethods']}")

if __name__ == "__main__":
    asyncio.run(list_models())
