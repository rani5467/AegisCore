import asyncio
import aiohttp
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / "cyberai.env")
API_KEY = os.environ.get("GEMINI_API_KEY")

async def list_models():
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={API_KEY}"
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as resp:
            data = await resp.json()
            print("--- v1beta Gemini Models ---")
            for m in data.get("models", []):
                if "gemini" in m['name']:
                    print(m['name'])

if __name__ == "__main__":
    asyncio.run(list_models())
